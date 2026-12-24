use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use obsidian_crypto::sha256;
use obsidian_sync::{
    MailboxCreateRequest, MailboxCreateResponse, MailboxKind, MailboxReadResponse, PAIRING_TTL_MS,
    PairingRevealRequest, READ_SECRET_LEN,
};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::api::client_ip::ClientIp;
use crate::state::now_ms;
use crate::store::begin_write;
use crate::store::sync::{self as db, NewMailbox};

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let request = MailboxCreateRequest::from_cbor(&body)?;
    let (id, read_secret_hash, kind) = match request.kind {
        MailboxKind::Pairing {
            id,
            read_secret_hash,
        } => (id, read_secret_hash, "pairing"),
        MailboxKind::PairingChallenge {
            id,
            read_secret_hash,
        } => (id, read_secret_hash, "pairing-challenge"),
        MailboxKind::Rotation { .. } => return Err(SyncFailure::unsupported()),
    };
    let now = now_ms();
    let mailbox = NewMailbox {
        id,
        account: principal.account,
        device: principal.device,
        read_secret_hash,
        blob: request.blob,
        expires_at: now.saturating_add(PAIRING_TTL_MS),
        kind,
    };
    let mut tx = begin_write(&state.db).await?;
    crate::instance::require_writable_transaction(&state.db, &mut tx).await?;
    if db::insert_mailbox(&mut *tx, &mailbox).await? {
        if !state
            .pairing_limiter
            .allow(
                &mut *tx,
                [principal.account.as_slice(), kind.as_bytes()].concat(),
            )
            .await?
        {
            return Err(SyncFailure::rate_limited());
        }
        tx.commit().await?;
        return Ok(cbor(
            StatusCode::CREATED,
            MailboxCreateResponse {
                id,
                expires_at: Some(mailbox.expires_at),
            }
            .to_cbor(),
        ));
    }
    let existing = db::mailbox(&mut *tx, id)
        .await?
        .ok_or_else(SyncFailure::conflict)?;
    if existing.account != principal.account
        || existing.device != principal.device
        || existing.expires_at <= now
        || existing.kind != kind
        || existing.read_secret_hash != read_secret_hash
        || existing.blob.as_deref() != Some(mailbox.blob.as_slice())
    {
        return Err(SyncFailure::conflict());
    }
    Ok(cbor(
        StatusCode::OK,
        MailboxCreateResponse {
            id,
            expires_at: Some(existing.expires_at),
        }
        .to_cbor(),
    ))
}

pub async fn post_reveal(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if !state
        .mailbox_limiter
        .allow_for(&state, ip.to_string().into_bytes())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    let id = route_id(&id)?;
    let secret = read_secret(&headers)?;
    let reveal = PairingRevealRequest::from_cbor(&body)?;
    let now = now_ms();
    let mut tx = begin_write(&state.db).await?;
    let mailbox = db::mailbox(&mut *tx, id)
        .await?
        .filter(|mailbox| {
            mailbox.kind == "pairing-challenge"
                && mailbox.expires_at > now
                && mailbox.read_secret_hash == sha256(&secret)
        })
        .ok_or_else(SyncFailure::not_found)?;
    if crate::store::blocks::is_sync_account_blocked(&mut *tx, &mailbox.account).await? {
        return Err(SyncFailure::account_blocked());
    }
    crate::instance::require_writable_transaction(&state.db, &mut tx).await?;
    if !db::post_pairing_reveal(&mut *tx, id, reveal.nonce, now).await? {
        return Err(SyncFailure::conflict());
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn read_reveal(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let id = route_id(&id)?;
    let nonce = db::pairing_reveal(&state.db, id, principal.account, principal.device, now_ms())
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let nonce = <[u8; 32]>::try_from(nonce.as_slice()).map_err(|_| SyncFailure::not_found())?;
    Ok(cbor(
        StatusCode::OK,
        PairingRevealRequest { nonce }.to_cbor(),
    ))
}

pub async fn read(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if !state
        .mailbox_limiter
        .allow_for(&state, ip.to_string().into_bytes())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let id = route_id(&id)?;
    let secret = read_secret(&headers)?;
    let now = now_ms();
    let mut tx = begin_write(&state.db).await?;
    let mailbox = db::mailbox(&mut *tx, id)
        .await?
        .filter(|mailbox| mailbox.expires_at > now && mailbox.read_secret_hash == sha256(&secret))
        .ok_or_else(SyncFailure::not_found)?;
    if crate::store::blocks::is_sync_account_blocked(&mut *tx, &mailbox.account).await? {
        return Err(SyncFailure::account_blocked());
    }
    let blob = mailbox.blob.ok_or_else(SyncFailure::not_found)?;
    crate::instance::require_writable_transaction(&state.db, &mut tx).await?;
    if !db::consume_mailbox(&mut *tx, id, now).await? {
        return Err(SyncFailure::not_found());
    }
    tx.commit().await?;
    Ok(cbor(
        StatusCode::OK,
        MailboxReadResponse { blob }.to_cbor()?,
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let id = route_id(&id)?;
    let mut tx = begin_write(&state.db).await?;
    let owned = db::mailbox(&mut *tx, id).await?.is_some_and(|mailbox| {
        mailbox.account == principal.account
            && mailbox.device == principal.device
            && mailbox.blob.is_some()
            && mailbox.expires_at > now_ms()
    });
    if !owned {
        return Err(SyncFailure::not_found());
    }
    crate::instance::require_writable_transaction(&state.db, &mut tx).await?;
    if !db::consume_mailbox(&mut *tx, id, now_ms()).await? {
        return Err(SyncFailure::not_found());
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(super) fn read_secret(headers: &HeaderMap) -> Result<Vec<u8>, SyncFailure> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| data_encoding::BASE64URL_NOPAD.decode(token.as_bytes()).ok())
        .filter(|secret| secret.len() == READ_SECRET_LEN)
        .ok_or_else(SyncFailure::not_found)
}
