use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use data_encoding::BASE64URL_NOPAD;
use obsidian_account::AccountId;
use obsidian_crypto::sha256;
use obsidian_sync::attachment::part_to_cbor;
use obsidian_sync::link::{
    LinkCreateRequest, LinkList, LinkViewRequest, LinkViewResponse, MAX_LINKS_PER_ACCOUNT,
    VIEW_HEADER,
};
use obsidian_vault::{AttachmentId, ShareId};

use super::attachment::{admit, part_number};
use super::error::SyncFailure;
use super::mailbox::read_secret;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::api::client_ip::{ClientIp, source_key};
use crate::audit::Event;
use crate::state::now_secs;
use crate::store::blobs;
use crate::store::links::{self as db, StoredLink};
use crate::store::recovery::owner_of;

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    crate::instance::require_writable(&state.db).await?;
    require_cbor(&headers)?;
    let request = LinkCreateRequest::from_cbor(&body)?;
    let request_hash = sha256(&body);
    let now = now_secs();
    let mut ledger = state.writable_ledger().await?;
    if let Some(existing) = db::find(&mut *ledger.tx, request.id).await? {
        if existing.account != principal.account || existing.request_hash != request_hash {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, existing.summary(now).to_cbor()));
    }
    if !state
        .link_limiter
        .allow(&mut *ledger.tx, principal.account.to_vec())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    if db::count(&mut ledger.tx, principal.account).await? >= MAX_LINKS_PER_ACCOUNT {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert(
        &mut ledger.tx,
        principal.account,
        &request,
        request_hash,
        now,
    )
    .await?;
    let created = db::find(&mut *ledger.tx, request.id)
        .await?
        .ok_or_else(SyncFailure::internal)?;
    ledger
        .append(
            Event::ShareLinkCreated,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, created.summary(now).to_cbor()))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    require_empty(&body)?;
    let now = now_secs();
    let links = db::list(&state.db, principal.account)
        .await?
        .iter()
        .map(|link| link.summary(now))
        .collect();
    Ok(cbor(StatusCode::OK, LinkList { links }.to_cbor()?))
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    admit(&state, &principal, query).await?;
    require_empty(&body)?;
    let mut ledger = state.writable_ledger().await?;
    let link = db::find(&mut *ledger.tx, ShareId(route_id(&id)?))
        .await?
        .filter(|link| link.account == principal.account)
        .ok_or_else(SyncFailure::not_found)?;
    if db::revoke(&mut ledger.tx, &link, now_secs()).await? {
        ledger
            .append(
                Event::ShareLinkRevoked,
                Some(principal.owner),
                Some(principal.device),
            )
            .await?;
    }
    ledger.commit().await?;
    if let Err(error) = db::remove_files(&state.db, &state.blobs, &link).await {
        tracing::warn!(%error, "files of a revoked share link wait for the sweep");
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn held_link(
    state: &AppState,
    ip: std::net::IpAddr,
    id: &str,
    headers: &HeaderMap,
) -> Result<StoredLink, SyncFailure> {
    if !state
        .link_source_limiter
        .allow_for(state, source_key(ip))
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    let id = route_id(id).map_err(|_| SyncFailure::not_found())?;
    let token = read_secret(headers)?;
    let link = db::find(&state.db, ShareId(id))
        .await?
        .filter(|link| link.status_hash == sha256(&token))
        .ok_or_else(SyncFailure::not_found)?;
    if crate::store::blocks::is_sync_account_blocked(&state.db, &link.account).await? {
        return Err(SyncFailure::not_found());
    }
    Ok(link)
}

fn ended(link: &StoredLink, now: u64) -> SyncFailure {
    link.ended(now)
        .map_or_else(SyncFailure::not_found, |(end, _)| SyncFailure::gone(end))
}

pub async fn status(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let link = held_link(&state, ip, &id, &headers).await?;
    Ok(cbor(StatusCode::OK, link.status(now_secs()).to_cbor()))
}

pub async fn view(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let request = LinkViewRequest::from_cbor(&body)?;
    let id = held_link(&state, ip, &id, &headers).await?.id;
    let mut ledger = state.ledger().await?;
    let link = db::find(&mut *ledger.tx, id)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if crate::store::blocks::is_sync_account_blocked(&mut *ledger.tx, &link.account).await? {
        return Err(SyncFailure::not_found());
    }
    let now = now_secs();
    let running = db::view_running(&mut *ledger.tx, id, &request.view, now).await?;
    if link.closed(now) || (!running && link.ended(now).is_some()) {
        return Err(ended(&link, now));
    }
    let guesses = &state.link_passcode_limiter;
    if let Some(wait) = guesses.wait_secs(&mut *ledger.tx, id.0.to_vec()).await? {
        return Err(SyncFailure {
            retry_after: Some(wait),
            ..SyncFailure::rate_limited()
        });
    }
    crate::instance::require_writable(&mut *ledger.tx).await?;
    if sha256(&request.open_token) != link.open_hash {
        guesses.allow(&mut *ledger.tx, id.0.to_vec()).await?;
        ledger.commit().await?;
        return Err(SyncFailure::wrong_passcode());
    }
    if !running {
        if !db::use_view(&mut ledger.tx, id, &request.view, now).await? {
            return Err(ended(&link, now));
        }
        let owner = owner_of(&mut *ledger.tx, link.account)
            .await?
            .map(AccountId);
        ledger.append(Event::ShareLinkViewed, owner, None).await?;
    }
    let sealed = db::sealed(&mut *ledger.tx, id)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::OK, LinkViewResponse { sealed }.to_cbor()))
}

pub async fn file(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Path((id, file, part)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let link = held_link(&state, ip, &id, &headers).await?;
    let now = now_secs();
    if link.closed(now) {
        return Err(ended(&link, now));
    }
    let view = headers
        .get(VIEW_HEADER)
        .and_then(|value| BASE64URL_NOPAD.decode(value.as_bytes()).ok())
        .ok_or_else(SyncFailure::not_found)?;
    let file = AttachmentId(route_id(&file)?);
    if !db::view_running(&state.db, link.id, &view, now).await?
        || !db::holds_file(&state.db, link.id, file).await?
    {
        return Err(SyncFailure::not_found());
    }
    let bytes = blobs::read_part(
        &state.db,
        &state.blobs,
        link.account,
        file,
        part_number(&part)?,
    )
    .await?;
    Ok(cbor(StatusCode::OK, part_to_cbor(&bytes)))
}
