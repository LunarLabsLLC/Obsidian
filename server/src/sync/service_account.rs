use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use obsidian_account::AccountId;
use obsidian_crypto::sha256;
use obsidian_keys::{Permission, ServiceAccountGrant, ServiceTokenId, ServiceWrite};
use obsidian_sync::service_account::{
    LiveServiceGrant, MAX_ACTIVE_SERVICE_GRANTS, MAX_PENDING_SERVICE_WRITES, PendingServiceWrite,
    PendingServiceWrites, RevokedServiceGrant, SettledServiceWrites,
};
use obsidian_sync::{MAX_REGISTRY_BATCH_ENTRIES, PROOF_CLOCK_WINDOW_SECS, RegistryResponse};
use sqlx::AnyConnection;

use super::emergency::require_native;
use super::error::SyncFailure;
use super::membership::registered_identity;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id, vault_id};
use super::registry::after_cursor;
use super::vault::snapshot_page;
use crate::AppState;
use crate::audit::Event;
use crate::state::now_secs;
use crate::store::service_accounts as db;
use crate::store::sync::{account_of_owner, registry_entries};

pub const MAX_SERVICE_GRANT_LIFETIME_SECS: u64 = 366 * 24 * 60 * 60;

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
    let grant = ServiceAccountGrant::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if grant.issuer() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let now = now_secs();
    if grant.expires_at() <= now
        || grant.expires_at() - grant.issued_at() > MAX_SERVICE_GRANT_LIFETIME_SECS
    {
        return Err(SyncFailure::invalid());
    }
    let request_hash = sha256(&body);
    let mut ledger = state.writable_ledger().await?;
    require_native(&state, &mut ledger.tx, &principal).await?;
    if let Some(existing) = db::find(&mut *ledger.tx, grant.token_id()).await? {
        if existing.issuer_account != principal.owner {
            return Err(SyncFailure::conflict());
        }
        if existing.request_hash == request_hash {
            return Ok(cbor(StatusCode::OK, existing.grant_cbor));
        }
        if !grant.renews(&stored_grant(&existing.grant_cbor)?)
            || !db::renew(
                &mut *ledger.tx,
                grant.token_id(),
                &body,
                request_hash,
                existing.request_hash,
            )
            .await?
        {
            return Err(SyncFailure::conflict());
        }
        ledger
            .append(
                Event::ServiceGrantRenewed,
                Some(principal.owner),
                Some(principal.device),
            )
            .await?;
        ledger.commit().await?;
        return Ok(cbor(StatusCode::OK, body.to_vec()));
    }
    if db::active_for_issuer(&mut *ledger.tx, principal.owner, now).await?
        >= MAX_ACTIVE_SERVICE_GRANTS as u64
    {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert(&mut *ledger.tx, &grant, &body, request_hash, now).await?;
    ledger
        .append(
            Event::ServiceGrantCreated,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, body.to_vec()))
}

pub async fn read(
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
    let token_id = ServiceTokenId(route_id(&id)?);
    let Some(grant) = db::find(&state.db, token_id).await?.filter(|grant| {
        grant.service_account == principal.owner || grant.issuer_account == principal.owner
    }) else {
        return Err(SyncFailure::not_found());
    };
    if grant.revoked_at.is_some() {
        return Err(SyncFailure::service_grant_ended(true));
    }
    if now_secs() >= grant.expires_at {
        return Err(SyncFailure::service_grant_ended(false));
    }
    if crate::store::blocks::is_blocked(&state.db, grant.issuer_account).await? {
        return Err(SyncFailure::forbidden());
    }
    Ok(cbor(StatusCode::OK, grant.grant_cbor))
}

pub async fn revoke(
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
    let token_id = ServiceTokenId(route_id(&id)?);
    let mut ledger = state.writable_ledger().await?;
    let Some(grant) = db::find(&mut *ledger.tx, token_id)
        .await?
        .filter(|grant| grant.issuer_account == principal.owner)
    else {
        return Err(SyncFailure::not_found());
    };
    require_native(&state, &mut ledger.tx, &principal).await?;
    let now = now_secs();
    let mut live = Vec::new();
    for bytes in db::live_for_issuer(&mut *ledger.tx, principal.owner, now).await? {
        let grant = stored_grant(&bytes)?;
        if grant.token_id() != token_id {
            let service = registered_identity(&state, &mut ledger.tx, grant.account()).await?;
            live.push(LiveServiceGrant { grant, service });
        }
    }
    let revoked = RevokedServiceGrant {
        grant: stored_grant(&grant.grant_cbor)?,
        live,
    }
    .to_cbor();
    if grant.revoked_at.is_some() {
        return Ok(cbor(StatusCode::OK, revoked));
    }
    if !db::mark_revoked(&mut *ledger.tx, token_id, principal.owner, now).await? {
        return Err(SyncFailure::conflict());
    }
    db::remove_writes_of(&mut *ledger.tx, token_id).await?;
    ledger
        .append(
            Event::ServiceGrantRevoked,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::OK, revoked))
}

fn stored_grant(bytes: &[u8]) -> Result<ServiceAccountGrant, SyncFailure> {
    ServiceAccountGrant::from_cbor(bytes).map_err(|_| SyncFailure::internal())
}

pub async fn read_registry(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_empty(&body)?;
    let after = after_cursor(query.as_deref())?;
    let token_id = ServiceTokenId(route_id(&id)?);
    let mut conn = state.db.acquire().await?;
    let stored = live_service_grant(&mut conn, token_id, principal.owner).await?;
    drop(conn);
    let Some(source) = account_of_owner(&state.db, stored.issuer_account).await? else {
        return Err(SyncFailure::not_found());
    };
    let entries = registry_entries(&state.db, source, after, MAX_REGISTRY_BATCH_ENTRIES).await?;
    let body = RegistryResponse {
        entries,
        receipt: None,
    }
    .to_cbor()?;
    record_read(&state, &principal, token_id, Event::ServiceRegistryRead).await?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn read_snapshot(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, vault)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_empty(&body)?;
    let token_id = ServiceTokenId(route_id(&id)?);
    let vault = vault_id(&vault)?;
    let mut conn = state.db.acquire().await?;
    let stored = live_service_grant(&mut conn, token_id, principal.owner).await?;
    drop(conn);
    let grant = stored_grant(&stored.grant_cbor)?;
    if !grant.scope().allows(vault, Permission::ReadItems) {
        return Err(SyncFailure::not_found());
    }
    let Some(source) = account_of_owner(&state.db, stored.issuer_account).await? else {
        return Err(SyncFailure::not_found());
    };
    let page = snapshot_page(&state, &principal, source, vault, query.as_deref()).await?;
    record_read(&state, &principal, token_id, Event::ServiceSnapshotRead).await?;
    Ok(page)
}

pub async fn store_write(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let token_id = ServiceTokenId(route_id(&id)?);
    let write = ServiceWrite::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if write.token_id() != token_id || write.account() != principal.owner {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.writable_ledger().await?;
    let stored = live_service_grant(&mut ledger.tx, token_id, principal.owner).await?;
    let grant = stored_grant(&stored.grant_cbor)?;
    if !grant.scope().contains(write.vault()) {
        return Err(SyncFailure::not_found());
    }
    if grant.require_write(write.vault()).is_err() {
        return Err(SyncFailure::forbidden());
    }
    if let Some(existing) = db::find_write(&mut *ledger.tx, write.id()).await? {
        return if existing == body {
            Ok(cbor(StatusCode::OK, existing))
        } else {
            Err(SyncFailure::conflict())
        };
    }
    let now = now_secs();
    if now.abs_diff(write.created()) > PROOF_CLOCK_WINDOW_SECS
        || grant.check_time(write.created()).is_err()
    {
        return Err(SyncFailure::invalid());
    }
    if db::pending_writes(&mut *ledger.tx, token_id).await? >= MAX_PENDING_SERVICE_WRITES as u64 {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert_write(&mut *ledger.tx, &write, &body).await?;
    ledger
        .append(
            Event::ServiceWriteStored,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, body.to_vec()))
}

pub async fn list_writes(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let mut conn = state.db.acquire().await?;
    require_native(&state, &mut conn, &principal).await?;
    let mut writes = Vec::new();
    for (grant, write) in
        db::writes_for_issuer(&mut *conn, principal.owner, MAX_PENDING_SERVICE_WRITES).await?
    {
        let grant = stored_grant(&grant)?;
        let service = registered_identity(&state, &mut conn, grant.account()).await?;
        let live = LiveServiceGrant { grant, service };
        writes.push(PendingServiceWrite { live, write });
    }
    Ok(cbor(StatusCode::OK, PendingServiceWrites(writes).to_cbor()))
}

pub async fn settle_writes(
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
    let settled = SettledServiceWrites::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    let mut ledger = state.writable_ledger().await?;
    require_native(&state, &mut ledger.tx, &principal).await?;
    for (ids, event) in [
        (settled.applied, Event::ServiceWriteApplied),
        (settled.refused, Event::ServiceWriteRefused),
    ] {
        for id in ids {
            if db::remove_write(&mut *ledger.tx, principal.owner, id).await? {
                ledger
                    .append(event, Some(principal.owner), Some(principal.device))
                    .await?;
            }
        }
    }
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn record_read(
    state: &AppState,
    principal: &SyncPrincipal,
    token_id: ServiceTokenId,
    event: Event,
) -> Result<(), SyncFailure> {
    let mut ledger = state.ledger().await?;
    live_service_grant(&mut ledger.tx, token_id, principal.owner).await?;
    ledger
        .append(event, Some(principal.owner), Some(principal.device))
        .await?;
    ledger.commit().await?;
    Ok(())
}

async fn live_service_grant(
    conn: &mut AnyConnection,
    token_id: ServiceTokenId,
    account: AccountId,
) -> Result<db::StoredServiceGrant, SyncFailure> {
    let Some(stored) = db::find(&mut *conn, token_id)
        .await?
        .filter(|grant| grant.service_account == account)
    else {
        return Err(SyncFailure::not_found());
    };
    if stored.revoked_at.is_some() {
        return Err(SyncFailure::service_grant_ended(true));
    }
    if now_secs() >= stored.expires_at {
        return Err(SyncFailure::service_grant_ended(false));
    }
    if crate::store::blocks::is_blocked(&mut *conn, stored.issuer_account).await? {
        return Err(SyncFailure::forbidden());
    }
    Ok(stored)
}
