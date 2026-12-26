use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_crypto::sha256;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId, MIN_WAITING_PERIOD_SECS};
use obsidian_sync::emergency::{EmergencyRequests, MAX_EMERGENCY_REQUESTS};
use obsidian_sync::{MAX_REGISTRY_BATCH_ENTRIES, RegistryResponse};
use sqlx::AnyConnection;

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id, vault_id};
use super::recovery::hold_clock_ms;
use super::registry::after_cursor;
use super::vault::snapshot_page;
use crate::AppState;
use crate::audit::Event;
use crate::mail::EmergencyNotice;
use crate::state::now_secs;
use crate::store::accounts;
use crate::store::emergency as db;
use crate::store::hosted::{NoticeKind, record_notice};
use crate::store::sync::{account_of_owner, registry_entries, vault_ids};

pub const MAX_ACTIVE_EMERGENCY_GRANTS: u64 = MAX_EMERGENCY_REQUESTS as u64;

fn clock_secs() -> u64 {
    hold_clock_ms() / 1000
}

fn spawn_notice(state: &AppState, owner: AccountId, notice: EmergencyNotice) {
    if state.mailer.is_none() {
        return;
    }
    tokio::spawn(notify_owner(state.clone(), owner, notice));
}

async fn notify_owner(state: AppState, owner: AccountId, notice: EmergencyNotice) {
    let Some(mailer) = &state.mailer else {
        return;
    };
    let address = match accounts::email(&state.db, owner).await {
        Ok(Some(address)) => address,
        Ok(None) => return,
        Err(_) => {
            tracing::warn!("emergency access notice not sent");
            return;
        }
    };
    if mailer
        .send_emergency_notice(&address, &state.public_url, notice)
        .await
        .is_err()
    {
        tracing::warn!("emergency access notice not sent");
    }
}

pub(super) async fn require_native(
    state: &AppState,
    db: &mut sqlx::AnyConnection,
    principal: &SyncPrincipal,
) -> Result<(), SyncFailure> {
    let registry = state.registry_cache.current(db, principal.account).await?;
    if !registry
        .devices()
        .any(|device| device.id.0 == principal.device && device.active && !device.browser)
    {
        return Err(SyncFailure::unsupported());
    }
    Ok(())
}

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
    let grant = EmergencyGrant::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if grant.waiting_period_secs() < MIN_WAITING_PERIOD_SECS {
        return Err(SyncFailure::invalid());
    }
    if grant.owner() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let request_hash = sha256(&body);
    let mut ledger = state.writable_ledger().await?;
    require_native(&state, &mut ledger.tx, &principal).await?;
    if let Some(existing) = db::find(&mut *ledger.tx, grant.id()).await? {
        if existing.owner_account != principal.owner || existing.request_hash != request_hash {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, existing.grant_cbor));
    }
    let live = vault_ids(&mut *ledger.tx, principal.account).await?;
    if grant.vaults().any(|(vault, _)| !live.contains(&vault)) {
        return Err(SyncFailure::not_found());
    }
    if db::active_for_owner(&mut *ledger.tx, principal.owner).await? >= MAX_ACTIVE_EMERGENCY_GRANTS
    {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert(&mut *ledger.tx, &grant, &body, request_hash, now_secs()).await?;
    ledger
        .append(
            Event::EmergencyGrantCreated,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, body.to_vec()))
}

pub async fn requests(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let requests = db::open_requests(&state.db, principal.owner).await?;
    let body = EmergencyRequests { requests }.to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn request(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let grant_id = EmergencyGrantId(route_id(&id)?);
    let mut ledger = state.writable_ledger().await?;
    let Some(grant) = db::find(&mut *ledger.tx, grant_id)
        .await?
        .filter(|grant| grant.contact_account == principal.owner)
    else {
        return Err(SyncFailure::not_found());
    };
    if grant.denied_at.is_some() || grant.revoked_at.is_some() {
        return Err(SyncFailure::conflict());
    }
    if crate::store::blocks::is_blocked(&mut *ledger.tx, grant.owner_account).await? {
        return Err(SyncFailure::forbidden());
    }
    if grant.requested_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let requested_at = clock_secs();
    if !db::mark_requested(&mut *ledger.tx, grant_id, principal.owner, requested_at).await? {
        return Err(SyncFailure::conflict());
    }
    record_notice(
        &mut *ledger.tx,
        grant.owner_account,
        NoticeKind::EmergencyRequested,
        now_secs(),
    )
    .await?;
    ledger
        .append(
            Event::EmergencyAccessRequested,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    spawn_notice(
        &state,
        grant.owner_account,
        EmergencyNotice::Requested {
            grant_id,
            waiting_period_secs: grant.waiting_period_secs,
            release_at: requested_at.saturating_add(grant.waiting_period_secs),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn deny(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let grant_id = EmergencyGrantId(route_id(&id)?);
    let mut ledger = state.writable_ledger().await?;
    let Some(grant) = db::find(&mut *ledger.tx, grant_id)
        .await?
        .filter(|grant| grant.owner_account == principal.owner)
    else {
        return Err(SyncFailure::not_found());
    };
    if grant.revoked_at.is_some() {
        return Err(SyncFailure::conflict());
    }
    if grant.denied_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    if grant.requested_at.is_none() {
        return Err(SyncFailure::conflict());
    }
    if !db::mark_denied(&mut *ledger.tx, grant_id, principal.owner, now_secs()).await? {
        return Err(SyncFailure::conflict());
    }
    ledger
        .append(
            Event::EmergencyAccessDenied,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    spawn_notice(
        &state,
        grant.owner_account,
        EmergencyNotice::Denied { grant_id },
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let grant_id = EmergencyGrantId(route_id(&id)?);
    let mut ledger = state.writable_ledger().await?;
    let Some(grant) = db::find(&mut *ledger.tx, grant_id)
        .await?
        .filter(|grant| grant.owner_account == principal.owner)
    else {
        return Err(SyncFailure::not_found());
    };
    require_native(&state, &mut ledger.tx, &principal).await?;
    if grant.revoked_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    if !db::mark_revoked(&mut *ledger.tx, grant_id, principal.owner, now_secs()).await? {
        return Err(SyncFailure::conflict());
    }
    ledger
        .append(
            Event::EmergencyGrantRevoked,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    spawn_notice(
        &state,
        grant.owner_account,
        EmergencyNotice::Revoked { grant_id },
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn released_grant(
    conn: &mut AnyConnection,
    grant_id: EmergencyGrantId,
    contact: AccountId,
) -> Result<db::StoredEmergencyGrant, SyncFailure> {
    let Some(grant) = db::find(&mut *conn, grant_id)
        .await?
        .filter(|grant| grant.contact_account == contact)
    else {
        return Err(SyncFailure::not_found());
    };
    if grant.denied_at.is_some()
        || grant.revoked_at.is_some()
        || crate::store::blocks::is_blocked(&mut *conn, grant.owner_account).await?
    {
        return Err(SyncFailure::forbidden());
    }
    let Some(requested_at) = grant.requested_at else {
        return Err(SyncFailure::conflict());
    };
    if clock_secs() < requested_at.saturating_add(grant.waiting_period_secs) {
        return Err(SyncFailure::conflict());
    }
    Ok(grant)
}

async fn record_release(
    state: &AppState,
    principal: &SyncPrincipal,
    grant_id: EmergencyGrantId,
    read: Option<Event>,
) -> Result<(), SyncFailure> {
    let mut ledger = state.ledger().await?;
    let grant = released_grant(&mut ledger.tx, grant_id, principal.owner).await?;
    let first = grant.released_at.is_none()
        && db::mark_released(&mut *ledger.tx, grant_id, now_secs()).await?;
    if first {
        record_notice(
            &mut *ledger.tx,
            grant.owner_account,
            NoticeKind::EmergencyReleased,
            now_secs(),
        )
        .await?;
        ledger
            .append(
                Event::EmergencyAccessReleased,
                Some(principal.owner),
                Some(principal.device),
            )
            .await?;
    }
    if let Some(event) = read {
        ledger
            .append(event, Some(principal.owner), Some(principal.device))
            .await?;
    }
    ledger.commit().await?;
    if first {
        spawn_notice(
            state,
            grant.owner_account,
            EmergencyNotice::Released { grant_id },
        );
    }
    Ok(())
}

pub async fn release(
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
    let grant_id = EmergencyGrantId(route_id(&id)?);
    let mut conn = state.db.acquire().await?;
    let grant = released_grant(&mut conn, grant_id, principal.owner).await?;
    drop(conn);
    if grant.released_at.is_none() {
        record_release(&state, &principal, grant_id, None).await?;
    }
    Ok(cbor(StatusCode::OK, grant.grant_cbor))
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
    let grant_id = EmergencyGrantId(route_id(&id)?);
    let mut conn = state.db.acquire().await?;
    let grant = released_grant(&mut conn, grant_id, principal.owner).await?;
    drop(conn);
    let Some(source) = account_of_owner(&state.db, grant.owner_account).await? else {
        return Err(SyncFailure::not_found());
    };
    let entries = registry_entries(&state.db, source, after, MAX_REGISTRY_BATCH_ENTRIES).await?;
    let body = RegistryResponse {
        entries,
        receipt: None,
    }
    .to_cbor()?;
    record_release(
        &state,
        &principal,
        grant_id,
        Some(Event::EmergencyRegistryRead),
    )
    .await?;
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
    let grant_id = EmergencyGrantId(route_id(&id)?);
    let vault = vault_id(&vault)?;
    let mut conn = state.db.acquire().await?;
    let stored = released_grant(&mut conn, grant_id, principal.owner).await?;
    drop(conn);
    let grant =
        EmergencyGrant::from_cbor(&stored.grant_cbor).map_err(|_| SyncFailure::internal())?;
    if !grant.vaults().any(|(granted, _)| granted == vault) {
        return Err(SyncFailure::not_found());
    }
    let Some(source) = account_of_owner(&state.db, stored.owner_account).await? else {
        return Err(SyncFailure::not_found());
    };
    let page = snapshot_page(&state, &principal, source, vault, query.as_deref()).await?;
    record_release(
        &state,
        &principal,
        grant_id,
        Some(Event::EmergencyVaultRead),
    )
    .await?;
    Ok(page)
}
