use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_crypto::sha256;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId, MIN_WAITING_PERIOD_SECS};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use super::recovery::hold_clock_ms;
use crate::AppState;
use crate::audit::Event;
use crate::mail::EmergencyNotice;
use crate::state::now_secs;
use crate::store::accounts;
use crate::store::emergency as db;

pub const MAX_ACTIVE_EMERGENCY_GRANTS: u64 = 16;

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
    if grant.requested_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let requested_at = clock_secs();
    if !db::mark_requested(&mut *ledger.tx, grant_id, principal.owner, requested_at).await? {
        return Err(SyncFailure::conflict());
    }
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
    let Some(grant) = db::find(&state.db, grant_id)
        .await?
        .filter(|grant| grant.contact_account == principal.owner)
    else {
        return Err(SyncFailure::not_found());
    };
    if grant.denied_at.is_some() || grant.revoked_at.is_some() {
        return Err(SyncFailure::forbidden());
    }
    let Some(requested_at) = grant.requested_at else {
        return Err(SyncFailure::conflict());
    };
    if clock_secs() < requested_at.saturating_add(grant.waiting_period_secs) {
        return Err(SyncFailure::conflict());
    }
    Ok(cbor(StatusCode::OK, grant.grant_cbor))
}
