use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_crypto::sha256;
use obsidian_keys::{KeyError, OrgCreation, OrgId, OrgPolicy, OrgRoster};
use obsidian_sync::cbor::encode;

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, cursor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::{self, Event};
use crate::state::now_secs;
use crate::store::orgs::{self as db, StoredOrg};

pub const MAX_OWNED_ORGS: u64 = 16;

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
    let creation = OrgCreation::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if creation.roster().owner() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let request_hash = sha256(&body);
    let mut ledger = state.ledger().await?;
    if let Some(existing) = db::find(&mut *ledger.tx, creation.roster().org()).await? {
        if existing.owner != principal.account || existing.request_hash != request_hash {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, existing.roster));
    }
    if db::owned(&mut *ledger.tx, principal.account).await? >= MAX_OWNED_ORGS {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert(
        &mut *ledger.tx,
        principal.account,
        &creation,
        request_hash,
        now_secs(),
    )
    .await?;
    ledger
        .append_for_org(
            Event::OrgCreated,
            creation.roster().org(),
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, creation.roster().to_cbor()))
}

pub async fn roster(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let org = member_of(&state, &principal, &id, query, &body).await?;
    Ok(cbor(StatusCode::OK, org.roster))
}

pub async fn policy(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let org = member_of(&state, &principal, &id, query, &body).await?;
    Ok(cbor(StatusCode::OK, org.policy))
}

pub async fn update_policy(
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
    let org_id = OrgId(route_id(&id)?);
    let next = OrgPolicy::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if next.org() != org_id {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.ledger().await?;
    let Some(stored) = db::find(&mut *ledger.tx, org_id)
        .await?
        .filter(|org| org.owner == principal.account)
    else {
        return Err(SyncFailure::not_found());
    };
    let roster = OrgRoster::from_cbor(&stored.roster).map_err(|_| SyncFailure::internal())?;
    if roster.owner() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let current = OrgPolicy::from_cbor(&stored.policy).map_err(|_| SyncFailure::internal())?;
    if next.hash() == current.hash() {
        return Ok(cbor(StatusCode::OK, stored.policy));
    }
    match roster.admits_policy_update(&current, &next) {
        Ok(()) => {}
        Err(KeyError::StalePolicy | KeyError::PolicyOutOfOrder) => {
            return Err(SyncFailure::conflict());
        }
        Err(KeyError::WrongSender) => return Err(SyncFailure::forbidden()),
        Err(_) => return Err(SyncFailure::invalid()),
    }
    if !db::update_policy(&mut *ledger.tx, org_id, current.seq(), &next).await? {
        return Err(SyncFailure::conflict());
    }
    ledger
        .append_for_org(
            Event::OrgPolicyUpdated,
            org_id,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::OK, next.to_cbor()))
}

pub async fn audit(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let after = match query.as_deref() {
        None => 0,
        Some(query) => i64::try_from(cursor(
            query
                .strip_prefix("after=")
                .ok_or_else(SyncFailure::invalid)?,
        )?)
        .map_err(|_| SyncFailure::invalid())?,
    };
    let org = OrgId(route_id(&id)?);
    member_of(&state, &principal, &id, None, &body).await?;
    let page = audit::org_entries(&state.db, org, after).await?;
    Ok(cbor(StatusCode::OK, encode(&page)))
}

async fn member_of(
    state: &AppState,
    principal: &SyncPrincipal,
    id: &str,
    query: Option<String>,
    body: &[u8],
) -> Result<StoredOrg, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(body)?;
    db::find(&state.db, OrgId(route_id(id)?))
        .await?
        .filter(|org| org.owner == principal.account)
        .ok_or_else(SyncFailure::not_found)
}
