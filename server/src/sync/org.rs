use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_crypto::sha256;
use obsidian_keys::{OrgCreation, OrgId};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::Event;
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
        .append(
            Event::OrgCreated,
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
