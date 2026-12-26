use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_keys::{
    KeyError, OrgId, OrgOwnerHandover, OrgPolicy, OrgRoster, PublishedOrgRecoveryKey,
};
use obsidian_sync::org::OrgList;

use super::error::SyncFailure;
use super::membership::registered_identity;
use super::org::owned_by;
use super::org_recovery::{published_key, supersede_stale_policy};
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::Event;
use crate::store::orgs as db;

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let owned = db::owned_ids(&state.db, principal.account).await?;
    Ok(cbor(StatusCode::OK, OrgList { owned }.to_cbor()))
}

pub async fn hand_over(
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
    let org = OrgId(route_id(&id)?);
    let handover = OrgOwnerHandover::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    let mut ledger = state.writable_ledger().await?;
    let stored = owned_by(&mut *ledger.tx, &principal, org).await?;
    let roster = OrgRoster::from_cbor(&stored.roster).map_err(|_| SyncFailure::internal())?;
    if roster.owner_key() == handover.entry() {
        return Ok(cbor(StatusCode::OK, stored.roster));
    }
    let registered = registered_identity(&state, &mut ledger.tx, principal.owner)
        .await?
        .ok_or_else(SyncFailure::forbidden)?;
    if registered.fingerprint() != handover.entry().fingerprint() {
        return Err(SyncFailure::forbidden());
    }
    let policy = OrgPolicy::from_cbor(&stored.policy).map_err(|_| SyncFailure::internal())?;
    let published = published_key(&stored.recovery_key)?;
    let recovery_key = match &published {
        Some(PublishedOrgRecoveryKey::Signed(statement)) => Some(statement),
        Some(PublishedOrgRecoveryKey::Unsigned(_)) | None => None,
    };
    let next = roster
        .hand_over(&policy, recovery_key, &handover)
        .map_err(refusal)?;
    if !db::hand_over(&mut *ledger.tx, policy.seq(), &next, handover.policy()).await? {
        return Err(SyncFailure::conflict());
    }
    if let Some(statement) = handover.recovery_key() {
        db::set_recovery_key(&mut *ledger.tx, org, &statement.to_cbor()).await?;
    }
    ledger
        .append_for_org(
            Event::OrgOwnerKeyChanged,
            org,
            Some(principal.owner),
            Some(principal.device),
            None,
        )
        .await?;
    supersede_stale_policy(&mut ledger, &principal, handover.policy()).await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::OK, next.to_cbor()))
}

fn refusal(error: KeyError) -> SyncFailure {
    match error {
        KeyError::WrongSender | KeyError::WrongOrganization | KeyError::AccountMismatch => {
            SyncFailure::forbidden()
        }
        KeyError::StaleDirectory
        | KeyError::KeyChanged
        | KeyError::StalePolicy
        | KeyError::PolicyOutOfOrder
        | KeyError::WrongKey => SyncFailure::conflict(),
        KeyError::TooLarge => SyncFailure::quota_exceeded(),
        _ => SyncFailure::invalid(),
    }
}
