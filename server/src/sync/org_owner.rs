use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_keys::{
    KeyError, OrgId, OrgOwnerHandover, OrgOwnerRestart, OrgPolicy, OrgRecoveryKeyStatement,
    OrgRoster, PublishedOrgRecoveryKey,
};
use obsidian_sync::org::OrgList;

use super::error::SyncFailure;
use super::org::owned_by;
use super::org_recovery::{published_key, signed_statement, supersede_stale_policy};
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
    let policy = OrgPolicy::from_cbor(&stored.policy).map_err(|_| SyncFailure::internal())?;
    let published = published_key(&stored.recovery_key)?;
    let held = signed_statement(&published);
    let carried = handover.recovery_key();
    if roster.owner_key() == handover.entry() {
        if policy != *handover.policy() || held != carried {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, stored.roster));
    }
    let registry = state
        .registry_cache
        .current(&mut ledger.tx, principal.account)
        .await?;
    if !registry.succeeds_identity(
        roster.owner_key().fingerprint(),
        handover.entry().fingerprint(),
    ) {
        return Err(SyncFailure::forbidden());
    }
    let next = roster
        .hand_over(&policy, held, &handover)
        .map_err(refusal)?;
    if !db::hand_over(&mut *ledger.tx, policy.seq(), &next, handover.policy()).await? {
        return Err(SyncFailure::conflict());
    }
    if published.is_some() || carried.is_some() {
        let statement = carried.map(OrgRecoveryKeyStatement::to_cbor);
        db::set_recovery_key(&mut *ledger.tx, org, statement).await?;
    }
    let recovery_key = match (&published, carried) {
        (Some(before), Some(carried)) if before.key() != carried.key() => {
            Some(Event::OrgRecoveryKeyRotated)
        }
        (Some(_), None) => Some(Event::OrgRecoveryKeyRemoved),
        (_, Some(_)) if held.is_none() => Some(Event::OrgRecoveryKeySet),
        _ => None,
    };
    for event in std::iter::once(Event::OrgOwnerKeyChanged).chain(recovery_key) {
        ledger
            .append_for_org(
                event,
                org,
                Some(principal.owner),
                Some(principal.device),
                None,
            )
            .await?;
    }
    supersede_stale_policy(&mut ledger, &principal, handover.policy()).await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::OK, next.to_cbor()))
}

pub async fn restart(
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
    let restart = OrgOwnerRestart::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    let mut ledger = state.writable_ledger().await?;
    let stored = owned_by(&mut *ledger.tx, &principal, org).await?;
    let roster = OrgRoster::from_cbor(&stored.roster).map_err(|_| SyncFailure::internal())?;
    let policy = OrgPolicy::from_cbor(&stored.policy).map_err(|_| SyncFailure::internal())?;
    let published = published_key(&stored.recovery_key)?;
    if restart.is_newest_in(&roster) && policy == *restart.policy() {
        return Ok(cbor(StatusCode::OK, stored.roster));
    }
    if roster.names_owner_key(restart.entry().fingerprint()) {
        return Err(SyncFailure::conflict());
    }
    let registry = state
        .registry_cache
        .current(&mut ledger.tx, principal.account)
        .await?;
    if !registry.succeeds_identity(
        roster.owner_key().fingerprint(),
        restart.entry().fingerprint(),
    ) {
        return Err(SyncFailure::forbidden());
    }
    let recovery_key = published.as_ref().map(PublishedOrgRecoveryKey::key);
    let next = roster
        .restart(&policy, recovery_key, &restart)
        .map_err(refusal)?;
    if !db::hand_over(&mut *ledger.tx, policy.seq(), &next, restart.policy()).await? {
        return Err(SyncFailure::conflict());
    }
    let mut events = vec![Event::OrgOwnerKeyRestarted];
    if published.is_some() {
        db::set_recovery_key(&mut *ledger.tx, org, None).await?;
        events.push(Event::OrgRecoveryKeyRemoved);
    }
    for event in events {
        ledger
            .append_for_org(
                event,
                org,
                Some(principal.owner),
                Some(principal.device),
                None,
            )
            .await?;
    }
    supersede_stale_policy(&mut ledger, &principal, restart.policy()).await?;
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
