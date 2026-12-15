use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_crypto::sha256;
use obsidian_keys::{
    KeyError, OrgId, OrgPolicy, OrgRecoveryEnrolment, OrgRecoveryEnrolmentId, OrgRecoveryPublic,
    OrgRecoveryRevocation, org_policy_digest,
};
use obsidian_sync::cbor::encode;
use serde::Serialize;
use serde_bytes::ByteBuf;

use super::error::SyncFailure;
use super::membership::registered_identity;
use super::org::{member_of, owned_by};
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::Event;
use crate::state::now_secs;
use crate::store::org_recovery as db;
use crate::store::orgs;

pub const MAX_ACTIVE_ORG_RECOVERY_ENROLMENTS: u64 = 4;

#[derive(Serialize)]
pub struct EnrolmentList {
    pub enrolments: Vec<EnrolmentRecord>,
}

#[derive(Serialize)]
pub struct EnrolmentRecord {
    pub enrolment: ByteBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation: Option<ByteBuf>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub superseded: bool,
}

pub async fn enrol(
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
    let enrolment = OrgRecoveryEnrolment::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if enrolment.org() != org {
        return Err(SyncFailure::invalid());
    }
    if enrolment.member() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let request_hash = sha256(&body);
    let mut ledger = state.ledger().await?;
    let stored_org = orgs::find(&mut *ledger.tx, org)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if let Some(existing) = db::find(&mut *ledger.tx, enrolment.id()).await? {
        if existing.member != principal.owner
            || existing.request_hash != request_hash
            || existing.superseded
        {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, existing.enrolment_cbor));
    }
    let ork = recovery_key(&stored_org.recovery_key)?.ok_or_else(SyncFailure::conflict)?;
    let member = registered_identity(&state, &mut ledger.tx, principal.owner)
        .await?
        .ok_or_else(SyncFailure::forbidden)?;
    enrolment
        .verify(org, &ork, &member, &policy_digest(&stored_org.policy)?)
        .map_err(enrolment_refusal)?;
    if db::active_for_member(&mut *ledger.tx, org, principal.owner).await?
        >= MAX_ACTIVE_ORG_RECOVERY_ENROLMENTS
    {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert(&mut *ledger.tx, &enrolment, &body, request_hash, now_secs()).await?;
    ledger
        .append_for_org(
            Event::OrgRecoveryEnrolled,
            org,
            Some(principal.owner),
            Some(principal.device),
            Some(principal.owner),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, body.to_vec()))
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, enrolment_id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let org = OrgId(route_id(&id)?);
    let enrolment_id = OrgRecoveryEnrolmentId(route_id(&enrolment_id)?);
    let revocation = OrgRecoveryRevocation::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if revocation.org() != org || revocation.enrolment_id() != enrolment_id {
        return Err(SyncFailure::invalid());
    }
    let revocation_hash = sha256(&body);
    let mut ledger = state.ledger().await?;
    let Some(stored) = db::find(&mut *ledger.tx, enrolment_id)
        .await?
        .filter(|stored| stored.org == org && stored.member == principal.owner)
    else {
        return Err(SyncFailure::not_found());
    };
    if let Some(existing) = stored.revocation_hash {
        if existing != revocation_hash {
            return Err(SyncFailure::conflict());
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    let member = registered_identity(&state, &mut ledger.tx, principal.owner)
        .await?
        .ok_or_else(SyncFailure::forbidden)?;
    revocation.verify(org, &member).map_err(refusal)?;
    let enrolment = OrgRecoveryEnrolment::from_cbor(&stored.enrolment_cbor)
        .map_err(|_| SyncFailure::internal())?;
    if !revocation.revokes(&enrolment) {
        return Err(SyncFailure::invalid());
    }
    if !db::revoke(
        &mut *ledger.tx,
        enrolment_id,
        principal.owner,
        &body,
        revocation_hash,
        now_secs(),
    )
    .await?
    {
        return Err(SyncFailure::conflict());
    }
    ledger
        .append_for_org(
            Event::OrgRecoveryRevoked,
            org,
            Some(principal.owner),
            Some(principal.device),
            Some(principal.owner),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list(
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
    let org = OrgId(route_id(&id)?);
    let stored_org = orgs::find(&state.db, org)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let owner = stored_org.owner == principal.account;
    let stored = db::list(&state.db, org, (!owner).then_some(principal.owner)).await?;
    if !owner && stored.is_empty() {
        return Err(SyncFailure::not_found());
    }
    let list = EnrolmentList {
        enrolments: stored
            .into_iter()
            .map(|stored| EnrolmentRecord {
                enrolment: ByteBuf::from(stored.enrolment_cbor),
                revocation: stored.revocation_cbor.map(ByteBuf::from),
                superseded: stored.superseded,
            })
            .collect(),
    };
    Ok(cbor(StatusCode::OK, encode(&list)))
}

pub async fn set_key(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let org = OrgId(route_id(&id)?);
    let ork = OrgRecoveryPublic::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if ork.org() != org {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.ledger().await?;
    let stored_org = owned_by(&mut *ledger.tx, &principal, org).await?;
    let event = match recovery_key(&stored_org.recovery_key)? {
        Some(current) if current.fingerprint() == ork.fingerprint() => {
            return Ok(StatusCode::NO_CONTENT);
        }
        Some(_) => Event::OrgRecoveryKeyRotated,
        None => Event::OrgRecoveryKeySet,
    };
    orgs::set_recovery_key(&mut *ledger.tx, org, &ork.to_cbor()).await?;
    ledger
        .append_for_org(
            event,
            org,
            Some(principal.owner),
            Some(principal.device),
            None,
        )
        .await?;
    let digest = policy_digest(&stored_org.policy)?;
    let now = now_secs();
    for stored in db::list(&mut *ledger.tx, org, None).await? {
        if stored.revocation_cbor.is_some() || stored.superseded {
            continue;
        }
        let enrolment = OrgRecoveryEnrolment::from_cbor(&stored.enrolment_cbor)
            .map_err(|_| SyncFailure::internal())?;
        let verified = match registered_identity(&state, &mut ledger.tx, stored.member).await? {
            Some(member) => enrolment.verify(org, &ork, &member, &digest).is_ok(),
            None => false,
        };
        if verified {
            continue;
        }
        db::supersede(&mut *ledger.tx, enrolment.id(), now).await?;
        ledger
            .append_for_org(
                Event::OrgRecoverySuperseded,
                org,
                Some(principal.owner),
                Some(principal.device),
                Some(stored.member),
            )
            .await?;
    }
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn key(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let org = member_of(&state, &principal, &id, query, &body).await?;
    let ork = org.recovery_key.ok_or_else(SyncFailure::not_found)?;
    Ok(cbor(StatusCode::OK, ork))
}

fn recovery_key(stored: &Option<Vec<u8>>) -> Result<Option<OrgRecoveryPublic>, SyncFailure> {
    stored
        .as_deref()
        .map(OrgRecoveryPublic::from_cbor)
        .transpose()
        .map_err(|_| SyncFailure::internal())
}

fn policy_digest(stored: &[u8]) -> Result<[u8; 32], SyncFailure> {
    OrgPolicy::from_cbor(stored)
        .map(|policy| org_policy_digest(&policy))
        .map_err(|_| SyncFailure::internal())
}

fn enrolment_refusal(error: KeyError) -> SyncFailure {
    match error {
        KeyError::WrongKey | KeyError::PolicyMismatch => SyncFailure::conflict(),
        KeyError::WrongSender | KeyError::WrongOrganization => SyncFailure::forbidden(),
        _ => SyncFailure::invalid(),
    }
}

fn refusal(error: KeyError) -> SyncFailure {
    match error {
        KeyError::WrongSender | KeyError::WrongOrganization => SyncFailure::forbidden(),
        _ => SyncFailure::invalid(),
    }
}
