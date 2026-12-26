use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_crypto::sha256;
use obsidian_keys::{
    KeyError, OrgId, OrgPolicy, OrgRecoveryEnrolment, OrgRecoveryEnrolmentId,
    OrgRecoveryKeyStatement, OrgRecoveryRevocation, OrgRoster, PublishedOrgRecoveryKey,
    org_policy_digest,
};
use obsidian_sync::org_recovery::{OrgRecoveryEnrolmentList, OrgRecoveryEnrolmentRecord};
use serde_bytes::{ByteArray, ByteBuf};

use super::error::SyncFailure;
use super::membership::registered_identity;
use super::org::{joined_by, member_of, owned_by, refuse_replaced_owner_key};
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::{Event, Ledger};
use crate::state::now_secs;
use crate::store::{begin_read, org_recovery as db, orgs};

pub const MAX_ACTIVE_ORG_RECOVERY_ENROLMENTS: usize = 4;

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
    let mut ledger = state.writable_ledger().await?;
    let stored_org = joined_by(&mut ledger.tx, &principal, org).await?;
    let digest = policy_digest(&stored_org.policy)?;
    if let Some(existing) = db::find(&mut *ledger.tx, enrolment.id()).await? {
        if existing.member != principal.owner
            || existing.request_hash != request_hash
            || existing.superseded
            || enrolment.policy_digest() != &digest
        {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, existing.enrolment_cbor));
    }
    let published = published_key(&stored_org.recovery_key)?;
    let ork = signed_statement(&published)
        .ok_or_else(SyncFailure::conflict)?
        .key();
    let roster = OrgRoster::from_cbor(&stored_org.roster).map_err(|_| SyncFailure::internal())?;
    refuse_replaced_owner_key(&state, &mut ledger.tx, stored_org.owner, &roster).await?;
    let member = registered_identity(&state, &mut ledger.tx, principal.owner)
        .await?
        .ok_or_else(SyncFailure::forbidden)?;
    enrolment
        .verify(org, ork, &member, &digest)
        .map_err(enrolment_refusal)?;
    let mut active = 0;
    for stored in db::list(&mut *ledger.tx, org, Some(principal.owner), false).await? {
        if parsed_enrolment(&stored)?.policy_digest() == &digest {
            active += 1;
            if active >= MAX_ACTIVE_ORG_RECOVERY_ENROLMENTS {
                return Err(SyncFailure::quota_exceeded());
            }
        }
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
    let mut ledger = state.writable_ledger().await?;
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
    let enrolment = parsed_enrolment(&stored)?;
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
    let mut tx = begin_read(&state.db).await?;
    let stored_org = orgs::find(&mut *tx, org)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let owner = stored_org.owner == principal.account;
    let stored = db::list(&mut *tx, org, (!owner).then_some(principal.owner), true).await?;
    let member = owner || orgs::is_org_member(&mut *tx, org, principal.owner).await?;
    tx.commit().await?;
    if !member && stored.is_empty() {
        return Err(SyncFailure::not_found());
    }
    let digest = policy_digest(&stored_org.policy)?;
    let mut enrolments = Vec::with_capacity(stored.len());
    for stored in stored {
        let enrolment = parsed_enrolment(&stored)?;
        let superseded = stored.superseded
            || (stored.revocation_cbor.is_none() && enrolment.policy_digest() != &digest);
        enrolments.push(OrgRecoveryEnrolmentRecord {
            id: ByteArray::new(enrolment.id().0),
            member: ByteArray::new(stored.member.0),
            enrolment: (stored.member == principal.owner)
                .then(|| ByteBuf::from(stored.enrolment_cbor)),
            revocation: stored.revocation_cbor.map(ByteBuf::from),
            superseded,
        });
    }
    let list = OrgRecoveryEnrolmentList { enrolments };
    Ok(cbor(StatusCode::OK, list.to_cbor()))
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
    let statement =
        OrgRecoveryKeyStatement::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    let ork = statement.key();
    if ork.org() != org {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.writable_ledger().await?;
    let stored_org = owned_by(&mut *ledger.tx, &principal, org).await?;
    let roster = OrgRoster::from_cbor(&stored_org.roster).map_err(|_| SyncFailure::internal())?;
    roster.admits_recovery_key(&statement).map_err(refusal)?;
    let current = published_key(&stored_org.recovery_key)?;
    let signed = signed_statement(&current);
    if signed == Some(&statement) {
        return Ok(StatusCode::NO_CONTENT);
    }
    if OrgRecoveryKeyStatement::next_seq(signed) != Some(statement.seq()) {
        return Err(SyncFailure::conflict());
    }
    refuse_replaced_owner_key(&state, &mut ledger.tx, principal.account, &roster).await?;
    let event = match &current {
        Some(current) if current.key().fingerprint() != ork.fingerprint() => {
            Event::OrgRecoveryKeyRotated
        }
        _ => Event::OrgRecoveryKeySet,
    };
    orgs::set_recovery_key(&mut *ledger.tx, org, Some(statement.to_cbor())).await?;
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
    for stored in db::list(&mut *ledger.tx, org, None, false).await? {
        let enrolment = parsed_enrolment(&stored)?;
        let verified = match registered_identity(&state, &mut ledger.tx, stored.member).await? {
            Some(member) => enrolment.verify(org, ork, &member, &digest).is_ok(),
            None => false,
        };
        if verified {
            continue;
        }
        supersede(&mut ledger, &principal, &stored, enrolment.id(), now).await?;
    }
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn supersede_stale_policy(
    ledger: &mut Ledger<'_>,
    principal: &SyncPrincipal,
    policy: &OrgPolicy,
) -> Result<(), SyncFailure> {
    let digest = org_policy_digest(policy);
    let now = now_secs();
    for stored in db::list(&mut *ledger.tx, policy.org(), None, false).await? {
        let enrolment = parsed_enrolment(&stored)?;
        if enrolment.policy_digest() != &digest {
            supersede(ledger, principal, &stored, enrolment.id(), now).await?;
        }
    }
    Ok(())
}

async fn supersede(
    ledger: &mut Ledger<'_>,
    principal: &SyncPrincipal,
    stored: &db::StoredEnrolment,
    id: OrgRecoveryEnrolmentId,
    now: u64,
) -> Result<(), SyncFailure> {
    db::supersede(&mut *ledger.tx, id, now).await?;
    ledger
        .append_for_org(
            Event::OrgRecoverySuperseded,
            stored.org,
            Some(principal.owner),
            Some(principal.device),
            Some(stored.member),
        )
        .await?;
    Ok(())
}

fn parsed_enrolment(stored: &db::StoredEnrolment) -> Result<OrgRecoveryEnrolment, SyncFailure> {
    OrgRecoveryEnrolment::from_cbor(&stored.enrolment_cbor).map_err(|_| SyncFailure::internal())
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

pub(super) fn published_key(
    stored: &Option<Vec<u8>>,
) -> Result<Option<PublishedOrgRecoveryKey>, SyncFailure> {
    stored
        .as_deref()
        .map(PublishedOrgRecoveryKey::from_cbor)
        .transpose()
        .map_err(|_| SyncFailure::internal())
}

pub(super) fn signed_statement(
    published: &Option<PublishedOrgRecoveryKey>,
) -> Option<&OrgRecoveryKeyStatement> {
    match published {
        Some(PublishedOrgRecoveryKey::Signed(statement)) => Some(statement),
        Some(PublishedOrgRecoveryKey::Unsigned(_)) | None => None,
    }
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
