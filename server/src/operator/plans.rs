use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_crypto::{random_bytes, sha256};
use obsidian_sync::cbor::encode;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use super::proof::{OperatorPrincipal, require_scope};
use super::request::{RequestKey, begin, decode_write, finish, refuse};
use crate::AppState;
use crate::api::error::ApiError;
use crate::audit::{Event, Ledger};
use crate::entitlement::operator::{OperatorError, record_grant};
use crate::state::now_secs;
use crate::store::begin_read;
use crate::store::hosted;
use crate::store::plans::{self as db, Grant, GrantFilter, GrantId, MAX_GRANTS_PAGE, Plan};
use crate::sync::receipt::{cbor, route_id};

pub const MAX_GRANT_SECS: u64 = 400 * 24 * 3600;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPlan {
    pub id: String,
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_limit: Option<u64>,
    pub team_hosting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_file_bytes: Option<u64>,
}

impl From<Plan> for OperatorPlan {
    fn from(plan: Plan) -> Self {
        Self {
            id: plan.id,
            retired: plan.retired_at.is_some(),
            alias_limit: plan.alias_limit,
            team_hosting: plan.team_hosting,
            attachment_bytes: plan.attachment_bytes,
            attachment_file_bytes: plan.attachment_file_bytes,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPlansResponse {
    pub plans: Vec<OperatorPlan>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrant {
    pub id: ByteArray<16>,
    pub mine: bool,
    pub plan: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<ByteArray<16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<ByteArray<32>>,
    pub starts_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

impl OperatorGrant {
    fn seen_by(principal: OperatorPrincipal, grant: Grant) -> Self {
        Self {
            id: ByteArray::new(grant.id),
            mine: grant.credential_id == Some(principal.credential_id),
            plan: grant.plan_id,
            ends_at: grant.ends_at,
            replaces: grant.replaces.map(ByteArray::new),
            reference: grant.reference.map(ByteArray::new),
            starts_at: grant.starts_at,
            revoked_at: grant.revoked_at,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrantResponse {
    pub grant: OperatorGrant,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrantsResponse {
    pub grants: Vec<OperatorGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<ByteArray<16>>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrantConflict {
    pub error: String,
    pub grants: Vec<OperatorGrant>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrantCreateRequest {
    pub plan: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<ByteArray<16>>,
    pub ends_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_ref: Option<ByteArray<16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<ByteArray<32>>,
    pub request_id: ByteArray<16>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrantChangeRequest {
    pub plan: String,
    pub ends_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<ByteArray<32>>,
    pub request_id: ByteArray<16>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorGrantRevokeRequest {
    pub request_id: ByteArray<16>,
}

impl From<OperatorError> for ApiError {
    fn from(error: OperatorError) -> Self {
        match error {
            OperatorError::Database(error) => Self::from(error),
            OperatorError::UnknownAccount | OperatorError::UnfinishedAccount => Self::NoAccount,
            OperatorError::InvalidPlan
            | OperatorError::UnknownPlan
            | OperatorError::Retired
            | OperatorError::InvalidUntil => Self::InvalidRequest,
            _ => Self::Internal,
        }
    }
}

enum Named<'a> {
    Live(Ledger<'a>, Grant),
    Refused(Response),
}

pub async fn list_plans(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_plans_read()).await?;
    if query.is_some() || !body.is_empty() {
        return Err(ApiError::InvalidRequest);
    }
    let plans = db::list_plans(&state.db).await?;
    Ok(cbor(
        StatusCode::OK,
        encode(&OperatorPlansResponse {
            plans: plans.into_iter().map(OperatorPlan::from).collect(),
        }),
    ))
}

pub async fn list_grants(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_plans_read()).await?;
    if !body.is_empty() {
        return Err(ApiError::InvalidRequest);
    }
    let (subject, after) = parse_grants_query(query.as_deref())?;
    let mut tx = begin_read(&state.db).await?;
    let filter = match subject {
        Subject::Mine => Some(GrantFilter::Credential(principal.credential_id)),
        Subject::Account(account) => Some(GrantFilter::Account(account)),
        Subject::OwnerRef(owner_ref) if state.hosted.is_some() => {
            hosted::linked_account(&mut *tx, owner_ref)
                .await?
                .map(GrantFilter::Account)
        }
        Subject::OwnerRef(_) => return Err(ApiError::InvalidRequest),
    };
    let grants = match filter {
        Some(filter) => db::live_grants_page(&mut *tx, filter, now_secs(), after).await?,
        None => Vec::new(),
    };
    tx.commit().await?;
    let next_after = grants
        .last()
        .filter(|_| grants.len() == MAX_GRANTS_PAGE)
        .map(|grant| ByteArray::new(grant.id));
    Ok(cbor(
        StatusCode::OK,
        encode(&OperatorGrantsResponse {
            grants: seen(principal, grants),
            next_after,
        }),
    ))
}

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_plans_write()).await?;
    let request: OperatorGrantCreateRequest = decode_write(uri.query(), &headers, &body)?;
    let key = request_key(&uri, request.request_id, &body);
    let (mut ledger, reply) = begin(&state, principal, &key).await?;
    if let Some(reply) = reply {
        return Ok(reply);
    }
    let account = match (request.account, request.owner_ref) {
        (Some(account), None) => AccountId(account.into_array()),
        (None, Some(owner_ref)) if state.hosted.is_some() => {
            hosted::linked_account(&mut *ledger.tx, owner_ref.into_array())
                .await?
                .ok_or(ApiError::NoAccount)?
        }
        _ => return Err(ApiError::InvalidRequest),
    };
    let grant = Grant {
        id: random_bytes()?,
        account,
        plan_id: request.plan,
        credential_id: Some(principal.credential_id),
        reference: request.reference.map(ByteArray::into_array),
        replaces: None,
        starts_at: now_secs(),
        ends_at: Some(request.ends_at),
        revoked_at: None,
    };
    store_grant(ledger, principal, &key, grant).await
}

pub async fn change(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_plans_write()).await?;
    let id = route_id(&id).map_err(|_| ApiError::InvalidRequest)?;
    let request: OperatorGrantChangeRequest = decode_write(uri.query(), &headers, &body)?;
    let key = request_key(&uri, request.request_id, &body);
    let (ledger, reply) = begin(&state, principal, &key).await?;
    if let Some(reply) = reply {
        return Ok(reply);
    }
    let now = now_secs();
    let (mut ledger, named) = match named_grant(ledger, principal, id, now).await? {
        Named::Live(ledger, grant) => (ledger, grant),
        Named::Refused(reply) => return Ok(reply),
    };
    if !db::revoke_grant(&mut ledger.tx, id, now).await? {
        return Err(ApiError::Internal);
    }
    let grant = Grant {
        id: random_bytes()?,
        account: named.account,
        plan_id: request.plan,
        credential_id: Some(principal.credential_id),
        reference: request.reference.map(ByteArray::into_array),
        replaces: Some(id),
        starts_at: now,
        ends_at: Some(request.ends_at),
        revoked_at: None,
    };
    store_grant(ledger, principal, &key, grant).await
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_plans_write()).await?;
    let id = route_id(&id).map_err(|_| ApiError::InvalidRequest)?;
    let request: OperatorGrantRevokeRequest = decode_write(uri.query(), &headers, &body)?;
    let key = request_key(&uri, request.request_id, &body);
    let (ledger, reply) = begin(&state, principal, &key).await?;
    if let Some(reply) = reply {
        return Ok(reply);
    }
    let now = now_secs();
    let (mut ledger, mut grant) = match named_grant(ledger, principal, id, now).await? {
        Named::Live(ledger, grant) => (ledger, grant),
        Named::Refused(reply) => return Ok(reply),
    };
    if !db::revoke_grant(&mut ledger.tx, id, now).await? {
        return Err(ApiError::Internal);
    }
    ledger
        .append(
            Event::PlanGrantRevoked,
            Some(grant.account),
            Some(principal.credential_id),
        )
        .await?;
    grant.revoked_at = Some(now);
    let response = encode(&OperatorGrantResponse {
        grant: OperatorGrant::seen_by(principal, grant),
    });
    finish(ledger, principal, &key, StatusCode::OK, response, now).await
}

async fn store_grant(
    mut ledger: Ledger<'_>,
    principal: OperatorPrincipal,
    key: &RequestKey,
    grant: Grant,
) -> Result<Response, ApiError> {
    let now = grant.starts_at;
    if grant
        .ends_at
        .is_none_or(|end| end > now.saturating_add(MAX_GRANT_SECS))
    {
        return Err(ApiError::InvalidRequest);
    }
    record_grant(&mut ledger, &grant).await?;
    let response = encode(&OperatorGrantResponse {
        grant: OperatorGrant::seen_by(principal, grant),
    });
    finish(ledger, principal, key, StatusCode::CREATED, response, now).await
}

async fn named_grant<'a>(
    mut ledger: Ledger<'a>,
    principal: OperatorPrincipal,
    id: GrantId,
    now: u64,
) -> Result<Named<'a>, ApiError> {
    let grant = db::grant(&mut *ledger.tx, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if grant.credential_id != Some(principal.credential_id) {
        refuse(ledger, principal.credential_id).await?;
        return Err(ApiError::NotFound);
    }
    if grant.live(now) {
        return Ok(Named::Live(ledger, grant));
    }
    let filter = GrantFilter::Account(grant.account);
    let current = db::live_grants_page(&mut *ledger.tx, filter, now, None).await?;
    Ok(Named::Refused(cbor(
        StatusCode::CONFLICT,
        encode(&OperatorGrantConflict {
            error: ApiError::Conflict.code().to_owned(),
            grants: seen(principal, current),
        }),
    )))
}

fn seen(principal: OperatorPrincipal, grants: Vec<Grant>) -> Vec<OperatorGrant> {
    grants
        .into_iter()
        .map(|grant| OperatorGrant::seen_by(principal, grant))
        .collect()
}

fn request_key(uri: &Uri, id: ByteArray<16>, body: &[u8]) -> RequestKey {
    RequestKey {
        id: id.into_array(),
        hash: sha256(&[uri.path().as_bytes(), &[0], body].concat()),
    }
}

enum Subject {
    Mine,
    Account(AccountId),
    OwnerRef(hosted::OwnerRef),
}

fn parse_grants_query(query: Option<&str>) -> Result<(Subject, Option<GrantId>), ApiError> {
    let id = |value| route_id(value).map_err(|_| ApiError::InvalidRequest);
    let query = query.ok_or(ApiError::InvalidRequest)?;
    let (subject, after) = match query.split_once("&after=") {
        Some((subject, after)) => (subject, Some(id(after)?)),
        None => (query, None),
    };
    let subject = match subject.split_once('=') {
        None if subject == "mine" => Subject::Mine,
        Some(("account", value)) => Subject::Account(AccountId(id(value)?)),
        Some(("owner_ref", value)) => Subject::OwnerRef(id(value)?),
        _ => return Err(ApiError::InvalidRequest),
    };
    Ok((subject, after))
}

#[cfg(test)]
mod tests {
    use obsidian_sync::cbor::validate_canonical;

    use super::*;
    use crate::operator::proof::MAX_OPERATOR_BODY_LEN;

    fn full_grant() -> OperatorGrant {
        OperatorGrant {
            id: ByteArray::new([1; 16]),
            mine: true,
            plan: "plus".to_owned(),
            ends_at: Some(2),
            replaces: Some(ByteArray::new([3; 16])),
            reference: Some(ByteArray::new([4; 32])),
            starts_at: 1,
            revoked_at: Some(2),
        }
    }

    #[test]
    fn operator_plan_wire_types_encode_canonically() {
        for encoded in [
            encode(&OperatorPlansResponse {
                plans: vec![OperatorPlan {
                    id: "plus".to_owned(),
                    retired: false,
                    alias_limit: Some(1),
                    team_hosting: true,
                    attachment_bytes: Some(2),
                    attachment_file_bytes: Some(3),
                }],
            }),
            encode(&OperatorGrantResponse {
                grant: full_grant(),
            }),
            encode(&OperatorGrantsResponse {
                grants: vec![full_grant()],
                next_after: Some(ByteArray::new([5; 16])),
            }),
            encode(&OperatorGrantConflict {
                error: "conflict".to_owned(),
                grants: vec![full_grant()],
            }),
            encode(&OperatorGrantCreateRequest {
                plan: "plus".to_owned(),
                account: Some(ByteArray::new([6; 16])),
                ends_at: 2,
                owner_ref: Some(ByteArray::new([7; 16])),
                reference: Some(ByteArray::new([8; 32])),
                request_id: ByteArray::new([9; 16]),
            }),
            encode(&OperatorGrantChangeRequest {
                plan: "plus".to_owned(),
                ends_at: 2,
                reference: Some(ByteArray::new([8; 32])),
                request_id: ByteArray::new([9; 16]),
            }),
            encode(&OperatorGrantRevokeRequest {
                request_id: ByteArray::new([9; 16]),
            }),
        ] {
            assert!(validate_canonical(&encoded, MAX_OPERATOR_BODY_LEN).is_ok());
        }
    }
}
