use axum::Extension;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_crypto::sha256;
use obsidian_sync::cbor::encode;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use super::proof::{OperatorPrincipal, require_scope};
use super::request::{RequestKey, begin, decode_write, finish};
use crate::AppState;
use crate::api::error::ApiError;
use crate::audit::Event;
use crate::state::now_secs;
use crate::store::deletion::{self as deletion_db, ImmediateErased};
use crate::store::hosted::{self as hosted_db, OwnerRef};
use crate::store::operator::{self as db, MAX_FEED_PAGE};
use crate::store::{Dialect, begin_read, sync};
use crate::sync::receipt::{cbor, cursor, route_id};

pub const BLOCKER_ORGANIZATION_OWNER: &str = "organization-owner";
pub const STATUS_DELETED: &str = "deleted";
pub const STATUS_NOT_FOUND: &str = "not-found";
pub const ERROR_BLOCKED: &str = "blocked";

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityDeleteRequest {
    pub owner_ref: ByteArray<16>,
    pub request_id: ByteArray<16>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityDeleteResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityDeleteBlocked {
    pub error: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityDeletion {
    pub seq: u64,
    pub owner_ref: ByteArray<16>,
    pub deleted_at: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityDeletionsResponse {
    pub entries: Vec<OperatorIdentityDeletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityNotice {
    pub at: u64,
    pub seq: u64,
    pub kind: String,
    pub owner_ref: ByteArray<16>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityNoticesResponse {
    pub entries: Vec<OperatorIdentityNotice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentityBlockersResponse {
    pub blocked: bool,
    pub reasons: Vec<String>,
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_identity_write()).await?;
    let request: OperatorIdentityDeleteRequest = decode_write(query.as_deref(), &headers, &body)?;
    let owner_ref = request.owner_ref.into_array();
    let key = RequestKey {
        id: request.request_id.into_array(),
        hash: sha256(&body),
    };
    let dialect = Dialect::of(&state.db).ok_or(ApiError::Internal)?;
    let (mut ledger, reply) = begin(&state, principal, &key).await?;
    if let Some(reply) = reply {
        return Ok(reply);
    }
    let now = now_secs();
    let account = hosted_db::linked_account(&mut *ledger.tx, owner_ref).await?;
    let (status_name, deleted_at) = match account {
        None => (STATUS_NOT_FOUND, None),
        Some(account) => match deletion_db::erase_now(&mut ledger.tx, dialect, account, now).await?
        {
            ImmediateErased::Blocked => {
                return Ok(cbor(
                    StatusCode::CONFLICT,
                    encode(&OperatorIdentityDeleteBlocked {
                        error: ERROR_BLOCKED.to_owned(),
                        reasons: vec![BLOCKER_ORGANIZATION_OWNER.to_owned()],
                    }),
                ));
            }
            ImmediateErased::Deleted => {
                ledger
                    .append(
                        Event::AccountDeleted,
                        Some(account),
                        Some(principal.credential_id),
                    )
                    .await?;
                (STATUS_DELETED, Some(now))
            }
        },
    };
    let encoded = encode(&OperatorIdentityDeleteResponse {
        status: status_name.to_owned(),
        deleted_at,
    });
    let reply = finish(ledger, principal, &key, StatusCode::OK, encoded, now).await?;
    if deleted_at.is_some() {
        crate::account::deletion::remove_pending_files(&state).await;
    }
    Ok(reply)
}

pub async fn deletions(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_identity_read()).await?;
    if !body.is_empty() {
        return Err(ApiError::InvalidRequest);
    }
    let (after, limit) = parse_feed_query(query.as_deref())?;
    let mut tx = begin_read(&state.db).await?;
    let rows = db::hosted_deletions(&mut *tx, after, limit).await?;
    tx.commit().await?;
    let next_after = rows.last().map(|entry| entry.seq);
    let entries = rows
        .into_iter()
        .map(|entry| OperatorIdentityDeletion {
            seq: entry.seq,
            owner_ref: ByteArray::new(entry.owner_ref),
            deleted_at: entry.deleted_at,
        })
        .collect();
    Ok(cbor(
        StatusCode::OK,
        encode(&OperatorIdentityDeletionsResponse {
            entries,
            next_after,
        }),
    ))
}

pub async fn notices(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_notices_read()).await?;
    if !body.is_empty() {
        return Err(ApiError::InvalidRequest);
    }
    let (after, limit) = parse_feed_query(query.as_deref())?;
    let rows = hosted_db::notices(&state.db, after, limit).await?;
    let next_after = rows.last().map(|notice| notice.seq);
    let entries = rows
        .into_iter()
        .map(|notice| OperatorIdentityNotice {
            at: notice.at,
            seq: notice.seq,
            kind: notice.kind,
            owner_ref: ByteArray::new(notice.owner_ref),
        })
        .collect();
    Ok(cbor(
        StatusCode::OK,
        encode(&OperatorIdentityNoticesResponse {
            entries,
            next_after,
        }),
    ))
}

pub async fn blockers(
    State(state): State<AppState>,
    Extension(principal): Extension<OperatorPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_scope(&state, principal, principal.scope.allows_identity_read()).await?;
    if !body.is_empty() {
        return Err(ApiError::InvalidRequest);
    }
    let owner_ref = parse_owner_ref_query(query.as_deref())?;
    let mut tx = begin_read(&state.db).await?;
    let mut reasons = Vec::new();
    if let Some(account) = hosted_db::linked_account(&mut *tx, owner_ref).await?
        && let Some(sync_account) = sync::account_of_owner(&mut *tx, account).await?
        && !deletion_db::blocking_orgs(&mut *tx, account, sync_account)
            .await?
            .is_empty()
    {
        reasons.push(BLOCKER_ORGANIZATION_OWNER.to_owned());
    }
    tx.commit().await?;
    Ok(cbor(
        StatusCode::OK,
        encode(&OperatorIdentityBlockersResponse {
            blocked: !reasons.is_empty(),
            reasons,
        }),
    ))
}

fn parse_feed_query(query: Option<&str>) -> Result<(u64, usize), ApiError> {
    let mut after: Option<u64> = None;
    let mut limit: Option<usize> = None;
    if let Some(query) = query {
        if query.is_empty() {
            return Err(ApiError::InvalidRequest);
        }
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').ok_or(ApiError::InvalidRequest)?;
            match name {
                "after" if after.is_none() => {
                    after = Some(cursor(value).map_err(|_| ApiError::InvalidRequest)?);
                }
                "limit" if limit.is_none() => {
                    let parsed = cursor(value).map_err(|_| ApiError::InvalidRequest)?;
                    let parsed = usize::try_from(parsed).map_err(|_| ApiError::InvalidRequest)?;
                    if !(1..=MAX_FEED_PAGE).contains(&parsed) {
                        return Err(ApiError::InvalidRequest);
                    }
                    limit = Some(parsed);
                }
                _ => return Err(ApiError::InvalidRequest),
            }
        }
    }
    Ok((after.unwrap_or(0), limit.unwrap_or(MAX_FEED_PAGE)))
}

fn parse_owner_ref_query(query: Option<&str>) -> Result<OwnerRef, ApiError> {
    let query = query.ok_or(ApiError::InvalidRequest)?;
    let (name, value) = query.split_once('=').ok_or(ApiError::InvalidRequest)?;
    if name != "owner_ref" || value.contains('&') {
        return Err(ApiError::InvalidRequest);
    }
    route_id(value).map_err(|_| ApiError::InvalidRequest)
}

#[cfg(test)]
mod tests {
    use obsidian_sync::cbor::validate_canonical;

    use super::*;
    use crate::operator::proof::MAX_OPERATOR_BODY_LEN;

    #[test]
    fn operator_identity_wire_types_encode_canonically() {
        let delete_req = OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new([1; 16]),
            request_id: ByteArray::new([2; 16]),
        };
        let delete_res = OperatorIdentityDeleteResponse {
            status: STATUS_DELETED.to_owned(),
            deleted_at: Some(1_700_000_000),
        };
        let blocked = OperatorIdentityDeleteBlocked {
            error: ERROR_BLOCKED.to_owned(),
            reasons: vec![BLOCKER_ORGANIZATION_OWNER.to_owned()],
        };
        let deletions = OperatorIdentityDeletionsResponse {
            entries: vec![OperatorIdentityDeletion {
                seq: 1,
                owner_ref: ByteArray::new([3; 16]),
                deleted_at: 1_700_000_000,
            }],
            next_after: Some(1),
        };
        let notices = OperatorIdentityNoticesResponse {
            entries: vec![OperatorIdentityNotice {
                at: 1_700_000_000,
                seq: 1,
                kind: "recovery-started".to_owned(),
                owner_ref: ByteArray::new([3; 16]),
            }],
            next_after: Some(1),
        };
        let blockers = OperatorIdentityBlockersResponse {
            blocked: true,
            reasons: vec![BLOCKER_ORGANIZATION_OWNER.to_owned()],
        };
        for encoded in [
            encode(&delete_req),
            encode(&delete_res),
            encode(&blocked),
            encode(&deletions),
            encode(&notices),
            encode(&blockers),
        ] {
            assert!(validate_canonical(&encoded, MAX_OPERATOR_BODY_LEN).is_ok());
        }
    }
}
