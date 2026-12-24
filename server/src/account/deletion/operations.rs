use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionOperationRequest,
    AccountDeletionState, DELETION_BLOCKED, DELETION_EXPIRED,
};
use obsidian_sync::cbor::{decode_canonical, encode};

use super::{
    MAX_DELETION_REQUEST_LEN, authorize, db as deletions, notify_if_scheduled, record_cancel,
    record_schedule,
};
use crate::AppState;
use crate::audit::Ledger;
use crate::auth::sealed::require_current;
use crate::state::now_secs;
use crate::store::deletion::operations::{self as db, OperationKey, SETTLED};
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;
use crate::sync::receipt::{cbor, require_cbor, require_empty, route_id};

pub async fn issue(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_cbor(&headers)?;
    let request: AccountDeletionOperationRequest =
        decode_canonical(&body, MAX_DELETION_REQUEST_LEN).map_err(|_| SyncFailure::invalid())?;
    if !state
        .deletion_operation_limiter
        .allow_for(&state, principal.owner.0.to_vec())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    let mut ledger = state.writable_ledger().await?;
    if deletions::deleted_device_key(&mut *ledger.tx, principal.account, principal.device)
        .await?
        .is_some()
    {
        return Err(SyncFailure::account_gone());
    }
    let key = key(&principal, request.id.into_array());
    let operation = db::issue(&mut *ledger.tx, &key, request.action, now_secs()).await?;
    if operation.action != request.action {
        return Err(SyncFailure::conflict());
    }
    ledger.commit().await?;
    Ok(reply(&operation))
}

pub async fn lookup(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
) -> Result<Response, SyncFailure> {
    let key = key(&principal, route_id(&id)?);
    let mut operation = db::find(&state.db, &key)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if overdue(&operation) {
        let mut ledger = state.writable_ledger().await?;
        operation = expire_or_find(&mut ledger, &key).await?;
        ledger.commit().await?;
    }
    Ok(reply(&operation))
}

pub async fn execute(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let key = key(&principal, route_id(&id)?);
    let issued = db::find(&state.db, &key)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let enrolment = match issued.action {
        AccountDeletionAction::Schedule => {
            Some(authorize(&state, &principal, &headers, &body).await?)
        }
        AccountDeletionAction::Cancel => {
            require_empty(&body)?;
            None
        }
    };
    let mut ledger = state.writable_ledger().await?;
    if let Some(enrolment) = &enrolment {
        require_current(&mut ledger.tx, enrolment)
            .await
            .map_err(|_| SyncFailure::proof())?;
    }
    let mut operation = expire_or_find(&mut ledger, &key).await?;
    let mut scheduled = None;
    if operation.state == AccountDeletionState::Open {
        let (outcome, due) = match operation.action {
            AccountDeletionAction::Schedule => {
                let blocking =
                    deletions::blocking_orgs(&mut *ledger.tx, principal.owner, principal.account)
                        .await?;
                if blocking.is_empty() {
                    let recorded = record_schedule(&mut ledger, &principal).await?;
                    scheduled = Some(recorded);
                    (SETTLED, Some(recorded.0))
                } else {
                    (DELETION_BLOCKED, None)
                }
            }
            AccountDeletionAction::Cancel => {
                record_cancel(&mut ledger, &principal).await?;
                (SETTLED, None)
            }
        };
        operation = db::finish(&mut *ledger.tx, &key, outcome, due).await?;
    }
    ledger.commit().await?;
    if let Some(scheduled) = scheduled {
        notify_if_scheduled(&state, principal.owner, scheduled);
    }
    Ok(reply(&operation))
}

const fn key(principal: &SyncPrincipal, id: [u8; 16]) -> OperationKey {
    OperationKey {
        account: principal.owner,
        device: principal.device,
        id,
    }
}

fn overdue(operation: &AccountDeletionOperation) -> bool {
    operation.state == AccountDeletionState::Open && now_secs() >= operation.expires_at
}

async fn expire_or_find(
    ledger: &mut Ledger<'_>,
    key: &OperationKey,
) -> Result<AccountDeletionOperation, SyncFailure> {
    let operation = db::find(&mut *ledger.tx, key)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if overdue(&operation) {
        return Ok(db::finish(&mut *ledger.tx, key, DELETION_EXPIRED, None).await?);
    }
    Ok(operation)
}

fn reply(operation: &AccountDeletionOperation) -> Response {
    cbor(StatusCode::OK, encode(operation))
}
