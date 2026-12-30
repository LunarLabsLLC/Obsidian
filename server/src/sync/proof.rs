use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{JTI_LEN, MAX_COMMIT_REQUEST_LEN};

use super::error::SyncFailure;
use crate::AppState;
use crate::api::cbor::MAX_BODY_LEN;
use crate::auth::proof::{Signer, verify};
use crate::serve::uploads::own_share;
use crate::store::blocks;
use crate::store::deletion;
use crate::store::sync::{self, SyncAccountId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncPrincipal {
    pub account: SyncAccountId,
    pub device: [u8; 16],
    pub jti: [u8; JTI_LEN],
    pub owner: AccountId,
}

pub async fn require_sync_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, SyncFailure> {
    verified(state, request, next, MAX_COMMIT_REQUEST_LEN, true).await
}

pub async fn require_deletion_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, SyncFailure> {
    verified(state, request, next, MAX_COMMIT_REQUEST_LEN, false).await
}

pub async fn require_epoch_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, SyncFailure> {
    verified(state, request, next, MAX_KEY_CHANGE_REQUEST_LEN, true).await
}

async fn verified(
    state: AppState,
    request: Request,
    next: Next,
    limit: usize,
    reject_blocked: bool,
) -> Result<Response, SyncFailure> {
    let db = &state.db;
    let verified = verify(&state, request, limit, |account, device| async move {
        if let Some((key, owner, devices)) = sync::device_key(db, account, device).await? {
            return Ok(Some(Signer {
                key,
                owner: Some(owner),
                upload_share: own_share(devices),
            }));
        }
        Ok(deletion::deleted_device_key(db, account, device)
            .await?
            .map(|key| Signer {
                key,
                owner: None,
                upload_share: MAX_BODY_LEN,
            }))
    })
    .await?;
    let owner = verified.owner.ok_or_else(SyncFailure::account_gone)?;
    if reject_blocked && blocks::is_blocked(db, owner).await? {
        return Err(SyncFailure::account_blocked());
    }
    let mut parts = verified.parts;
    parts.extensions.insert(SyncPrincipal {
        account: verified.account,
        device: verified.device,
        jti: verified.jti,
        owner,
    });
    Ok(next
        .run(Request::from_parts(parts, Body::from(verified.body)))
        .await)
}
