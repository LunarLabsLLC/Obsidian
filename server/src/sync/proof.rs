use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_sync::{JTI_LEN, MAX_COMMIT_REQUEST_LEN, MAX_EPOCH_REQUEST_LEN, RequestProof};

use super::error::SyncFailure;
use crate::AppState;
use crate::auth::proof::{PROOF_HEADER, ProofRejected, verify};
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
    verified(state, request, next, MAX_COMMIT_REQUEST_LEN).await
}

pub async fn require_epoch_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, SyncFailure> {
    verified(state, request, next, MAX_EPOCH_REQUEST_LEN).await
}

async fn verified(
    state: AppState,
    request: Request,
    next: Next,
    limit: usize,
) -> Result<Response, SyncFailure> {
    let claimed_account = request
        .headers()
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| RequestProof::from_header(header).ok())
        .map(|proof| proof.account().0);
    let verified = match verify(&state, request, limit, |account, device| {
        sync::device_key(&state.db, account, device)
    })
    .await
    {
        Ok(verified) => verified,
        Err(ProofRejected::Unauthorized) => {
            if let Some(account) = claimed_account
                && deletion::sync_account_deleted(&state.db, account)
                    .await
                    .map_err(ProofRejected::Database)?
            {
                return Err(SyncFailure::account_gone());
            }
            return Err(ProofRejected::Unauthorized.into());
        }
        Err(rejected) => return Err(rejected.into()),
    };
    let mut parts = verified.parts;
    parts.extensions.insert(SyncPrincipal {
        account: verified.account,
        device: verified.device,
        jti: verified.jti,
        owner: verified.found,
    });
    Ok(next
        .run(Request::from_parts(parts, Body::from(verified.body)))
        .await)
}
