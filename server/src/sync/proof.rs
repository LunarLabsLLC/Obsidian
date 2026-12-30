use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{
    JTI_LEN, MAX_COMMIT_REQUEST_LEN, PROOF_CLOCK_WINDOW_SECS, latest_landing_secs,
};
use tokio::time::Instant;

use super::error::SyncFailure;
use crate::AppState;
use crate::api::cbor::MAX_BODY_LEN;
use crate::auth::proof::{Signer, verify};
use crate::serve::uploads::own_share;
use crate::state::now_secs;
use crate::store::blocks;
use crate::store::deletion;
use crate::store::sync::{self, SyncAccountId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncPrincipal {
    pub account: SyncAccountId,
    pub device: [u8; 16],
    pub jti: [u8; JTI_LEN],
    pub owner: AccountId,
    pub landing: Landing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Landing {
    latest: u64,
    deadline: Instant,
}

impl Landing {
    fn new(iat: u64, largest_body: usize, (now, started): (u64, Instant)) -> Self {
        let latest = iat + latest_landing_secs(largest_body) - PROOF_CLOCK_WINDOW_SECS;
        Self {
            latest,
            deadline: started + Duration::from_secs(latest.saturating_sub(now)),
        }
    }

    pub fn require_open(self) -> Result<(), SyncFailure> {
        if now_secs() >= self.latest || Instant::now() >= self.deadline {
            return Err(SyncFailure::busy());
        }
        Ok(())
    }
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
    let started = (now_secs(), Instant::now());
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
        landing: Landing::new(verified.iat, limit, started),
    });
    Ok(next
        .run(Request::from_parts(parts, Body::from(verified.body)))
        .await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_closes_when_either_clock_has_passed_the_last_moment() {
        let now = now_secs();
        let allowed = latest_landing_secs(0) - PROOF_CLOCK_WINDOW_SECS;
        let landing = |iat| Landing::new(iat, 0, (now, Instant::now()));
        let open = landing(now);
        assert!(open.require_open().is_ok());
        assert!(landing(now - allowed + 5).require_open().is_ok());
        assert!(landing(now - allowed).require_open().is_err());
        let system_clock = Landing {
            latest: now,
            ..open
        };
        assert!(system_clock.require_open().is_err());
        let running_time = Landing {
            deadline: Instant::now(),
            ..open
        };
        assert!(running_time.require_open().is_err());
    }
}
