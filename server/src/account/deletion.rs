use std::collections::HashSet;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_account::{AccountDeletion, AccountId};
use obsidian_keys::OrgId;
use obsidian_sync::auth::{AccountDeletionRequest, AccountDeletionStatus};
use obsidian_sync::cbor::{decode_canonical, encode};
use serde_bytes::ByteArray;

use crate::AppState;
use crate::audit::Event;
use crate::auth::sealed::take_enrolment;
use crate::state::now_secs;
use crate::store::blobs::{BlobStore, Blobs};
use crate::store::deletion::{self as db, StoredAttachment};
use crate::store::pending;
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;
use crate::sync::receipt::{cbor, require_cbor, require_empty};

const MAX_DELETION_REQUEST_LEN: usize = 128;

pub async fn status(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
) -> Result<Response, SyncFailure> {
    let blocking = db::blocking_orgs(&state.db, principal.owner, principal.account).await?;
    let due = db::due_at(&state.db, principal.owner).await?;
    Ok(reply(StatusCode::OK, due, &blocking))
}

pub async fn schedule(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_cbor(&headers)?;
    let request: AccountDeletionRequest =
        decode_canonical(&body, MAX_DELETION_REQUEST_LEN).map_err(|_| SyncFailure::invalid())?;
    let login = request.login.into_array();
    let enrolment = take_enrolment(&state, pending::ENROLMENT, login)
        .await?
        .ok_or_else(SyncFailure::proof)?;
    state.enrolments.take(&login);
    if enrolment.account != principal.owner || enrolment.claim.is_some() {
        return Err(SyncFailure::proof());
    }
    AccountDeletion {
        account: principal.owner,
        login,
        device: principal.device,
    }
    .verify(&enrolment.session, &request.mac.into_array())
    .map_err(|_| SyncFailure::proof())?;
    let mut ledger = state.writable_ledger().await?;
    let blocking = db::blocking_orgs(&mut *ledger.tx, principal.owner, principal.account).await?;
    if !blocking.is_empty() {
        return Ok(reply(StatusCode::CONFLICT, None, &blocking));
    }
    let (due, scheduled) = db::schedule(&mut ledger.tx, principal.owner, now_secs()).await?;
    if scheduled {
        ledger
            .append(
                Event::AccountDeletionScheduled,
                Some(principal.owner),
                Some(principal.device),
            )
            .await?;
    }
    ledger.commit().await?;
    Ok(reply(StatusCode::OK, Some(due), &[]))
}

pub async fn cancel(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    require_empty(&body)?;
    let mut ledger = state.writable_ledger().await?;
    if db::cancel(&mut *ledger.tx, principal.owner).await? {
        ledger
            .append(
                Event::AccountDeletionCancelled,
                Some(principal.owner),
                Some(principal.device),
            )
            .await?;
    }
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn reply(status: StatusCode, due: Option<u64>, blocking: &[OrgId]) -> Response {
    cbor(
        status,
        encode(&AccountDeletionStatus {
            due_at: due,
            blocking_orgs: blocking.iter().map(|org| ByteArray::new(org.0)).collect(),
        }),
    )
}

#[derive(Debug, thiserror::Error)]
pub enum DeletionError {
    #[error("account deletion record: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the instance refused the write")]
    Refused,
    #[error(transparent)]
    Blob(#[from] crate::store::blobs::BlobError),
}

pub async fn delete_due(state: &AppState, now: u64) -> Result<usize, DeletionError> {
    let mut deleted = 0;
    for account in db::due(&state.db, now).await? {
        if delete_account(state, account, now).await? {
            deleted += 1;
        }
    }
    Ok(deleted)
}

async fn delete_account(
    state: &AppState,
    account: AccountId,
    now: u64,
) -> Result<bool, DeletionError> {
    let sync = db::sync_account(&state.db, account).await?;
    if let Some(sync) = sync
        && !db::blocking_orgs(&state.db, account, sync)
            .await?
            .is_empty()
    {
        tracing::warn!("an account deletion waits for an organization with other members");
        return Ok(false);
    }
    let removed = match sync {
        Some(sync) => db::attachments(&state.db, sync).await?,
        None => Vec::new(),
    };
    remove_blobs(&state.blobs, &removed).await?;
    let mut ledger = state
        .writable_ledger()
        .await
        .map_err(|_| DeletionError::Refused)?;
    if let Some(sync) = sync
        && !db::blocking_orgs(&mut *ledger.tx, account, sync)
            .await?
            .is_empty()
    {
        return Ok(false);
    }
    let remaining = db::erase(&mut ledger.tx, account, sync, now).await?;
    ledger
        .append(Event::AccountDeleted, Some(account), None)
        .await?;
    ledger.commit().await?;
    let done: HashSet<_> = removed.iter().map(|file| file.id.0).collect();
    let late: Vec<_> = remaining
        .into_iter()
        .filter(|file| !done.contains(&file.id.0))
        .collect();
    remove_blobs(&state.blobs, &late).await?;
    Ok(true)
}

async fn remove_blobs(blobs: &Blobs, files: &[StoredAttachment]) -> Result<(), DeletionError> {
    for file in files {
        for part in 0..obsidian_sync::attachment::part_count(file.size) {
            blobs.delete(file.owner, file.id.0, part).await?;
        }
    }
    Ok(())
}
