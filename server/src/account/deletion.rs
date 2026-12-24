pub mod operations;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use data_encoding::HEXLOWER;
use obsidian_account::{AccountDeletion, AccountId};
use obsidian_keys::OrgId;
use obsidian_sync::auth::{AccountDeletionRequest, AccountDeletionStatus};
use obsidian_sync::cbor::{decode_canonical, encode};
use serde_bytes::ByteArray;
use sqlx::AnyPool;

use crate::AppState;
use crate::audit::{Event, Ledger};
use crate::auth::sealed::{require_current, take_enrolment};
use crate::mail::Mailer;
use crate::state::{PendingEnrolment, SessionGrant, SessionUse, now_secs};
use crate::store::accounts;
use crate::store::blobs::BlobStore;
use crate::store::deletion::{self as db, Cancelled, Erased};
use crate::store::{Dialect, pending};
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
    let enrolment = authorize(&state, &principal, &headers, &body).await?;
    let mut ledger = state.writable_ledger().await?;
    require_current(&mut ledger.tx, &enrolment)
        .await
        .map_err(|_| SyncFailure::proof())?;
    let blocking = db::blocking_orgs(&mut *ledger.tx, principal.owner, principal.account).await?;
    if !blocking.is_empty() {
        return Ok(reply(StatusCode::CONFLICT, None, &blocking));
    }
    let scheduled = record_schedule(&mut ledger, &principal).await?;
    ledger.commit().await?;
    notify_if_scheduled(&state, principal.owner, scheduled);
    Ok(reply(StatusCode::OK, Some(scheduled.0), &[]))
}

pub async fn cancel(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    require_empty(&body)?;
    let mut ledger = state.writable_ledger().await?;
    record_cancel(&mut ledger, &principal).await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn authorize(
    state: &AppState,
    principal: &SyncPrincipal,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<PendingEnrolment, SyncFailure> {
    require_cbor(headers)?;
    let request: AccountDeletionRequest =
        decode_canonical(body, MAX_DELETION_REQUEST_LEN).map_err(|_| SyncFailure::invalid())?;
    let login = request.login.into_array();
    let enrolment = take_enrolment(state, pending::ENROLMENT, login, SessionUse::DeleteAccount)
        .await?
        .ok_or_else(SyncFailure::proof)?;
    state.enrolments.take(&login);
    if enrolment.account != principal.owner || matches!(enrolment.grant, SessionGrant::Recovery(_))
    {
        return Err(SyncFailure::proof());
    }
    AccountDeletion {
        account: principal.owner,
        login,
        device: principal.device,
    }
    .verify(&enrolment.session, &request.mac.into_array())
    .map_err(|_| SyncFailure::proof())?;
    Ok(enrolment)
}

async fn record_schedule(
    ledger: &mut Ledger<'_>,
    principal: &SyncPrincipal,
) -> Result<(u64, bool), SyncFailure> {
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
    Ok((due, scheduled))
}

fn notify_if_scheduled(state: &AppState, owner: AccountId, (due, scheduled): (u64, bool)) {
    if scheduled && state.mailer.is_some() {
        tokio::spawn(notify_owner(state.clone(), owner, due));
    }
}

async fn record_cancel(
    ledger: &mut Ledger<'_>,
    principal: &SyncPrincipal,
) -> Result<(), SyncFailure> {
    match db::cancel(&mut ledger.tx, principal.owner).await? {
        Cancelled::Stopped => {
            ledger
                .append(
                    Event::AccountDeletionCancelled,
                    Some(principal.owner),
                    Some(principal.device),
                )
                .await?;
        }
        Cancelled::NothingScheduled => {}
        Cancelled::AlreadyDeleted => return Err(SyncFailure::conflict()),
    }
    Ok(())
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

async fn notify_owner(state: AppState, owner: AccountId, due: u64) {
    let Some(mailer) = &state.mailer else {
        return;
    };
    if !send_notice(&state.db, mailer, &state.public_url, owner, due).await {
        return;
    }
    let recorded = async {
        let mut ledger = state.ledger().await?;
        ledger
            .append(Event::AccountDeletionNoticeSent, Some(owner), None)
            .await?;
        ledger.commit().await
    };
    if recorded.await.is_err() {
        tracing::warn!("account deletion notice sent but not recorded");
    }
}

pub(super) async fn send_notice(
    db: &AnyPool,
    mailer: &Mailer,
    public_url: &str,
    owner: AccountId,
    due: u64,
) -> bool {
    let sent = match accounts::email(db, owner).await {
        Ok(Some(address)) => mailer
            .send_deletion_notice(&address, public_url, due)
            .await
            .is_ok(),
        Ok(None) => return false,
        Err(_) => false,
    };
    if !sent {
        tracing::warn!("account deletion notice not sent");
    }
    sent
}

#[derive(Debug, thiserror::Error)]
pub enum DeletionError {
    #[error("account deletion record: {0}")]
    Database(#[from] sqlx::Error),
    #[error("the instance refused the write")]
    Refused,
}

pub async fn delete_due(state: &AppState, now: u64) -> Result<usize, DeletionError> {
    remove_pending_files(state).await;
    let mut deleted = 0;
    for account in db::due(&state.db, now).await? {
        let id = HEXLOWER.encode(&account.0);
        match erase_account(state, account, now).await {
            Ok(Erased::Deleted) => deleted += 1,
            Ok(Erased::Blocked { first: true }) => {
                tracing::warn!(
                    account = %id,
                    "account deletion waits: the account owns an organization with other members"
                );
            }
            Ok(Erased::Blocked { first: false } | Erased::NotDue) => {}
            Err(error) => tracing::warn!(account = %id, %error, "account deletion failed"),
        }
    }
    remove_pending_files(state).await;
    Ok(deleted)
}

pub async fn erase_account(
    state: &AppState,
    account: AccountId,
    now: u64,
) -> Result<Erased, DeletionError> {
    let dialect = Dialect::of(&state.db).ok_or(DeletionError::Refused)?;
    let mut ledger = state
        .writable_ledger()
        .await
        .map_err(|_| DeletionError::Refused)?;
    let erased = db::erase(&mut ledger.tx, dialect, account, now).await?;
    if erased == Erased::Deleted {
        ledger
            .append(Event::AccountDeleted, Some(account), None)
            .await?;
    }
    ledger.commit().await?;
    Ok(erased)
}

pub async fn remove_pending_files(state: &AppState) -> usize {
    let files = match db::pending_files(&state.db).await {
        Ok(files) => files,
        Err(error) => {
            tracing::warn!(%error, "deleted account files not listed");
            return 0;
        }
    };
    let mut removed = 0;
    for file in files {
        let mut gone = true;
        for part in 0..obsidian_sync::attachment::part_count(file.size) {
            if let Err(error) = state.blobs.delete(file.owner, file.id.0, part).await {
                tracing::warn!(%error, "a deleted account file was not removed");
                gone = false;
                break;
            }
        }
        if gone && db::forget_file(&state.db, &file).await.is_ok() {
            removed += 1;
        }
    }
    removed
}
