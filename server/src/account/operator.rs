use obsidian_account::AccountId;
use obsidian_keys::OrgId;
use sqlx::AnyPool;

use super::deletion::send_notice;
use crate::audit::{Event, Ledger};
use crate::instance::require_writable;
use crate::mail::Mailer;
use crate::state::now_secs;
use crate::store::blocks::{self, BlockReason};
use crate::store::deletion::{self as db, Cancelled};
use crate::store::{accounts, sync};

#[derive(Debug, thiserror::Error)]
pub enum OperatorError {
    #[error("no account has that id")]
    UnknownAccount,
    #[error("the account owns an organization with other members")]
    Blocked(Vec<OrgId>),
    #[error("no deletion is scheduled")]
    NotScheduled,
    #[error("the account is not blocked")]
    NotBlocked,
    #[error("reason code must be 1 to 32 lowercase letters, digits or hyphens")]
    InvalidReason,
    #[error("the instance is in maintenance or could not be read")]
    Refused,
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheduled {
    pub due_at: u64,
    pub added: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountBlocked {
    pub reason: String,
    pub changed: bool,
}

async fn writable_ledger(db: &AnyPool) -> Result<Ledger<'static>, OperatorError> {
    let mut ledger = Ledger::operator(db).await?;
    require_writable(&mut *ledger.tx)
        .await
        .map_err(|_| OperatorError::Refused)?;
    Ok(ledger)
}

pub async fn schedule_deletion(
    db: &AnyPool,
    account: AccountId,
) -> Result<Scheduled, OperatorError> {
    let mut ledger = writable_ledger(db).await?;
    if accounts::login_record(&mut *ledger.tx, account)
        .await?
        .is_none()
    {
        return Err(OperatorError::UnknownAccount);
    }
    if let Some(sync) = sync::account_of_owner(&mut *ledger.tx, account).await? {
        let blocking = db::blocking_orgs(&mut *ledger.tx, account, sync).await?;
        if !blocking.is_empty() {
            return Err(OperatorError::Blocked(blocking));
        }
    }
    let (due_at, added) = db::schedule(&mut ledger.tx, account, now_secs()).await?;
    if added {
        ledger
            .append(Event::AccountDeletionScheduled, Some(account), None)
            .await?;
    }
    ledger.commit().await?;
    Ok(Scheduled { due_at, added })
}

pub async fn cancel_deletion(db: &AnyPool, account: AccountId) -> Result<(), OperatorError> {
    let mut ledger = writable_ledger(db).await?;
    if db::cancel(&mut ledger.tx, account).await? != Cancelled::Stopped {
        return Err(OperatorError::NotScheduled);
    }
    ledger
        .append(Event::AccountDeletionCancelled, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(())
}

pub async fn notify(
    db: &AnyPool,
    mailer: &Mailer,
    public_url: &str,
    account: AccountId,
    due_at: u64,
) -> Result<bool, sqlx::Error> {
    if !send_notice(db, mailer, public_url, account, due_at).await {
        return Ok(false);
    }
    let mut ledger = Ledger::operator(db).await?;
    ledger
        .append(Event::AccountDeletionNoticeSent, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(true)
}

pub async fn block_account(
    db: &AnyPool,
    account: AccountId,
    reason: &str,
) -> Result<AccountBlocked, OperatorError> {
    let reason = BlockReason::parse(reason).ok_or(OperatorError::InvalidReason)?;
    let mut ledger = writable_ledger(db).await?;
    if accounts::login_record(&mut *ledger.tx, account)
        .await?
        .is_none()
    {
        return Err(OperatorError::UnknownAccount);
    }
    let changed = blocks::block(&mut ledger.tx, account, &reason, now_secs()).await?;
    if changed {
        ledger.append_account_blocked(account, &reason).await?;
    }
    ledger.commit().await?;
    Ok(AccountBlocked {
        reason: reason.as_str().to_owned(),
        changed,
    })
}

pub async fn unblock_account(db: &AnyPool, account: AccountId) -> Result<(), OperatorError> {
    let mut ledger = writable_ledger(db).await?;
    if !blocks::unblock(&mut ledger.tx, account).await? {
        return Err(OperatorError::NotBlocked);
    }
    ledger
        .append(Event::AccountUnblocked, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(())
}
