use obsidian_account::AccountId;
use sqlx::AnyPool;

use super::factor::{self, Enrolment};
use crate::audit::{Event, Ledger};
use crate::auth::sealed::Sealer;
use crate::state::timestamp;
use crate::store::{accounts, admins};

#[derive(Debug, thiserror::Error)]
pub enum OperatorError {
    #[error("no account has that id")]
    UnknownAccount,
    #[error("the account is already an instance admin")]
    AlreadyAdmin,
    #[error("the account is not an instance admin")]
    NotAdmin,
    #[error("the second factor could not be generated")]
    Factor,
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

pub async fn grant(
    db: &AnyPool,
    sealer: &Sealer,
    account: AccountId,
) -> Result<Enrolment, OperatorError> {
    let enrolment = factor::enrol(sealer, account).map_err(|_| OperatorError::Factor)?;
    let mut ledger = Ledger::operator(db).await?;
    if accounts::login_record(&mut *ledger.tx, account)
        .await?
        .is_none()
    {
        return Err(OperatorError::UnknownAccount);
    }
    if !admins::grant(&mut ledger.tx, account, &enrolment.factor, timestamp()).await? {
        return Err(OperatorError::AlreadyAdmin);
    }
    ledger
        .append(Event::InstanceAdminGranted, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(enrolment)
}

pub async fn recover(
    db: &AnyPool,
    sealer: &Sealer,
    account: AccountId,
) -> Result<Enrolment, OperatorError> {
    let enrolment = factor::enrol(sealer, account).map_err(|_| OperatorError::Factor)?;
    let mut ledger = Ledger::operator(db).await?;
    if !admins::replace_factor(&mut ledger.tx, account, &enrolment.factor).await? {
        return Err(OperatorError::NotAdmin);
    }
    ledger
        .append(Event::InstanceAdminRecovered, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(enrolment)
}

pub struct AdminSummary {
    pub account: AccountId,
    pub granted_at: i64,
}

pub async fn list(db: &AnyPool) -> Result<Vec<AdminSummary>, OperatorError> {
    let rows = admins::list(db).await?;
    Ok(rows
        .into_iter()
        .map(|(account, granted_at)| AdminSummary {
            account,
            granted_at,
        })
        .collect())
}

pub async fn revoke(db: &AnyPool, account: AccountId) -> Result<(), OperatorError> {
    let mut ledger = Ledger::operator(db).await?;
    if !admins::revoke(&mut ledger.tx, account).await? {
        return Err(OperatorError::NotAdmin);
    }
    ledger
        .append(Event::InstanceAdminRevoked, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(())
}
