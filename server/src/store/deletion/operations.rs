use obsidian_account::AccountId;
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionState, DELETION_SUPERSEDED,
};
use serde_bytes::ByteArray;
use sqlx::any::AnyRow;
use sqlx::{Any, AnyPool, Executor, Row};

use crate::store::sync::{int, uint};

pub const EXECUTION_WINDOW_SECS: u64 = 10 * 60;
pub const OPERATION_KEPT_SECS: u64 = 30 * 24 * 3600;
pub const SETTLED: &str = "settled";

const SCHEDULE: &str = "schedule";
const CANCEL: &str = "cancel";

#[derive(Debug, Clone, Copy)]
pub struct OperationKey {
    pub account: AccountId,
    pub device: [u8; 16],
    pub id: [u8; 16],
}

impl OperationKey {
    fn read(&self, row: &AnyRow) -> Result<AccountDeletionOperation, sqlx::Error> {
        let (state, refusal) = match row.try_get::<Option<String>, _>(1)? {
            None => (AccountDeletionState::Open, None),
            Some(outcome) if outcome == SETTLED => (AccountDeletionState::Settled, None),
            Some(refusal) => (AccountDeletionState::Refused, Some(refusal)),
        };
        Ok(AccountDeletionOperation {
            id: ByteArray::new(self.id),
            state,
            action: if row.try_get::<String, _>(0)? == SCHEDULE {
                AccountDeletionAction::Schedule
            } else {
                AccountDeletionAction::Cancel
            },
            due_at: row.try_get::<Option<i64>, _>(2)?.map(uint),
            refusal,
            expires_at: uint(row.try_get(3)?),
        })
    }
}

pub async fn issue<'e>(
    db: impl Executor<'e, Database = Any>,
    key: &OperationKey,
    action: AccountDeletionAction,
    now: u64,
) -> Result<AccountDeletionOperation, sqlx::Error> {
    let row = sqlx::query(
        "INSERT INTO account_deletion_operations (account_id, device_id, id, action, expires_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (account_id, device_id, id) DO UPDATE SET id = excluded.id \
         RETURNING action, outcome, due_at, expires_at",
    )
    .bind(key.account.0.to_vec())
    .bind(key.device.to_vec())
    .bind(key.id.to_vec())
    .bind(match action {
        AccountDeletionAction::Schedule => SCHEDULE,
        AccountDeletionAction::Cancel => CANCEL,
    })
    .bind(int(now.saturating_add(EXECUTION_WINDOW_SECS)))
    .fetch_one(db)
    .await?;
    key.read(&row)
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    key: &OperationKey,
) -> Result<Option<AccountDeletionOperation>, sqlx::Error> {
    sqlx::query(
        "SELECT action, outcome, due_at, expires_at FROM account_deletion_operations \
         WHERE account_id = $1 AND device_id = $2 AND id = $3",
    )
    .bind(key.account.0.to_vec())
    .bind(key.device.to_vec())
    .bind(key.id.to_vec())
    .fetch_optional(db)
    .await?
    .map(|row| key.read(&row))
    .transpose()
}

pub async fn finish<'e>(
    db: impl Executor<'e, Database = Any>,
    key: &OperationKey,
    outcome: &'static str,
    due: Option<u64>,
) -> Result<AccountDeletionOperation, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE account_deletion_operations SET outcome = $1, due_at = $2 \
         WHERE account_id = $3 AND device_id = $4 AND id = $5 AND outcome IS NULL \
         RETURNING action, outcome, due_at, expires_at",
    )
    .bind(outcome)
    .bind(due.map(int))
    .bind(key.account.0.to_vec())
    .bind(key.device.to_vec())
    .bind(key.id.to_vec())
    .fetch_one(db)
    .await?;
    key.read(&row)
}

pub async fn supersede_schedules<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE account_deletion_operations SET outcome = $1 \
         WHERE account_id = $2 AND action = $3 AND outcome IS NULL",
    )
    .bind(DELETION_SUPERSEDED)
    .bind(account.0.to_vec())
    .bind(SCHEDULE)
    .execute(db)
    .await
    .map(drop)
}

pub async fn delete_old(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM account_deletion_operations WHERE expires_at <= $1")
        .bind(int(now.saturating_sub(OPERATION_KEPT_SECS)))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}
