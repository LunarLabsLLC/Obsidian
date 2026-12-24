use obsidian_account::AccountId;
use sqlx::{Any, AnyConnection, Executor};

use super::sync::int;

pub const MAX_BLOCK_REASON_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReason(String);

impl BlockReason {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.len() > MAX_BLOCK_REASON_LEN
            || !raw
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || raw.starts_with('-')
            || raw.ends_with('-')
        {
            return None;
        }
        Some(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub async fn is_blocked<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM account_blocks WHERE account_id = $1")
            .bind(account.0.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(found.is_some())
}

pub async fn is_sync_account_blocked<'e>(
    db: impl Executor<'e, Database = Any>,
    account: &[u8],
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sync_accounts s \
         JOIN account_blocks b ON b.account_id = s.owner_id \
         WHERE s.id = $1",
    )
    .bind(account.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

pub async fn reason<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT reason FROM account_blocks WHERE account_id = $1")
        .bind(account.0.to_vec())
        .fetch_optional(db)
        .await
}

pub async fn block(
    db: &mut AnyConnection,
    account: AccountId,
    reason: &BlockReason,
    now: u64,
) -> Result<bool, sqlx::Error> {
    let existing = self::reason(&mut *db, account).await?;
    if existing.as_deref() == Some(reason.as_str()) {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO account_blocks (account_id, reason, blocked_at) VALUES ($1, $2, $3) \
         ON CONFLICT (account_id) DO UPDATE SET reason = EXCLUDED.reason, blocked_at = EXCLUDED.blocked_at",
    )
    .bind(account.0.to_vec())
    .bind(reason.as_str().to_owned())
    .bind(int(now))
    .execute(&mut *db)
    .await?;
    sqlx::query("DELETE FROM instance_admin_sessions WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *db)
        .await?;
    Ok(true)
}

pub async fn unblock(db: &mut AnyConnection, account: AccountId) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM account_blocks WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *db)
        .await?
        .rows_affected();
    Ok(removed == 1)
}
