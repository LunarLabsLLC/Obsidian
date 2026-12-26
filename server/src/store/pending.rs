use std::time::Duration;

use obsidian_account::AccountId;
use sqlx::{Any, AnyPool, Executor};

use super::sync::{int, uint};

pub const REGISTRATION: &str = "registration";
pub const LOGIN: &str = "login";
pub const ENROLMENT: &str = "enrolment";
pub const CREDENTIAL_CHANGE: &str = "credential-change";

pub async fn put<'e>(
    db: impl Executor<'e, Database = Any>,
    kind: &str,
    id: &[u8],
    payload: Vec<u8>,
    account: Option<AccountId>,
    expires_at: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO pending_auth (kind, id, payload, expires_at, account_id) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (kind, id) DO UPDATE SET payload = excluded.payload, \
         expires_at = excluded.expires_at, account_id = excluded.account_id",
    )
    .bind(kind.to_owned())
    .bind(id.to_vec())
    .bind(payload)
    .bind(int(expires_at))
    .bind(account.map(|account| account.0.to_vec()))
    .execute(db)
    .await
    .map(drop)
}

pub async fn take<'e>(
    db: impl Executor<'e, Database = Any>,
    kind: &str,
    id: &[u8],
    now: u64,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "DELETE FROM pending_auth WHERE kind = $1 AND id = $2 AND expires_at > $3 \
         RETURNING payload",
    )
    .bind(kind.to_owned())
    .bind(id.to_vec())
    .bind(int(now))
    .fetch_optional(db)
    .await
}

pub async fn end_sessions<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<usize, sqlx::Error> {
    let ended: Vec<String> = sqlx::query_scalar(
        "DELETE FROM pending_auth WHERE account_id = $1 AND kind IN ($2, $3, $4) RETURNING kind",
    )
    .bind(account.0.to_vec())
    .bind(LOGIN.to_owned())
    .bind(ENROLMENT.to_owned())
    .bind(CREDENTIAL_CHANGE.to_owned())
    .fetch_all(db)
    .await?;
    Ok(ended.iter().filter(|kind| *kind == LOGIN).count())
}

pub async fn delete_expired(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM pending_auth WHERE expires_at <= $1")
        .bind(int(now))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}

pub async fn remember_proof<'e>(
    db: impl Executor<'e, Database = Any>,
    account: [u8; 16],
    device: [u8; 16],
    jti: &[u8],
    expires_at: u64,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO proof_replays (account_id, device_id, jti, expires_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(account.to_vec())
    .bind(device.to_vec())
    .bind(jti.to_vec())
    .bind(int(expires_at))
    .execute(db)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

pub async fn delete_expired_proofs(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM proof_replays WHERE expires_at <= $1")
        .bind(int(now))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}

pub struct RateLimit {
    scope: &'static str,
    limit: u32,
    window: Duration,
}

impl RateLimit {
    pub const fn new(scope: &'static str, limit: u32, window: Duration) -> Self {
        Self {
            scope,
            limit,
            window,
        }
    }

    pub async fn allow<'e>(
        &self,
        db: impl Executor<'e, Database = Any>,
        key: Vec<u8>,
    ) -> Result<bool, sqlx::Error> {
        let now = crate::state::now_secs();
        let ends = now.saturating_add(self.window.as_secs());
        let hits: i64 = sqlx::query_scalar(
            "INSERT INTO rate_windows (scope, limit_key, expires_at, hits) VALUES ($1, $2, $3, 1) \
             ON CONFLICT (scope, limit_key) DO UPDATE SET \
             expires_at = CASE WHEN rate_windows.expires_at <= $4 THEN $3 \
             ELSE rate_windows.expires_at END, \
             hits = CASE WHEN rate_windows.expires_at <= $4 THEN 1 ELSE rate_windows.hits + 1 END \
             RETURNING hits",
        )
        .bind(self.scope.to_owned())
        .bind(key)
        .bind(int(ends))
        .bind(int(now))
        .fetch_one(db)
        .await?;
        Ok(hits <= i64::from(self.limit))
    }

    pub async fn wait_secs<'e>(
        &self,
        db: impl Executor<'e, Database = Any>,
        key: Vec<u8>,
    ) -> Result<Option<u64>, sqlx::Error> {
        let now = crate::state::now_secs();
        let ends: Option<i64> = sqlx::query_scalar(
            "SELECT expires_at FROM rate_windows \
             WHERE scope = $1 AND limit_key = $2 AND expires_at > $3 AND hits >= $4",
        )
        .bind(self.scope.to_owned())
        .bind(key)
        .bind(int(now))
        .bind(i64::from(self.limit))
        .fetch_optional(db)
        .await?;
        Ok(ends.map(|ends| uint(ends).saturating_sub(now)))
    }
}

pub async fn delete_expired_windows(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM rate_windows WHERE expires_at <= $1")
        .bind(int(now))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}
