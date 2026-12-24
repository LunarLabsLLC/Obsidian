use obsidian_crypto::VerifyingKey;
use sqlx::{AnyConnection, AnyPool};

use super::checkpoint::AuditCheckpoint;
use super::{ChainError, Event, chained, raw_rows};
use crate::AppState;
use crate::api::error::ApiError;
use crate::store::sync::{int, uint};

const CHECKPOINT_OVERDUE_SECS: u64 = 2 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartCheck {
    pub signer: VerifyingKey,
    pub min_age_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRetention {
    pub check: StartCheck,
    pub keep_secs: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum RetentionError {
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("recorded audit checkpoint {0} is not signed by the configured key")]
    Checkpoint(i64),
    #[error("audit log entries up to {0} do not match their signed checkpoint")]
    Mismatch(i64),
    #[error("audit log entry {0} is newer than its signed checkpoint allows")]
    TooNew(i64),
    #[error("the instance refused the write")]
    Refused,
}

impl From<sqlx::Error> for RetentionError {
    fn from(error: sqlx::Error) -> Self {
        Self::Chain(error.into())
    }
}

fn signed(seq: i64, bytes: &[u8], signer: &VerifyingKey) -> Option<AuditCheckpoint> {
    AuditCheckpoint::from_cbor(bytes)
        .ok()
        .filter(|checkpoint| checkpoint.seq == uint(seq) && checkpoint.verify(signer).is_ok())
}

pub(super) async fn log_start(
    db: &mut AnyConnection,
    check: Option<&StartCheck>,
    now: u64,
) -> Result<Option<AuditCheckpoint>, ChainError> {
    let stored: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT c.seq, c.checkpoint FROM audit_removals r \
         JOIN audit_checkpoints c ON c.seq = r.through_seq \
         ORDER BY r.through_seq DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await?;
    let Some((seq, bytes)) = stored else {
        return Ok(None);
    };
    let check = check.ok_or(ChainError::StartUnchecked)?;
    let start = signed(seq, &bytes, &check.signer).ok_or(ChainError::StartUnproven(seq))?;
    if start.issued_at.saturating_add(check.min_age_secs) > now {
        return Err(ChainError::StartTooRecent(seq));
    }
    Ok(Some(start))
}

pub async fn remove_expired(state: &AppState, now: u64) -> Result<u64, RetentionError> {
    let Some(AuditRetention {
        check,
        keep_secs: Some(keep_secs),
    }) = state.audit_retention
    else {
        return Ok(0);
    };
    if checkpoint_overdue(&state.db, now).await? {
        tracing::warn!(
            "audit log entries have no recorded checkpoint, so they cannot be removed on time; \
             run audit-checkpoint --record every day"
        );
    }
    let mut removed = 0;
    loop {
        match remove_next(state, &check, keep_secs, now).await? {
            0 => return Ok(removed),
            entries => removed += entries,
        }
    }
}

async fn checkpoint_overdue(db: &AnyPool, now: u64) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT seq FROM audit_log \
         WHERE seq > (SELECT COALESCE(MAX(seq), 0) FROM audit_checkpoints) AND at < $1 LIMIT 1",
    )
    .bind(int(now.saturating_sub(CHECKPOINT_OVERDUE_SECS)))
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

async fn remove_next(
    state: &AppState,
    check: &StartCheck,
    keep_secs: u64,
    now: u64,
) -> Result<u64, RetentionError> {
    let mut ledger = match state.writable_ledger().await {
        Ok(ledger) => ledger,
        Err(ApiError::Maintenance) => return Ok(0),
        Err(_) => return Err(RetentionError::Refused),
    };
    let start = log_start(&mut ledger.tx, Some(check), now).await?;
    let stored: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, checkpoint FROM audit_checkpoints WHERE seq > $1 ORDER BY seq LIMIT 1",
    )
    .bind(start.as_ref().map_or(0, |start| int(start.seq)))
    .fetch_optional(&mut *ledger.tx)
    .await?;
    let Some((through, bytes)) = stored else {
        return Ok(0);
    };
    let checkpoint =
        signed(through, &bytes, &check.signer).ok_or(RetentionError::Checkpoint(through))?;
    if checkpoint.issued_at.saturating_add(keep_secs) > now {
        return Ok(0);
    }
    let rows = chained(raw_rows(&mut ledger.tx, through).await?, start.as_ref())?;
    if rows
        .last()
        .is_none_or(|last| last.seq != through || last.hash != checkpoint.hash)
    {
        return Err(RetentionError::Mismatch(through));
    }
    if let Some(row) = rows
        .iter()
        .find(|row| uint(row.at).saturating_add(keep_secs) > now)
    {
        return Err(RetentionError::TooNew(row.seq));
    }
    ledger
        .append(Event::AuditEntriesRemoved, None, None)
        .await?;
    sqlx::query("INSERT INTO audit_removals (through_seq, removed_at) VALUES ($1, $2)")
        .bind(through)
        .bind(int(now))
        .execute(&mut *ledger.tx)
        .await?;
    sqlx::query("DELETE FROM org_audit_entries WHERE seq <= $1")
        .bind(through)
        .execute(&mut *ledger.tx)
        .await?;
    let removed = sqlx::query("DELETE FROM audit_log WHERE seq <= $1")
        .bind(through)
        .execute(&mut *ledger.tx)
        .await?
        .rows_affected();
    ledger.commit().await?;
    Ok(removed)
}
