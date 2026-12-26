use obsidian_sync::recovery::MAX_RECOVERY_CLAIMS;
use sqlx::{Any, Executor};

use super::sync::{SyncAccountId, int};

pub struct StoredClaim {
    pub id: [u8; 16],
    pub recovery_id: [u8; 32],
    pub started_at: u64,
    pub ready_at: u64,
    pub released_at: Option<u64>,
    pub state: String,
}

type ClaimRow = (Vec<u8>, Vec<u8>, i64, i64, Option<i64>, String);

fn claim(
    (id, recovery_id, started_at, ready_at, released_at, state): ClaimRow,
) -> Option<StoredClaim> {
    Some(StoredClaim {
        id: id.try_into().ok()?,
        recovery_id: recovery_id.try_into().ok()?,
        started_at: u64::try_from(started_at).ok()?,
        ready_at: u64::try_from(ready_at).ok()?,
        released_at: released_at.and_then(|at| u64::try_from(at).ok()),
        state,
    })
}

pub async fn open_claims<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Vec<StoredClaim>, sqlx::Error> {
    let rows: Vec<ClaimRow> = sqlx::query_as(
        "SELECT id, recovery_id, started_at, ready_at, released_at, state FROM recovery_claims \
         WHERE account_id = $1 AND state <> 'cancelled' ORDER BY started_at",
    )
    .bind(account.to_vec())
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().filter_map(claim).collect())
}

pub async fn released_since<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    since: u64,
) -> Result<Vec<StoredClaim>, sqlx::Error> {
    let rows: Vec<ClaimRow> = sqlx::query_as(
        "SELECT id, recovery_id, started_at, ready_at, released_at, state FROM recovery_claims \
         WHERE account_id = $1 AND state = 'released' AND released_at >= $2 \
         ORDER BY released_at DESC LIMIT $3",
    )
    .bind(account.to_vec())
    .bind(int(since))
    .bind(MAX_RECOVERY_CLAIMS as i64)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().filter_map(claim).collect())
}

pub async fn insert_claim<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    claim: &StoredClaim,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO recovery_claims (id, account_id, recovery_id, started_at, ready_at, state) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(claim.id.to_vec())
    .bind(account.to_vec())
    .bind(claim.recovery_id.to_vec())
    .bind(int(claim.started_at))
    .bind(int(claim.ready_at))
    .bind(claim.state.clone())
    .execute(db)
    .await
    .map(drop)
}

pub async fn set_state<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    id: [u8; 16],
    state: &str,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE recovery_claims SET state = $1 WHERE account_id = $2 AND id = $3 AND state <> 'cancelled'",
    )
    .bind(state.to_owned())
    .bind(account.to_vec())
    .bind(id.to_vec())
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn release<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    id: [u8; 16],
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE recovery_claims SET state = 'released', released_at = COALESCE(released_at, $1) \
         WHERE account_id = $2 AND id = $3",
    )
    .bind(int(now))
    .bind(account.to_vec())
    .bind(id.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub async fn claim_open<'e>(
    db: impl Executor<'e, Database = Any>,
    id: [u8; 16],
) -> Result<bool, sqlx::Error> {
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM recovery_claims WHERE id = $1")
            .bind(id.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(state.is_some_and(|state| state != "cancelled"))
}

pub async fn owner_of<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Option<[u8; 16]>, sqlx::Error> {
    let row: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT owner_id FROM sync_accounts WHERE id = $1")
            .bind(account.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(row.and_then(|owner| owner.try_into().ok()))
}
