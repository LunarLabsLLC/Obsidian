use obsidian_account::AccountId;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId};
use obsidian_sync::emergency::{EmergencyRequest, MAX_EMERGENCY_REQUESTS};
use sqlx::{Any, Executor, Row};

use super::sync::{Hash, array, int, uint};

pub struct StoredEmergencyGrant {
    pub grant_id: EmergencyGrantId,
    pub owner_account: AccountId,
    pub contact_account: AccountId,
    pub waiting_period_secs: u64,
    pub grant_cbor: Vec<u8>,
    pub request_hash: Hash,
    pub created_at: u64,
    pub requested_at: Option<u64>,
    pub denied_at: Option<u64>,
    pub revoked_at: Option<u64>,
    pub released_at: Option<u64>,
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    grant_id: EmergencyGrantId,
) -> Result<Option<StoredEmergencyGrant>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT grant_id, owner_account, contact_account, waiting_period_secs, grant_cbor, \
         request_hash, created_at, requested_at, denied_at, revoked_at, released_at \
         FROM emergency_grants WHERE grant_id = $1",
    )
    .bind(grant_id.0.to_vec())
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(StoredEmergencyGrant {
        grant_id: EmergencyGrantId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
        owner_account: AccountId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
        contact_account: AccountId(array(&row.try_get::<Vec<u8>, _>(2)?)?),
        waiting_period_secs: uint(row.try_get::<i64, _>(3)?),
        grant_cbor: row.try_get(4)?,
        request_hash: array(&row.try_get::<Vec<u8>, _>(5)?)?,
        created_at: uint(row.try_get::<i64, _>(6)?),
        requested_at: row.try_get::<Option<i64>, _>(7)?.map(uint),
        denied_at: row.try_get::<Option<i64>, _>(8)?.map(uint),
        revoked_at: row.try_get::<Option<i64>, _>(9)?.map(uint),
        released_at: row.try_get::<Option<i64>, _>(10)?.map(uint),
    }))
}

pub async fn open_requests<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: AccountId,
) -> Result<Vec<EmergencyRequest>, sqlx::Error> {
    sqlx::query(
        "SELECT grant_id, requested_at, waiting_period_secs FROM emergency_grants \
         WHERE owner_account = $1 AND requested_at IS NOT NULL AND denied_at IS NULL \
         AND revoked_at IS NULL ORDER BY requested_at, grant_id LIMIT $2",
    )
    .bind(owner.0.to_vec())
    .bind(MAX_EMERGENCY_REQUESTS as i64)
    .fetch_all(db)
    .await?
    .iter()
    .map(|row| {
        let requested_at = uint(row.try_get::<i64, _>(1)?);
        Ok(EmergencyRequest {
            grant: EmergencyGrantId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
            requested_at,
            release_at: requested_at.saturating_add(uint(row.try_get::<i64, _>(2)?)),
        })
    })
    .collect()
}

pub async fn active_for_owner<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: AccountId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM emergency_grants WHERE owner_account = $1 AND revoked_at IS NULL",
    )
    .bind(owner.0.to_vec())
    .fetch_one(db)
    .await
    .map(uint)
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    grant: &EmergencyGrant,
    grant_cbor: &[u8],
    request_hash: Hash,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO emergency_grants (grant_id, owner_account, contact_account, \
         waiting_period_secs, grant_cbor, request_hash, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(grant.id().0.to_vec())
    .bind(grant.owner().0.to_vec())
    .bind(grant.contact().0.to_vec())
    .bind(int(grant.waiting_period_secs()))
    .bind(grant_cbor.to_vec())
    .bind(request_hash.to_vec())
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}

pub async fn mark_requested<'e>(
    db: impl Executor<'e, Database = Any>,
    grant_id: EmergencyGrantId,
    contact: AccountId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE emergency_grants SET requested_at = $1 \
         WHERE grant_id = $2 AND contact_account = $3 \
         AND requested_at IS NULL AND denied_at IS NULL AND revoked_at IS NULL",
    )
    .bind(int(now))
    .bind(grant_id.0.to_vec())
    .bind(contact.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn mark_denied<'e>(
    db: impl Executor<'e, Database = Any>,
    grant_id: EmergencyGrantId,
    owner: AccountId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE emergency_grants SET denied_at = $1 \
         WHERE grant_id = $2 AND owner_account = $3 \
         AND requested_at IS NOT NULL AND denied_at IS NULL AND revoked_at IS NULL",
    )
    .bind(int(now))
    .bind(grant_id.0.to_vec())
    .bind(owner.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn mark_revoked<'e>(
    db: impl Executor<'e, Database = Any>,
    grant_id: EmergencyGrantId,
    owner: AccountId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE emergency_grants SET revoked_at = $1 \
         WHERE grant_id = $2 AND owner_account = $3 AND revoked_at IS NULL",
    )
    .bind(int(now))
    .bind(grant_id.0.to_vec())
    .bind(owner.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn mark_released<'e>(
    db: impl Executor<'e, Database = Any>,
    grant_id: EmergencyGrantId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE emergency_grants SET released_at = $1 \
         WHERE grant_id = $2 AND released_at IS NULL \
         AND requested_at IS NOT NULL AND denied_at IS NULL AND revoked_at IS NULL",
    )
    .bind(int(now))
    .bind(grant_id.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}
