use obsidian_keys::{OrgCreation, OrgId};
use sqlx::{Any, Executor, Row};

use super::sync::{Hash, SyncAccountId, array, int, uint};

pub struct StoredOrg {
    pub owner: SyncAccountId,
    pub request_hash: Hash,
    pub roster: Vec<u8>,
    pub policy: Vec<u8>,
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
) -> Result<Option<StoredOrg>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT owner_account_id, request_hash, roster, policy FROM organizations WHERE id = $1",
    )
    .bind(org.0.to_vec())
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(StoredOrg {
        owner: array(&row.try_get::<Vec<u8>, _>(0)?)?,
        request_hash: array(&row.try_get::<Vec<u8>, _>(1)?)?,
        roster: row.try_get(2)?,
        policy: row.try_get(3)?,
    }))
}

pub async fn owned<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: SyncAccountId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM organizations WHERE owner_account_id = $1")
        .bind(owner.to_vec())
        .fetch_one(db)
        .await
        .map(uint)
}

pub async fn insert<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: SyncAccountId,
    creation: &OrgCreation,
    request_hash: Hash,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
         policy_seq, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(creation.roster().org().0.to_vec())
    .bind(owner.to_vec())
    .bind(request_hash.to_vec())
    .bind(creation.roster().to_cbor())
    .bind(creation.policy().to_cbor())
    .bind(int(creation.policy().seq()))
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}
