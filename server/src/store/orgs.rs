use obsidian_account::AccountId;
use obsidian_keys::{OrgCreation, OrgId, OrgPolicy};
use sqlx::{Any, Executor, Row};

use super::sync::{Hash, SyncAccountId, array, int, uint};

pub struct StoredOrg {
    pub owner: SyncAccountId,
    pub request_hash: Hash,
    pub roster: Vec<u8>,
    pub policy: Vec<u8>,
    pub recovery_key: Option<Vec<u8>>,
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
) -> Result<Option<StoredOrg>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT owner_account_id, request_hash, roster, policy, recovery_key FROM organizations \
         WHERE id = $1",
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
        recovery_key: row.try_get(4)?,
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

pub async fn set_recovery_key<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    recovery_key: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE organizations SET recovery_key = $1 WHERE id = $2")
        .bind(recovery_key.to_vec())
        .bind(org.0.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn update_policy<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    expected_seq: u64,
    policy: &OrgPolicy,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE organizations SET policy = $1, policy_seq = $2 WHERE id = $3 AND policy_seq = $4",
    )
    .bind(policy.to_cbor())
    .bind(int(policy.seq()))
    .bind(org.0.to_vec())
    .bind(int(expected_seq))
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn admin_permissions<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    account: AccountId,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT permission FROM org_admin_permissions WHERE org_id = $1 AND account_id = $2 \
         ORDER BY permission",
    )
    .bind(org.0.to_vec())
    .bind(account.0.to_vec())
    .fetch_all(db)
    .await
}

pub async fn other_admins<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    account: AccountId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(DISTINCT account_id) FROM org_admin_permissions \
         WHERE org_id = $1 AND account_id <> $2",
    )
    .bind(org.0.to_vec())
    .bind(account.0.to_vec())
    .fetch_one(db)
    .await
    .map(uint)
}

pub async fn grant_admin_permission<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    account: AccountId,
    permission: &str,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO org_admin_permissions (org_id, account_id, permission, granted_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(org.0.to_vec())
    .bind(account.0.to_vec())
    .bind(permission.to_owned())
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}

pub async fn remove_admin<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM org_admin_permissions WHERE org_id = $1 AND account_id = $2")
        .bind(org.0.to_vec())
        .bind(account.0.to_vec())
        .execute(db)
        .await
        .map(|result| result.rows_affected() > 0)
}
