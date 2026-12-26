use obsidian_account::AccountId;
use obsidian_keys::{OrgCreation, OrgId, OrgPolicy, OrgRoster};
use obsidian_sync::org::OrgGroupId;
use obsidian_vault::VaultId;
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

pub async fn owned_ids<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: SyncAccountId,
) -> Result<Vec<OrgId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM organizations WHERE owner_account_id = $1 ORDER BY id")
            .bind(owner.to_vec())
            .fetch_all(db)
            .await?;
    rows.iter().map(|bytes| array(bytes).map(OrgId)).collect()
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
    recovery_key: Option<Vec<u8>>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE organizations SET recovery_key = $1 WHERE id = $2")
        .bind(recovery_key)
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

pub async fn hand_over<'e>(
    db: impl Executor<'e, Database = Any>,
    expected_seq: u64,
    roster: &OrgRoster,
    policy: &OrgPolicy,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE organizations SET roster = $1, policy = $2, policy_seq = $3 \
         WHERE id = $4 AND policy_seq = $5",
    )
    .bind(roster.to_cbor())
    .bind(policy.to_cbor())
    .bind(int(policy.seq()))
    .bind(roster.org().0.to_vec())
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

pub struct StoredOrgGroup {
    pub id: OrgGroupId,
    pub org: OrgId,
    pub name: String,
    pub created_at: u64,
}

pub async fn find_group<'e>(
    db: impl Executor<'e, Database = Any>,
    id: OrgGroupId,
) -> Result<Option<StoredOrgGroup>, sqlx::Error> {
    let Some(row) =
        sqlx::query("SELECT id, org_id, name, created_at FROM org_groups WHERE id = $1")
            .bind(id.0.to_vec())
            .fetch_optional(db)
            .await?
    else {
        return Ok(None);
    };
    Ok(Some(StoredOrgGroup {
        id: OrgGroupId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
        org: OrgId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
        name: row.try_get(2)?,
        created_at: uint(row.try_get(3)?),
    }))
}

pub async fn group_exists_in_org<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    id: OrgGroupId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM org_groups WHERE org_id = $1 AND id = $2")
            .bind(org.0.to_vec())
            .bind(id.0.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(found.is_some())
}

pub async fn group_count<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM org_groups WHERE org_id = $1")
        .bind(org.0.to_vec())
        .fetch_one(db)
        .await
        .map(uint)
}

pub async fn insert_group<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    id: OrgGroupId,
    name: &str,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO org_groups (id, org_id, name, created_at) VALUES ($1, $2, $3, $4)")
        .bind(id.0.to_vec())
        .bind(org.0.to_vec())
        .bind(name.to_owned())
        .bind(int(now))
        .execute(db)
        .await
        .map(drop)
}

pub async fn list_groups<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
) -> Result<Vec<StoredOrgGroup>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, org_id, name, created_at FROM org_groups WHERE org_id = $1 ORDER BY id",
    )
    .bind(org.0.to_vec())
    .fetch_all(db)
    .await?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        groups.push(StoredOrgGroup {
            id: OrgGroupId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
            org: OrgId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
            name: row.try_get(2)?,
            created_at: uint(row.try_get(3)?),
        });
    }
    Ok(groups)
}

pub async fn delete_group<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    id: OrgGroupId,
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM org_groups WHERE org_id = $1 AND id = $2")
        .bind(org.0.to_vec())
        .bind(id.0.to_vec())
        .execute(db)
        .await
        .map(|result| result.rows_affected() == 1)
}

pub async fn is_group_member<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM org_group_members \
         WHERE org_id = $1 AND group_id = $2 AND account_id = $3",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .bind(account.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

pub async fn group_member_count<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM org_group_members WHERE org_id = $1 AND group_id = $2")
        .bind(org.0.to_vec())
        .bind(group.0.to_vec())
        .fetch_one(db)
        .await
        .map(uint)
}

pub async fn add_group_member<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
    account: AccountId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, group_id, account_id) DO NOTHING",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .bind(account.0.to_vec())
    .bind(int(now))
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn remove_group_member<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "DELETE FROM org_group_members WHERE org_id = $1 AND group_id = $2 AND account_id = $3",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .bind(account.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn is_org_member<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM org_group_members WHERE org_id = $1 AND account_id = $2 LIMIT 1",
    )
    .bind(org.0.to_vec())
    .bind(account.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

pub async fn group_members<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
) -> Result<Vec<AccountId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT account_id FROM org_group_members \
         WHERE org_id = $1 AND group_id = $2 ORDER BY account_id",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|bytes| array(bytes).map(AccountId))
        .collect()
}

pub async fn list_org_group_members<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
) -> Result<Vec<(OrgGroupId, AccountId)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT group_id, account_id FROM org_group_members \
         WHERE org_id = $1 ORDER BY group_id, account_id",
    )
    .bind(org.0.to_vec())
    .fetch_all(db)
    .await?;
    let mut members = Vec::with_capacity(rows.len());
    for row in rows {
        members.push((
            OrgGroupId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
            AccountId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
        ));
    }
    Ok(members)
}

pub async fn owner_vault_exists<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: SyncAccountId,
    vault: VaultId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sync_vaults WHERE account_id = $1 AND vault_id = $2 AND deleted_at IS NULL",
    )
    .bind(owner.to_vec())
    .bind(vault.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

pub async fn is_group_vault_bound<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
    vault: VaultId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM org_group_vaults WHERE org_id = $1 AND group_id = $2 AND vault_id = $3",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .bind(vault.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

pub async fn group_vault_count<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM org_group_vaults WHERE org_id = $1 AND group_id = $2")
        .bind(org.0.to_vec())
        .bind(group.0.to_vec())
        .fetch_one(db)
        .await
        .map(uint)
}

pub async fn bind_group_vault<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
    vault: VaultId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO org_group_vaults (org_id, group_id, vault_id, bound_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, group_id, vault_id) DO NOTHING",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .bind(vault.0.to_vec())
    .bind(int(now))
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn unbind_group_vault<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
    vault: VaultId,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "DELETE FROM org_group_vaults WHERE org_id = $1 AND group_id = $2 AND vault_id = $3",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .bind(vault.0.to_vec())
    .execute(db)
    .await
    .map(|result| result.rows_affected() == 1)
}

pub async fn group_vaults<'e>(
    db: impl Executor<'e, Database = Any>,
    org: OrgId,
    group: OrgGroupId,
) -> Result<Vec<VaultId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT vault_id FROM org_group_vaults \
         WHERE org_id = $1 AND group_id = $2 ORDER BY vault_id",
    )
    .bind(org.0.to_vec())
    .bind(group.0.to_vec())
    .fetch_all(db)
    .await?;
    rows.iter().map(|bytes| array(bytes).map(VaultId)).collect()
}
