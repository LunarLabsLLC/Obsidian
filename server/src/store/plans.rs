use obsidian_account::AccountId;
use sqlx::{Any, AnyConnection, Executor, Row};

use super::sync::{SyncAccountId, array, int, uint};

pub const MAX_PLAN_ID_LEN: usize = 64;
pub const INSTANCE_PLAN: &str = "instance";

pub type GrantId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub id: String,
    pub alias_limit: Option<u64>,
    pub attachment_bytes: Option<u64>,
    pub attachment_file_bytes: Option<u64>,
    pub team_hosting: bool,
    pub created_at: u64,
    pub retired_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: GrantId,
    pub account: AccountId,
    pub plan_id: String,
    pub starts_at: u64,
    pub ends_at: Option<u64>,
    pub revoked_at: Option<u64>,
}

pub fn valid_plan_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PLAN_ID_LEN
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

fn optional_uint(value: Option<i64>) -> Option<u64> {
    value.map(uint)
}

fn plan_from_row(row: &sqlx::any::AnyRow) -> Result<Plan, sqlx::Error> {
    Ok(Plan {
        id: row.try_get(0)?,
        alias_limit: optional_uint(row.try_get(1)?),
        attachment_bytes: optional_uint(row.try_get(2)?),
        attachment_file_bytes: optional_uint(row.try_get(3)?),
        team_hosting: row.try_get::<i64, _>(4)? == 1,
        created_at: uint(row.try_get(5)?),
        retired_at: optional_uint(row.try_get(6)?),
    })
}

pub async fn plan<'e>(
    db: impl Executor<'e, Database = Any>,
    id: &str,
) -> Result<Option<Plan>, sqlx::Error> {
    sqlx::query(
        "SELECT id, alias_limit, attachment_bytes, attachment_file_bytes, team_hosting, created_at, retired_at \
         FROM plans WHERE id = $1",
    )
    .bind(id.to_owned())
    .fetch_optional(db)
    .await?
    .as_ref()
    .map(plan_from_row)
    .transpose()
}

pub async fn list_plans<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<Vec<Plan>, sqlx::Error> {
    sqlx::query(
        "SELECT id, alias_limit, attachment_bytes, attachment_file_bytes, team_hosting, created_at, retired_at \
         FROM plans ORDER BY id",
    )
    .fetch_all(db)
    .await?
    .iter()
    .map(plan_from_row)
    .collect()
}

pub async fn default_plan_id<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT default_plan_id FROM instance_entitlements WHERE id = 1")
        .fetch_optional(db)
        .await
}

pub async fn insert_plan(db: &mut AnyConnection, plan: &Plan) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO plans (id, alias_limit, attachment_bytes, attachment_file_bytes, team_hosting, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING",
    )
    .bind(plan.id.clone())
    .bind(plan.alias_limit.map(int))
    .bind(plan.attachment_bytes.map(int))
    .bind(plan.attachment_file_bytes.map(int))
    .bind(i64::from(plan.team_hosting))
    .bind(int(plan.created_at))
    .execute(&mut *db)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

pub async fn retire_plan(db: &mut AnyConnection, id: &str, now: u64) -> Result<bool, sqlx::Error> {
    let updated =
        sqlx::query("UPDATE plans SET retired_at = $1 WHERE id = $2 AND retired_at IS NULL")
            .bind(int(now))
            .bind(id.to_owned())
            .execute(&mut *db)
            .await?
            .rows_affected();
    Ok(updated == 1)
}

pub async fn set_default_plan(db: &mut AnyConnection, id: &str) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query("UPDATE instance_entitlements SET default_plan_id = $1 WHERE id = 1")
        .bind(id.to_owned())
        .execute(&mut *db)
        .await?
        .rows_affected();
    Ok(updated == 1)
}

pub async fn insert_grant(db: &mut AnyConnection, grant: &Grant) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO plan_grants \
         (id, account_id, plan_id, starts_at, ends_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(grant.id.to_vec())
    .bind(grant.account.0.to_vec())
    .bind(grant.plan_id.clone())
    .bind(int(grant.starts_at))
    .bind(grant.ends_at.map(int))
    .bind(int(grant.starts_at))
    .execute(&mut *db)
    .await
    .map(drop)
}

pub async fn grant<'e>(
    db: impl Executor<'e, Database = Any>,
    id: GrantId,
) -> Result<Option<Grant>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT id, account_id, plan_id, starts_at, ends_at, revoked_at \
         FROM plan_grants WHERE id = $1 AND account_id IS NOT NULL",
    )
    .bind(id.to_vec())
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    let grant_id: Vec<u8> = row.try_get(0)?;
    let account: Vec<u8> = row.try_get(1)?;
    Ok(Some(Grant {
        id: array(&grant_id)?,
        account: AccountId(array(&account)?),
        plan_id: row.try_get(2)?,
        starts_at: uint(row.try_get(3)?),
        ends_at: optional_uint(row.try_get(4)?),
        revoked_at: optional_uint(row.try_get(5)?),
    }))
}

pub async fn live_account_grants(
    db: &mut AnyConnection,
    account: AccountId,
    now: u64,
) -> Result<Vec<Grant>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, account_id, plan_id, starts_at, ends_at, revoked_at FROM plan_grants \
         WHERE account_id = $1 AND revoked_at IS NULL AND starts_at <= $2 \
         AND (ends_at IS NULL OR ends_at > $2) ORDER BY created_at, id",
    )
    .bind(account.0.to_vec())
    .bind(int(now))
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|row| {
            let grant_id: Vec<u8> = row.try_get(0)?;
            let owner: Vec<u8> = row.try_get(1)?;
            Ok(Grant {
                id: array(&grant_id)?,
                account: AccountId(array(&owner)?),
                plan_id: row.try_get(2)?,
                starts_at: uint(row.try_get(3)?),
                ends_at: optional_uint(row.try_get(4)?),
                revoked_at: optional_uint(row.try_get(5)?),
            })
        })
        .collect()
}

pub async fn revoke_grant(
    db: &mut AnyConnection,
    id: GrantId,
    now: u64,
) -> Result<bool, sqlx::Error> {
    let updated =
        sqlx::query("UPDATE plan_grants SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL")
            .bind(int(now))
            .bind(id.to_vec())
            .execute(&mut *db)
            .await?
            .rows_affected();
    Ok(updated == 1)
}

pub async fn attachment_usage<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Option<(AccountId, u64)>, sqlx::Error> {
    let Some(row) =
        sqlx::query("SELECT owner_id, attachment_bytes FROM sync_accounts WHERE id = $1")
            .bind(account.to_vec())
            .fetch_optional(db)
            .await?
    else {
        return Ok(None);
    };
    let owner: Vec<u8> = row.try_get(0)?;
    Ok(Some((AccountId(array(&owner)?), uint(row.try_get(1)?))))
}

pub async fn attachment_usage_for_owner<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: AccountId,
) -> Result<u64, sqlx::Error> {
    let used: Option<i64> =
        sqlx::query_scalar("SELECT attachment_bytes FROM sync_accounts WHERE owner_id = $1")
            .bind(owner.0.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(used.map(uint).unwrap_or(0))
}

pub async fn charge_attachments(
    db: &mut AnyConnection,
    account: SyncAccountId,
    delta: i64,
    limit: Option<u64>,
) -> Result<bool, sqlx::Error> {
    let updated = if let Some(limit) = limit.filter(|_| delta > 0) {
        sqlx::query(
            "UPDATE sync_accounts SET attachment_bytes = attachment_bytes + $1 \
             WHERE id = $2 AND attachment_bytes + $1 >= 0 AND attachment_bytes + $1 <= $3",
        )
        .bind(delta)
        .bind(account.to_vec())
        .bind(int(limit))
        .execute(&mut *db)
        .await?
    } else {
        sqlx::query(
            "UPDATE sync_accounts SET attachment_bytes = attachment_bytes + $1 \
             WHERE id = $2 AND attachment_bytes + $1 >= 0",
        )
        .bind(delta)
        .bind(account.to_vec())
        .execute(&mut *db)
        .await?
    };
    Ok(updated.rows_affected() == 1)
}
