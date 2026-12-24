use obsidian_account::AccountId;
use obsidian_crypto::random_bytes;
use sqlx::{Any, AnyConnection, AnyPool, Executor, Row};

use super::begin_write;
use super::sync::{array, int, uint};
use crate::entitlement::{ResolveError, resolve};

pub const RETENTION_SECS: u64 = 30 * 24 * 3600;
pub const LOCAL_PART_BYTES: usize = 10;

pub type AliasId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub id: AliasId,
    pub account: AccountId,
    pub address: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasState {
    pub alias: Alias,
    pub working: bool,
    pub purge_at: Option<u64>,
}

#[derive(Debug)]
pub enum CreateError {
    PlanLimit,
    Unavailable,
    Conflict,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for CreateError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<ResolveError> for CreateError {
    fn from(error: ResolveError) -> Self {
        match error {
            ResolveError::Database(error) => Self::Database(error),
            ResolveError::Unavailable => Self::Unavailable,
        }
    }
}

fn alias_from_row(row: &sqlx::any::AnyRow) -> Result<Alias, sqlx::Error> {
    let id: Vec<u8> = row.try_get(0)?;
    let account: Vec<u8> = row.try_get(1)?;
    Ok(Alias {
        id: array(&id)?,
        account: AccountId(array(&account)?),
        address: row.try_get(2)?,
        created_at: uint(row.try_get(3)?),
    })
}

pub fn valid_domain(domain: &str) -> bool {
    let domain = domain.trim();
    if domain.is_empty() || domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

pub fn normalize_address(address: &str) -> Option<String> {
    obsidian_sync::auth::normalize_email(address)
}

fn fresh_address(domain: &str) -> Result<String, sqlx::Error> {
    let local = data_encoding::HEXLOWER.encode(
        &random_bytes::<LOCAL_PART_BYTES>()
            .map_err(|_| sqlx::Error::Decode("alias address entropy failed".into()))?,
    );
    Ok(format!("{local}@{domain}"))
}

pub async fn count<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<u64, sqlx::Error> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM email_aliases WHERE account_id = $1")
        .bind(account.0.to_vec())
        .fetch_one(db)
        .await?;
    Ok(uint(count))
}

pub async fn list<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Vec<Alias>, sqlx::Error> {
    sqlx::query(
        "SELECT id, account_id, address, created_at FROM email_aliases \
         WHERE account_id = $1 ORDER BY created_at, id",
    )
    .bind(account.0.to_vec())
    .fetch_all(db)
    .await?
    .iter()
    .map(alias_from_row)
    .collect()
}

pub async fn by_address<'e>(
    db: impl Executor<'e, Database = Any>,
    address: &str,
) -> Result<Option<Alias>, sqlx::Error> {
    sqlx::query("SELECT id, account_id, address, created_at FROM email_aliases WHERE address = $1")
        .bind(address.to_owned())
        .fetch_optional(db)
        .await?
        .as_ref()
        .map(alias_from_row)
        .transpose()
}

pub async fn tombstoned<'e>(
    db: impl Executor<'e, Database = Any>,
    address: &str,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM email_alias_tombstones WHERE address = $1")
            .bind(address.to_owned())
            .fetch_optional(db)
            .await?;
    Ok(found.is_some())
}

async fn latest_limit_drop(
    db: &mut AnyConnection,
    account: AccountId,
    now: u64,
) -> Result<Option<u64>, sqlx::Error> {
    let ended: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(CASE \
             WHEN revoked_at IS NOT NULL THEN revoked_at \
             WHEN ends_at IS NOT NULL AND ends_at <= $2 THEN ends_at \
         END) FROM plan_grants WHERE account_id = $1",
    )
    .bind(account.0.to_vec())
    .bind(int(now))
    .fetch_one(db)
    .await?;
    Ok(ended.map(uint))
}

async fn over_limit_since<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<u64>, sqlx::Error> {
    let since: Option<i64> =
        sqlx::query_scalar("SELECT since FROM email_alias_over_limit WHERE account_id = $1")
            .bind(account.0.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(since.map(uint))
}

pub async fn refresh_limit(
    db: &mut AnyConnection,
    account: AccountId,
    alias_limit: Option<u64>,
    now: u64,
) -> Result<Option<u64>, sqlx::Error> {
    let present = count(&mut *db, account).await?;
    if alias_limit.is_none_or(|limit| present <= limit) {
        sqlx::query("DELETE FROM email_alias_over_limit WHERE account_id = $1")
            .bind(account.0.to_vec())
            .execute(&mut *db)
            .await?;
        return Ok(None);
    }
    if let Some(since) = over_limit_since(&mut *db, account).await? {
        return Ok(Some(since));
    }
    let since = latest_limit_drop(db, account, now).await?.unwrap_or(now);
    sqlx::query(
        "INSERT INTO email_alias_over_limit (account_id, since) VALUES ($1, $2) \
         ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account.0.to_vec())
    .bind(int(since))
    .execute(&mut *db)
    .await?;
    over_limit_since(db, account).await
}

fn apply_working(
    aliases: Vec<Alias>,
    alias_limit: Option<u64>,
    since: Option<u64>,
) -> Vec<AliasState> {
    let keep = alias_limit.unwrap_or(u64::MAX);
    aliases
        .into_iter()
        .enumerate()
        .map(|(index, alias)| {
            let working = (index as u64) < keep;
            AliasState {
                purge_at: (!working)
                    .then_some(since.map(|start| start.saturating_add(RETENTION_SECS)))
                    .flatten(),
                alias,
                working,
            }
        })
        .collect()
}

pub async fn states(
    db: &mut AnyConnection,
    account: AccountId,
    now: u64,
) -> Result<Vec<AliasState>, CreateError> {
    let entitlements = resolve(db, account, now).await?;
    let since = refresh_limit(db, account, entitlements.alias_limit, now).await?;
    Ok(apply_working(
        list(&mut *db, account).await?,
        entitlements.alias_limit,
        since,
    ))
}

async fn taken(db: &mut AnyConnection, address: &str) -> Result<bool, sqlx::Error> {
    Ok(by_address(&mut *db, address).await?.is_some() || tombstoned(db, address).await?)
}

pub async fn create(
    db: &mut AnyConnection,
    account: AccountId,
    domain: &str,
    now: u64,
) -> Result<AliasState, CreateError> {
    let entitlements = resolve(db, account, now).await?;
    let present = count(&mut *db, account).await?;
    if entitlements
        .alias_limit
        .is_some_and(|limit| present >= limit)
    {
        return Err(CreateError::PlanLimit);
    }
    let mut alias = None;
    for _ in 0..8 {
        let address = fresh_address(domain)?;
        if taken(db, &address).await? {
            continue;
        }
        let id: AliasId =
            random_bytes().map_err(|_| sqlx::Error::Decode("alias id entropy failed".into()))?;
        let inserted = sqlx::query(
            "INSERT INTO email_aliases (id, account_id, address, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(id.to_vec())
        .bind(account.0.to_vec())
        .bind(address.clone())
        .bind(int(now))
        .execute(&mut *db)
        .await;
        match inserted {
            Ok(_) => {
                alias = Some(Alias {
                    id,
                    account,
                    address,
                    created_at: now,
                });
                break;
            }
            Err(error)
                if error
                    .as_database_error()
                    .is_some_and(|database| database.is_unique_violation()) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let alias = alias.ok_or(CreateError::Conflict)?;
    refresh_limit(db, account, entitlements.alias_limit, now).await?;
    Ok(AliasState {
        alias,
        working: true,
        purge_at: None,
    })
}

pub async fn release(
    db: &mut AnyConnection,
    account: AccountId,
    id: AliasId,
    now: u64,
) -> Result<bool, CreateError> {
    let Some(alias) = sqlx::query(
        "SELECT id, account_id, address, created_at FROM email_aliases \
         WHERE id = $1 AND account_id = $2",
    )
    .bind(id.to_vec())
    .bind(account.0.to_vec())
    .fetch_optional(&mut *db)
    .await?
    .as_ref()
    .map(alias_from_row)
    .transpose()?
    else {
        return Ok(false);
    };
    tombstone(db, &alias.address, now).await?;
    sqlx::query("DELETE FROM email_aliases WHERE id = $1 AND account_id = $2")
        .bind(id.to_vec())
        .bind(account.0.to_vec())
        .execute(&mut *db)
        .await?;
    let entitlements = resolve(db, account, now).await?;
    refresh_limit(db, account, entitlements.alias_limit, now).await?;
    Ok(true)
}

pub async fn tombstone(db: &mut AnyConnection, address: &str, now: u64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO email_alias_tombstones (address, released_at) VALUES ($1, $2) \
         ON CONFLICT (address) DO NOTHING",
    )
    .bind(address.to_owned())
    .bind(int(now))
    .execute(db)
    .await
    .map(drop)
}

pub async fn release_account(
    db: &mut AnyConnection,
    account: AccountId,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO email_alias_tombstones (address, released_at) \
         SELECT address, $2 FROM email_aliases WHERE account_id = $1 \
         ON CONFLICT (address) DO NOTHING",
    )
    .bind(account.0.to_vec())
    .bind(int(now))
    .execute(&mut *db)
    .await?;
    sqlx::query("DELETE FROM email_aliases WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM email_alias_over_limit WHERE account_id = $1")
        .bind(account.0.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn accepts_mail(
    db: &mut AnyConnection,
    address: &str,
    now: u64,
) -> Result<bool, CreateError> {
    let Some(address) = normalize_address(address) else {
        return Ok(false);
    };
    if tombstoned(&mut *db, &address).await? {
        return Ok(false);
    }
    let Some(alias) = by_address(&mut *db, &address).await? else {
        return Ok(false);
    };
    let states = states(db, alias.account, now).await?;
    Ok(states
        .iter()
        .any(|state| state.alias.id == alias.id && state.working))
}

async fn accounts_with_aliases(db: &AnyPool) -> Result<Vec<AccountId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT DISTINCT account_id FROM email_aliases ORDER BY account_id")
            .fetch_all(db)
            .await?;
    rows.iter().map(|id| Ok(AccountId(array(id)?))).collect()
}

pub async fn release_expired(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let mut released = 0;
    for account in accounts_with_aliases(db).await? {
        let mut tx = begin_write(db).await?;
        let entitlements = match resolve(&mut tx, account, now).await {
            Ok(entitlements) => entitlements,
            Err(ResolveError::Unavailable) => {
                tx.rollback().await?;
                continue;
            }
            Err(ResolveError::Database(error)) => return Err(error),
        };
        let Some(since) = refresh_limit(&mut tx, account, entitlements.alias_limit, now).await?
        else {
            tx.commit().await?;
            continue;
        };
        if now < since.saturating_add(RETENTION_SECS) {
            tx.commit().await?;
            continue;
        }
        let aliases = list(&mut *tx, account).await?;
        let keep = entitlements.alias_limit.unwrap_or(u64::MAX) as usize;
        for alias in aliases.into_iter().skip(keep) {
            tombstone(&mut tx, &alias.address, now).await?;
            sqlx::query("DELETE FROM email_aliases WHERE id = $1")
                .bind(alias.id.to_vec())
                .execute(&mut *tx)
                .await?;
            released += 1;
        }
        refresh_limit(&mut tx, account, entitlements.alias_limit, now).await?;
        tx.commit().await?;
    }
    Ok(released)
}
