use obsidian_account::AccountId;
use obsidian_crypto::random_bytes;
use sqlx::AnyPool;

use super::{Entitlements, ResolveError, resolve};
use crate::audit::{Event, Ledger};
use crate::instance::require_writable;
use crate::state::now_secs;
use crate::store::plans::{self, Grant, Plan};
use crate::store::{accounts, hosted};

#[derive(Debug, thiserror::Error)]
pub enum OperatorError {
    #[error("plan id must be 1 to 64 lowercase letters, digits or hyphens")]
    InvalidPlan,
    #[error("a plan with that id already exists")]
    PlanExists,
    #[error("no plan has that id")]
    UnknownPlan,
    #[error("the plan is already retired")]
    Retired,
    #[error("the default plan cannot be retired")]
    DefaultPlan,
    #[error("attachment cap must be below the instance storage quota")]
    AboveCeiling,
    #[error("no account has that id")]
    UnknownAccount,
    #[error("the account has not finished signing up")]
    UnfinishedAccount,
    #[error("no grant has that id")]
    UnknownGrant,
    #[error("until must be an RFC 3339 UTC time in the future")]
    InvalidUntil,
    #[error("the instance is in maintenance or could not be read")]
    Refused,
    #[error("plan state could not be resolved")]
    Unavailable,
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinedPlan {
    pub id: String,
    pub alias_limit: Option<u64>,
    pub attachment_bytes: Option<u64>,
    pub attachment_file_bytes: Option<u64>,
    pub team_hosting: bool,
}

async fn writable_ledger(db: &AnyPool) -> Result<Ledger<'static>, OperatorError> {
    let mut ledger = Ledger::operator(db).await?;
    require_writable(&mut *ledger.tx)
        .await
        .map_err(|_| OperatorError::Refused)?;
    Ok(ledger)
}

pub async fn define(
    db: &AnyPool,
    defined: DefinedPlan,
    quota_bytes: u64,
) -> Result<(), OperatorError> {
    if !plans::valid_plan_id(&defined.id) {
        return Err(OperatorError::InvalidPlan);
    }
    if defined
        .attachment_bytes
        .is_some_and(|limit| limit >= quota_bytes)
    {
        return Err(OperatorError::AboveCeiling);
    }
    let mut ledger = writable_ledger(db).await?;
    if plans::plan(&mut *ledger.tx, &defined.id).await?.is_some() {
        return Err(OperatorError::PlanExists);
    }
    let inserted = plans::insert_plan(
        &mut ledger.tx,
        &Plan {
            id: defined.id,
            alias_limit: defined.alias_limit,
            attachment_bytes: defined.attachment_bytes,
            attachment_file_bytes: defined.attachment_file_bytes,
            team_hosting: defined.team_hosting,
            created_at: now_secs(),
            retired_at: None,
        },
    )
    .await?;
    if !inserted {
        return Err(OperatorError::PlanExists);
    }
    ledger.append(Event::PlanDefined, None, None).await?;
    ledger.commit().await?;
    Ok(())
}

pub async fn retire(db: &AnyPool, id: &str) -> Result<(), OperatorError> {
    if !plans::valid_plan_id(id) {
        return Err(OperatorError::InvalidPlan);
    }
    let mut ledger = writable_ledger(db).await?;
    let plan = plans::plan(&mut *ledger.tx, id)
        .await?
        .ok_or(OperatorError::UnknownPlan)?;
    if plan.retired_at.is_some() {
        return Err(OperatorError::Retired);
    }
    if plans::default_plan_id(&mut *ledger.tx).await?.as_deref() == Some(id) {
        return Err(OperatorError::DefaultPlan);
    }
    if !plans::retire_plan(&mut ledger.tx, id, now_secs()).await? {
        return Err(OperatorError::Retired);
    }
    ledger.append(Event::PlanRetired, None, None).await?;
    ledger.commit().await?;
    Ok(())
}

pub async fn set_default(db: &AnyPool, id: &str) -> Result<(), OperatorError> {
    if !plans::valid_plan_id(id) {
        return Err(OperatorError::InvalidPlan);
    }
    let mut ledger = writable_ledger(db).await?;
    let plan = plans::plan(&mut *ledger.tx, id)
        .await?
        .ok_or(OperatorError::UnknownPlan)?;
    if plan.retired_at.is_some() {
        return Err(OperatorError::Retired);
    }
    if !plans::set_default_plan(&mut ledger.tx, id).await? {
        return Err(OperatorError::UnknownPlan);
    }
    ledger.append(Event::PlanDefaultChanged, None, None).await?;
    ledger.commit().await?;
    Ok(())
}

pub async fn grant(
    db: &AnyPool,
    account: AccountId,
    plan_id: &str,
    ends_at: Option<u64>,
) -> Result<Grant, OperatorError> {
    let mut ledger = writable_ledger(db).await?;
    let grant = Grant {
        id: random_bytes().map_err(|_| OperatorError::Unavailable)?,
        account,
        plan_id: plan_id.to_owned(),
        credential_id: None,
        reference: None,
        replaces: None,
        starts_at: now_secs(),
        ends_at,
        revoked_at: None,
    };
    record_grant(&mut ledger, &grant).await?;
    ledger.commit().await?;
    Ok(grant)
}

pub(crate) async fn record_grant(
    ledger: &mut Ledger<'_>,
    grant: &Grant,
) -> Result<(), OperatorError> {
    if !plans::valid_plan_id(&grant.plan_id) {
        return Err(OperatorError::InvalidPlan);
    }
    if grant.ends_at.is_some_and(|end| end <= grant.starts_at) {
        return Err(OperatorError::InvalidUntil);
    }
    if accounts::login_record(&mut *ledger.tx, grant.account)
        .await?
        .is_none()
    {
        return Err(OperatorError::UnknownAccount);
    }
    if hosted::owner_ref(&mut *ledger.tx, grant.account)
        .await?
        .is_some()
        && !hosted::set_up(&mut *ledger.tx, grant.account).await?
    {
        return Err(OperatorError::UnfinishedAccount);
    }
    let plan = plans::plan(&mut *ledger.tx, &grant.plan_id)
        .await?
        .ok_or(OperatorError::UnknownPlan)?;
    if plan.retired_at.is_some() {
        return Err(OperatorError::Retired);
    }
    plans::insert_grant(&mut ledger.tx, grant).await?;
    let event = if grant.replaces.is_some() {
        Event::PlanGrantChanged
    } else {
        Event::PlanGrantCreated
    };
    ledger
        .append(event, Some(grant.account), grant.credential_id)
        .await?;
    Ok(())
}

pub async fn revoke(db: &AnyPool, id: plans::GrantId) -> Result<Grant, OperatorError> {
    let mut ledger = writable_ledger(db).await?;
    let grant = plans::grant(&mut *ledger.tx, id)
        .await?
        .ok_or(OperatorError::UnknownGrant)?;
    if grant.revoked_at.is_some() || !plans::revoke_grant(&mut ledger.tx, id, now_secs()).await? {
        return Err(OperatorError::UnknownGrant);
    }
    ledger
        .append(Event::PlanGrantRevoked, Some(grant.account), None)
        .await?;
    ledger.commit().await?;
    Ok(grant)
}

pub async fn list(db: &AnyPool) -> Result<(String, Vec<Plan>), OperatorError> {
    let default = plans::default_plan_id(db)
        .await?
        .ok_or(OperatorError::Unavailable)?;
    Ok((default, plans::list_plans(db).await?))
}

pub async fn show(db: &AnyPool, account: AccountId) -> Result<(Entitlements, u64), OperatorError> {
    if accounts::login_record(db, account).await?.is_none() {
        return Err(OperatorError::UnknownAccount);
    }
    let mut connection = db.acquire().await?;
    let resolved = resolve(&mut connection, account, now_secs())
        .await
        .map_err(|error| match error {
            ResolveError::Database(error) => OperatorError::Database(error),
            ResolveError::Unavailable => OperatorError::Unavailable,
        })?;
    let used = plans::attachment_usage_for_owner(&mut *connection, account).await?;
    Ok((resolved, used))
}

pub fn parse_until(value: &str) -> Option<u64> {
    let value = value.strip_suffix('Z').unwrap_or(value);
    let (date, time) = value.split_once('T')?;
    let mut date = date.split('-');
    let year: i32 = date.next()?.parse().ok()?;
    let month: u32 = date.next()?.parse().ok()?;
    let day: u32 = date.next()?.parse().ok()?;
    if date.next().is_some() {
        return None;
    }
    let time = time.split('+').next()?.split('-').next()?;
    let mut time = time.split(':');
    let hour: u32 = time.next()?.parse().ok()?;
    let minute: u32 = time.next()?.parse().ok()?;
    let second: u32 = time.next()?.parse().ok()?;
    if time.next().is_some()
        || month == 0
        || month > 12
        || day == 0
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second))
}

fn days_from_civil(year: i32, month: u32, day: u32) -> Option<u64> {
    let month_days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let dim = if month == 2 && leap {
        29
    } else {
        month_days[(month - 1) as usize]
    };
    if day > dim || year < 1970 {
        return None;
    }
    let mut days = 0u64;
    for y in 1970..year {
        days += if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
            366
        } else {
            365
        };
    }
    for m in 1..month {
        days += u64::from(if m == 2 && leap {
            29
        } else {
            month_days[(m - 1) as usize]
        });
    }
    Some(days + u64::from(day) - 1)
}
