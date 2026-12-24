pub mod operator;

use axum::Extension;
use axum::extract::State;
use obsidian_account::AccountId;
use serde::{Deserialize, Serialize};
use sqlx::AnyConnection;

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::error::ApiError;
use crate::auth::proof::Principal;
use crate::state::now_secs;
use crate::store::plans::{self, Grant, Plan};
use crate::store::sync::{self, SyncAccountId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entitlements {
    pub default_plan: String,
    pub plans: Vec<String>,
    pub alias_limit: Option<u64>,
    pub attachment_bytes: Option<u64>,
    pub attachment_file_bytes: Option<u64>,
    pub team_hosting: bool,
    pub grants: Vec<Grant>,
}

#[derive(Debug)]
pub enum ResolveError {
    Database(sqlx::Error),
    Unavailable,
}

impl From<sqlx::Error> for ResolveError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

fn more_generous(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (None, _) | (_, None) => None,
        (Some(left), Some(right)) => Some(left.max(right)),
    }
}

fn apply(into: &mut Entitlements, plan: &Plan) {
    into.plans.push(plan.id.clone());
    into.alias_limit = more_generous(into.alias_limit, plan.alias_limit);
    into.attachment_bytes = more_generous(into.attachment_bytes, plan.attachment_bytes);
    into.attachment_file_bytes =
        more_generous(into.attachment_file_bytes, plan.attachment_file_bytes);
    into.team_hosting |= plan.team_hosting;
}

pub async fn resolve(
    db: &mut AnyConnection,
    account: AccountId,
    now: u64,
) -> Result<Entitlements, ResolveError> {
    let default_plan = plans::default_plan_id(&mut *db)
        .await?
        .ok_or(ResolveError::Unavailable)?;
    let plan = plans::plan(&mut *db, &default_plan)
        .await?
        .ok_or(ResolveError::Unavailable)?;
    let mut entitlements = Entitlements {
        default_plan: default_plan.clone(),
        plans: Vec::new(),
        alias_limit: Some(0),
        attachment_bytes: Some(0),
        attachment_file_bytes: Some(0),
        team_hosting: false,
        grants: Vec::new(),
    };
    apply(&mut entitlements, &plan);
    let grants = plans::live_account_grants(db, account, now).await?;
    for grant in &grants {
        let granted = plans::plan(&mut *db, &grant.plan_id)
            .await?
            .ok_or(ResolveError::Unavailable)?;
        apply(&mut entitlements, &granted);
    }
    entitlements.grants = grants;
    entitlements.plans.sort();
    entitlements.plans.dedup();
    Ok(entitlements)
}

pub async fn resolve_sync_account(
    db: &mut AnyConnection,
    account: SyncAccountId,
    now: u64,
) -> Result<(AccountId, Entitlements, u64), ResolveError> {
    let (owner, used) = plans::attachment_usage(&mut *db, account)
        .await?
        .ok_or(ResolveError::Unavailable)?;
    Ok((owner, resolve(db, owner, now).await?, used))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementGrant {
    pub id: String,
    pub plan: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementSummary {
    pub plans: Vec<String>,
    pub grants: Vec<EntitlementGrant>,
    pub alias_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_limit: Option<u64>,
    pub default_plan: String,
    pub team_hosting: bool,
    pub attachment_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_file_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_bytes_limit: Option<u64>,
}

impl EntitlementSummary {
    fn from_resolved(resolved: Entitlements, attachment_bytes: u64) -> Self {
        Self {
            plans: resolved.plans,
            grants: resolved
                .grants
                .into_iter()
                .map(|grant| EntitlementGrant {
                    id: data_encoding::HEXLOWER.encode(&grant.id),
                    plan: grant.plan_id,
                    ends_at: grant.ends_at,
                })
                .collect(),
            alias_count: 0,
            alias_limit: resolved.alias_limit,
            default_plan: resolved.default_plan,
            team_hosting: resolved.team_hosting,
            attachment_bytes,
            attachment_file_bytes: resolved.attachment_file_bytes,
            attachment_bytes_limit: resolved.attachment_bytes,
        }
    }
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Cbor<EntitlementSummary>, ApiError> {
    let now = now_secs();
    let mut db = state.db.acquire().await?;
    let resolved = resolve(&mut db, principal.account, now)
        .await
        .map_err(|error| match error {
            ResolveError::Database(error) => ApiError::from(error),
            ResolveError::Unavailable => ApiError::Busy,
        })?;
    let used = match sync::account_of_owner(&mut *db, principal.account).await? {
        Some(_) => plans::attachment_usage_for_owner(&mut *db, principal.account).await?,
        None => 0,
    };
    let alias_count = crate::store::aliases::count(&mut *db, principal.account).await?;
    let mut summary = EntitlementSummary::from_resolved(resolved, used);
    summary.alias_count = alias_count;
    Ok(Cbor(summary))
}
