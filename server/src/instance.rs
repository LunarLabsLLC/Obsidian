use axum::extract::{Request, State};
use axum::http::header::CACHE_CONTROL;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use obsidian_sync::MaintenanceStatus;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::error::ApiError;
use crate::audit::Ledger;
use crate::config::{BREACH_SOURCE_VAR, BreachSource, TWO_STEP_MINIMUM_VAR, TwoStepMinimum};
use crate::store;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceSetting {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub pinned: bool,
    pub variable: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceSettings {
    pub breach_source: InstanceSetting,
    pub two_step_minimum: InstanceSetting,
}

pub const MAX_MAINTENANCE_BANNER_LEN: usize = 1024;

#[derive(Debug)]
pub enum MaintenanceUpdateError {
    InvalidBanner,
    Database(sqlx::Error),
}

pub fn valid_banner(banner: &str) -> bool {
    banner.len() <= MAX_MAINTENANCE_BANNER_LEN
        && !banner.chars().any(|c| c != '\n' && c.is_control())
}

pub async fn maintenance_status(db: &sqlx::AnyPool) -> Result<(bool, String), sqlx::Error> {
    store::instance::maintenance(db).await
}

pub async fn set_maintenance(
    db: &sqlx::AnyPool,
    enabled: bool,
    banner: &str,
) -> Result<(), MaintenanceUpdateError> {
    if !valid_banner(banner) {
        return Err(MaintenanceUpdateError::InvalidBanner);
    }
    store::instance::set_maintenance(db, enabled, banner)
        .await
        .map_err(MaintenanceUpdateError::Database)
}

pub(crate) async fn require_writable<'e>(
    db: impl sqlx::Executor<'e, Database = sqlx::Any>,
) -> Result<(), ApiError> {
    let (enabled, _) = store::instance::maintenance(db).await?;
    if enabled {
        return Err(ApiError::Maintenance);
    }
    Ok(())
}

impl AppState {
    pub(crate) async fn writable_ledger(&self) -> Result<Ledger<'_>, ApiError> {
        let mut ledger = self.ledger().await?;
        require_writable(&mut *ledger.tx).await?;
        Ok(ledger)
    }
}

pub(crate) async fn require_writable_transaction(
    db: &sqlx::AnyPool,
    tx: &mut sqlx::AnyConnection,
) -> Result<(), ApiError> {
    if !store::instance::writable_in_transaction(db, tx).await? {
        return Err(ApiError::Maintenance);
    }
    Ok(())
}

pub(crate) async fn writable_api(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    require_writable(&state.db).await?;
    Ok(next.run(request).await)
}

pub(crate) async fn writable_sync(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, crate::sync::error::SyncFailure> {
    require_writable(&state.db).await?;
    Ok(next.run(request).await)
}

pub async fn maintenance(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let (enabled, banner) = store::instance::maintenance(&state.db).await?;
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Cbor(MaintenanceStatus { banner, enabled }),
    ))
}

fn setting(variable: &str, value: Option<String>) -> InstanceSetting {
    InstanceSetting {
        pinned: value.is_some(),
        value,
        variable: variable.to_owned(),
    }
}

fn breach_source(pinned: Option<&BreachSource>) -> Option<String> {
    pinned.map(|source| source.as_str().to_owned())
}

fn two_step_minimum(pinned: Option<TwoStepMinimum>) -> Option<String> {
    pinned.map(|minimum| {
        match minimum {
            TwoStepMinimum::NotRequired => "none",
            TwoStepMinimum::Required => "required",
        }
        .to_owned()
    })
}

pub async fn settings(State(state): State<AppState>) -> Result<Cbor<InstanceSettings>, ApiError> {
    Ok(Cbor(InstanceSettings {
        breach_source: setting(
            BREACH_SOURCE_VAR,
            breach_source(state.pinned_breach_source.as_ref()),
        ),
        two_step_minimum: setting(
            TWO_STEP_MINIMUM_VAR,
            two_step_minimum(state.pinned_two_step_minimum),
        ),
    }))
}
