use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use obsidian_sync::MaintenanceStatus;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::error::ApiError;
use crate::auth::proof::Principal;
use crate::instance::valid_banner;
use crate::store::{self, Dialect};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceHealth {
    pub schema: i64,
    pub version: String,
    pub database: String,
    pub maintenance: bool,
}

pub async fn health(State(state): State<AppState>) -> Result<Cbor<InstanceHealth>, ApiError> {
    let schema = store::instance::schema_version(&state.db).await?;
    let (maintenance, _) = store::instance::maintenance(&state.db).await?;
    Ok(Cbor(InstanceHealth {
        schema,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        database: Dialect::of(&state.db)
            .map_or("unknown", Dialect::name)
            .to_owned(),
        maintenance,
    }))
}

pub async fn set_maintenance(
    State(state): State<AppState>,
    Extension(Principal { account, device }): Extension<Principal>,
    Cbor(body): Cbor<MaintenanceStatus>,
) -> Result<StatusCode, ApiError> {
    if !valid_banner(&body.banner) || (!body.enabled && !body.banner.is_empty()) {
        return Err(ApiError::InvalidRequest);
    }
    let mut ledger = state.ledger().await?;
    store::instance::write_maintenance(
        &mut ledger,
        body.enabled,
        &body.banner,
        Some(account),
        Some(device),
    )
    .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
