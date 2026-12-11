use axum::extract::State;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::error::ApiError;
use crate::config::{BREACH_SOURCE_VAR, BreachSource, TWO_STEP_MINIMUM_VAR, TwoStepMinimum};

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

fn setting(variable: &str, value: Option<String>) -> InstanceSetting {
    InstanceSetting {
        pinned: value.is_some(),
        value,
        variable: variable.to_owned(),
    }
}

fn breach_source(pinned: Option<&BreachSource>) -> Option<String> {
    pinned.map(|source| match source {
        BreachSource::HaveIBeenPwned => "hibp".to_owned(),
        BreachSource::Off => "off".to_owned(),
        BreachSource::Mirror(address) => address.clone(),
    })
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
