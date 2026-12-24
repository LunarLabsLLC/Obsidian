use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use obsidian_account::{DeviceEnrolment, DeviceKind};
use obsidian_crypto::{Signature, VerifyingKey, random_bytes};
use serde_bytes::ByteArray;

use super::proof::Principal;
use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::error::ApiError;
use crate::api::wire::{DeviceEntry, DeviceList, EnrolDeviceRequest, EnrolDeviceResponse};
use crate::audit::Event;
use crate::auth::sealed::{require_current, take_enrolment};
use crate::state::{SessionUse, timestamp};
use crate::store::{devices, pending};

pub async fn enrol(
    State(state): State<AppState>,
    Cbor(body): Cbor<EnrolDeviceRequest>,
) -> Result<(StatusCode, Cbor<EnrolDeviceResponse>), ApiError> {
    let login = body.login.into_array();
    let enrolment = take_enrolment(&state, pending::ENROLMENT, login, SessionUse::EnrolDevice)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    state.enrolments.take(&login);
    let kind = DeviceKind::from_name(&body.kind).ok_or(ApiError::InvalidRequest)?;
    let signing_key = VerifyingKey::from_bytes(&body.signing_key.into_array())
        .map_err(|_| ApiError::InvalidRequest)?;
    DeviceEnrolment {
        account: enrolment.account,
        login,
        signing_key,
        kind,
    }
    .verify(
        &enrolment.session,
        &body.mac.into_array(),
        &Signature::from_bytes(body.signature.into_array()),
    )
    .map_err(|_| ApiError::Unauthorized)?;
    let device = random_bytes()?;
    let mut ledger = state.writable_ledger().await?;
    require_current(&mut ledger.tx, &enrolment).await?;
    if crate::store::blocks::is_blocked(&mut *ledger.tx, enrolment.account).await? {
        return Err(ApiError::AccountBlocked);
    }
    devices::insert(
        &mut *ledger.tx,
        device,
        enrolment.account,
        signing_key.to_bytes(),
        kind.name(),
        timestamp(),
    )
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|database| database.is_unique_violation())
        {
            ApiError::InvalidRequest
        } else {
            ApiError::from(error)
        }
    })?;
    ledger
        .append(
            Event::DeviceRegistered,
            Some(enrolment.account),
            Some(device),
        )
        .await?;
    ledger.commit().await?;
    Ok((
        StatusCode::CREATED,
        Cbor(EnrolDeviceResponse {
            device: ByteArray::new(device),
        }),
    ))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Cbor<DeviceList>, ApiError> {
    let devices = devices::list(&state.db, principal.account)
        .await?
        .into_iter()
        .map(|(id, kind, status)| {
            Ok(DeviceEntry {
                id: ByteArray::new(id.try_into().map_err(|_| ApiError::Internal)?),
                kind,
                status,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Cbor(DeviceList { devices }))
}
