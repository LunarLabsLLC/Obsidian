use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_sync::recovery::{RecoveryConfirmRequest, RecoveryConfirmationResponse};
use obsidian_vault::DeviceId;

use crate::AppState;
use crate::audit::Event;
use crate::auth::proof::PROOF_HEADER;
use crate::store::sync as db;
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;
use crate::sync::receipt::{cbor, require_cbor};

pub async fn store(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    require_cbor(&headers)?;
    let request = RecoveryConfirmRequest::from_cbor(&body)?;
    let proof = headers
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(SyncFailure::invalid)?;
    state
        .registry_cache
        .warm(&state.db, principal.account)
        .await?;
    let mut ledger = state.writable_ledger().await?;
    let registry = state
        .registry_cache
        .current(&mut ledger.tx, principal.account)
        .await?;
    if registry.recovery().map(|(id, _)| id) != Some(request.recovery) {
        return Err(SyncFailure::conflict());
    }
    if registry.recovery_setter() != Some(DeviceId(principal.device)) {
        return Err(SyncFailure::forbidden());
    }
    db::set_recovery_confirmation(&mut *ledger.tx, principal.account, proof).await?;
    ledger
        .append(
            Event::RecoveryKeyConfirmed,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
) -> Result<Response, SyncFailure> {
    let proof = db::recovery_confirmation(&state.db, principal.account)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let body = RecoveryConfirmationResponse { proof }.to_cbor();
    Ok(cbor(StatusCode::OK, body))
}
