pub mod deletion;
pub mod operator;
pub mod recovery_confirmation;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use obsidian_sync::auth::{AccountEmailRequest, MAX_EMAIL_LEN, normalize_email};
use obsidian_sync::cbor::decode_canonical;

use crate::AppState;
use crate::audit::Event;
use crate::store::accounts;
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;
use crate::sync::receipt::require_cbor;

const MAX_EMAIL_REQUEST_LEN: usize = MAX_EMAIL_LEN + 64;

pub async fn set_email(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    require_cbor(&headers)?;
    let request: AccountEmailRequest =
        decode_canonical(&body, MAX_EMAIL_REQUEST_LEN).map_err(|_| SyncFailure::invalid())?;
    let email = request
        .email
        .as_deref()
        .map(|email| normalize_email(email).ok_or_else(SyncFailure::invalid))
        .transpose()?;
    let mut ledger = state.writable_ledger().await?;
    if !accounts::set_email(&mut *ledger.tx, principal.owner, email.as_deref()).await? {
        return Err(SyncFailure::not_found());
    }
    ledger
        .append(
            Event::ContactEmailChanged,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
