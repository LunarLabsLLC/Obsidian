use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_sync::cbor::decode_canonical;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::proof::{MAX_OPERATOR_BODY_LEN, OperatorPrincipal};
use crate::AppState;
use crate::api::cbor::CBOR_MEDIA_TYPE;
use crate::api::error::ApiError;
use crate::audit::{Event, Ledger};
use crate::store::operator::{self as db, CredentialId, RequestId};
use crate::sync::receipt::cbor;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestKey {
    pub id: RequestId,
    pub hash: [u8; 32],
}

pub fn decode_write<T: Serialize + DeserializeOwned>(
    query: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<T, ApiError> {
    if query.is_some() {
        return Err(ApiError::InvalidRequest);
    }
    if headers.get(CONTENT_TYPE).map(|value| value.as_bytes()) != Some(CBOR_MEDIA_TYPE.as_bytes()) {
        return Err(ApiError::UnsupportedMediaType);
    }
    decode_canonical(body, MAX_OPERATOR_BODY_LEN).map_err(|_| ApiError::Malformed)
}

pub async fn begin<'a>(
    state: &'a AppState,
    principal: OperatorPrincipal,
    key: &RequestKey,
) -> Result<(Ledger<'a>, Option<Response>), ApiError> {
    let mut ledger = state.writable_ledger().await?;
    if db::active_credential(&mut *ledger.tx, principal.credential_id)
        .await?
        .is_none()
    {
        return Err(ApiError::Unauthorized);
    }
    let Some(stored) = db::find_request(&mut *ledger.tx, principal.credential_id, key.id).await?
    else {
        return Ok((ledger, None));
    };
    if stored.body_hash != key.hash {
        refuse(ledger, principal.credential_id).await?;
        return Err(ApiError::Conflict);
    }
    let status = StatusCode::from_u16(stored.status).map_err(|_| ApiError::Internal)?;
    Ok((ledger, Some(cbor(status, stored.response))))
}

pub async fn finish(
    mut ledger: Ledger<'_>,
    principal: OperatorPrincipal,
    key: &RequestKey,
    status: StatusCode,
    response: Vec<u8>,
    now: u64,
) -> Result<Response, ApiError> {
    db::store_request(
        &mut *ledger.tx,
        principal.credential_id,
        key.id,
        &key.hash,
        status.as_u16(),
        &response,
        now,
    )
    .await?;
    ledger.commit().await?;
    Ok(cbor(status, response))
}

pub async fn refuse(mut ledger: Ledger<'_>, credential: CredentialId) -> Result<(), sqlx::Error> {
    ledger
        .append(Event::OperatorRequestRefused, None, Some(credential))
        .await?;
    ledger.commit().await
}
