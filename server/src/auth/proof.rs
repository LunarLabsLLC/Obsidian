use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::uri::PathAndQuery;
use axum::middleware::Next;
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_crypto::VerifyingKey;
use obsidian_sync::{HttpMethod, RequestProof};

use super::pending::Rejected;
use crate::AppState;
use crate::api::cbor::MAX_BODY_LEN;
use crate::api::error::ApiError;
use crate::state::now_secs;
use crate::store::devices::{self, DeviceId};

pub const PROOF_HEADER: &str = "obsidian-proof";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Principal {
    pub account: AccountId,
    pub device: DeviceId,
}

pub async fn require_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let (mut parts, body) = request.into_parts();
    let proof = parts
        .headers
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| RequestProof::from_header(header).ok())
        .ok_or(ApiError::Unauthorized)?;
    let now = now_secs();
    proof
        .check_timestamp(now)
        .map_err(|_| ApiError::Unauthorized)?;
    let method = HttpMethod::parse(parts.method.as_str()).map_err(|_| ApiError::Unauthorized)?;
    let htu = format!(
        "{}{}",
        state.public_url,
        parts.uri.path_and_query().map_or("/", PathAndQuery::as_str)
    );
    let body = to_bytes(body, MAX_BODY_LEN)
        .await
        .map_err(|_| ApiError::Malformed)?;
    let account = AccountId(proof.account().0);
    let device = proof.device().0;
    let stored = devices::active_signing_key(&state.db, account, device)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let key = <[u8; 32]>::try_from(stored.as_slice())
        .ok()
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .ok_or(ApiError::Internal)?;
    proof
        .verify(
            &key,
            method,
            &htu,
            &body,
            proof.account(),
            proof.device(),
            now,
        )
        .map_err(|_| ApiError::Unauthorized)?;
    match state.replays.insert((account.0, device, *proof.jti()), ()) {
        Ok(()) => {}
        Err(Rejected::Duplicate) => return Err(ApiError::Unauthorized),
        Err(Rejected::Full) => return Err(ApiError::Busy),
    }
    parts.extensions.insert(Principal { account, device });
    Ok(next.run(Request::from_parts(parts, Body::from(body))).await)
}
