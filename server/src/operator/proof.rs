use std::net::SocketAddr;

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::uri::PathAndQuery;
use axum::middleware::Next;
use axum::response::Response;
use obsidian_crypto::VerifyingKey;
use obsidian_sync::{HttpMethod, RequestProof};

use crate::AppState;
use crate::api::error::ApiError;
use crate::audit::Event;
use crate::auth::proof::accept_once;
use crate::state::now_secs;
use crate::store::operator::{self as db, CredentialId, OperatorScope};

pub const OPERATOR_PROOF_HEADER: &str = "obsidian-operator-proof";
pub const MAX_OPERATOR_BODY_LEN: usize = 4096;
const OPERATOR_REPLAY_ACCOUNT: [u8; 16] = [0; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorPrincipal {
    pub credential_id: CredentialId,
    pub scope: OperatorScope,
}

pub async fn require_operator_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let Some(operator_url) = state.operator_url.as_deref() else {
        return Err(ApiError::NotFound);
    };
    let (mut parts, body) = request.into_parts();
    let proof = parts
        .headers
        .get(OPERATOR_PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| RequestProof::from_header(header).ok())
        .ok_or(ApiError::Unauthorized)?;
    if proof.account().0 != OPERATOR_REPLAY_ACCOUNT {
        return Err(ApiError::Unauthorized);
    }
    let now = now_secs();
    proof
        .check_timestamp(now)
        .map_err(|_| ApiError::Unauthorized)?;
    let method = HttpMethod::parse(parts.method.as_str()).map_err(|_| ApiError::Unauthorized)?;
    let htu = format!(
        "{operator_url}{}",
        parts.uri.path_and_query().map_or("/", PathAndQuery::as_str)
    );
    let credential_id = proof.device().0;
    let load_signer = async || {
        let (stored, scope) = db::active_credential(&state.db, credential_id)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        let key = VerifyingKey::from_bytes(&stored).map_err(|_| ApiError::Unauthorized)?;
        Ok::<_, ApiError>((key, scope))
    };
    let (key, _) = load_signer().await?;
    proof
        .verify_operator_signature(&key)
        .map_err(|_| ApiError::Unauthorized)?;
    if !state
        .operator_limiter
        .allow_for(&state, credential_id.to_vec())
        .await?
    {
        return Err(ApiError::RateLimited);
    }
    let ConnectInfo(peer) = ConnectInfo::<SocketAddr>::from_request_parts(&mut parts, &state)
        .await
        .map_err(|_| ApiError::Internal)?;
    accept_once(
        &state,
        (OPERATOR_REPLAY_ACCOUNT, credential_id, *proof.jti()),
        proof.iat(),
        peer.ip(),
    )
    .await?;
    let body = to_bytes(body, MAX_OPERATOR_BODY_LEN)
        .await
        .map_err(|_| ApiError::Malformed)?;
    let (key, scope) = load_signer().await?;
    proof
        .verify_operator(&key, method, &htu, &body, proof.device(), now)
        .map_err(|_| ApiError::Unauthorized)?;
    parts.extensions.insert(OperatorPrincipal {
        credential_id,
        scope,
    });
    Ok(next.run(Request::from_parts(parts, Body::from(body))).await)
}

pub async fn require_scope(
    state: &AppState,
    principal: OperatorPrincipal,
    allowed: bool,
) -> Result<(), ApiError> {
    if allowed {
        return Ok(());
    }
    let mut ledger = state.ledger().await?;
    ledger
        .append(
            Event::OperatorRequestRefused,
            None,
            Some(principal.credential_id),
        )
        .await?;
    ledger.commit().await?;
    Err(ApiError::Unauthorized)
}
