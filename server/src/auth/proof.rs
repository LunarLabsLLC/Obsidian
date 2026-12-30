use std::future::Future;
use std::net::IpAddr;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::uri::PathAndQuery;
use axum::middleware::Next;
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_crypto::VerifyingKey;
use obsidian_sync::{
    HttpMethod, JTI_LEN, MAX_COMMIT_REQUEST_LEN, RequestProof, check_proof_window,
};

use super::pending::{Quota, Rejected};
use crate::AppState;
use crate::api::cbor::MAX_BODY_LEN;
use crate::api::client_ip::{ClientIp, source_quotas};
use crate::api::error::ApiError;
use crate::serve::uploads::Held;
use crate::state::{
    REPLAY_TTL_SECS, REPLAYS_PER_ADDRESS, REPLAYS_PER_DEVICE, REPLAYS_PER_NETWORK, ReplayKey,
    now_secs,
};
use crate::store::devices::{self, DeviceId};
use crate::store::pending;

pub const PROOF_HEADER: &str = "obsidian-proof";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Principal {
    pub account: AccountId,
    pub device: DeviceId,
}

pub enum ProofRejected {
    Unauthorized,
    TooLarge,
    RateLimited,
    Busy,
    Database(sqlx::Error),
}

impl From<ProofRejected> for ApiError {
    fn from(rejected: ProofRejected) -> Self {
        match rejected {
            ProofRejected::Unauthorized => Self::Unauthorized,
            ProofRejected::TooLarge => Self::Malformed,
            ProofRejected::RateLimited => Self::RateLimited,
            ProofRejected::Busy => Self::Busy,
            ProofRejected::Database(error) => error.into(),
        }
    }
}

pub struct Signer {
    pub key: Vec<u8>,
    pub owner: Option<AccountId>,
    pub upload_share: usize,
}

pub struct Verified {
    pub parts: Parts,
    pub body: Bytes,
    pub held: Option<Held>,
    pub account: [u8; 16],
    pub device: DeviceId,
    pub jti: [u8; JTI_LEN],
    pub iat: u64,
    pub owner: Option<AccountId>,
}

pub fn replay_quotas(account: [u8; 16], device: DeviceId, ip: IpAddr) -> Vec<Quota> {
    let mut quotas = source_quotas(b"replay", ip, REPLAYS_PER_ADDRESS, REPLAYS_PER_NETWORK);
    quotas.push(Quota {
        owner: [account.as_slice(), device.as_slice()].concat(),
        limit: REPLAYS_PER_DEVICE,
        source: false,
    });
    quotas
}

pub async fn accept_once(
    state: &AppState,
    replay: ReplayKey,
    iat: u64,
    ip: IpAddr,
) -> Result<(), ProofRejected> {
    let expires_at = now_secs().saturating_add(REPLAY_TTL_SECS);
    let (account, device, jti) = replay;
    match state
        .replays
        .insert(replay, (), &replay_quotas(account, device, ip))
    {
        Ok(()) => {}
        Err(Rejected::Duplicate) => return Err(ProofRejected::Unauthorized),
        Err(Rejected::OverQuota | Rejected::Crowded) => return Err(ProofRejected::RateLimited),
        Err(Rejected::Full) => return Err(ProofRejected::Busy),
    }
    let fresh = {
        let _writing = state.writing().await;
        pending::remember_proof(&state.db, account, device, &jti, expires_at)
            .await
            .map_err(ProofRejected::Database)?
    };
    if !fresh || check_proof_window(iat, now_secs()).is_err() {
        return Err(ProofRejected::Unauthorized);
    }
    Ok(())
}

pub async fn verify<F, Fut>(
    state: &AppState,
    request: Request,
    limit: usize,
    lookup: F,
) -> Result<Verified, ProofRejected>
where
    F: Fn([u8; 16], DeviceId) -> Fut,
    Fut: Future<Output = Result<Option<Signer>, sqlx::Error>>,
{
    let (mut parts, body) = request.into_parts();
    let proof = parts
        .headers
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| RequestProof::from_header(header).ok())
        .ok_or(ProofRejected::Unauthorized)?;
    let now = now_secs();
    proof
        .check_timestamp(now)
        .map_err(|_| ProofRejected::Unauthorized)?;
    let method =
        HttpMethod::parse(parts.method.as_str()).map_err(|_| ProofRejected::Unauthorized)?;
    let htu = format!(
        "{}{}",
        state.public_url,
        parts.uri.path_and_query().map_or("/", PathAndQuery::as_str)
    );
    let account = proof.account().0;
    let device = proof.device().0;
    let current_signer = async || {
        let signer = lookup(account, device)
            .await
            .map_err(ProofRejected::Database)?
            .ok_or(ProofRejected::Unauthorized)?;
        let key = <[u8; 32]>::try_from(signer.key.as_slice())
            .ok()
            .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
            .ok_or(ProofRejected::Unauthorized)?;
        Ok::<_, ProofRejected>((key, signer))
    };
    let (key, signer) = current_signer().await?;
    proof
        .verify_signature(&key)
        .map_err(|_| ProofRejected::Unauthorized)?;
    let owner = signer.owner.map_or_else(
        || [b"deleted".as_slice(), &account].concat(),
        |owner| owner.0.to_vec(),
    );
    let sender = (owner, [account.as_slice(), device.as_slice()].concat());
    let share = signer.upload_share;
    let held = match state.uploads.hold(sender.clone(), share, &body, limit) {
        Err(Rejected::Crowded) if share > MAX_BODY_LEN => {
            state.small_uploads.hold(sender, share, &body, limit)
        }
        held => held,
    }
    .map_err(|_| ProofRejected::Busy)?;
    let ClientIp(ip) = ClientIp::from_request_parts(&mut parts, state)
        .await
        .map_err(|_| ProofRejected::Unauthorized)?;
    let jti = *proof.jti();
    accept_once(state, (account, device, jti), proof.iat(), ip).await?;
    let body = to_bytes(body, limit)
        .await
        .map_err(|_| ProofRejected::TooLarge)?;
    let (key, signer) = current_signer().await?;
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
        .map_err(|_| ProofRejected::Unauthorized)?;
    Ok(Verified {
        parts,
        body,
        held,
        account,
        device,
        jti,
        iat: proof.iat(),
        owner: signer.owner,
    })
}

pub async fn require_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    principal(state, request, next, MAX_BODY_LEN).await
}

pub async fn require_account_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    principal(state, request, next, MAX_COMMIT_REQUEST_LEN).await
}

async fn principal(
    state: AppState,
    request: Request,
    next: Next,
    limit: usize,
) -> Result<Response, ApiError> {
    let db = &state.db;
    let verified = verify(&state, request, limit, |account, device| async move {
        Ok(devices::active_signing_key(db, AccountId(account), device)
            .await?
            .map(|key| Signer {
                key,
                owner: Some(AccountId(account)),
                upload_share: MAX_BODY_LEN,
            }))
    })
    .await?;
    let owner = AccountId(verified.account);
    if crate::store::blocks::is_blocked(db, owner).await? {
        return Err(ApiError::AccountBlocked);
    }
    let mut parts = verified.parts;
    parts.extensions.insert(Principal {
        account: owner,
        device: verified.device,
    });
    Ok(next
        .run(Request::from_parts(parts, Body::from(verified.body)))
        .await)
}
