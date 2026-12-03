use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use obsidian_sync::{ReceiptVault, ServerReceipt};
use obsidian_vault::relay::commit_counter;
use obsidian_vault::{AccountId, DeviceId, VaultId};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use crate::AppState;
use crate::api::cbor::CBOR_MEDIA_TYPE;
use crate::state::now_ms;
use crate::store::sync::{Hash, StoredHead};

pub fn receipt_heads(
    device: [u8; 16],
    heads: &[StoredHead],
) -> Result<Vec<ReceiptVault>, SyncFailure> {
    heads
        .iter()
        .map(|head| {
            Ok(ReceiptVault {
                vault: head.vault,
                seq: head.seq,
                hash: head.hash,
                counter: commit_counter(&head.commit, DeviceId(device))
                    .map_err(|_| SyncFailure::internal())?,
            })
        })
        .collect()
}

pub fn sign(
    state: &AppState,
    account: [u8; 16],
    device: [u8; 16],
    jti: [u8; 16],
    registry: (u64, Hash),
    vaults: Vec<ReceiptVault>,
) -> Result<Vec<u8>, SyncFailure> {
    ServerReceipt::sign(
        &state.receipt_key,
        &state.public_url,
        AccountId(account),
        DeviceId(device),
        jti,
        now_ms(),
        registry,
        vaults,
    )
    .map(|receipt| receipt.to_cbor())
    .map_err(|_| SyncFailure::internal())
}

pub fn sign_for(
    state: &AppState,
    principal: &SyncPrincipal,
    registry: (u64, Hash),
    heads: &[StoredHead],
) -> Result<Vec<u8>, SyncFailure> {
    sign(
        state,
        principal.account,
        principal.device,
        principal.jti,
        registry,
        receipt_heads(principal.device, heads)?,
    )
}

pub fn cbor(status: StatusCode, body: Vec<u8>) -> Response {
    (
        status,
        [
            (CONTENT_TYPE, CBOR_MEDIA_TYPE),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

pub fn require_cbor(headers: &HeaderMap) -> Result<(), SyncFailure> {
    if headers.get(CONTENT_TYPE).map(|value| value.as_bytes()) == Some(CBOR_MEDIA_TYPE.as_bytes()) {
        Ok(())
    } else {
        Err(SyncFailure::unsupported_media_type())
    }
}

pub fn require_empty(body: &[u8]) -> Result<(), SyncFailure> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(SyncFailure::invalid())
    }
}

pub fn route_id(value: &str) -> Result<[u8; 16], SyncFailure> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(SyncFailure::invalid());
    }
    data_encoding::HEXLOWER
        .decode(value.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(SyncFailure::invalid)
}

pub fn vault_id(value: &str) -> Result<VaultId, SyncFailure> {
    route_id(value).map(VaultId)
}

pub fn cursor(value: &str) -> Result<u64, SyncFailure> {
    if value.is_empty()
        || value.len() > 20
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(SyncFailure::invalid());
    }
    value.parse().map_err(|_| SyncFailure::invalid())
}
