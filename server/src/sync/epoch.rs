use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_account::{RootKeySlot, SlotKind};
use obsidian_crypto::sha256;
use obsidian_sync::auth::{
    CredentialChangeFinishRequest, KeyChangeRequest, MAX_KEY_CHANGE_REQUEST_LEN,
};
use obsidian_sync::cbor::decode_canonical;
use obsidian_sync::{EpochBlobResponse, EpochWriteRequest, EpochWriteResponse};
use obsidian_vault::relay::{CommitWrite, RelayError, RelayRegistry};
use obsidian_vault::{DeviceId, sign_in_identity_device};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, cursor, require_cbor, require_empty, sign_for};
use super::registry::store_devices;
use crate::AppState;
use crate::audit::Event;
use crate::auth::opaque::{change_credential_with_keys, spend_credential_change};
use crate::state::now_ms;
use crate::store::accounts;
use crate::store::epochs;
use crate::store::sync::{self as db, int};

pub async fn write(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query, &headers).await?;
    let request = EpochWriteRequest::from_cbor(&body)?;
    replace(&state, &principal, request, None).await
}

pub async fn write_with_credential(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query, &headers).await?;
    let KeyChangeRequest { epoch, credential } =
        decode_canonical(&body, MAX_KEY_CHANGE_REQUEST_LEN)?;
    let request = EpochWriteRequest::from_cbor(&epoch)?;
    replace(&state, &principal, request, Some(&credential)).await
}

async fn admit(
    state: &AppState,
    principal: &SyncPrincipal,
    query: Option<String>,
    headers: &HeaderMap,
) -> Result<(), SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(headers)?;
    let mut limiter_key = principal.account.to_vec();
    limiter_key.extend_from_slice(&principal.device);
    if !state.commit_limiter.allow_for(state, limiter_key).await? {
        return Err(SyncFailure::rate_limited());
    }
    Ok(crate::instance::require_writable(&state.db).await?)
}

async fn replace(
    state: &AppState,
    principal: &SyncPrincipal,
    request: EpochWriteRequest,
    credential: Option<&CredentialChangeFinishRequest>,
) -> Result<Response, SyncFailure> {
    let removal = RelayRegistry::removes(&request.entries)?;
    state
        .registry_cache
        .warm(&state.db, principal.account)
        .await?;
    let mut ledger = state.writable_ledger().await?;
    let mut registry = state
        .registry_cache
        .current(&mut ledger.tx, principal.account)
        .await?;
    let before = registry.head();
    let heads = db::vault_head_commits(&mut *ledger.tx, principal.account).await?;
    let pins: Vec<&[u8]> = heads.iter().map(|head| head.commit.as_slice()).collect();
    let rotated = match registry.rotate(&request.entries, &pins) {
        Ok(rotated) => rotated,
        Err(RelayError::HeadMoved) => return Err(SyncFailure::head_moved(before.0, before.1)),
        Err(error) => return Err(error.into()),
    };
    let blobs: BTreeMap<DeviceId, [u8; 32]> = request
        .blobs
        .iter()
        .map(|(device, blob)| (*device, sha256(blob)))
        .collect();
    if blobs != rotated.sealed || request.recovery.as_deref().map(sha256) != rotated.recovery {
        return Err(SyncFailure::invalid());
    }
    match (&request.account_recovery, registry.recovery()) {
        (Some(slot), Some(_)) => {
            let parsed = RootKeySlot::from_cbor(slot).map_err(|_| SyncFailure::invalid())?;
            if parsed.kind() != SlotKind::Recovery
                || parsed.account() != principal.owner
                || parsed.epoch() != rotated.epoch
            {
                return Err(SyncFailure::invalid());
            }
        }
        (None, None) => {}
        _ => return Err(SyncFailure::invalid()),
    }
    let stored_identity = accounts::sign_in_material(&mut *ledger.tx, principal.owner)
        .await?
        .and_then(|material| material.identity);
    match (stored_identity, &request.sign_in) {
        (None, None) => {}
        (Some(stored), Some(next)) => {
            let (_, old) = sign_in_identity_device(&stored).map_err(|_| SyncFailure::internal())?;
            let (account, new) =
                sign_in_identity_device(next).map_err(|_| SyncFailure::invalid())?;
            if account.0 != principal.account || registry.is_active(old) || !registry.is_active(new)
            {
                return Err(SyncFailure::invalid());
            }
        }
        _ => return Err(SyncFailure::invalid()),
    }
    if !request
        .vaults
        .iter()
        .map(|vault| vault.vault)
        .eq(heads.iter().map(|head| head.vault))
        || !registry.vaults().eq(heads.iter().map(|head| head.vault))
    {
        return Err(SyncFailure::conflict());
    }
    let now = now_ms();
    let mut delta = 0i64;
    let mut accepted = Vec::with_capacity(heads.len());
    for (staged, head) in request.vaults.iter().zip(&heads) {
        let stored = db::leaves(&mut *ledger.tx, principal.account, staged.vault).await?;
        let sizes: BTreeMap<_, _> = stored
            .iter()
            .map(|stored| (stored.leaf.item, stored.size))
            .collect();
        let leaves = stored
            .into_iter()
            .map(|stored| (stored.leaf.item, stored.leaf))
            .collect();
        let write = match (CommitWrite {
            vault: staged.vault,
            head: Some(&head.commit),
            stored: &leaves,
            history: &[],
            commit: &staged.commit,
            records: &staged.records,
            now_ms: now,
        })
        .check_rekey(&registry)
        {
            Ok(write) => write,
            Err(RelayError::HeadMoved) => {
                return Err(SyncFailure::head_moved(head.seq, head.hash));
            }
            Err(error) => return Err(error.into()),
        };
        let added: u64 =
            staged.commit.len() as u64 + staged.records.iter().map(db::record_size).sum::<u64>();
        let removed: u64 = staged
            .records
            .iter()
            .filter_map(|record| sizes.get(&record.item))
            .sum();
        delta += int(added) - int(removed);
        accepted.push(write);
    }
    delta += int(db::append_entries(
        &mut ledger.tx,
        principal.account,
        before.0 + 1,
        &request.entries,
        removal,
    )
    .await?);
    let over_quota = if removal {
        MAX_KEY_CHANGE_REQUEST_LEN
    } else {
        0
    };
    if !db::charge_over(&mut *ledger.tx, principal.account, delta, over_quota).await? {
        return Err(SyncFailure::quota_exceeded());
    }
    db::set_registry_state(
        &mut *ledger.tx,
        principal.account,
        registry.head(),
        registry.recovery(),
    )
    .await?;
    store_devices(state, &mut ledger.tx, principal, &registry).await?;
    for ((staged, head), write) in request.vaults.iter().zip(&heads).zip(&accepted) {
        let commit = write.commits.first().ok_or_else(SyncFailure::internal)?;
        if !db::move_head(
            &mut *ledger.tx,
            principal.account,
            staged.vault,
            (head.seq, head.hash),
            (commit.seq, commit.hash),
            db::encode_counters(&commit.bytes),
        )
        .await?
        {
            return Err(SyncFailure::head_moved(head.seq, head.hash));
        }
        db::insert_commit(
            &mut *ledger.tx,
            principal.account,
            staged.vault,
            (commit.seq, commit.hash),
            &commit.bytes,
        )
        .await?;
        for (record, leaf) in staged.records.iter().zip(&write.records) {
            db::upsert_record(
                &mut *ledger.tx,
                principal.account,
                staged.vault,
                record,
                leaf,
                commit.seq,
            )
            .await?;
        }
    }
    epochs::replace_epoch(
        &mut ledger.tx,
        principal.account,
        rotated.epoch,
        request.recovery.as_deref(),
        &request.blobs,
    )
    .await?;
    if let Some(slot) = &request.account_recovery {
        accounts::set_recovery_slot(&mut *ledger.tx, principal.owner, slot).await?;
    }
    if let Some(sign_in) = &request.sign_in {
        accounts::set_sign_in(
            &mut *ledger.tx,
            principal.owner,
            sign_in,
            request.recovery.as_deref(),
        )
        .await?;
    }
    let heads = db::vault_heads(&mut ledger.tx, principal.account).await?;
    ledger
        .append(
            Event::SyncRegistryAppended,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    let receipt = sign_for(state, principal, registry.head(), &heads)?;
    if let Some(credential) = credential {
        let keys = (principal.owner, rotated.epoch);
        if let Err(refused) =
            change_credential_with_keys(state, &mut ledger, keys, credential).await
        {
            ledger.tx.rollback().await?;
            spend_credential_change(state, credential).await?;
            return Err(refused.into());
        }
    }
    if let Err(late) = principal.landing.require_open() {
        ledger.tx.rollback().await?;
        if let Some(credential) = credential {
            spend_credential_change(state, credential).await?;
        }
        return Err(late);
    }
    ledger.commit().await?;
    if let Some(credential) = credential {
        state
            .credential_changes
            .take(&credential.login.into_array());
    }
    state.registry_cache.store(principal.account, &registry);
    let body = EpochWriteResponse { receipt }.to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(epoch): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let epoch = cursor(&epoch)?;
    let stored = epochs::epoch_blob(&state.db, principal.account, principal.device)
        .await?
        .filter(|stored| stored.epoch == epoch)
        .ok_or_else(SyncFailure::not_found)?;
    let body = EpochBlobResponse {
        epoch,
        blob: stored.blob,
        recovery: stored.recovery,
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}
