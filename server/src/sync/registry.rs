use std::collections::BTreeSet;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_sync::{
    MAX_REGISTRY_BATCH_ENTRIES, RegistryAppendRequest, RegistryAppendResponse, RegistryResponse,
};
use obsidian_vault::relay::{RelayError, RelayRegistry};
use obsidian_vault::sign_in_identity_device;
use sqlx::AnyConnection;

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, cursor, require_cbor, require_empty, sign_for};
use crate::AppState;
use crate::audit::Event;
use crate::state::timestamp;
use crate::store::accounts;
use crate::store::sync as db;

pub(super) fn after_cursor(query: Option<&str>) -> Result<Option<u64>, SyncFailure> {
    query
        .map(|query| {
            cursor(
                query
                    .strip_prefix("after=")
                    .ok_or_else(SyncFailure::invalid)?,
            )
        })
        .transpose()
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_empty(&body)?;
    let after = after_cursor(query.as_deref())?;
    let entries = db::registry_entries(
        &state.db,
        principal.account,
        after,
        MAX_REGISTRY_BATCH_ENTRIES,
    )
    .await?;
    let body = RegistryResponse {
        entries,
        receipt: None,
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub(super) async fn store_devices(
    state: &AppState,
    tx: &mut AnyConnection,
    principal: &SyncPrincipal,
    registry: &RelayRegistry,
) -> Result<(), SyncFailure> {
    let account = principal.account;
    let known = db::active_devices(&mut *tx, account).await?;
    let active = registry.devices().filter(|device| device.active).count();
    let signed_in = accounts::sign_in_material(&mut *tx, principal.owner)
        .await?
        .and_then(|material| material.identity)
        .and_then(|identity| sign_in_identity_device(&identity).ok())
        .is_some_and(|(_, identity)| identity.0 == principal.device);
    let key = [account.as_slice(), &[u8::from(signed_in)]].concat();
    for _ in known..active {
        if !state.device_limiter.allow(&mut *tx, key.clone()).await? {
            return Err(SyncFailure::rate_limited());
        }
    }
    Ok(db::store_devices(tx, account, registry, timestamp()).await?)
}

pub async fn append(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let request = RegistryAppendRequest::from_cbor(&body)?;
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
    let stored_heads = db::vault_head_commits(&mut *ledger.tx, principal.account).await?;
    let pins: Vec<&[u8]> = stored_heads
        .iter()
        .map(|head| head.commit.as_slice())
        .collect();
    match registry.append(&request.entries, &pins) {
        Ok(()) => {}
        Err(RelayError::HeadMoved) => {
            return Err(SyncFailure::head_moved(before.0, before.1));
        }
        Err(error) => return Err(error.into()),
    }
    let kept: BTreeSet<_> = registry.vaults().collect();
    let removed: Vec<_> = stored_heads
        .iter()
        .filter(|head| !kept.contains(&head.vault))
        .collect();
    let pinned: BTreeSet<_> = request.deleted.iter().map(|pin| pin.vault).collect();
    if pinned.len() != request.deleted.len()
        || pinned != removed.iter().map(|head| head.vault).collect()
    {
        return Err(SyncFailure::invalid());
    }
    for head in removed {
        if request
            .deleted
            .iter()
            .any(|pin| pin.vault == head.vault && (pin.seq, pin.hash) != (head.seq, head.hash))
        {
            return Err(SyncFailure::head_moved(head.seq, head.hash));
        }
    }
    let mut released = 0u64;
    for vault in db::vault_ids(&mut *ledger.tx, principal.account).await? {
        if !kept.contains(&vault) {
            db::mark_deleted(&mut *ledger.tx, principal.account, vault, timestamp()).await?;
            released = released.saturating_add(
                db::release_vault_data(&mut ledger.tx, principal.account, vault).await?,
            );
        }
    }
    let added = db::append_entries(
        &mut ledger.tx,
        principal.account,
        before.0 + 1,
        &request.entries,
        removal,
    )
    .await?;
    if !db::charge(
        &mut *ledger.tx,
        principal.account,
        db::int(added) - db::int(released),
    )
    .await?
    {
        return Err(SyncFailure::quota_exceeded());
    }
    let head = registry.head();
    db::set_registry_state(
        &mut *ledger.tx,
        principal.account,
        head,
        registry.recovery(),
    )
    .await?;
    store_devices(&state, &mut ledger.tx, &principal, &registry).await?;
    let heads = db::vault_heads(&mut ledger.tx, principal.account).await?;
    ledger
        .append(
            Event::SyncRegistryAppended,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    let receipt = sign_for(&state, &principal, head, &heads)?;
    ledger.commit().await?;
    state.registry_cache.store(principal.account, &registry);
    let body = RegistryAppendResponse { receipt }.to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}
