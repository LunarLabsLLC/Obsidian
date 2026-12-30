use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_sync::{
    CommitWriteRequest, CommitWriteResponse, CommitsReadResponse, HeadRef, HeadsResponse,
    MAX_COMMIT_BATCH, MAX_COMMIT_REQUEST_LEN, MAX_RECORDS_PER_VAULT, SnapshotPageResponse,
    VaultHead,
};
use obsidian_vault::relay::{CommitWrite, RelayError};
use obsidian_vault::{ItemId, VaultId};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{
    cbor, cursor, receipt_heads, require_cbor, require_empty, route_id, sign_for, vault_id,
};
use crate::AppState;
use crate::audit::Event;
use crate::state::{now_ms, timestamp};
use crate::store::sync::{self as db, StoredHead, VaultState, encode_counters, int};
use crate::store::{begin_read, membership};

const RESPONSE_SLACK: usize = 32 * 1024;
const RECORD_OVERHEAD: u64 = 96;
const COMMIT_OVERHEAD: u64 = 16;

pub async fn heads(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    if db::first_sync_due(&state.db, principal.account, principal.device).await? {
        let _writing = state.writing().await;
        db::record_first_sync(&state.db, principal.account, principal.device, timestamp()).await?;
    }
    let mut tx = begin_read(&state.db).await?;
    let registry = db::registry_head(&mut *tx, principal.account).await?;
    let stored = db::vault_heads(&mut tx, principal.account).await?;
    tx.commit().await?;
    let vaults = receipt_heads(principal.device, &stored);
    let receipt = sign_for(&state, &principal, registry, &stored)?;
    let body = HeadsResponse {
        registry: HeadRef {
            seq: registry.0,
            hash: registry.1,
        },
        vaults: vaults
            .into_iter()
            .map(|head| VaultHead {
                vault: head.vault,
                seq: head.seq,
                hash: head.hash,
                counter: head.counter,
            })
            .collect(),
        receipt,
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn synced_devices(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let devices = db::synced_devices(&state.db, principal.account).await?;
    Ok(cbor(StatusCode::OK, devices.to_cbor()))
}

enum ReadMode {
    After(Option<u64>),
    History(Option<u64>),
}

fn read_mode(query: Option<&str>) -> Result<ReadMode, SyncFailure> {
    match query {
        None => Ok(ReadMode::After(None)),
        Some("history") => Ok(ReadMode::History(None)),
        Some(query) => {
            if let Some(after) = query.strip_prefix("after=") {
                Ok(ReadMode::After(Some(cursor(after)?)))
            } else if let Some(after) = query.strip_prefix("history=") {
                Ok(ReadMode::History(Some(cursor(after)?)))
            } else {
                Err(SyncFailure::invalid())
            }
        }
    }
}

async fn live_head(
    tx: &mut sqlx::Transaction<'static, sqlx::Any>,
    account: db::SyncAccountId,
    vault: VaultId,
) -> Result<StoredHead, SyncFailure> {
    match db::vault_head(&mut **tx, account, vault).await? {
        VaultState::Live(head) => Ok(head),
        VaultState::Missing | VaultState::Deleted => Err(SyncFailure::not_found()),
    }
}

fn budget(receipt: &[u8]) -> u64 {
    MAX_COMMIT_REQUEST_LEN.saturating_sub(receipt.len() + RESPONSE_SLACK) as u64
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_empty(&body)?;
    let vault = vault_id(&vault)?;
    let mode = read_mode(query.as_deref())?;
    let mut tx = begin_read(&state.db).await?;
    let head = live_head(&mut tx, principal.account, vault).await?;
    let registry = db::registry_head(&mut *tx, principal.account).await?;
    let heads = db::vault_heads(&mut tx, principal.account).await?;
    let receipt = sign_for(&state, &principal, registry, &heads)?;
    let budget = budget(&receipt);
    let response = match mode {
        ReadMode::After(after) => {
            if after.is_some_and(|after| after > head.seq) {
                return Err(SyncFailure::head_moved(head.seq, head.hash));
            }
            let (count, size) = db::commits_size(&mut *tx, principal.account, vault, after).await?;
            let records =
                db::changed_records_size(&mut *tx, principal.account, vault, after).await?;
            if count > MAX_COMMIT_BATCH as u64
                || size
                    .saturating_add(records)
                    .saturating_add(count * COMMIT_OVERHEAD)
                    > budget
            {
                return Err(SyncFailure::too_large());
            }
            CommitsReadResponse {
                commits: db::commits(&mut *tx, principal.account, vault, after, MAX_COMMIT_BATCH)
                    .await?,
                records: db::changed_records(&mut *tx, principal.account, vault, after).await?,
                receipt: Some(receipt),
            }
        }
        ReadMode::History(after) => {
            let commits = db::commit_page_within_budget(
                &mut tx,
                principal.account,
                vault,
                after,
                MAX_COMMIT_BATCH,
                budget,
                COMMIT_OVERHEAD,
            )
            .await?;
            if commits.is_empty() {
                return Err(SyncFailure::too_large());
            }
            CommitsReadResponse {
                commits,
                records: Vec::new(),
                receipt: Some(receipt),
            }
        }
    };
    tx.commit().await?;
    Ok(cbor(StatusCode::OK, response.to_cbor()?))
}

fn page_token(query: Option<&str>) -> Result<Option<([u8; 32], ItemId)>, SyncFailure> {
    let Some(query) = query else {
        return Ok(None);
    };
    let (hash, item) = query
        .strip_prefix("page=")
        .and_then(|page| page.split_once('.'))
        .ok_or_else(SyncFailure::invalid)?;
    let hash = data_encoding::HEXLOWER
        .decode(hash.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(SyncFailure::invalid)?;
    Ok(Some((hash, ItemId(route_id(item)?))))
}

pub async fn snapshot(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_empty(&body)?;
    let vault = vault_id(&vault)?;
    snapshot_page(
        &state,
        &principal,
        principal.account,
        vault,
        query.as_deref(),
    )
    .await
}

pub async fn snapshot_page(
    state: &AppState,
    principal: &SyncPrincipal,
    source: db::SyncAccountId,
    vault: VaultId,
    query: Option<&str>,
) -> Result<Response, SyncFailure> {
    let page = page_token(query)?;
    if !state
        .snapshot_limiter
        .allow_for(state, principal.account.to_vec())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    let mut tx = begin_read(&state.db).await?;
    let head = live_head(&mut tx, source, vault).await?;
    if page.is_some_and(|(hash, _)| hash != head.hash) {
        return Err(SyncFailure::head_moved(head.seq, head.hash));
    }
    let registry = db::registry_head(&mut *tx, principal.account).await?;
    let mut heads = db::vault_heads(&mut tx, source).await?;
    if source != principal.account {
        heads.retain(|stored| stored.vault == vault);
    }
    let receipt = sign_for(state, principal, registry, &heads)?;
    let budget = budget(&receipt).saturating_sub(head.commit.len() as u64);
    let page = db::record_page_within_budget(
        &mut tx,
        source,
        vault,
        page.map(|(_, item)| item),
        MAX_RECORDS_PER_VAULT + 1,
        budget,
        RECORD_OVERHEAD,
    )
    .await?;
    tx.commit().await?;
    let records: Vec<_> = page.records.into_iter().map(|(record, _)| record).collect();
    if records.is_empty() && page.has_more {
        return Err(SyncFailure::too_large());
    }
    let next_page = page.has_more.then(|| {
        let last = records.last().map_or([0; 16], |record| record.item.0);
        format!(
            "{}.{}",
            data_encoding::HEXLOWER.encode(&head.hash),
            data_encoding::HEXLOWER.encode(&last)
        )
    });
    let body = SnapshotPageResponse {
        commit: head.commit,
        records,
        next_page,
        receipt,
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn write(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let vault = vault_id(&vault)?;
    let mut limiter_key = principal.account.to_vec();
    limiter_key.extend_from_slice(&principal.device);
    if !state.commit_limiter.allow_for(&state, limiter_key).await? {
        return Err(SyncFailure::rate_limited());
    }
    crate::instance::require_writable(&state.db).await?;
    let request = CommitWriteRequest::from_cbor(&body)?;
    if request.upload.is_some() {
        return Err(SyncFailure::unsupported());
    }
    state
        .registry_cache
        .warm(&state.db, principal.account)
        .await?;
    let mut ledger = state.writable_ledger().await?;
    let mut registry = state
        .registry_cache
        .current(&mut ledger.tx, principal.account)
        .await?;
    let registry_before = registry.head();
    if !request.registry.is_empty() {
        match registry.add_vault(vault, &request.registry) {
            Ok(()) => {}
            Err(RelayError::HeadMoved) => {
                return Err(SyncFailure::head_moved(
                    registry_before.0,
                    registry_before.1,
                ));
            }
            Err(error) => return Err(error.into()),
        }
    }
    if !registry.vaults().any(|id| id == vault) {
        return Err(SyncFailure::not_found());
    }
    let head = match db::vault_head(&mut *ledger.tx, principal.account, vault).await? {
        VaultState::Live(head) => Some(head),
        VaultState::Missing => None,
        VaultState::Deleted => return Err(SyncFailure::not_found()),
    };
    let stored = db::leaves(&mut *ledger.tx, principal.account, vault).await?;
    let sizes: BTreeMap<_, _> = stored
        .iter()
        .map(|stored| (stored.leaf.item, stored.size))
        .collect();
    let leaves = stored
        .into_iter()
        .map(|stored| (stored.leaf.item, stored.leaf))
        .collect();
    let accepted = match (CommitWrite {
        vault,
        head: head.as_ref().map(|head| head.commit.as_slice()),
        stored: &leaves,
        history: &request.history,
        commit: &request.commit,
        records: &request.records,
        now_ms: now_ms(),
    })
    .check(&registry)
    {
        Ok(accepted) => accepted,
        Err(RelayError::HeadMoved) => {
            let head = head.ok_or_else(SyncFailure::internal)?;
            return Err(SyncFailure::head_moved(head.seq, head.hash));
        }
        Err(error) => return Err(error.into()),
    };
    let new_items = accepted
        .records
        .iter()
        .filter(|leaf| !leaves.contains_key(&leaf.item))
        .count();
    if leaves.len() + new_items > MAX_RECORDS_PER_VAULT {
        return Err(SyncFailure::too_large());
    }
    let added: u64 = accepted
        .commits
        .iter()
        .map(|commit| commit.bytes.len() as u64)
        .chain(request.records.iter().map(db::record_size))
        .sum();
    let removed: u64 = request
        .records
        .iter()
        .filter_map(|record| sizes.get(&record.item))
        .sum();
    let registry_added = db::append_entries(
        &mut ledger.tx,
        principal.account,
        registry_before.0 + 1,
        &request.registry,
        false,
    )
    .await?;
    if !db::charge(
        &mut *ledger.tx,
        principal.account,
        int(added.saturating_add(registry_added)) - int(removed),
    )
    .await?
    {
        return Err(SyncFailure::quota_exceeded());
    }
    if !request.registry.is_empty() {
        db::set_registry_state(
            &mut *ledger.tx,
            principal.account,
            registry.head(),
            registry.recovery(),
        )
        .await?;
    }
    let last = accepted.commits.last().ok_or_else(SyncFailure::internal)?;
    let position = (last.seq, last.hash);
    let counters = encode_counters(&last.bytes);
    match &head {
        Some(head) => {
            if !db::move_head(
                &mut *ledger.tx,
                principal.account,
                vault,
                (head.seq, head.hash),
                position,
                counters,
            )
            .await?
            {
                return Err(SyncFailure::head_moved(head.seq, head.hash));
            }
        }
        None => {
            if membership::genesis_issuer(&mut *ledger.tx, vault)
                .await?
                .is_some_and(|issuer| issuer != principal.owner)
            {
                return Err(SyncFailure::conflict());
            }
            db::create_vault(
                &mut *ledger.tx,
                principal.account,
                vault,
                position,
                counters,
                timestamp(),
            )
            .await?;
        }
    }
    for commit in &accepted.commits {
        db::insert_commit(
            &mut *ledger.tx,
            principal.account,
            vault,
            (commit.seq, commit.hash),
            &commit.bytes,
        )
        .await?;
    }
    for (record, leaf) in request.records.iter().zip(&accepted.records) {
        db::upsert_record(
            &mut *ledger.tx,
            principal.account,
            vault,
            record,
            leaf,
            last.seq,
        )
        .await?;
    }
    let registry_head = db::registry_head(&mut *ledger.tx, principal.account).await?;
    let heads = db::vault_heads(&mut ledger.tx, principal.account).await?;
    let receipt = sign_for(&state, &principal, registry_head, &heads)?;
    ledger
        .append(
            Event::SyncCommitAccepted,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    principal.landing.require_open()?;
    ledger.commit().await?;
    state.registry_cache.store(principal.account, &registry);
    let body = CommitWriteResponse { receipt }.to_cbor()?;
    Ok(cbor(
        if head.is_some() {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        body,
    ))
}
