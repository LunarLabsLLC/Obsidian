use std::collections::HashMap;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, SignatureAlgorithm, Suite};
use obsidian_keys::{
    IdentityPublic, KeyError, MembershipEntry, MembershipLog, ShareGrant, VerifiedIdentity,
};
use obsidian_sync::membership::{GrantBatch, MAX_MEMBERSHIP_BATCH_ENTRIES, MembershipBatch};
use obsidian_vault::VaultId;

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, cursor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::{Event, Ledger};
use crate::state::now_secs;
use crate::store::begin_read;
use crate::store::membership as db;
use crate::store::sync::account_of_owner;

pub const MAX_VAULT_MEMBERSHIP_ENTRIES: usize = 4096;

pub async fn append(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let vault = VaultId(route_id(&vault)?);
    let batch = MembershipBatch::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if batch.entries.is_empty() || batch.entries.iter().any(|entry| entry.vault() != vault) {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.writable_ledger().await?;
    let stored = db::entries(&mut *ledger.tx, vault).await?;
    let mut log = replay(&stored)?;
    if log
        .as_ref()
        .is_some_and(|log| log.role(principal.owner).is_none())
    {
        return Err(SyncFailure::not_found());
    }
    if log.is_none() && db::held_by_another(&mut *ledger.tx, vault, principal.account).await? {
        return Err(SyncFailure::not_found());
    }
    let mut fresh = Vec::new();
    for entry in batch.entries {
        match usize::try_from(entry.seq())
            .ok()
            .and_then(|seq| stored.get(seq))
        {
            Some(known) if *known == entry.to_cbor() => {}
            Some(_) => return Err(SyncFailure::conflict()),
            None => fresh.push(entry),
        }
    }
    if fresh.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }
    if stored.len() + fresh.len() > MAX_VAULT_MEMBERSHIP_ENTRIES {
        return Err(SyncFailure::quota_exceeded());
    }
    let identities = identities(&state, &mut ledger, &fresh).await?;
    let now = now_secs();
    for entry in &fresh {
        if let Some(anchor) = entry.issuer_head() {
            let Some(account) = account_of_owner(&mut *ledger.tx, entry.issuer()).await? else {
                return Err(SyncFailure::forbidden());
            };
            let registry = state
                .registry_cache
                .current(&mut ledger.tx, account)
                .await?;
            if registry.head() != (anchor.seq, anchor.hash) {
                return Err(SyncFailure::conflict());
            }
        }
        let issuer = identities
            .get(&entry.issuer())
            .ok_or_else(SyncFailure::forbidden)?;
        let prev = match &mut log {
            Some(log) => {
                let prev = log.head().hash;
                log.accept(entry, issuer).map_err(refusal)?;
                prev
            }
            None => {
                if entry.issuer() != principal.owner {
                    return Err(SyncFailure::forbidden());
                }
                log = Some(
                    MembershipLog::verify(std::slice::from_ref(entry), None, |_| {
                        Some(issuer.clone())
                    })
                    .map_err(refusal)?,
                );
                [0; KEY_LEN]
            }
        };
        db::insert(&mut *ledger.tx, entry, prev, now).await?;
    }
    ledger
        .append(
            Event::VaultMembershipAppended,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::CREATED)
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_empty(&body)?;
    let vault = VaultId(route_id(&vault)?);
    let skip = match query.as_deref() {
        None => 0,
        Some(query) => {
            let after = cursor(
                query
                    .strip_prefix("after=")
                    .ok_or_else(SyncFailure::invalid)?,
            )?;
            usize::try_from(after)
                .map_err(|_| SyncFailure::invalid())?
                .saturating_add(1)
        }
    };
    let stored = db::entries(&state.db, vault).await?;
    let Some(log) = replay(&stored)? else {
        return Err(SyncFailure::not_found());
    };
    if log.role(principal.owner).is_none() {
        return Err(SyncFailure::not_found());
    }
    let entries = stored
        .iter()
        .skip(skip)
        .take(MAX_MEMBERSHIP_BATCH_ENTRIES)
        .map(|bytes| MembershipEntry::from_cbor(bytes))
        .collect::<Result<_, _>>()
        .map_err(|_| SyncFailure::internal())?;
    let body = MembershipBatch { entries }
        .to_cbor()
        .map_err(|_| SyncFailure::internal())?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn store_grants(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let vault = VaultId(route_id(&vault)?);
    let batch = GrantBatch::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if batch.grants.is_empty()
        || batch
            .grants
            .iter()
            .any(|grant| grant.vault() != vault || grant.sender() != principal.owner)
    {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.writable_ledger().await?;
    let Some(log) = replay(&db::entries(&mut *ledger.tx, vault).await?)? else {
        return Err(SyncFailure::not_found());
    };
    if log.role(principal.owner).is_none() {
        return Err(SyncFailure::not_found());
    }
    let head = log.head();
    let sender = registered_identity(&state, &mut ledger.tx, principal.owner)
        .await?
        .ok_or_else(SyncFailure::forbidden)?;
    let now = now_secs();
    let mut stored = false;
    for grant in &batch.grants {
        grant.verify(&sender).map_err(refusal)?;
        log.check_grant(grant, &head).map_err(|error| match error {
            KeyError::WrongKey | KeyError::InvalidMembership => SyncFailure::conflict(),
            error => refusal(error),
        })?;
        let recipient = registered_identity(&state, &mut ledger.tx, grant.recipient())
            .await?
            .ok_or_else(SyncFailure::invalid)?;
        if recipient.fingerprint() != grant.recipient_fingerprint() {
            return Err(SyncFailure::conflict());
        }
        let bytes = grant.to_cbor();
        if db::grant(&mut *ledger.tx, vault, grant.recipient()).await? == Some(bytes) {
            continue;
        }
        db::store_grant(&mut *ledger.tx, grant, now).await?;
        stored = true;
    }
    if !stored {
        return Ok(StatusCode::NO_CONTENT);
    }
    ledger
        .append(
            Event::VaultGrantsStored,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::CREATED)
}

pub async fn read_grant(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let vault = VaultId(route_id(&vault)?);
    let mut tx = begin_read(&state.db).await?;
    let log = replay(&db::entries(&mut *tx, vault).await?)?;
    let bytes = db::grant(&mut *tx, vault, principal.owner).await?;
    tx.commit().await?;
    let (Some(log), Some(bytes)) = (log, bytes) else {
        return Err(SyncFailure::not_found());
    };
    let grant = ShareGrant::from_cbor(&bytes).map_err(|_| SyncFailure::internal())?;
    if log.check_grant(&grant, &log.head()).is_err() {
        return Err(SyncFailure::not_found());
    }
    Ok(cbor(StatusCode::OK, bytes))
}

pub(super) fn replay(stored: &[Vec<u8>]) -> Result<Option<MembershipLog>, SyncFailure> {
    if stored.is_empty() {
        return Ok(None);
    }
    let entries = stored
        .iter()
        .map(|bytes| MembershipEntry::from_cbor(bytes))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| SyncFailure::internal())?;
    MembershipLog::replay(&entries)
        .map(Some)
        .map_err(|_| SyncFailure::internal())
}

async fn identities(
    state: &AppState,
    ledger: &mut Ledger<'_>,
    entries: &[MembershipEntry],
) -> Result<HashMap<AccountId, VerifiedIdentity>, SyncFailure> {
    let mut found = HashMap::new();
    for entry in entries {
        let issuer = entry.issuer();
        if found.contains_key(&issuer) {
            continue;
        }
        if let Some(identity) = registered_identity(state, &mut ledger.tx, issuer).await? {
            found.insert(issuer, identity);
        }
    }
    Ok(found)
}

pub(super) async fn registered_identity(
    state: &AppState,
    db: &mut sqlx::AnyConnection,
    owner: AccountId,
) -> Result<Option<VerifiedIdentity>, SyncFailure> {
    let Some(account) = account_of_owner(&mut *db, owner).await? else {
        return Ok(None);
    };
    let registry = state.registry_cache.current(db, account).await?;
    let Some((uek, ask)) = registry.account_keys() else {
        return Ok(None);
    };
    let keys = IdentityPublic::from_bytes(
        uek.to_bytes(),
        &ask.to_bytes(),
        (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
    )
    .map_err(|_| SyncFailure::internal())?;
    Ok(Some(VerifiedIdentity::registered(owner, keys)))
}

fn refusal(error: KeyError) -> SyncFailure {
    match error {
        KeyError::NotManager | KeyError::WrongSender => SyncFailure::forbidden(),
        KeyError::ForkedMembership
        | KeyError::StaleMembership
        | KeyError::MembershipOutOfOrder
        | KeyError::IssuerHeadOutOfOrder => SyncFailure::conflict(),
        _ => SyncFailure::invalid(),
    }
}
