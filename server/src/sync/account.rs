use std::sync::Arc;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use obsidian_account::{AccountId, DeviceKind};
use obsidian_crypto::random_bytes;
use obsidian_sync::{
    AccountCreateRequest, AccountCreateResponse, AccountIdentity, ServerInfo, ServerLimits,
    SignupMode, WIRE_VERSION,
};

use super::error::SyncFailure;
use super::receipt::{cbor, require_cbor, sign};
use crate::AppState;
use crate::api::error::ApiError;
use crate::audit::Event;
use crate::auth::proof::Principal;
use crate::config;
use crate::state::timestamp;
use crate::store::devices;
use crate::store::hosted;
use crate::store::sync::{self as db, NewSyncAccount};

pub async fn info(State(state): State<AppState>) -> Result<Response, SyncFailure> {
    let body = ServerInfo {
        versions: vec![WIRE_VERSION],
        pairing_commit_reveal: true,
        signup_mode: match state.signup {
            config::SignupMode::Open => SignupMode::Open,
            config::SignupMode::Closed => SignupMode::Closed,
        },
        receipt_key: state.receipt_key.verifying_key(),
        limits: ServerLimits {
            max_storage: state.default_quota_bytes,
            ..ServerLimits::default()
        },
        breach_source: state.pinned_breach_source.clone(),
        identity: if state.hosted.is_some() {
            AccountIdentity::Hosted
        } else {
            AccountIdentity::Local
        },
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

async fn remove_refused(state: &AppState, account: AccountId) -> Result<(), SyncFailure> {
    let mut ledger = state.writable_ledger().await?;
    if hosted::set_up(&mut *ledger.tx, account).await? {
        return Ok(());
    }
    hosted::remove_unfinished(&mut ledger.tx, account).await?;
    ledger
        .append(Event::AccountSignUpRefused, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(())
}

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    require_cbor(&headers)?;
    let request = AccountCreateRequest::from_cbor(&body)?;
    drop(body);
    if request.invite.is_some() || !request.restored_vault_keyring {
        remove_refused(&state, principal.account).await?;
        return Err(SyncFailure::unsupported());
    }
    let entries: Arc<[Vec<u8>]> = request.entries.into();
    let (registry, signer) = state
        .registry_cache
        .register(principal.account, entries.clone())
        .await?;
    if registry.server() != state.public_url
        || registry.receipt_key() != Some(state.receipt_key.verifying_key())
        || !registry
            .devices()
            .any(|device| device.id == signer && device.active)
    {
        return Err(SyncFailure::invalid());
    }
    let account = registry.account().0;
    let head = registry.head();
    let mut ledger = state.writable_ledger().await?;
    if state.hosted.is_some()
        && !hosted::linked_device(&mut *ledger.tx, principal.account, principal.device).await?
    {
        return Ok(ApiError::Unauthorized.into_response());
    }
    let created = match db::account_of_owner(&mut *ledger.tx, principal.account).await? {
        Some(existing) if existing == account => {
            let stored =
                db::registry_entries(&mut *ledger.tx, account, None, entries.len() + 1).await?;
            if stored[..] != entries[..] {
                return Err(SyncFailure::conflict());
            }
            false
        }
        Some(_) => return Err(SyncFailure::conflict()),
        None => {
            if devices::kind(&mut *ledger.tx, principal.device)
                .await?
                .as_deref()
                != Some(DeviceKind::Native.name())
            {
                return Err(SyncFailure::unsupported());
            }
            if db::account_exists(&mut *ledger.tx, account).await? {
                return Err(SyncFailure::conflict());
            }
            db::insert_account(
                &mut *ledger.tx,
                &NewSyncAccount {
                    id: account,
                    owner: principal.account,
                    head,
                    recovery: registry.recovery(),
                    quota: state.default_quota_bytes,
                    created_at: timestamp(),
                },
            )
            .await?;
            let added = db::append_entries(&mut ledger.tx, account, 0, &entries, false).await?;
            if !db::charge(&mut *ledger.tx, account, db::int(added)).await? {
                return Err(SyncFailure::quota_exceeded());
            }
            db::store_devices(&mut ledger.tx, account, &registry, timestamp()).await?;
            ledger
                .append(
                    Event::SyncAccountCreated,
                    Some(principal.account),
                    Some(signer.0),
                )
                .await?;
            true
        }
    };
    devices::set_sync_device(&mut *ledger.tx, principal.device, signer.0).await?;
    ledger.commit().await?;
    state.registry_cache.store(account, &registry);
    let receipt = sign(&state, account, signer.0, random_bytes()?, head, Vec::new())?;
    let body = AccountCreateResponse { receipt }.to_cbor()?;
    Ok(cbor(
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        body,
    ))
}
