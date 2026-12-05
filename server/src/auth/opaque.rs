use std::net::IpAddr;
use std::time::Instant;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use obsidian_account::{AccountId, CredentialChange, OpaqueServer, RootKeySlot, SlotKind};
use obsidian_crypto::{Argon2Profile, random_bytes};
use obsidian_sync::auth::normalize_email;
use obsidian_sync::cbor::decode_canonical;
use serde_bytes::{ByteArray, ByteBuf};

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::client_ip::{ClientIp, source_key, source_quotas};
use crate::api::error::ApiError;
use crate::api::wire::{
    CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
    LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse, LookupRequest,
    LookupResponse, RegisterFinishRequest, RegisterFinishResponse, RegisterStartRequest,
    RegisterStartResponse, SignInIdentityRequest,
};
use crate::audit::Event;
use crate::auth::pending::{Quota, Rejected, account_quota};
use crate::config::SignupMode;
use crate::state::{
    PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT, PENDING_ENROLMENTS_PER_ACCOUNT,
    PENDING_LOGINS_PER_ADDRESS, PENDING_LOGINS_PER_NETWORK, PENDING_SIGNUPS_PER_ADDRESS,
    PENDING_SIGNUPS_PER_NETWORK, PendingEnrolment, PendingLogin, timestamp,
};
use crate::store::accounts::{self, NewAccount};
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;

const MAX_SIGN_IN_IDENTITY_LEN: usize = 1024;
const MAX_SIGN_IN_RECOVERY_LEN: usize = 4096;
const DECOY_CONSTRAINED_BELOW: u8 = 32;

pub async fn register_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<RegisterStartRequest>,
) -> Result<Cbor<RegisterStartResponse>, ApiError> {
    if state.signup == SignupMode::Closed {
        return Err(ApiError::SignupClosed);
    }
    if !state.signup_limiter.allow(limiter_key(b"signup", &[], ip)) {
        return Err(ApiError::RateLimited);
    }
    let email = body
        .email
        .as_deref()
        .map(|email| normalize_email(email).ok_or(ApiError::InvalidRequest))
        .transpose()?;
    let account = match body.account {
        Some(account) => AccountId(account.into_array()),
        None => AccountId(random_bytes()?),
    };
    if accounts::taken(&state.db, account, email.as_deref()).await? {
        return Err(ApiError::Conflict);
    }
    let response = state
        .opaque
        .registration_response(account, &body.request)
        .map_err(|_| ApiError::Malformed)?;
    state
        .registrations
        .insert(
            account,
            email,
            &source_quotas(
                b"signup",
                ip,
                PENDING_SIGNUPS_PER_ADDRESS,
                PENDING_SIGNUPS_PER_NETWORK,
            ),
        )
        .map_err(pending_rejection)?;
    Ok(Cbor(RegisterStartResponse {
        account: ByteArray::new(account.0),
        response: ByteBuf::from(response),
    }))
}

pub fn session_quotas(
    scope: &[u8],
    account: AccountId,
    per_account: usize,
    ip: IpAddr,
) -> Vec<Quota> {
    let mut quotas = source_quotas(
        scope,
        ip,
        PENDING_LOGINS_PER_ADDRESS,
        PENDING_LOGINS_PER_NETWORK,
    );
    quotas.push(account_quota(scope, account.0, per_account));
    quotas
}

fn pending_rejection(rejected: Rejected) -> ApiError {
    match rejected {
        Rejected::OverQuota | Rejected::Crowded => ApiError::RateLimited,
        Rejected::Duplicate | Rejected::Full => ApiError::Busy,
    }
}

pub async fn register_finish(
    State(state): State<AppState>,
    Cbor(body): Cbor<RegisterFinishRequest>,
) -> Result<(StatusCode, Cbor<RegisterFinishResponse>), ApiError> {
    if state.signup == SignupMode::Closed {
        return Err(ApiError::SignupClosed);
    }
    let account = AccountId(body.account.into_array());
    let email = state
        .registrations
        .take(&account)
        .ok_or(ApiError::InvalidRequest)?;
    let profile = Argon2Profile::from_name(&body.profile).ok_or(ApiError::InvalidRequest)?;
    let record =
        OpaqueServer::registration_record(&body.upload).map_err(|_| ApiError::Malformed)?;
    check_slot(&body.server_slot, SlotKind::ServerPassword, account)?;
    check_slot(&body.recovery_slot, SlotKind::Recovery, account)?;
    let mut ledger = state.ledger().await?;
    if accounts::taken(&mut *ledger.tx, account, email.as_deref()).await? {
        return Err(ApiError::Conflict);
    }
    accounts::insert(
        &mut *ledger.tx,
        &NewAccount {
            id: account,
            opaque_record: &record,
            stretching_profile: profile.name(),
            server_slot: &body.server_slot,
            recovery_slot: &body.recovery_slot,
            email: email.as_deref(),
            created_at: timestamp(),
        },
    )
    .await?;
    ledger
        .append(Event::AccountRegistered, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok((
        StatusCode::CREATED,
        Cbor(RegisterFinishResponse {
            account: ByteArray::new(account.0),
        }),
    ))
}

pub async fn lookup(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<LookupRequest>,
) -> Result<Cbor<LookupResponse>, ApiError> {
    let email = normalize_email(&body.email).ok_or(ApiError::InvalidRequest)?;
    if !state
        .login_limiter
        .allow(limiter_key(b"lookup", email.as_bytes(), ip))
    {
        return Err(ApiError::RateLimited);
    }
    let account = match accounts::by_email(&state.db, &email).await? {
        Some(account) => account,
        None => {
            let decoy = state.opaque.decoy("account", email.as_bytes());
            AccountId(decoy[..16].try_into().map_err(|_| ApiError::Internal)?)
        }
    };
    Ok(Cbor(LookupResponse {
        account: ByteArray::new(account.0),
    }))
}

pub async fn login_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<LoginStartRequest>,
) -> Result<Cbor<LoginStartResponse>, ApiError> {
    record_abandoned_logins(&state, Instant::now());
    let account = AccountId(body.account.into_array());
    if !state.login_source_limiter.allow(source_key(ip))
        || !state
            .login_limiter
            .allow(limiter_key(b"login", &account.0, ip))
    {
        return Err(ApiError::RateLimited);
    }
    let stored = accounts::login_record(&state.db, account).await?;
    let (record, profile) = match &stored {
        Some((record, profile)) => (Some(record.as_slice()), profile.as_str()),
        None => (None, decoy_profile(&state, account).name()),
    };
    let (server, response) = state
        .opaque
        .start_login(account, record, &body.request)
        .map_err(|_| ApiError::Malformed)?;
    let login = random_bytes()?;
    state
        .logins
        .insert(
            login,
            PendingLogin {
                server,
                account,
                known: stored.is_some(),
            },
            &source_quotas(
                b"login",
                ip,
                PENDING_LOGINS_PER_ADDRESS,
                PENDING_LOGINS_PER_NETWORK,
            ),
        )
        .map_err(pending_rejection)?;
    Ok(Cbor(LoginStartResponse {
        login: ByteArray::new(login),
        profile: profile.to_owned(),
        response: ByteBuf::from(response),
    }))
}

pub async fn login_finish(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<LoginFinishRequest>,
) -> Result<Cbor<LoginFinishResponse>, ApiError> {
    let login = body.login.into_array();
    let pending = state.logins.take(&login).ok_or(ApiError::Unauthorized)?;
    let account = pending.account;
    let session = match pending.server.finish(&body.finalization) {
        Ok(session) if pending.known => session,
        _ => {
            if pending.known {
                record_login_event(state.clone(), vec![account], Event::LoginFailed);
            }
            return Err(ApiError::Unauthorized);
        }
    };
    let material = accounts::sign_in_material(&state.db, account)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    state
        .enrolments
        .insert(
            login,
            PendingEnrolment { session, account },
            &session_quotas(b"enrolment", account, PENDING_ENROLMENTS_PER_ACCOUNT, ip),
        )
        .map_err(pending_rejection)?;
    let mut ledger = state.ledger().await?;
    ledger
        .append(Event::LoginSucceeded, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(Cbor(LoginFinishResponse {
        identity: material.identity.map(ByteBuf::from),
        recovery: material.recovery.map(ByteBuf::from),
        server_slot: ByteBuf::from(material.server_slot),
    }))
}

pub async fn credential_change_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<CredentialChangeStartRequest>,
) -> Result<Cbor<CredentialChangeStartResponse>, ApiError> {
    let login = body.login.into_array();
    let pending = state
        .enrolments
        .take(&login)
        .ok_or(ApiError::Unauthorized)?;
    let account = pending.account;
    let response = state
        .opaque
        .registration_response(account, &body.request)
        .map_err(|_| ApiError::Malformed)?;
    state
        .credential_changes
        .insert(
            login,
            pending,
            &session_quotas(
                b"credential-change",
                account,
                PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT,
                ip,
            ),
        )
        .map_err(pending_rejection)?;
    Ok(Cbor(CredentialChangeStartResponse {
        response: ByteBuf::from(response),
    }))
}

pub async fn credential_change_finish(
    State(state): State<AppState>,
    Cbor(body): Cbor<CredentialChangeFinishRequest>,
) -> Result<StatusCode, ApiError> {
    let login = body.login.into_array();
    let pending = state
        .credential_changes
        .take(&login)
        .ok_or(ApiError::Unauthorized)?;
    let profile = Argon2Profile::from_name(&body.profile).ok_or(ApiError::InvalidRequest)?;
    CredentialChange {
        account: pending.account,
        login,
        profile,
        upload: &body.upload,
        server_slot: &body.server_slot,
    }
    .verify(&pending.session, &body.mac.into_array())
    .map_err(|_| ApiError::Unauthorized)?;
    let record =
        OpaqueServer::registration_record(&body.upload).map_err(|_| ApiError::Malformed)?;
    check_slot(&body.server_slot, SlotKind::ServerPassword, pending.account)?;
    let mut ledger = state.ledger().await?;
    if !accounts::replace_credential(
        &mut *ledger.tx,
        pending.account,
        &record,
        profile.name(),
        &body.server_slot,
    )
    .await?
    {
        return Err(ApiError::Unauthorized);
    }
    ledger
        .append(Event::CredentialChanged, Some(pending.account), None)
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn store_sign_in_identity(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    crate::sync::receipt::require_cbor(&headers)?;
    let request: SignInIdentityRequest = decode_canonical(
        &body,
        MAX_SIGN_IN_IDENTITY_LEN + MAX_SIGN_IN_RECOVERY_LEN + 64,
    )
    .map_err(|_| SyncFailure::invalid())?;
    if request.identity.len() > MAX_SIGN_IN_IDENTITY_LEN
        || request
            .recovery
            .as_ref()
            .is_some_and(|recovery| recovery.len() > MAX_SIGN_IN_RECOVERY_LEN)
    {
        return Err(SyncFailure::invalid());
    }
    let (account, device) = obsidian_vault::sign_in_identity_device(&request.identity)
        .map_err(|_| SyncFailure::invalid())?;
    if account.0 != principal.account
        || crate::store::sync::device_key(&state.db, principal.account, device.0)
            .await?
            .is_none()
    {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.ledger().await?;
    accounts::set_sign_in(
        &mut *ledger.tx,
        principal.owner,
        &request.identity,
        request.recovery.as_deref().map(|recovery| &recovery[..]),
    )
    .await?;
    ledger
        .append(
            Event::SignInIdentityStored,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub fn record_abandoned_logins(state: &AppState, now: Instant) {
    let abandoned: Vec<AccountId> = state
        .logins
        .take_expired(now)
        .into_iter()
        .filter(|login| login.known)
        .map(|login| login.account)
        .collect();
    if !abandoned.is_empty() {
        record_login_event(state.clone(), abandoned, Event::LoginAbandoned);
    }
}

fn decoy_profile(state: &AppState, account: AccountId) -> Argon2Profile {
    if state.opaque.decoy("profile", &account.0)[0] < DECOY_CONSTRAINED_BELOW {
        Argon2Profile::Constrained
    } else {
        Argon2Profile::Standard
    }
}

fn record_login_event(state: AppState, accounts: Vec<AccountId>, event: Event) {
    tokio::spawn(async move {
        let recorded = async {
            let mut ledger = state.ledger().await?;
            for account in accounts {
                ledger.append(event, Some(account), None).await?;
            }
            ledger.commit().await
        }
        .await;
        if recorded.is_err() {
            tracing::error!(
                event = event.name(),
                "could not record a login event in the audit log"
            );
        }
    });
}

fn check_slot(bytes: &[u8], kind: SlotKind, account: AccountId) -> Result<(), ApiError> {
    let slot = RootKeySlot::from_cbor(bytes).map_err(|_| ApiError::Malformed)?;
    if slot.kind() != kind || slot.account() != account {
        return Err(ApiError::InvalidRequest);
    }
    Ok(())
}

fn limiter_key(scope: &[u8], subject: &[u8], ip: IpAddr) -> Vec<u8> {
    let mut key = scope.to_vec();
    key.push(0);
    key.extend_from_slice(subject);
    key.extend_from_slice(&source_key(ip));
    key
}
