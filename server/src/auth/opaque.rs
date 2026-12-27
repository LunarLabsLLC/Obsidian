use std::net::IpAddr;
use std::time::Instant;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_account::{AccountId, CredentialChange, OpaqueServer, RootKeySlot, SlotKind};
use obsidian_crypto::{Argon2Profile, random_bytes};
use obsidian_sync::auth::normalize_email;
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_vault::DeviceId;
use obsidian_vault::relay::{RelayError, RelayRegistry};
use serde_bytes::{ByteArray, ByteBuf};

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::client_ip::{ClientIp, source_key, source_quotas};
use crate::api::error::ApiError;
use crate::api::wire::{
    CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
    LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    PasswordCheckRequest, PasswordCheckResponse, RegisterFinishRequest, RegisterFinishResponse,
    RegisterStartRequest, RegisterStartResponse, SignInIdentityRequest,
};
use crate::audit::{Event, Ledger};
use crate::auth::hosted;
use crate::auth::pending::{Quota, Rejected, account_quota};
use crate::auth::sealed::{
    StartedLogin, credential_hash, registration_key, require_current, store_enrolment,
    store_enrolment_in, store_hosted_registration, store_login, store_registration, take_enrolment,
    take_enrolment_in, take_hosted_registration, take_login, take_registration,
};
use crate::config::SignupMode;
use crate::state::{
    PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT, PENDING_ENROLMENTS_PER_ACCOUNT,
    PENDING_LOGINS_PER_ADDRESS, PENDING_LOGINS_PER_NETWORK, PENDING_SIGNUPS_PER_ADDRESS,
    PENDING_SIGNUPS_PER_NETWORK, PendingEnrolment, PendingLogin, SessionGrant, SessionUse, now_ms,
    timestamp,
};
use crate::store::accounts::{self, NewAccount};
use crate::store::hosted::TicketHash;
use crate::store::{pending, sync};
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;

const MAX_PASSWORD_CHECK_LEN: usize = 1024;
const MAX_SIGN_IN_IDENTITY_LEN: usize = 1024;
const MAX_SIGN_IN_RECOVERY_LEN: usize = 4096;
const DECOY_CONSTRAINED_BELOW: u8 = 32;

pub async fn register_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Cbor(body): Cbor<RegisterStartRequest>,
) -> Result<Cbor<RegisterStartResponse>, ApiError> {
    let ticket = registration_ticket(&state, &headers)?;
    if !state
        .signup_limiter
        .allow_for(&state, limiter_key(b"signup", &[], ip))
        .await?
    {
        return Err(ApiError::RateLimited);
    }
    crate::instance::require_writable(&state.db).await?;
    let email = body
        .email
        .as_deref()
        .map(|email| normalize_email(email).ok_or(ApiError::InvalidRequest))
        .transpose()?;
    if let Some(ticket) = &ticket {
        if email.is_some() {
            return Err(ApiError::InvalidRequest);
        }
        hosted::require_create_ticket(&state, ticket).await?;
    }
    let account = match body.account {
        Some(account) => AccountId(account.into_array()),
        None => AccountId(random_bytes()?),
    };
    let response = state
        .opaque
        .registration_response(account, &body.request)
        .map_err(|_| ApiError::Malformed)?;
    state
        .registrations
        .replace_from_same_source(
            registration_key(account, ticket.as_ref()),
            (),
            &source_quotas(
                b"signup",
                ip,
                PENDING_SIGNUPS_PER_ADDRESS,
                PENDING_SIGNUPS_PER_NETWORK,
            ),
        )
        .map_err(pending_rejection)?;
    match &ticket {
        Some(ticket) => store_hosted_registration(&state, ticket, account).await?,
        None => store_registration(&state, account, email.as_deref()).await?,
    }
    Ok(Cbor(RegisterStartResponse {
        account: ByteArray::new(account.0),
        response: ByteBuf::from(response),
    }))
}

fn registration_ticket(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<TicketHash>, ApiError> {
    if state.hosted.is_some() {
        return hosted::presented_ticket(headers).map(Some);
    }
    if state.signup == SignupMode::Closed {
        return Err(ApiError::SignupClosed);
    }
    Ok(None)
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
    headers: HeaderMap,
    Cbor(body): Cbor<RegisterFinishRequest>,
) -> Result<(StatusCode, Cbor<RegisterFinishResponse>), ApiError> {
    let ticket = registration_ticket(&state, &headers)?;
    let account = AccountId(body.account.into_array());
    let email = match &ticket {
        Some(ticket) => take_hosted_registration(&state, ticket, account)
            .await?
            .then_some(None),
        None => take_registration(&state, account).await?,
    }
    .ok_or(ApiError::InvalidRequest)?;
    state
        .registrations
        .take(&registration_key(account, ticket.as_ref()));
    let profile = Argon2Profile::from_name(&body.profile).ok_or(ApiError::InvalidRequest)?;
    let record =
        OpaqueServer::registration_record(&body.upload).map_err(|_| ApiError::Malformed)?;
    check_slot(&body.server_slot, SlotKind::ServerPassword, account)?;
    check_slot(&body.recovery_slot, SlotKind::Recovery, account)?;
    let mut ledger = state.writable_ledger().await?;
    let new = NewAccount {
        id: account,
        opaque_record: &record,
        stretching_profile: profile.name(),
        server_slot: &body.server_slot,
        recovery_slot: &body.recovery_slot,
        email: email.as_deref(),
        created_at: timestamp(),
    };
    let (registered, sign_in) = match &ticket {
        Some(ticket) => (
            true,
            Some(hosted::register(&mut ledger, ticket, &new).await?),
        ),
        None => (accounts::insert(&mut *ledger.tx, &new).await?, None),
    };
    if registered {
        ledger
            .append(Event::AccountRegistered, Some(account), None)
            .await?;
    }
    ledger.commit().await?;
    Ok((
        StatusCode::CREATED,
        Cbor(RegisterFinishResponse {
            ticket: sign_in.map(ByteArray::new),
            account: ByteArray::new(account.0),
        }),
    ))
}

async fn limit_logins(state: &AppState, account: AccountId, ip: IpAddr) -> Result<(), ApiError> {
    if state
        .login_source_limiter
        .allow_for(state, source_key(ip))
        .await?
        && state
            .login_limiter
            .allow_for(state, limiter_key(b"login", &account.0, ip))
            .await?
    {
        return Ok(());
    }
    Err(ApiError::RateLimited)
}

async fn is_pairing(state: &AppState, principal: &SyncPrincipal) -> Result<bool, SyncFailure> {
    let SyncPrincipal {
        account, device, ..
    } = *principal;
    let Some(sender) = sync::read_pairing_sender(&state.db, account, device, now_ms()).await?
    else {
        return Ok(false);
    };
    let entries = sync::registry_entries(&state.db, account, None, usize::MAX).await?;
    let approver = RelayRegistry::paired_by(&entries, DeviceId(device))
        .map_err(|_| SyncFailure::internal())?;
    Ok(approver.is_some_and(|approver| sender == approver.0))
}

pub async fn check_password(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if state.hosted.is_none() {
        return Err(SyncFailure::not_found());
    }
    let account = principal.owner;
    limit_logins(&state, account, ip).await?;
    let pairing = is_pairing(&state, &principal).await?;
    let event = if pairing {
        Event::PairingPasswordChecked
    } else {
        Event::PairingPasswordRefused
    };
    let mut ledger = state.ledger().await?;
    ledger
        .append(event, Some(account), Some(principal.device))
        .await?;
    ledger.commit().await?;
    if !pairing {
        return Err(SyncFailure::not_found());
    }
    crate::sync::receipt::require_cbor(&headers)?;
    let request: PasswordCheckRequest =
        decode_canonical(&body, MAX_PASSWORD_CHECK_LEN).map_err(|_| SyncFailure::invalid())?;
    let (record, profile) = accounts::login_record(&state.db, account)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let (_, response) = state
        .opaque
        .start_login(account, Some(&record), &request.request)
        .map_err(|_| SyncFailure::invalid())?;
    Ok(crate::sync::receipt::cbor(
        StatusCode::OK,
        encode(&PasswordCheckResponse {
            profile,
            response: ByteBuf::from(response),
        }),
    ))
}

pub async fn login_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Cbor(body): Cbor<LoginStartRequest>,
) -> Result<Cbor<LoginStartResponse>, ApiError> {
    record_abandoned_logins(&state, Instant::now());
    let account = AccountId(body.account.into_array());
    limit_logins(&state, account, ip).await?;
    let ticket = match state.hosted {
        Some(_) => {
            let ticket = hosted::presented_ticket(&headers)?;
            hosted::require_login_ticket(&state, &ticket, account).await?;
            Some(ticket)
        }
        None => None,
    };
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
                login,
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
    store_login(
        &state,
        login,
        account,
        &credential_hash(record.unwrap_or_default()),
        stored.is_some(),
        ticket.as_ref(),
        &server,
    )
    .await?;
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
    let StartedLogin {
        account,
        credential,
        known,
        ticket,
        server,
    } = take_login(&state, login)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    state.logins.take(&login);
    let session = match server.finish(&body.finalization) {
        Ok(session) if known => session,
        _ => {
            if known {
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
            (),
            &session_quotas(b"enrolment", account, PENDING_ENROLMENTS_PER_ACCOUNT, ip),
        )
        .map_err(pending_rejection)?;
    let mut ledger = state.ledger().await?;
    let grant = match (&ticket, state.hosted.is_some()) {
        (None, false) => SessionGrant::Password { credential },
        (Some(ticket), true) => {
            hosted::spend_login_ticket(&mut ledger.tx, ticket, account, credential)
                .await
                .inspect_err(|_| {
                    state.enrolments.take(&login);
                })?
        }
        _ => return Err(ApiError::Unauthorized),
    };
    let enrolment = PendingEnrolment {
        session,
        account,
        grant,
    };
    require_current(&mut ledger.tx, &enrolment)
        .await
        .inspect_err(|_| {
            state.enrolments.take(&login);
            record_login_event(state.clone(), vec![account], Event::LoginFailed);
        })?;
    store_enrolment_in(
        &mut *ledger.tx,
        &state,
        pending::ENROLMENT,
        login,
        &enrolment,
    )
    .await?;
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
    let enrolment = take_enrolment(
        &state,
        pending::ENROLMENT,
        login,
        SessionUse::ChangeCredential,
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    state.enrolments.take(&login);
    let account = enrolment.account;
    if crate::store::blocks::is_blocked(&state.db, account).await? {
        return Err(ApiError::AccountBlocked);
    }
    let response = state
        .opaque
        .registration_response(account, &body.request)
        .map_err(|_| ApiError::Malformed)?;
    state
        .credential_changes
        .insert(
            login,
            (),
            &session_quotas(
                b"credential-change",
                account,
                PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT,
                ip,
            ),
        )
        .map_err(pending_rejection)?;
    store_enrolment(&state, pending::CREDENTIAL_CHANGE, login, &enrolment).await?;
    Ok(Cbor(CredentialChangeStartResponse {
        response: ByteBuf::from(response),
    }))
}

pub async fn credential_change_finish(
    State(state): State<AppState>,
    Cbor(body): Cbor<CredentialChangeFinishRequest>,
) -> Result<StatusCode, ApiError> {
    let change = spend_credential_change(&state, &body)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let checked = check_credential_change(&change, &body)?;
    let mut ledger = state.writable_ledger().await?;
    store_credential_change(&mut ledger, &change, &body, checked).await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn spend_credential_change(
    state: &AppState,
    body: &CredentialChangeFinishRequest,
) -> Result<Option<PendingEnrolment>, ApiError> {
    let login = body.login.into_array();
    let change = take_enrolment(
        state,
        pending::CREDENTIAL_CHANGE,
        login,
        SessionUse::ChangeCredential,
    )
    .await?;
    if change.is_some() {
        state.credential_changes.take(&login);
    }
    Ok(change)
}

pub async fn change_credential_with_keys(
    state: &AppState,
    ledger: &mut Ledger<'_>,
    (owner, epoch): (AccountId, u64),
    body: &CredentialChangeFinishRequest,
) -> Result<(), ApiError> {
    let change = take_enrolment_in(
        &mut *ledger.tx,
        state,
        pending::CREDENTIAL_CHANGE,
        body.login.into_array(),
        SessionUse::ChangeCredential,
    )
    .await?
    .filter(|change| change.account == owner)
    .ok_or(ApiError::Unauthorized)?;
    let checked = check_credential_change(&change, body)?;
    if check_slot(&body.server_slot, SlotKind::ServerPassword, owner)?.epoch() != epoch {
        return Err(ApiError::InvalidRequest);
    }
    store_credential_change(ledger, &change, body, checked).await
}

fn check_credential_change(
    change: &PendingEnrolment,
    body: &CredentialChangeFinishRequest,
) -> Result<(Argon2Profile, Vec<u8>), ApiError> {
    let profile = Argon2Profile::from_name(&body.profile).ok_or(ApiError::InvalidRequest)?;
    CredentialChange {
        account: change.account,
        login: body.login.into_array(),
        profile,
        upload: &body.upload,
        server_slot: &body.server_slot,
    }
    .verify(&change.session, &body.mac.into_array())
    .map_err(|_| ApiError::Unauthorized)?;
    let record =
        OpaqueServer::registration_record(&body.upload).map_err(|_| ApiError::Malformed)?;
    check_slot(&body.server_slot, SlotKind::ServerPassword, change.account)?;
    Ok((profile, record))
}

async fn store_credential_change(
    ledger: &mut Ledger<'_>,
    change: &PendingEnrolment,
    body: &CredentialChangeFinishRequest,
    (profile, record): (Argon2Profile, Vec<u8>),
) -> Result<(), ApiError> {
    require_current(&mut ledger.tx, change).await?;
    if crate::store::blocks::is_blocked(&mut *ledger.tx, change.account).await? {
        return Err(ApiError::AccountBlocked);
    }
    if !accounts::replace_credential(
        &mut *ledger.tx,
        change.account,
        &record,
        profile.name(),
        &body.server_slot,
    )
    .await?
    {
        return Err(ApiError::Unauthorized);
    }
    for _ in 0..pending::end_sessions(&mut *ledger.tx, change.account).await? {
        ledger
            .append(Event::LoginAbandoned, Some(change.account), None)
            .await?;
    }
    ledger
        .append(Event::CredentialChanged, Some(change.account), None)
        .await?;
    Ok(())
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
    let epoch = obsidian_vault::sign_in_identity_epoch(&request.identity)
        .map_err(|_| SyncFailure::invalid())?;
    state
        .registry_cache
        .warm(&state.db, principal.account)
        .await?;
    let mut ledger = state.writable_ledger().await?;
    let stored = accounts::sign_in_material(&mut *ledger.tx, principal.owner)
        .await?
        .and_then(|material| material.identity);
    match stored {
        Some(stored) if stored[..] != request.identity[..] => {
            return Err(SyncFailure::conflict());
        }
        Some(_) => {}
        None => {
            let registry = state
                .registry_cache
                .current(&mut ledger.tx, principal.account)
                .await?;
            if registry.epoch() != epoch {
                return Err(RelayError::EpochRequired.into());
            }
        }
    }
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
    let expired: Vec<PendingLogin> = state
        .logins
        .take_expired(now)
        .into_iter()
        .filter(|login| login.known)
        .collect();
    if expired.is_empty() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let mut abandoned = Vec::new();
        for login in expired {
            let claimed = {
                let _writing = state.writing().await;
                pending::take(&state.db, pending::LOGIN, &login.login, 0).await
            };
            match claimed {
                Ok(Some(_)) => abandoned.push(login.account),
                Ok(None) => {}
                Err(error) => {
                    tracing::error!(%error, "could not claim an abandoned login");
                }
            }
        }
        if !abandoned.is_empty() {
            record_login_event(state, abandoned, Event::LoginAbandoned);
        }
    });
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

fn check_slot(bytes: &[u8], kind: SlotKind, account: AccountId) -> Result<RootKeySlot, ApiError> {
    let slot = RootKeySlot::from_cbor(bytes).map_err(|_| ApiError::Malformed)?;
    if slot.kind() != kind || slot.account() != account {
        return Err(ApiError::InvalidRequest);
    }
    Ok(slot)
}

fn limiter_key(scope: &[u8], subject: &[u8], ip: IpAddr) -> Vec<u8> {
    let mut key = scope.to_vec();
    key.push(0);
    key.extend_from_slice(subject);
    key.extend_from_slice(&source_key(ip));
    key
}
