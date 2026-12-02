use std::net::IpAddr;

use axum::extract::State;
use axum::http::StatusCode;
use obsidian_account::{AccountId, OpaqueServer, RootKeySlot, SlotKind};
use obsidian_crypto::{Argon2Profile, random_bytes};
use serde_bytes::{ByteArray, ByteBuf};

use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::client_ip::ClientIp;
use crate::api::error::ApiError;
use crate::api::wire::{
    LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    RegisterFinishRequest, RegisterFinishResponse, RegisterStartRequest, RegisterStartResponse,
};
use crate::audit::Event;
use crate::config::SignupMode;
use crate::state::{PendingEnrolment, PendingLogin, timestamp};
use crate::store::accounts::{self, NewAccount};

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
    let account = AccountId(random_bytes()?);
    let response = state
        .opaque
        .registration_response(account, &body.request)
        .map_err(|_| ApiError::Malformed)?;
    state
        .registrations
        .insert(account, ())
        .map_err(|_| ApiError::Busy)?;
    Ok(Cbor(RegisterStartResponse {
        account: ByteArray::new(account.0),
        response: ByteBuf::from(response),
    }))
}

pub async fn register_finish(
    State(state): State<AppState>,
    Cbor(body): Cbor<RegisterFinishRequest>,
) -> Result<(StatusCode, Cbor<RegisterFinishResponse>), ApiError> {
    if state.signup == SignupMode::Closed {
        return Err(ApiError::SignupClosed);
    }
    let account = AccountId(body.account.into_array());
    state
        .registrations
        .take(&account)
        .ok_or(ApiError::InvalidRequest)?;
    let profile = Argon2Profile::from_name(&body.profile).ok_or(ApiError::InvalidRequest)?;
    let record =
        OpaqueServer::registration_record(&body.upload).map_err(|_| ApiError::Malformed)?;
    check_slot(&body.server_slot, SlotKind::ServerPassword, account)?;
    check_slot(&body.recovery_slot, SlotKind::Recovery, account)?;
    let mut ledger = state.ledger().await?;
    accounts::insert(
        &mut *ledger.tx,
        &NewAccount {
            id: account,
            opaque_record: &record,
            stretching_profile: profile.name(),
            server_slot: &body.server_slot,
            recovery_slot: &body.recovery_slot,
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

pub async fn login_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<LoginStartRequest>,
) -> Result<Cbor<LoginStartResponse>, ApiError> {
    let account = AccountId(body.account.into_array());
    if !state
        .login_limiter
        .allow(limiter_key(b"login", &account.0, ip))
    {
        return Err(ApiError::RateLimited);
    }
    let stored = accounts::login_record(&state.db, account).await?;
    let (record, profile) = match &stored {
        Some((record, profile)) => (Some(record.as_slice()), profile.as_str()),
        None => (None, Argon2Profile::Standard.name()),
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
        )
        .map_err(|_| ApiError::Busy)?;
    Ok(Cbor(LoginStartResponse {
        login: ByteArray::new(login),
        profile: profile.to_owned(),
        response: ByteBuf::from(response),
    }))
}

pub async fn login_finish(
    State(state): State<AppState>,
    Cbor(body): Cbor<LoginFinishRequest>,
) -> Result<Cbor<LoginFinishResponse>, ApiError> {
    let login = body.login.into_array();
    let pending = state.logins.take(&login).ok_or(ApiError::Unauthorized)?;
    let account = pending.account;
    let session = match pending.server.finish(&body.finalization) {
        Ok(session) if pending.known => session,
        _ => {
            if pending.known {
                record_login_failure(state.clone(), account);
            }
            return Err(ApiError::Unauthorized);
        }
    };
    let server_slot = accounts::server_slot(&state.db, account)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    state
        .enrolments
        .insert(login, PendingEnrolment { session, account })
        .map_err(|_| ApiError::Busy)?;
    let mut ledger = state.ledger().await?;
    ledger
        .append(Event::LoginSucceeded, Some(account), None)
        .await?;
    ledger.commit().await?;
    Ok(Cbor(LoginFinishResponse {
        server_slot: ByteBuf::from(server_slot),
    }))
}

fn record_login_failure(state: AppState, account: AccountId) {
    tokio::spawn(async move {
        let recorded = async {
            let mut ledger = state.ledger().await?;
            ledger
                .append(Event::LoginFailed, Some(account), None)
                .await?;
            ledger.commit().await
        }
        .await;
        if recorded.is_err() {
            tracing::error!("could not record a failed login in the audit log");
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
    match ip {
        IpAddr::V4(address) => key.extend_from_slice(&address.octets()),
        IpAddr::V6(address) => key.extend_from_slice(&address.octets()),
    }
    key
}
