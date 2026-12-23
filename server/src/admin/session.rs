use std::time::Duration;

use axum::Extension;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use obsidian_account::LOGIN_ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use super::factor::{self, Proof};
use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::error::ApiError;
use crate::audit::Event;
use crate::auth::proof::Principal;
use crate::auth::sealed::{require_current, take_enrolment};
use crate::state::{SessionUse, now_secs};
use crate::store::admins;
use crate::store::pending::{self, RateLimit};

pub const IDLE_SECS: u64 = 15 * 60;
pub const ABSOLUTE_SECS: u64 = 8 * 3600;
pub const FACTOR_FAILURES: u32 = 5;
const FACTOR_LIMIT: RateLimit = RateLimit::new(
    "admin-factor",
    FACTOR_FAILURES,
    Duration::from_secs(IDLE_SECS),
);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleSignIn {
    pub code: String,
    pub login: ByteArray<LOGIN_ID_LEN>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleSession {
    pub expires_at: u64,
    pub idle_expires_at: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Console {
    pub started_at: u64,
}

fn secs(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub async fn start(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Cbor(body): Cbor<ConsoleSignIn>,
) -> Result<Cbor<ConsoleSession>, ApiError> {
    let login = body.login.into_array();
    let enrolment = take_enrolment(&state, pending::ENROLMENT, login, SessionUse::OpenConsole)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    state.enrolments.take(&login);
    if enrolment.account != principal.account {
        return Err(ApiError::Unauthorized);
    }
    let Principal { account, device } = principal;
    let mut ledger = state.ledger().await?;
    require_current(&mut ledger.tx, &enrolment).await?;
    if FACTOR_LIMIT
        .wait_secs(&mut *ledger.tx, account.0.to_vec())
        .await?
        .is_some()
    {
        return Err(ApiError::RateLimited);
    }
    let now = now_secs();
    let proof = admins::sealed_secret(&mut *ledger.tx, account)
        .await?
        .and_then(|sealed| factor::check(&state.sealer, account, &sealed, &body.code, now));
    let accepted = match proof {
        Some(Proof::Step(step)) => admins::use_step(&mut *ledger.tx, account, step).await?,
        Some(Proof::RecoveryCode(hash)) => {
            let used = admins::use_recovery_code(&mut *ledger.tx, account, hash).await?;
            if used {
                ledger
                    .append(
                        Event::InstanceAdminRecoveryCodeUsed,
                        Some(account),
                        Some(device),
                    )
                    .await?;
            }
            used
        }
        None => false,
    };
    if !accepted {
        FACTOR_LIMIT
            .allow(&mut *ledger.tx, account.0.to_vec())
            .await?;
        ledger
            .append(
                Event::InstanceAdminSessionRefused,
                Some(account),
                Some(device),
            )
            .await?;
        ledger.commit().await?;
        return Err(ApiError::Unauthorized);
    }
    admins::start_session(&mut *ledger.tx, account, device, secs(now)).await?;
    ledger
        .append(
            Event::InstanceAdminSessionStarted,
            Some(account),
            Some(device),
        )
        .await?;
    ledger.commit().await?;
    Ok(Cbor(ConsoleSession {
        expires_at: now.saturating_add(ABSOLUTE_SECS),
        idle_expires_at: now.saturating_add(IDLE_SECS),
    }))
}

pub async fn end(
    State(state): State<AppState>,
    Extension(Principal { account, device }): Extension<Principal>,
) -> Result<StatusCode, ApiError> {
    let mut ledger = state.ledger().await?;
    if admins::end_session(&mut *ledger.tx, account, device).await? {
        ledger
            .append(
                Event::InstanceAdminSessionEnded,
                Some(account),
                Some(device),
            )
            .await?;
    }
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn status(Extension(console): Extension<Console>) -> Cbor<ConsoleSession> {
    Cbor(ConsoleSession {
        expires_at: console.started_at.saturating_add(ABSOLUTE_SECS),
        idle_expires_at: now_secs().saturating_add(IDLE_SECS),
    })
}

pub async fn require_console(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let Principal { account, device } = *request
        .extensions()
        .get::<Principal>()
        .ok_or(ApiError::Unauthorized)?;
    let started_at = {
        let _writing = state.writing().await;
        admins::touch_session(
            &state.db,
            account,
            device,
            secs(now_secs()),
            secs(IDLE_SECS),
            secs(ABSOLUTE_SECS),
        )
        .await?
    }
    .and_then(|started| u64::try_from(started).ok())
    .ok_or(ApiError::Unauthorized)?;
    request.extensions_mut().insert(Console { started_at });
    Ok(next.run(request).await)
}
