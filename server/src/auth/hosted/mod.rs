pub mod token;

use axum::extract::State;
use axum::http::HeaderMap;
use data_encoding::BASE64URL_NOPAD;
use obsidian_account::AccountId;
use obsidian_crypto::{random_bytes, sha256};
use obsidian_sync::auth::{
    HOSTED_TICKET_HEADER, HOSTED_TICKET_LEN, HostedSignInRequest, HostedSignInResponse,
};
use serde_bytes::ByteArray;
use sqlx::AnyConnection;

use self::token::Act;
use crate::AppState;
use crate::api::cbor::Cbor;
use crate::api::client_ip::{ClientIp, source_key};
use crate::api::error::ApiError;
use crate::audit::Event;
use crate::audit::Ledger;
use crate::config::TwoStepMinimum;
use crate::state::{CredentialHash, HOSTED_TICKET_TTL_SECS, SessionGrant, now_secs, timestamp};
use crate::store::accounts::{self, NewAccount};
use crate::store::hosted::{self as db, OwnerRef, Ticket, TicketHash, TicketKind};
use crate::store::sync::SyncAccountId;
use crate::store::{pending, recovery};

const TOKEN_REPLAY_DEVICE: [u8; 16] = [0xfe; 16];

pub fn presented_ticket(headers: &HeaderMap) -> Result<TicketHash, ApiError> {
    headers
        .get(HOSTED_TICKET_HEADER)
        .and_then(|value| BASE64URL_NOPAD.decode(value.as_bytes()).ok())
        .filter(|ticket| ticket.len() == HOSTED_TICKET_LEN)
        .map(|ticket| sha256(&ticket))
        .ok_or(ApiError::TicketInvalid)
}

async fn issue(
    tx: &mut AnyConnection,
    ticket: &Ticket,
) -> Result<[u8; HOSTED_TICKET_LEN], ApiError> {
    let secret = random_bytes()?;
    db::insert_ticket(tx, &sha256(&secret), ticket).await?;
    Ok(secret)
}

pub async fn sign_in(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Cbor(body): Cbor<HostedSignInRequest>,
) -> Result<Cbor<HostedSignInResponse>, ApiError> {
    let identity = state
        .hosted
        .as_ref()
        .ok_or(ApiError::NotFound)?
        .verify(&body.token, &state.public_url, now_secs())
        .ok_or(ApiError::Unauthorized)?;
    if state.pinned_two_step_minimum == Some(TwoStepMinimum::Required) && !identity.mfa {
        return Err(ApiError::SecondFactorRequired);
    }
    if !state
        .login_source_limiter
        .allow_for(&state, source_key(ip))
        .await?
    {
        return Err(ApiError::RateLimited);
    }
    let mut ledger = state.ledger().await?;
    let now = now_secs();
    if !identity.current(now)
        || !pending::remember_proof(
            &mut *ledger.tx,
            identity.sub,
            TOKEN_REPLAY_DEVICE,
            &identity.jti,
            identity.unusable_from(),
        )
        .await?
    {
        return Err(ApiError::Unauthorized);
    }
    let account = match db::linked_account(&mut *ledger.tx, identity.sub).await? {
        Some(account) if db::set_up(&mut *ledger.tx, account).await? => Some(account),
        _ => None,
    };
    let kind = match (identity.act, account) {
        (Act::Enter, None) => TicketKind::Create,
        (Act::Enter, Some(account)) => {
            if crate::store::blocks::is_blocked(&mut *ledger.tx, account).await? {
                ledger.commit().await?;
                return Err(ApiError::AccountBlocked);
            }
            TicketKind::SignIn
        }
        (Act::Confirm, Some(_)) => TicketKind::Confirm,
        (Act::Confirm, None) => {
            ledger.commit().await?;
            return Err(ApiError::NoAccount);
        }
    };
    let ticket = issue(
        &mut ledger.tx,
        &Ticket {
            kind,
            owner_ref: identity.sub,
            account,
            expires_at: now.saturating_add(HOSTED_TICKET_TTL_SECS),
        },
    )
    .await?;
    ledger.commit().await?;
    Ok(Cbor(HostedSignInResponse {
        state: if account.is_some() { "existing" } else { "new" }.to_owned(),
        ticket: ByteArray::new(ticket),
        account: account.map(|account| ByteArray::new(account.0)),
    }))
}

pub async fn require_create_ticket(state: &AppState, hash: &TicketHash) -> Result<(), ApiError> {
    match db::ticket(&state.db, hash, now_secs()).await? {
        Some(ticket) if ticket.kind == TicketKind::Create => Ok(()),
        _ => Err(ApiError::TicketInvalid),
    }
}

pub async fn require_login_ticket(
    state: &AppState,
    hash: &TicketHash,
    account: AccountId,
) -> Result<(), ApiError> {
    match db::ticket(&state.db, hash, now_secs()).await? {
        Some(ticket) if ticket.account == Some(account) => Ok(()),
        _ => Err(ApiError::TicketInvalid),
    }
}

pub async fn spend_login_ticket(
    tx: &mut AnyConnection,
    hash: &TicketHash,
    account: AccountId,
    credential: CredentialHash,
) -> Result<SessionGrant, ApiError> {
    let ticket = db::spend_ticket(&mut *tx, hash, now_secs())
        .await?
        .filter(|ticket| ticket.account == Some(account))
        .ok_or(ApiError::TicketInvalid)?;
    if ticket.kind == TicketKind::SignIn
        && crate::store::blocks::is_blocked(&mut *tx, account).await?
    {
        return Err(ApiError::AccountBlocked);
    }
    let registration = db::registration(tx, account)
        .await?
        .ok_or(ApiError::TicketInvalid)?;
    Ok(SessionGrant::Hosted {
        ticket: ticket.kind,
        registration,
        credential,
    })
}

pub async fn require_recovery_ticket(
    state: &AppState,
    headers: &HeaderMap,
    account: SyncAccountId,
) -> Result<TicketHash, ApiError> {
    let ticket = presented_ticket(headers)?;
    let owner = recovery::owner_of(&state.db, account)
        .await?
        .ok_or(ApiError::TicketInvalid)?;
    require_login_ticket(state, &ticket, AccountId(owner)).await?;
    Ok(ticket)
}

pub async fn spend_recovery_ticket(
    tx: &mut AnyConnection,
    hash: &TicketHash,
    kind: TicketKind,
    owner: AccountId,
) -> Result<(), ApiError> {
    let ticket = db::spend_ticket(&mut *tx, hash, now_secs())
        .await?
        .filter(|ticket| ticket.kind == kind && ticket.account == Some(owner))
        .ok_or(ApiError::TicketInvalid)?;
    if db::linked_account(tx, ticket.owner_ref).await? != Some(owner) {
        return Err(ApiError::TicketInvalid);
    }
    Ok(())
}

async fn replace_unfinished(ledger: &mut Ledger<'_>, owner_ref: OwnerRef) -> Result<(), ApiError> {
    let Some(previous) = db::linked_account(&mut *ledger.tx, owner_ref).await? else {
        return Ok(());
    };
    if db::set_up(&mut *ledger.tx, previous).await? {
        return Err(ApiError::AccountExists);
    }
    db::remove_unfinished(&mut ledger.tx, previous).await?;
    ledger
        .append(Event::AccountSignUpReplaced, Some(previous), None)
        .await?;
    Ok(())
}

pub async fn register(
    ledger: &mut Ledger<'_>,
    hash: &TicketHash,
    account: &NewAccount<'_>,
) -> Result<[u8; HOSTED_TICKET_LEN], ApiError> {
    let ticket = db::spend_ticket(&mut *ledger.tx, hash, now_secs())
        .await?
        .filter(|ticket| ticket.kind == TicketKind::Create)
        .ok_or(ApiError::TicketInvalid)?;
    replace_unfinished(ledger, ticket.owner_ref).await?;
    if !accounts::insert(&mut *ledger.tx, account).await? {
        return Err(ApiError::InvalidRequest);
    }
    if !db::link(
        &mut *ledger.tx,
        account.id,
        ticket.owner_ref,
        random_bytes()?,
        timestamp(),
    )
    .await?
    {
        return Err(ApiError::AccountExists);
    }
    issue(
        &mut ledger.tx,
        &Ticket {
            kind: TicketKind::SignIn,
            account: Some(account.id),
            ..ticket
        },
    )
    .await
}
