use std::net::IpAddr;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use obsidian_account::{AccountId, SessionKey};
use obsidian_crypto::{RecoveryId, random_bytes};
use obsidian_sync::recovery::{
    RECOVERY_HOLD_MS, RecoveryClaim, RecoveryClaims, RecoveryRelease, RecoveryStartRequest,
};
use obsidian_sync::{HttpMethod, RecoveryProof};
use zeroize::Zeroizing;

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::api::client_ip::{ClientIp, source_key};
use crate::audit::Event;
use crate::auth::hosted;
use crate::auth::opaque::session_quotas;
use crate::auth::pending::Rejected;
use crate::auth::proof::{PROOF_HEADER, accept_once};
use crate::auth::sealed::store_enrolment;
use crate::state::{
    ENROLMENT_TTL_SECS, PENDING_ENROLMENTS_PER_ACCOUNT, PendingEnrolment, SessionGrant, now_ms,
    now_secs,
};
use crate::store::accounts;
use crate::store::begin_read;
use crate::store::hosted::{NoticeKind, TicketHash, TicketKind, record_notice};
use crate::store::pending;
use crate::store::recovery::{self as db, StoredClaim};
use crate::store::sync::{self as sync_db, SyncAccountId};

const RECOVERY_REPLAY_DEVICE: [u8; 16] = [0xff; 16];
const RESUME_WINDOW_MS: u64 = 60 * 60 * 1000;

pub(super) fn hold_clock_ms() -> u64 {
    let now = now_ms();
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("OBSIDIAN_TEST_CLOCK_FILE") {
        for _ in 0..3 {
            match std::fs::read_to_string(&path) {
                Ok(text) => match text.trim().parse::<u64>() {
                    Ok(offset) => return now.saturating_add(offset),
                    Err(_) => break,
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) => {}
            }
        }
    }
    now
}

fn view(claim: &StoredClaim) -> RecoveryClaim {
    RecoveryClaim {
        claim: claim.id,
        started_at: claim.started_at,
        ready_at: claim.ready_at,
    }
}

async fn current_recovery(
    state: &AppState,
    account: SyncAccountId,
) -> Result<([u8; 32], obsidian_crypto::VerifyingKey), SyncFailure> {
    sync_db::recovery(&state.db, account)
        .await?
        .ok_or_else(SyncFailure::not_found)
}

async fn proven(
    state: &AppState,
    ip: IpAddr,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(SyncAccountId, [u8; 32], Option<TicketHash>), SyncFailure> {
    require_cbor(headers)?;
    let request = RecoveryStartRequest::from_cbor(body)?;
    let proof = headers
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| RecoveryProof::from_header(header).ok())
        .ok_or_else(SyncFailure::proof)?;
    proof
        .check_timestamp(now_secs())
        .map_err(|_| SyncFailure::proof())?;
    if !state
        .recovery_source_limiter
        .allow_for(state, [b"recovery".as_slice(), &source_key(ip)].concat())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    let ticket = match state.hosted {
        Some(_) => Some(hosted::require_recovery_ticket(state, headers, request.account).await?),
        None => None,
    };
    let (recovery_id, key) = current_recovery(state, request.account).await?;
    let method = HttpMethod::parse(method.as_str()).map_err(|_| SyncFailure::proof())?;
    proof
        .verify(
            &key,
            method,
            &format!("{}{path}", state.public_url),
            body,
            RecoveryId::from_bytes(recovery_id),
            now_secs(),
        )
        .map_err(|_| SyncFailure::proof())?;
    accept_once(
        state,
        (request.account, RECOVERY_REPLAY_DEVICE, *proof.jti()),
        proof.iat(),
        ip,
    )
    .await?;
    Ok((request.account, recovery_id, ticket))
}

pub async fn start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    let (account, recovery_id, ticket) =
        proven(&state, ip, &method, "/v1/recovery/claims", &headers, &body).await?;
    if !state
        .pairing_limiter
        .allow_for(&state, [b"recovery".as_slice(), &account].concat())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    crate::instance::require_writable(&state.db).await?;
    let owner = db::owner_of(&state.db, account)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let mut ledger = state.writable_ledger().await?;
    if crate::store::blocks::is_blocked(&mut *ledger.tx, AccountId(owner)).await? {
        return Err(SyncFailure::account_blocked());
    }
    if let Some(ticket) = &ticket {
        hosted::spend_recovery_ticket(&mut ledger.tx, ticket, TicketKind::SignIn, AccountId(owner))
            .await?;
    }
    let open = db::open_claims(&mut *ledger.tx, account).await?;
    let mut started = false;
    let claim = match open
        .into_iter()
        .find(|claim| claim.recovery_id == recovery_id && claim.state == "held")
    {
        Some(claim) => claim,
        None => {
            started = true;
            let started_at = hold_clock_ms();
            let claim = StoredClaim {
                id: random_bytes()?,
                recovery_id,
                started_at,
                ready_at: started_at.saturating_add(RECOVERY_HOLD_MS),
                released_at: None,
                state: "held".to_owned(),
            };
            db::insert_claim(&mut *ledger.tx, account, &claim).await?;
            record_notice(
                &mut *ledger.tx,
                AccountId(owner),
                NoticeKind::RecoveryStarted,
                now_secs(),
            )
            .await?;
            ledger
                .append(Event::RecoveryStarted, Some(AccountId(owner)), None)
                .await?;
            claim
        }
    };
    ledger.commit().await?;
    if started {
        tokio::spawn(notify_recovery_started(state.clone(), AccountId(owner)));
    }
    let body = RecoveryClaims {
        claims: vec![view(&claim)],
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

async fn notify_recovery_started(state: AppState, owner: AccountId) {
    let Some(mailer) = &state.mailer else {
        return;
    };
    let Ok(Some(address)) = crate::store::accounts::email(&state.db, owner).await else {
        return;
    };
    let body = format!(
        "Someone started recovering your Obsidian account on {}.\n\n\
         In {} days the recovery becomes ready. It is not finished then: whoever started \
         it still has to finish it with the Recovery Key, and until they do it can be \
         cancelled. If this was not you, cancel it on a device signed in to this account \
         with `obsidian server recovery --cancel`, then replace your Recovery Key.\n",
        state.public_url,
        RECOVERY_HOLD_MS / 86_400_000,
    );
    if mailer
        .send(&address, "Obsidian account recovery started", body)
        .await
        .is_err()
    {
        tracing::warn!("recovery notice not sent");
    }
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let mut tx = begin_read(&state.db).await?;
    let current = sync_db::recovery(&mut *tx, principal.account).await?;
    let claims = db::open_claims(&mut *tx, principal.account).await?;
    let claims = claims
        .iter()
        .filter(|claim| {
            claim.state == "held" && Some(claim.recovery_id) == current.map(|(id, _)| id)
        })
        .map(view)
        .collect();
    tx.commit().await?;
    let body = RecoveryClaims { claims }.to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn released(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let since = hold_clock_ms().saturating_sub(RESUME_WINDOW_MS + ENROLMENT_TTL_SECS * 1000);
    let claims = db::released_since(&state.db, principal.account, since)
        .await?
        .iter()
        .map(view)
        .collect();
    let body = RecoveryClaims { claims }.to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn cancel(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let id = route_id(&id)?;
    let mut ledger = state.ledger().await?;
    if !db::set_state(&mut *ledger.tx, principal.account, id, "cancelled").await? {
        return Err(SyncFailure::not_found());
    }
    record_notice(
        &mut *ledger.tx,
        principal.owner,
        NoticeKind::RecoveryCancelled,
        now_secs(),
    )
    .await?;
    ledger
        .append(
            Event::RecoveryCancelled,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn release(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    method: Method,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    let id = route_id(&id)?;
    let path = format!(
        "/v1/recovery/claims/{}/release",
        data_encoding::HEXLOWER.encode(&id)
    );
    let (account, recovery_id, ticket) =
        proven(&state, ip, &method, &path, &headers, &body).await?;
    crate::instance::require_writable(&state.db).await?;
    let owner = AccountId(
        db::owner_of(&state.db, account)
            .await?
            .ok_or_else(SyncFailure::not_found)?,
    );
    let mut ledger = state.writable_ledger().await?;
    if crate::store::blocks::is_blocked(&mut *ledger.tx, owner).await? {
        return Err(SyncFailure::account_blocked());
    }
    if let Some(ticket) = &ticket {
        hosted::spend_recovery_ticket(&mut ledger.tx, ticket, TicketKind::Confirm, owner).await?;
    }
    let claim = db::open_claims(&mut *ledger.tx, account)
        .await?
        .into_iter()
        .find(|claim| claim.id == id && claim.recovery_id == recovery_id)
        .ok_or_else(SyncFailure::not_found)?;
    let now = hold_clock_ms();
    if now < claim.ready_at {
        return Err(SyncFailure::conflict());
    }
    if claim
        .released_at
        .is_some_and(|released| now > released.saturating_add(RESUME_WINDOW_MS))
    {
        return Err(SyncFailure::not_found());
    }
    let recovery_slot = accounts::recovery_slot(&mut *ledger.tx, owner)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let material = accounts::sign_in_material(&mut *ledger.tx, owner)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    let identity = material.identity.ok_or_else(SyncFailure::not_found)?;
    let login: [u8; 16] = random_bytes()?;
    let session = Zeroizing::new(random_bytes()?);
    db::release(&mut *ledger.tx, account, id, now).await?;
    if claim.released_at.is_none() {
        record_notice(
            &mut *ledger.tx,
            owner,
            NoticeKind::RecoveryReleased,
            now_secs(),
        )
        .await?;
    }
    ledger
        .append(Event::RecoveryReleased, Some(owner), None)
        .await?;
    ledger.commit().await?;
    state
        .enrolments
        .insert(
            login,
            (),
            &session_quotas(b"enrolment", owner, PENDING_ENROLMENTS_PER_ACCOUNT, ip),
        )
        .map_err(|rejected| match rejected {
            Rejected::OverQuota | Rejected::Crowded => SyncFailure::rate_limited(),
            Rejected::Duplicate | Rejected::Full => SyncFailure::busy(),
        })?;
    store_enrolment(
        &state,
        pending::ENROLMENT,
        login,
        &PendingEnrolment {
            session: SessionKey::from_bytes(*session),
            account: owner,
            grant: SessionGrant::Recovery(id),
        },
    )
    .await?;
    let body = RecoveryRelease {
        login,
        session,
        identity,
        recovery_blob: material.recovery,
        recovery_slot,
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body.to_vec()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::auth::pending::Expiring;
    use crate::auth::proof::replay_quotas;
    use crate::state::{REPLAYS_PER_ADDRESS, REPLAYS_PER_DEVICE, ReplayKey};

    fn insert(
        replays: &Expiring<ReplayKey, ()>,
        account: [u8; 16],
        ip: &str,
        jti: u32,
    ) -> Result<(), Rejected> {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&jti.to_be_bytes());
        replays.insert(
            (account, RECOVERY_REPLAY_DEVICE, id),
            (),
            &replay_quotas(account, RECOVERY_REPLAY_DEVICE, ip.parse().unwrap()),
        )
    }

    #[test]
    fn one_account_cannot_fill_the_replay_cache_with_recovery_proofs() {
        let replays = Expiring::new(Duration::from_secs(60), 100_000);
        let account = [1u8; 16];
        for jti in 0..REPLAYS_PER_DEVICE as u32 {
            let ip = format!("198.51.100.{}", jti % 250);
            assert_eq!(insert(&replays, account, &ip, jti), Ok(()));
        }
        assert_eq!(
            insert(&replays, account, "203.0.113.9", u32::MAX),
            Err(Rejected::OverQuota)
        );
        assert_eq!(insert(&replays, [2u8; 16], "203.0.113.9", 0), Ok(()));
    }

    #[test]
    fn one_source_cannot_fill_the_replay_cache_with_recovery_proofs() {
        let replays = Expiring::new(Duration::from_secs(60), 100_000);
        for jti in 0..REPLAYS_PER_ADDRESS as u32 {
            let account = [(jti % 200) as u8; 16];
            assert_eq!(insert(&replays, account, "198.51.100.1", jti), Ok(()));
        }
        assert_eq!(
            insert(&replays, [250u8; 16], "198.51.100.1", u32::MAX),
            Err(Rejected::OverQuota)
        );
        assert_eq!(
            insert(&replays, [250u8; 16], "198.51.100.2", u32::MAX),
            Ok(())
        );
    }
}
