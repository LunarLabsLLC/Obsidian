use obsidian_account::{
    ACCOUNT_ID_LEN, AccountId, LOGIN_ID_LEN, LoginServer, OpaqueServer, SESSION_KEY_LEN, SessionKey,
};
use obsidian_crypto::{
    CryptoError, NONCE_LEN, Nonce, Plaintext, Purpose, SubKey, SymmetricKey, decrypt, encrypt,
};
use sqlx::AnyConnection;

use crate::AppState;
use crate::api::error::ApiError;
use crate::state::{
    ENROLMENT_TTL_SECS, LOGIN_TTL_SECS, PendingEnrolment, REGISTRATION_TTL_SECS, now_secs,
};
use crate::store::{pending, recovery};

const SEALING_PURPOSE: &str = "pending-auth";

pub struct Sealer(SubKey);

impl Sealer {
    pub fn from_setup(opaque: &OpaqueServer) -> Self {
        Self(
            SymmetricKey::from_bytes(opaque.decoy(SEALING_PURPOSE, &[]))
                .derive(Purpose::PendingAuth),
        )
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::generate()?;
        let mut sealed = nonce.as_bytes().to_vec();
        sealed.extend_from_slice(&encrypt(&self.0, &nonce, aad, plaintext)?);
        Ok(sealed)
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Plaintext, CryptoError> {
        let (nonce, ciphertext) = sealed
            .split_at_checked(NONCE_LEN)
            .ok_or(CryptoError::Decrypt)?;
        let nonce = <[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| CryptoError::Decrypt)?;
        decrypt(&self.0, &Nonce::from_bytes(nonce), aad, ciphertext)
    }
}

pub async fn store_registration(
    state: &AppState,
    account: AccountId,
    email: Option<&str>,
) -> Result<(), ApiError> {
    let payload = match email {
        Some(email) => [b"1".as_slice(), email.as_bytes()].concat(),
        None => b"0".to_vec(),
    };
    put(
        state,
        pending::REGISTRATION,
        &account.0,
        &payload,
        REGISTRATION_TTL_SECS,
    )
    .await
}

pub async fn take_registration(
    state: &AppState,
    account: AccountId,
) -> Result<Option<Option<String>>, ApiError> {
    let Some(payload) = take(state, pending::REGISTRATION, &account.0).await? else {
        return Ok(None);
    };
    match payload.as_bytes().split_first() {
        Some((b'0', [])) => Ok(Some(None)),
        Some((b'1', email)) => String::from_utf8(email.to_vec())
            .map(|email| Some(Some(email)))
            .map_err(|_| ApiError::Malformed),
        _ => Err(ApiError::Malformed),
    }
}

pub async fn store_login(
    state: &AppState,
    login: [u8; LOGIN_ID_LEN],
    account: AccountId,
    known: bool,
    server: &LoginServer,
) -> Result<(), ApiError> {
    let payload = [
        &[u8::from(known)][..],
        &account.0,
        server.to_bytes().as_slice(),
    ]
    .concat();
    put(state, pending::LOGIN, &login, &payload, LOGIN_TTL_SECS).await
}

pub async fn take_login(
    state: &AppState,
    login: [u8; LOGIN_ID_LEN],
) -> Result<Option<(AccountId, bool, LoginServer)>, ApiError> {
    let Some(payload) = take(state, pending::LOGIN, &login).await? else {
        return Ok(None);
    };
    login_state(payload.as_bytes())
        .map(Some)
        .ok_or(ApiError::Malformed)
}

fn login_state(payload: &[u8]) -> Option<(AccountId, bool, LoginServer)> {
    let (known, rest) = payload.split_first()?;
    let (account, state) = rest.split_at_checked(ACCOUNT_ID_LEN)?;
    let account = AccountId(<[u8; ACCOUNT_ID_LEN]>::try_from(account).ok()?);
    let server = LoginServer::from_bytes(account, state).ok()?;
    Some((account, *known == 1, server))
}

pub async fn store_enrolment(
    state: &AppState,
    kind: &str,
    login: [u8; LOGIN_ID_LEN],
    enrolment: &PendingEnrolment,
) -> Result<(), ApiError> {
    let payload = [
        &enrolment.account.0[..],
        enrolment.session.as_bytes(),
        enrolment.claim.as_ref().map_or(&[][..], |claim| &claim[..]),
    ]
    .concat();
    put(state, kind, &login, &payload, ENROLMENT_TTL_SECS).await
}

pub async fn take_enrolment(
    state: &AppState,
    kind: &str,
    login: [u8; LOGIN_ID_LEN],
) -> Result<Option<PendingEnrolment>, ApiError> {
    let Some(payload) = take(state, kind, &login).await? else {
        return Ok(None);
    };
    enrolment_state(payload.as_bytes())
        .map(Some)
        .ok_or(ApiError::Malformed)
}

fn enrolment_state(payload: &[u8]) -> Option<PendingEnrolment> {
    let (account, rest) = payload.split_at_checked(ACCOUNT_ID_LEN)?;
    let (session, claim) = rest.split_at_checked(SESSION_KEY_LEN)?;
    Some(PendingEnrolment {
        account: AccountId(<[u8; ACCOUNT_ID_LEN]>::try_from(account).ok()?),
        session: SessionKey::from_bytes(<[u8; SESSION_KEY_LEN]>::try_from(session).ok()?),
        claim: match claim {
            [] => None,
            claim => Some(<[u8; 16]>::try_from(claim).ok()?),
        },
    })
}

pub async fn require_open_claim(
    tx: &mut AnyConnection,
    enrolment: &PendingEnrolment,
) -> Result<(), ApiError> {
    match enrolment.claim {
        Some(claim) if !recovery::claim_open(tx, claim).await? => Err(ApiError::Unauthorized),
        _ => Ok(()),
    }
}

async fn put(
    state: &AppState,
    kind: &str,
    id: &[u8],
    payload: &[u8],
    ttl: u64,
) -> Result<(), ApiError> {
    let sealed = state
        .sealer
        .seal(kind.as_bytes(), payload)
        .map_err(|_| ApiError::Internal)?;
    let _writing = state.writing().await;
    pending::put(&state.db, kind, id, sealed, now_secs().saturating_add(ttl)).await?;
    Ok(())
}

async fn take(state: &AppState, kind: &str, id: &[u8]) -> Result<Option<Plaintext>, ApiError> {
    let taken = {
        let _writing = state.writing().await;
        pending::take(&state.db, kind, id, now_secs()).await?
    };
    let Some(sealed) = taken else {
        return Ok(None);
    };
    state
        .sealer
        .open(kind.as_bytes(), &sealed)
        .map(Some)
        .map_err(|_| ApiError::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_sealer() -> Sealer {
        Sealer::from_setup(&OpaqueServer::generate())
    }

    #[test]
    fn a_sealed_payload_opens_only_with_its_own_label_and_sealer() {
        let sealer = new_sealer();
        let sealed = sealer.seal(b"login", b"state").unwrap();
        assert_eq!(sealer.open(b"login", &sealed).unwrap().as_bytes(), b"state");
        assert!(sealer.open(b"enrolment", &sealed).is_err());
        assert!(new_sealer().open(b"login", &sealed).is_err());
        assert!(sealer.open(b"login", &sealed[..NONCE_LEN - 1]).is_err());
    }

    #[test]
    fn a_pending_enrolment_keeps_its_recovery_claim() {
        let plain = [[1u8; ACCOUNT_ID_LEN].as_slice(), &[2u8; SESSION_KEY_LEN]].concat();
        assert_eq!(enrolment_state(&plain).unwrap().claim, None);
        let claimed = [plain.as_slice(), &[3u8; 16]].concat();
        assert_eq!(enrolment_state(&claimed).unwrap().claim, Some([3u8; 16]));
        assert!(enrolment_state(&claimed[..claimed.len() - 1]).is_none());
        assert!(enrolment_state(&plain[..plain.len() - 1]).is_none());
    }
}
