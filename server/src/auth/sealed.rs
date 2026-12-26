use obsidian_account::{
    ACCOUNT_ID_LEN, AccountId, LOGIN_ID_LEN, LoginServer, OpaqueServer, SESSION_KEY_LEN, SessionKey,
};
use obsidian_crypto::{
    CryptoError, NONCE_LEN, Nonce, Plaintext, Purpose, SubKey, SymmetricKey, decrypt, encrypt,
    sha256,
};
use sqlx::{Any, AnyConnection, Executor};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::error::ApiError;
use crate::state::{
    CredentialHash, ENROLMENT_TTL_SECS, LOGIN_TTL_SECS, PendingEnrolment, REGISTRATION_TTL_SECS,
    SessionGrant, SessionUse, now_secs,
};
use crate::store::hosted::{self, TicketHash, TicketKind};
use crate::store::{accounts, pending, recovery};

const SEALING_PURPOSE: &str = "pending-auth";
const TICKETED: u8 = 2;
const CREDENTIAL_HASH_LABEL: &str = "obsidian/v1/opaque-record";

pub fn credential_hash(record: &[u8]) -> CredentialHash {
    sha256(&[CREDENTIAL_HASH_LABEL.as_bytes(), record].concat())
}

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

pub fn registration_key(account: AccountId, ticket: Option<&TicketHash>) -> AccountId {
    let mut key = account;
    if let Some(ticket) = ticket {
        key.0.copy_from_slice(&ticket[..ACCOUNT_ID_LEN]);
    }
    key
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
        None,
        REGISTRATION_TTL_SECS,
    )
    .await
}

pub async fn store_hosted_registration(
    state: &AppState,
    ticket: &TicketHash,
    account: AccountId,
) -> Result<(), ApiError> {
    put(
        state,
        pending::REGISTRATION,
        &registration_key(account, Some(ticket)).0,
        &[&ticket[..], &account.0].concat(),
        Some(account),
        REGISTRATION_TTL_SECS,
    )
    .await
}

pub async fn take_hosted_registration(
    state: &AppState,
    ticket: &TicketHash,
    account: AccountId,
) -> Result<bool, ApiError> {
    let key = registration_key(account, Some(ticket));
    Ok(take(state, pending::REGISTRATION, &key.0)
        .await?
        .is_some_and(|payload| payload.as_bytes() == [&ticket[..], &account.0].concat()))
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
    credential: &CredentialHash,
    known: bool,
    ticket: Option<&TicketHash>,
    server: &LoginServer,
) -> Result<(), ApiError> {
    let payload = [
        &[u8::from(known) | if ticket.is_some() { TICKETED } else { 0 }][..],
        &account.0,
        credential,
        ticket.map_or(&[][..], |ticket| &ticket[..]),
        server.to_bytes().as_slice(),
    ]
    .concat();
    put(
        state,
        pending::LOGIN,
        &login,
        &payload,
        Some(account),
        LOGIN_TTL_SECS,
    )
    .await
}

pub struct StartedLogin {
    pub account: AccountId,
    pub credential: CredentialHash,
    pub known: bool,
    pub ticket: Option<TicketHash>,
    pub server: LoginServer,
}

pub async fn take_login(
    state: &AppState,
    login: [u8; LOGIN_ID_LEN],
) -> Result<Option<StartedLogin>, ApiError> {
    let Some(payload) = take(state, pending::LOGIN, &login).await? else {
        return Ok(None);
    };
    login_state(payload.as_bytes())
        .map(Some)
        .ok_or(ApiError::Unauthorized)
}

fn login_state(payload: &[u8]) -> Option<StartedLogin> {
    let (flags, rest) = payload.split_first()?;
    let (account, rest) = rest.split_at_checked(ACCOUNT_ID_LEN)?;
    let account = AccountId(<[u8; ACCOUNT_ID_LEN]>::try_from(account).ok()?);
    let (credential, rest) = rest.split_first_chunk()?;
    let (ticket, server) = if flags & TICKETED == 0 {
        (None, rest)
    } else {
        let (ticket, server) = rest.split_first_chunk()?;
        (Some(*ticket), server)
    };
    Some(StartedLogin {
        account,
        credential: *credential,
        known: flags & 1 == 1,
        ticket,
        server: LoginServer::from_bytes(account, server).ok()?,
    })
}

pub async fn store_enrolment(
    state: &AppState,
    kind: &str,
    login: [u8; LOGIN_ID_LEN],
    enrolment: &PendingEnrolment,
) -> Result<(), ApiError> {
    let _writing = state.writing().await;
    store_enrolment_in(&state.db, state, kind, login, enrolment).await
}

pub async fn store_enrolment_in<'e>(
    db: impl Executor<'e, Database = Any>,
    state: &AppState,
    kind: &str,
    login: [u8; LOGIN_ID_LEN],
    enrolment: &PendingEnrolment,
) -> Result<(), ApiError> {
    let (grant, linked) = match enrolment.grant {
        SessionGrant::Password { credential } => (credential.to_vec(), Some(enrolment.account)),
        SessionGrant::Recovery(claim) => (claim.to_vec(), None),
        SessionGrant::Hosted {
            ticket,
            registration,
            credential,
        } => (
            [
                &[u8::from(ticket == TicketKind::Confirm)][..],
                &registration,
                &credential,
            ]
            .concat(),
            Some(enrolment.account),
        ),
    };
    let payload = Zeroizing::new(
        [
            &enrolment.account.0[..],
            enrolment.session.as_bytes(),
            &grant,
        ]
        .concat(),
    );
    put_in(
        db,
        state,
        kind,
        &login,
        &payload,
        linked,
        ENROLMENT_TTL_SECS,
    )
    .await
}

pub async fn take_enrolment(
    state: &AppState,
    kind: &str,
    login: [u8; LOGIN_ID_LEN],
    action: SessionUse,
) -> Result<Option<PendingEnrolment>, ApiError> {
    let _writing = state.writing().await;
    take_enrolment_in(&state.db, state, kind, login, action).await
}

pub async fn take_enrolment_in<'e>(
    db: impl Executor<'e, Database = Any>,
    state: &AppState,
    kind: &str,
    login: [u8; LOGIN_ID_LEN],
    action: SessionUse,
) -> Result<Option<PendingEnrolment>, ApiError> {
    let Some(payload) = take_in(db, state, kind, &login).await? else {
        return Ok(None);
    };
    let enrolment = enrolment_state(payload.as_bytes()).ok_or(ApiError::Unauthorized)?;
    if !enrolment.grant.allows(action, state.hosted.is_some()) {
        state.enrolments.take(&login);
        return Ok(None);
    }
    Ok(Some(enrolment))
}

fn enrolment_state(payload: &[u8]) -> Option<PendingEnrolment> {
    let (account, rest) = payload.split_at_checked(ACCOUNT_ID_LEN)?;
    let (session, grant) = rest.split_at_checked(SESSION_KEY_LEN)?;
    Some(PendingEnrolment {
        account: AccountId(<[u8; ACCOUNT_ID_LEN]>::try_from(account).ok()?),
        session: SessionKey::from_bytes(<[u8; SESSION_KEY_LEN]>::try_from(session).ok()?),
        grant: match grant {
            claim if claim.len() == 16 => SessionGrant::Recovery(claim.try_into().ok()?),
            [confirm @ (0 | 1), rest @ ..] if rest.len() == 48 => {
                let (registration, credential) = rest.split_first_chunk()?;
                SessionGrant::Hosted {
                    ticket: if *confirm == 1 {
                        TicketKind::Confirm
                    } else {
                        TicketKind::SignIn
                    },
                    registration: *registration,
                    credential: credential.try_into().ok()?,
                }
            }
            credential => SessionGrant::Password {
                credential: credential.try_into().ok()?,
            },
        },
    })
}

pub async fn require_current(
    tx: &mut AnyConnection,
    enrolment: &PendingEnrolment,
) -> Result<(), ApiError> {
    let (credential, registered) = match enrolment.grant {
        SessionGrant::Password { credential } => (Some(credential), true),
        SessionGrant::Recovery(claim) => (None, recovery::claim_open(&mut *tx, claim).await?),
        SessionGrant::Hosted {
            registration,
            credential,
            ..
        } => (
            Some(credential),
            hosted::registration(&mut *tx, enrolment.account).await? == Some(registration),
        ),
    };
    let stored = accounts::login_record(&mut *tx, enrolment.account).await?;
    let current = registered
        && credential.is_none_or(|credential| {
            stored.is_some_and(|(record, _)| credential_hash(&record) == credential)
        });
    if current {
        Ok(())
    } else {
        Err(ApiError::Unauthorized)
    }
}

async fn put(
    state: &AppState,
    kind: &str,
    id: &[u8],
    payload: &[u8],
    account: Option<AccountId>,
    ttl: u64,
) -> Result<(), ApiError> {
    let _writing = state.writing().await;
    put_in(&state.db, state, kind, id, payload, account, ttl).await
}

async fn put_in<'e>(
    db: impl Executor<'e, Database = Any>,
    state: &AppState,
    kind: &str,
    id: &[u8],
    payload: &[u8],
    account: Option<AccountId>,
    ttl: u64,
) -> Result<(), ApiError> {
    let sealed = state
        .sealer
        .seal(kind.as_bytes(), payload)
        .map_err(|_| ApiError::Internal)?;
    let expires_at = now_secs().saturating_add(ttl);
    pending::put(db, kind, id, sealed, account, expires_at).await?;
    Ok(())
}

async fn take(state: &AppState, kind: &str, id: &[u8]) -> Result<Option<Plaintext>, ApiError> {
    let _writing = state.writing().await;
    take_in(&state.db, state, kind, id).await
}

async fn take_in<'e>(
    db: impl Executor<'e, Database = Any>,
    state: &AppState,
    kind: &str,
    id: &[u8],
) -> Result<Option<Plaintext>, ApiError> {
    let Some(sealed) = pending::take(db, kind, id, now_secs()).await? else {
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
    fn a_pending_enrolment_keeps_its_grant() {
        let plain = [[1u8; ACCOUNT_ID_LEN].as_slice(), &[2u8; SESSION_KEY_LEN]].concat();
        let grant = |payload: &[u8]| enrolment_state(payload).map(|state| state.grant);
        let credential = [4u8; 32];
        let password = [plain.as_slice(), &credential].concat();
        assert_eq!(
            grant(&password),
            Some(SessionGrant::Password { credential })
        );
        assert!(enrolment_state(&password[..password.len() - 1]).is_none());
        let claimed = [plain.as_slice(), &[3u8; 16]].concat();
        assert_eq!(grant(&claimed), Some(SessionGrant::Recovery([3u8; 16])));
        for (flag, ticket) in [(0, TicketKind::SignIn), (1, TicketKind::Confirm)] {
            let before_the_update = [plain.as_slice(), &[flag], &[3u8; 16]].concat();
            assert!(enrolment_state(&before_the_update).is_none());
            let hosted = [before_the_update.as_slice(), &credential].concat();
            assert_eq!(
                grant(&hosted),
                Some(SessionGrant::Hosted {
                    ticket,
                    registration: [3u8; 16],
                    credential,
                })
            );
            assert!(enrolment_state(&hosted[..hosted.len() - 2]).is_none());
        }
        let unknown = [plain.as_slice(), &[2], &[3u8; 16], &credential].concat();
        assert!(enrolment_state(&unknown).is_none());
        assert!(enrolment_state(&plain).is_none());
        assert!(enrolment_state(&claimed[..claimed.len() - 1]).is_none());
        assert!(enrolment_state(&plain[..plain.len() - 1]).is_none());
    }

    #[test]
    fn a_session_is_refused_for_everything_its_grant_does_not_name() {
        use SessionUse::{ChangeCredential, DeleteAccount, EnrolDevice, OpenConsole};
        let hosted = |ticket| SessionGrant::Hosted {
            ticket,
            registration: [3; 16],
            credential: [4; 32],
        };
        let password = SessionGrant::Password {
            credential: [4; 32],
        };
        let recovery = SessionGrant::Recovery([3; 16]);
        for action in [EnrolDevice, OpenConsole, ChangeCredential, DeleteAccount] {
            assert!(password.allows(action, false));
            assert!(!password.allows(action, true));
            assert!(recovery.allows(action, false));
            assert_eq!(recovery.allows(action, true), action == ChangeCredential);
            let signs_in = matches!(action, EnrolDevice | OpenConsole);
            assert_eq!(hosted(TicketKind::SignIn).allows(action, true), signs_in);
            assert_eq!(hosted(TicketKind::Confirm).allows(action, true), !signs_in);
            assert!(!hosted(TicketKind::Create).allows(action, true));
            for ticket in [TicketKind::SignIn, TicketKind::Confirm] {
                assert!(!hosted(ticket).allows(action, false));
            }
        }
    }
}
