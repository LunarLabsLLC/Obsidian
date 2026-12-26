use obsidian_account::{AccountId, LoginClient, SecretKey};
use obsidian_crypto::Argon2Profile;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use crate::auth::{
    ErrorBody, LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    PasswordCheckRequest, PasswordCheckResponse,
};
use crate::cbor::decode_canonical;
use crate::pairing_session::check_expiry;
use crate::session::{
    HttpRequest, HttpResponse, PROOF_HEADER, Session, SessionError, Transport, refused, stamp,
};
use crate::{
    AccountIdentity, HttpMethod, PairingOffer, PendingPairing, ServerInfo, SyncError,
    SyncErrorCode, VerificationCode, VerifiedPairing,
};

const MAX_AUTH_RESPONSE_LEN: usize = 64 * 1024;

pub struct PairingJoin {
    request: Zeroizing<String>,
    expires_at: u64,
    hosted: bool,
    challenge: Option<Vec<u8>>,
    checked: Option<(SecretKey, Zeroizing<String>)>,
    stage: Stage,
}

enum Stage {
    Offered(Box<PairingOffer>),
    Approved(Box<PendingPairing>),
    Over,
}

pub struct PairedDevice {
    pub pairing: VerifiedPairing,
    pub account: AccountId,
    pub secret_key: SecretKey,
    pub password: Zeroizing<String>,
}

impl PairingJoin {
    pub fn new(server: String, info: &ServerInfo, now_ms: u64) -> Result<Self, SyncError> {
        let offer = PairingOffer::new(server, now_ms, info)?;
        Ok(Self {
            request: offer.qr().to_request()?,
            expires_at: offer.qr().expiry(),
            hosted: info.identity == AccountIdentity::Hosted,
            challenge: None,
            checked: None,
            stage: Stage::Offered(Box::new(offer)),
        })
    }

    pub fn request(&self) -> &str {
        &self.request
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn end(&mut self) {
        self.stage = Stage::Over;
        self.checked = None;
    }

    pub fn code<T: Transport>(
        &mut self,
        session: &mut Session<T>,
        clock: impl Fn() -> u64,
    ) -> Result<Option<VerificationCode>, SessionError> {
        let Stage::Offered(offer) = &mut self.stage else {
            return Err(SyncError::PairingOver.into());
        };
        if let Ok(code) = offer.code() {
            return Ok(Some(code));
        }
        let challenge = match &self.challenge {
            Some(challenge) => challenge,
            None => {
                let read = offer.challenge_read(clock())?;
                let request = HttpRequest::from_mailbox(HttpMethod::Get, read, Vec::new());
                match session.poll(request)? {
                    Some(body) => self.challenge.insert(body),
                    None => return Ok(None),
                }
            }
        };
        let (target, body, code) = offer.reveal(challenge, clock())?;
        let request = HttpRequest::from_mailbox(HttpMethod::Post, target, body);
        let response = session.send(request)?;
        match response.status {
            204 => {}
            409 => {
                self.end();
                return Err(SyncError::PairingOver.into());
            }
            _ => return Err(refused(&response)),
        }
        offer.accept_reveal(response.status, code)?;
        Ok(Some(code))
    }

    pub fn account<T: Transport>(
        &mut self,
        session: &mut Session<T>,
        password: &str,
        clock: impl Fn() -> u64,
    ) -> Result<Option<(AccountId, SecretKey)>, SessionError> {
        if let Stage::Offered(offer) = &self.stage {
            let code = offer.code()?;
            let read = offer.read(code, clock())?;
            let request = HttpRequest::from_mailbox(HttpMethod::Get, read, Vec::new());
            let Some(body) = session.poll(request)? else {
                return Ok(None);
            };
            let Stage::Offered(offer) = std::mem::replace(&mut self.stage, Stage::Over) else {
                return Err(SyncError::PairingOver.into());
            };
            self.stage = Stage::Approved(Box::new(offer.accept(code, &body, clock())?));
        }
        let Stage::Approved(pending) = &self.stage else {
            return Err(SyncError::PairingOver.into());
        };
        let secret_key = pending.secret_key().ok_or(SyncError::NoSecretKey)?;
        let secret_key = SecretKey::from_bytes(*secret_key);
        self.checked = None;
        session.check_password(pending, self.hosted, &secret_key, password, &clock)?;
        self.checked = Some((
            SecretKey::from_bytes(*secret_key.to_bytes()),
            Zeroizing::new(password.to_owned()),
        ));
        Ok(Some((AccountId(pending.account().0), secret_key)))
    }

    pub fn finish<T: Transport>(
        &mut self,
        session: &mut Session<T>,
        clock: impl Fn() -> u64,
    ) -> Result<PairedDevice, SessionError> {
        if self.checked.is_none() {
            return Err(match self.stage {
                Stage::Over => SyncError::PairingOver,
                _ => SyncError::WrongCredential,
            }
            .into());
        }
        let Stage::Approved(pending) = std::mem::replace(&mut self.stage, Stage::Over) else {
            return Err(SyncError::PairingOver.into());
        };
        let account = AccountId(pending.account().0);
        let pairing = match session.try_join(*pending, &clock) {
            Ok(pairing) => pairing,
            Err((pending, error)) => {
                match pending {
                    Some(pending) if may_pass(&error) => self.stage = Stage::Approved(pending),
                    _ => self.end(),
                }
                return Err(error);
            }
        };
        let (secret_key, password) = self.checked.take().ok_or(SyncError::PairingOver)?;
        Ok(PairedDevice {
            pairing,
            account,
            secret_key,
            password,
        })
    }
}

fn may_pass(error: &SessionError) -> bool {
    matches!(
        error,
        SessionError::Unreachable
            | SessionError::Sync(SyncError::HeadAdvanced)
            | SessionError::Refused {
                status: 408 | 409 | 429 | 500..=599,
                ..
            }
    )
}

impl<T: Transport> Session<T> {
    fn check_password(
        &mut self,
        pending: &PendingPairing,
        hosted: bool,
        secret_key: &SecretKey,
        password: &str,
        clock: &impl Fn() -> u64,
    ) -> Result<(), SessionError> {
        check_expiry(pending.offer.qr(), clock())?;
        let account = AccountId(pending.account().0);
        let (client, request) =
            LoginClient::start(secret_key, password).map_err(|_| SyncError::WrongCredential)?;
        let request = ByteBuf::from(request);
        if hosted {
            let path = "/auth/opaque/check";
            let mut http = HttpRequest::cbor(pending.url(path), &PasswordCheckRequest { request });
            let proof = pending.proof(HttpMethod::Post, path, &http.body, clock(), stamp()?)?;
            http.headers.push((PROOF_HEADER, proof.to_header()));
            let answer: PasswordCheckResponse = self.auth_reply(http)?;
            finish_login(client, account, &answer.profile, &answer.response)?;
            return Ok(());
        }
        let started: LoginStartResponse = self.auth_reply(HttpRequest::cbor(
            pending.url("/auth/opaque/login/start"),
            &LoginStartRequest {
                account: ByteArray::new(account.0),
                request,
            },
        ))?;
        let finalization = finish_login(client, account, &started.profile, &started.response)?;
        let _: LoginFinishResponse = self.auth_reply(HttpRequest::cbor(
            pending.url("/auth/opaque/login/finish"),
            &LoginFinishRequest {
                login: started.login,
                finalization: ByteBuf::from(finalization),
            },
        ))?;
        Ok(())
    }

    fn auth_reply<R: Serialize + DeserializeOwned>(
        &mut self,
        request: HttpRequest,
    ) -> Result<R, SessionError> {
        let response = self.send(request)?;
        if response.status != 200 {
            return Err(auth_refused(&response));
        }
        Ok(decode_canonical(&response.body, MAX_AUTH_RESPONSE_LEN)?)
    }
}

fn finish_login(
    client: LoginClient,
    account: AccountId,
    profile: &str,
    response: &[u8],
) -> Result<Vec<u8>, SyncError> {
    let profile = Argon2Profile::from_name(profile).ok_or(SyncError::UnsupportedSuite)?;
    client
        .finish(account, profile, response)
        .map(|outcome| outcome.finalization)
        .map_err(|_| SyncError::WrongCredential)
}

fn auth_refused(response: &HttpResponse) -> SessionError {
    match decode_canonical::<ErrorBody>(&response.body, MAX_AUTH_RESPONSE_LEN) {
        Ok(body) if body.error == "unauthorized" => SyncError::WrongCredential.into(),
        Ok(body) => SessionError::Refused {
            status: response.status,
            code: SyncErrorCode::parse(&body.error).ok(),
        },
        Err(_) => refused(response),
    }
}
