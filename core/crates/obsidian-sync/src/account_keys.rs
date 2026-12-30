use obsidian_account::{
    AccountId, CredentialChange, LoginClient, LoginOutcome, RegistrationClient,
    RegistrationOutcome, RootKeySlot, SessionKey,
};
use obsidian_crypto::{Argon2Profile, DeviceWrappingKey, RecoveryId, SymmetricKey};
use obsidian_vault::{
    AccountCredential, DeviceId, Rotation, RotationPassword, RotationRecovery, SignInBehind,
    Unlock, VaultError, VaultStore, sign_in_identity_device,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_bytes::{ByteArray, ByteBuf};

use crate::auth::{
    CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
    ErrorBody, HOSTED_TICKET_HEADER, HOSTED_TICKET_LEN, LoginFinishRequest, LoginFinishResponse,
    LoginStartRequest, LoginStartResponse,
};
use crate::cbor::decode_canonical;
use crate::pairing_session::pairing_credential_error;
use crate::session::{HttpRequest, HttpResponse, Session, SessionError, Transport, refused};
use crate::{Client, HttpMethod, SyncError, SyncErrorBody, SyncErrorCode};

const PROFILE: Argon2Profile = Argon2Profile::Standard;
const MAX_AUTH_RESPONSE_LEN: usize = 64 * 1024;
const MAX_KEY_ROUNDS: usize = 3;

pub type HostedTicket = [u8; HOSTED_TICKET_LEN];

pub struct AccountLogin {
    pub account: AccountId,
    pub login: [u8; 16],
    pub session_key: SessionKey,
    pub export_key: obsidian_account::ExportKey,
    pub finished: LoginFinishResponse,
}

impl AccountLogin {
    fn slot(&self) -> Result<RootKeySlot, SyncError> {
        RootKeySlot::from_cbor(&self.finished.server_slot).map_err(|_| SyncError::WrongCredential)
    }

    pub fn root_key(&self) -> Result<SymmetricKey, SyncError> {
        self.slot()?
            .open_server_password(self.account, &self.export_key)
            .map_err(|_| SyncError::WrongCredential)
    }

    pub fn root_epoch(&self) -> Result<u64, SyncError> {
        self.root_key()?;
        Ok(self.slot()?.epoch())
    }

    fn sign_in_device(&self) -> Result<Option<DeviceId>, SyncError> {
        Ok(self
            .finished
            .identity
            .as_ref()
            .map(|identity| sign_in_identity_device(identity))
            .transpose()?
            .map(|(_, device)| device))
    }
}

pub(crate) struct NextCredential<'a> {
    server: &'a str,
    session: (AccountId, [u8; 16], &'a SessionKey),
    pub(crate) credential: AccountCredential<'a>,
    started: Option<RegistrationOutcome>,
    pub(crate) stored: bool,
}

pub struct KeyChange<'a> {
    pub credential: AccountCredential<'a>,
    pub recovery: RotationRecovery<'a>,
    pub device_key: Option<&'a dyn DeviceWrappingKey>,
    pub revoke: Option<DeviceId>,
    pub ticket: Option<&'a HostedTicket>,
}

impl<'a> KeyChange<'a> {
    fn rotation(&self) -> Rotation<'a> {
        Rotation {
            recovery: self.recovery,
            device_key: self.device_key,
            password: Some(RotationPassword::Account(self.credential)),
        }
    }

    fn removes(&self, store: &VaultStore) -> bool {
        self.revokes(store).is_some()
    }

    fn revokes(&self, store: &VaultStore) -> Option<DeviceId> {
        self.revoke.and_then(|device| store.current_device(device))
    }

    fn wanted(
        &self,
        store: &VaultStore,
        server_epoch: u64,
        before: Option<RecoveryId>,
    ) -> Result<bool, VaultError> {
        Ok(match (self.revoke, self.recovery) {
            (Some(_), _) => self.removes(store),
            (None, RotationRecovery::New) => !store.new_recovery_key_waits(before)?,
            (None, RotationRecovery::Replace(key)) => store
                .recovery_target()
                .is_none_or(|(_, current)| current != key.recovery_id()),
            (None, _) => server_epoch >= store.epoch(),
        })
    }
}

impl<T: Transport> Session<T> {
    pub fn login(
        &mut self,
        server: &str,
        account: AccountId,
        credential: AccountCredential<'_>,
        ticket: Option<&HostedTicket>,
    ) -> Result<AccountLogin, SessionError> {
        self.login_again(server, account, credential, ticket, true)
    }

    fn login_again(
        &mut self,
        server: &str,
        account: AccountId,
        credential: AccountCredential<'_>,
        ticket: Option<&HostedTicket>,
        again: bool,
    ) -> Result<AccountLogin, SessionError> {
        let server = server.trim_end_matches('/');
        let (client, request) = LoginClient::start(credential.secret_key, credential.password)
            .map_err(|_| SyncError::WrongCredential)?;
        let mut start = HttpRequest::cbor(
            format!("{server}/v1/auth/opaque/login/start"),
            &LoginStartRequest {
                account: ByteArray::new(account.0),
                request: ByteBuf::from(request),
            },
        );
        if let Some(ticket) = ticket {
            start.headers.push((
                HOSTED_TICKET_HEADER,
                data_encoding::BASE64URL_NOPAD.encode(ticket),
            ));
        }
        let started: LoginStartResponse = self.auth_reply(start)?;
        let outcome = finish_login(client, account, &started.profile, &started.response)?;
        let finished = match self.auth_reply(HttpRequest::cbor(
            format!("{server}/v1/auth/opaque/login/finish"),
            &LoginFinishRequest {
                login: started.login,
                finalization: ByteBuf::from(outcome.finalization),
            },
        )) {
            Err(SessionError::Sync(SyncError::WrongCredential)) if again => {
                return self.login_again(server, account, credential, ticket, false);
            }
            finished => finished?,
        };
        Ok(AccountLogin {
            account,
            login: started.login.into_array(),
            session_key: outcome.session_key,
            export_key: outcome.export_key,
            finished,
        })
    }

    pub fn change_credential(
        &mut self,
        server: &str,
        session: (AccountId, [u8; 16], &SessionKey),
        root: (&SymmetricKey, u64),
        credential: AccountCredential<'_>,
    ) -> Result<(), SessionError> {
        let mut next = NextCredential {
            server: server.trim_end_matches('/'),
            session,
            credential,
            started: None,
            stored: false,
        };
        self.store_credential(&mut next, root)
    }

    fn store_credential(
        &mut self,
        next: &mut NextCredential<'_>,
        root: (&SymmetricKey, u64),
    ) -> Result<(), SessionError> {
        let request = self.finish_credential(next, root)?;
        let response = self.send(HttpRequest::cbor(
            format!("{}/v1/auth/opaque/change/finish", next.server),
            &request,
        ))?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(auth_refused(&response))
        }
    }

    fn start_credential(
        &mut self,
        next: &NextCredential<'_>,
    ) -> Result<RegistrationOutcome, SessionError> {
        let invalid = |_| SyncError::InvalidField;
        let (account, login, _) = next.session;
        let (client, request) =
            RegistrationClient::start(next.credential.secret_key, next.credential.password)
                .map_err(invalid)?;
        let started: CredentialChangeStartResponse = self.auth_reply(HttpRequest::cbor(
            format!("{}/v1/auth/opaque/change/start", next.server),
            &CredentialChangeStartRequest {
                login: ByteArray::new(login),
                request: ByteBuf::from(request),
            },
        ))?;
        Ok(client
            .finish(account, PROFILE, &started.response)
            .map_err(invalid)?)
    }

    pub(crate) fn finish_credential(
        &mut self,
        next: &mut NextCredential<'_>,
        (root_key, epoch): (&SymmetricKey, u64),
    ) -> Result<CredentialChangeFinishRequest, SessionError> {
        let (account, login, session_key) = next.session;
        let outcome = match &next.started {
            Some(outcome) => outcome,
            None => {
                let outcome = self.start_credential(next)?;
                next.started.insert(outcome)
            }
        };
        let server_slot =
            RootKeySlot::seal_server_password(account, epoch, root_key, &outcome.export_key)
                .map_err(|_| SyncError::InvalidField)?
                .to_cbor();
        let mac = CredentialChange {
            account,
            login,
            profile: PROFILE,
            upload: &outcome.upload,
            server_slot: &server_slot,
        }
        .authenticate(session_key);
        Ok(CredentialChangeFinishRequest {
            mac: ByteArray::new(mac),
            login: ByteArray::new(login),
            upload: ByteBuf::from(outcome.upload.clone()),
            profile: PROFILE.name().to_owned(),
            server_slot: ByteBuf::from(server_slot),
        })
    }

    fn takes_both_at_once(&mut self, server: &str) -> Result<bool, SessionError> {
        let response = self.send(HttpRequest {
            method: HttpMethod::Post,
            url: format!("{server}/v1/key-changes"),
            headers: Vec::new(),
            body: Vec::new(),
        })?;
        Ok(match response.status {
            404 | 405 | 501 => false,
            429 | 500.. => return Err(refused(&response)),
            _ => SyncErrorBody::from_cbor(&response.body).is_ok(),
        })
    }

    pub fn change_account_keys(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        change: &KeyChange<'_>,
    ) -> Result<(), SessionError> {
        if change.revokes(store) == Some(store.device_id()) {
            return Err(SyncError::NotRemovable.into());
        }
        store
            .reauthenticate(Unlock::Account(change.credential))
            .map_err(pairing_credential_error)?;
        let rotation = change.rotation();
        store
            .rotation_seals(&rotation)
            .map_err(pairing_credential_error)?;
        let server = store
            .linked_server()
            .ok_or(SyncError::InvalidField)?
            .trim_end_matches('/')
            .to_owned();
        let at_once = self.takes_both_at_once(&server)?;
        let account = AccountId(client.state().account().0);
        let mut ticket = change.ticket;
        let mut removed = false;
        let before = store.recovery_target().map(|(_, current)| current);
        for _ in 0..MAX_KEY_ROUNDS {
            let pending = store.pending_linked_epoch()?.is_some();
            if !pending {
                self.sync_for_write(client, store)?;
                if !change.removes(store)
                    && change.revoke.is_some_and(|wanted| {
                        !store.devices().iter().any(|one| one.device == wanted)
                    })
                {
                    return Err(VaultError::NotFound.into());
                }
            }
            let login = match self.login(&server, account, change.credential, ticket.take()) {
                Err(SessionError::Sync(SyncError::WrongCredential)) => {
                    if self.resume_landing(client, store, &mut None)? {
                        let removed = store.pending_revocation()?;
                        store.set_sign_in_behind(Some(SignInBehind { removed }))?;
                        self.complete_key_rotation(client, store, rotation)?;
                    } else if pending {
                        self.pull(client, store)?;
                    }
                    let behind = store.sign_in_behind()?.is_some();
                    return Err(match (behind, change.revoke, change.removes(store)) {
                        (true, _, false) => SyncError::PasswordChangedElsewhere,
                        (false, Some(_), false) => SyncError::AlreadyRemoved,
                        _ => SyncError::PasswordOutdated,
                    }
                    .into());
                }
                login => login?,
            };
            let server_epoch = login.root_epoch()?;
            let mut next = NextCredential {
                server: &server,
                session: (account, login.login, &login.session_key),
                credential: change.credential,
                started: None,
                stored: false,
            };
            let mut with = at_once.then_some(&mut next);
            let unchecked = match self.check_sign_in_identity(client, store, &login, &mut with) {
                Err(SessionError::Contended | SessionError::Sync(SyncError::WrongCredential)) => {
                    continue;
                }
                checked => checked?,
            };
            let sign_in = login.sign_in_device()?;
            let removing = change.removes(store);
            let landed = if pending || change.wanted(store, server_epoch, before)? {
                let revoke = change.revokes(store).or(change.revoke);
                match self.land_keys(client, store, rotation, (sign_in, revoke), &mut with) {
                    Ok(()) => true,
                    Err(
                        SessionError::Contended
                        | SessionError::Sync(SyncError::Vault(VaultError::NotFound)),
                    ) if change.revoke.is_some() => {
                        if change.removes(store) {
                            continue;
                        }
                        false
                    }
                    Err(
                        SessionError::Contended | SessionError::Sync(SyncError::WrongCredential),
                    ) => continue,
                    Err(error) => return Err(error),
                }
            } else {
                false
            };
            if !next.stored {
                let (root_key, epoch) = store.next_account_root_key(change.credential)?;
                if server_epoch < epoch {
                    match self.store_credential(&mut next, (&root_key, epoch)) {
                        Err(SessionError::Sync(SyncError::WrongCredential))
                            if change.revoke.is_some() && !landed =>
                        {
                            return Err(SyncError::AlreadyRemoved.into());
                        }
                        Err(SessionError::Sync(SyncError::WrongCredential)) => continue,
                        changed => changed?,
                    }
                }
            }
            store.set_sign_in_behind(None)?;
            if landed {
                self.complete_key_rotation(client, store, rotation)?;
            }
            removed |= removing && landed && !change.removes(store);
            if let Some(stored) = unchecked
                && !store.holds_sign_in_identity(stored)?
            {
                continue;
            }
            let settled = match (change.revoke, change.recovery) {
                (None, RotationRecovery::Entered(_) | RotationRecovery::None) => true,
                _ => !change.wanted(store, server_epoch, before)?,
            };
            if settled {
                return match change.revoke {
                    Some(_) if !removed => Err(SyncError::AlreadyRemoved.into()),
                    _ => Ok(()),
                };
            }
        }
        Err(SessionError::Contended)
    }

    pub(crate) fn auth_reply<R: Serialize + DeserializeOwned>(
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

pub(crate) fn finish_login(
    client: LoginClient,
    account: AccountId,
    profile: &str,
    response: &[u8],
) -> Result<LoginOutcome, SyncError> {
    let profile = Argon2Profile::from_name(profile).ok_or(SyncError::UnsupportedSuite)?;
    client
        .finish(account, profile, response)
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
