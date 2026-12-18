use obsidian_account::{
    AccountId, DeviceEnrolment, DeviceKind, ExportKey, LoginClient, RegistrationClient,
    RootKeySlot, SecretKey, SessionKey,
};
use obsidian_crypto::{Argon2Profile, RecoveryId, SealingPublicKey, SigningKey, SymmetricKey};
use obsidian_sync::auth::{
    AccountDeletionStatus, EnrolDeviceRequest, EnrolDeviceResponse, LoginFinishRequest,
    LoginFinishResponse, LoginStartRequest, LoginStartResponse, RegisterFinishRequest,
    RegisterFinishResponse, RegisterStartRequest, RegisterStartResponse, account_deletion_request,
    cancel_account_deletion_request, normalize_email, schedule_account_deletion_request,
};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{
    HttpRequest, HttpResponse, PROOF_HEADER, Session as SyncSession, SessionError, Transport,
};
use obsidian_sync::{
    Client, MAX_COMMIT_REQUEST_LEN, RegistryResponse, RequestProof, SignIn, SignInSetup,
    validate_server_url,
};
use obsidian_vault::{AccountCredential, Protection, Unlock, VaultError};
use serde_bytes::{ByteArray, ByteBuf};

use super::sync::{fetch_server_info, now_ms, sync_method};
use super::*;

const PROFILE: Argon2Profile = Argon2Profile::Standard;
const MAX_DELETION_STATUS_LEN: usize = 64 * 1024;

struct PlainWire<'a> {
    transport: &'a dyn SyncTransport,
    failure: Option<ObsidianError>,
}

impl<'a> PlainWire<'a> {
    fn new(transport: &'a dyn SyncTransport) -> Self {
        Self {
            transport,
            failure: None,
        }
    }

    fn post_cbor<Req, Res>(
        &mut self,
        server: &str,
        path: &str,
        body: &Req,
    ) -> Result<Res, ObsidianError>
    where
        Req: serde::Serialize,
        Res: serde::Serialize + serde::de::DeserializeOwned,
    {
        let response = self.send_raw(SyncRequest {
            method: SyncMethod::Post,
            url: format!("{server}{path}"),
            body: encode(body),
            proof: None,
            mailbox_read_secret: None,
        })?;
        let bytes = check_ok(&response)?;
        decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN).map_err(|_| ObsidianError::InvalidData)
    }

    fn send_raw(&mut self, request: SyncRequest) -> Result<SyncResponse, ObsidianError> {
        self.transport
            .send(request)
            .map_err(|_| ObsidianError::SyncTransport)
    }
}

impl Transport for PlainWire<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        let proof = request
            .headers
            .iter()
            .find(|(name, _)| *name == PROOF_HEADER)
            .map(|(_, value)| value.clone());
        let request = SyncRequest {
            method: sync_method(request.method),
            url: request.url,
            body: request.body,
            proof,
            mailbox_read_secret: None,
        };
        match self.transport.send(request) {
            Ok(response) => Ok(HttpResponse {
                status: response.status,
                body: response.body,
            }),
            Err(_) => {
                self.failure = Some(ObsidianError::SyncTransport);
                Err(SessionError::Unreachable)
            }
        }
    }
}

struct OpaqueLogin {
    account: AccountId,
    login: [u8; 16],
    session_key: SessionKey,
    export_key: ExportKey,
    finished: LoginFinishResponse,
}

impl OpaqueLogin {
    fn root_key(&self) -> Result<SymmetricKey, ObsidianError> {
        RootKeySlot::from_cbor(&self.finished.server_slot)
            .and_then(|slot| slot.open_server_password(self.account, &self.export_key))
            .map_err(|_| ObsidianError::WrongCredential)
    }
}

struct RegistrationInput<'a> {
    email: Option<&'a str>,
    account: AccountId,
    epoch: u64,
    root_key: &'a SymmetricKey,
    recovery: (SealingPublicKey, RecoveryId),
}

fn check_ok(response: &SyncResponse) -> Result<&[u8], ObsidianError> {
    if response.body.len() > MAX_COMMIT_REQUEST_LEN {
        return Err(ObsidianError::InvalidData);
    }
    if !(200..300).contains(&response.status) {
        return Err(ObsidianError::SyncHttp {
            status: response.status,
        });
    }
    Ok(&response.body)
}

fn check_http_ok(response: HttpResponse) -> Result<Vec<u8>, ObsidianError> {
    if response.body.len() > MAX_COMMIT_REQUEST_LEN {
        return Err(ObsidianError::InvalidData);
    }
    if !(200..300).contains(&response.status) {
        return Err(ObsidianError::SyncHttp {
            status: response.status,
        });
    }
    Ok(response.body)
}

fn register_opaque(
    wire: &mut PlainWire<'_>,
    server: &str,
    registration: &RegistrationInput<'_>,
    secret_key: &SecretKey,
    password: &str,
) -> Result<(), ObsidianError> {
    let account = registration.account;
    let (client, request) =
        RegistrationClient::start(secret_key, password).map_err(|_| ObsidianError::InvalidInput)?;
    let started: RegisterStartResponse = wire.post_cbor(
        server,
        "/v1/auth/opaque/register/start",
        &RegisterStartRequest {
            email: registration.email.map(str::to_owned),
            account: Some(ByteArray::new(account.0)),
            request: ByteBuf::from(request),
        },
    )?;
    if started.account.into_array() != account.0 {
        return Err(ObsidianError::SyncIntegrity);
    }
    let outcome = client
        .finish(account, PROFILE, &started.response)
        .map_err(|_| ObsidianError::SyncIntegrity)?;
    let server_slot = RootKeySlot::seal_server_password(
        account,
        registration.epoch,
        registration.root_key,
        &outcome.export_key,
    )
    .map_err(|_| ObsidianError::Internal)?;
    let (recovery_public, recovery_id) = &registration.recovery;
    let recovery_slot = RootKeySlot::seal_recovery(
        account,
        registration.epoch,
        registration.root_key,
        recovery_public,
        recovery_id,
    )
    .map_err(|_| ObsidianError::Internal)?;
    let _: RegisterFinishResponse = wire.post_cbor(
        server,
        "/v1/auth/opaque/register/finish",
        &RegisterFinishRequest {
            upload: ByteBuf::from(outcome.upload),
            account: ByteArray::new(account.0),
            profile: PROFILE.name().to_owned(),
            server_slot: ByteBuf::from(server_slot.to_cbor()),
            recovery_slot: ByteBuf::from(recovery_slot.to_cbor()),
        },
    )?;
    Ok(())
}

fn login_opaque(
    wire: &mut PlainWire<'_>,
    server: &str,
    account: AccountId,
    secret_key: &SecretKey,
    password: &str,
) -> Result<OpaqueLogin, ObsidianError> {
    let (client, request) =
        LoginClient::start(secret_key, password).map_err(|_| ObsidianError::WrongCredential)?;
    let started: LoginStartResponse = wire.post_cbor(
        server,
        "/v1/auth/opaque/login/start",
        &LoginStartRequest {
            account: ByteArray::new(account.0),
            request: ByteBuf::from(request),
        },
    )?;
    let profile = Argon2Profile::from_name(&started.profile).ok_or(ObsidianError::Unsupported)?;
    let outcome = client
        .finish(account, profile, &started.response)
        .map_err(|_| ObsidianError::WrongCredential)?;
    let finished: LoginFinishResponse = wire.post_cbor(
        server,
        "/v1/auth/opaque/login/finish",
        &LoginFinishRequest {
            login: started.login,
            finalization: ByteBuf::from(outcome.finalization),
        },
    )?;
    Ok(OpaqueLogin {
        account,
        login: started.login.into_array(),
        session_key: outcome.session_key,
        export_key: outcome.export_key,
        finished,
    })
}

fn enrol_device(
    wire: &mut PlainWire<'_>,
    server: &str,
    login: &OpaqueLogin,
) -> Result<(SigningKey, [u8; 16]), ObsidianError> {
    let key = SigningKey::from_seed(SymmetricKey::generate()?);
    let (mac, signature) = DeviceEnrolment {
        account: login.account,
        login: login.login,
        signing_key: key.verifying_key(),
        kind: DeviceKind::Native,
    }
    .authenticate(&login.session_key, &key)
    .map_err(|_| ObsidianError::Internal)?;
    let enrolled: EnrolDeviceResponse = wire.post_cbor(
        server,
        "/v1/auth/devices",
        &EnrolDeviceRequest {
            mac: ByteArray::new(mac),
            kind: DeviceKind::Native.name().to_owned(),
            login: ByteArray::new(login.login),
            signature: ByteArray::new(signature.to_bytes()),
            signing_key: ByteArray::new(key.verifying_key().to_bytes()),
        },
    )?;
    Ok((key, enrolled.device.into_array()))
}

fn stamp_now() -> Result<obsidian_sync::RequestStamp, ObsidianError> {
    Ok(obsidian_sync::RequestStamp {
        now_secs: now_ms()? / 1000,
        jti: obsidian_crypto::random_bytes()?,
    })
}

pub(super) fn sign_up_server(
    obsidian: &ObsidianStore,
    server_url: String,
    email: Option<String>,
    secret_key: SecretBytes,
    password: SecretBytes,
    transport: Arc<dyn SyncTransport>,
) -> Result<AccountSignUpResult, ObsidianError> {
    let server = server_url.trim_end_matches('/').to_owned();
    validate_server_url(&server)?;
    let email = match email {
        Some(raw) => Some(normalize_email(&raw).ok_or(ObsidianError::InvalidInput)?),
        None => None,
    };
    let account = VaultStore::account_id(&obsidian.path)?.ok_or(ObsidianError::InvalidInput)?;
    let secret_key = SecretKey::parse(secret_key.text()?.trim(), account)
        .map_err(|_| ObsidianError::WrongCredential)?;
    let password_text = password.text()?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password: password_text,
    };

    obsidian.with_released_write(|session| {
        let store = &mut session.store;
        let pinned = store.linked_server().map(str::to_owned);
        if let Some(pinned) = pinned.as_deref()
            && pinned != server
        {
            return Err(ObsidianError::InvalidInput);
        }

        let mut wire = PlainWire::new(transport.as_ref());
        if pinned.is_none() {
            let (root_key, epoch) = store.account_root_key(credential)?;
            let recovery = store
                .recovery_target()
                .ok_or(ObsidianError::NoRecoveryKey)?;
            register_opaque(
                &mut wire,
                &server,
                &RegistrationInput {
                    email: email.as_deref(),
                    account,
                    epoch,
                    root_key: &root_key,
                    recovery,
                },
                credential.secret_key,
                credential.password,
            )?;
        }

        let login = login_opaque(
            &mut wire,
            &server,
            account,
            credential.secret_key,
            credential.password,
        )?;
        let mut client = match pinned {
            Some(_) => Client::open(store)?,
            None => {
                let info = fetch_server_info(&server, |req| wire.send_raw(req))?;
                Client::turn_on_sync(store, &server, info.receipt_key)?
            }
        };

        let mut sync_session = SyncSession::new(PlainWire::new(transport.as_ref()));
        if client.state().registry_receipt().is_none() {
            let mut enrol_wire = PlainWire::new(transport.as_ref());
            let (owner_key, owner_device) = enrol_device(&mut enrol_wire, &server, &login)?;
            sync_session
                .register(&mut client, store, |request| {
                    let stamp = obsidian_sync::session::stamp()?;
                    Ok(RequestProof::sign(
                        &owner_key,
                        request.method,
                        &request.url,
                        stamp.now_secs,
                        stamp.jti,
                        &request.body,
                        obsidian_vault::AccountId(account.0),
                        obsidian_vault::DeviceId(owner_device),
                    )?
                    .to_header())
                })
                .map_err(|error| {
                    sync_session
                        .transport
                        .failure
                        .take()
                        .unwrap_or_else(|| error.into())
                })?;
        }
        sync_session.push(&mut client, store).map_err(|error| {
            sync_session
                .transport
                .failure
                .take()
                .unwrap_or_else(|| error.into())
        })?;

        if login.finished.identity.is_none() {
            let setup =
                SignInSetup::prepare(&client, store, Unlock::Account(credential), stamp_now()?)?;
            let appended = check_http_ok(
                sync_session
                    .send(HttpRequest::from_client(setup.request()))
                    .map_err(|error| {
                        sync_session
                            .transport
                            .failure
                            .take()
                            .unwrap_or_else(|| error.into())
                    })?,
            )?;
            let upload = setup.accept(&mut client, store, &appended, stamp_now()?)?;
            check_http_ok(
                sync_session
                    .send(HttpRequest::from_client(&upload))
                    .map_err(|error| {
                        sync_session
                            .transport
                            .failure
                            .take()
                            .unwrap_or_else(|| error.into())
                    })?,
            )?;
        }

        Ok(AccountSignUpResult {
            server_url: server,
            account_id: hex(&account.0),
            email,
        })
    })
}

pub(super) fn sign_in_server(
    obsidian: &ObsidianStore,
    server_url: String,
    account_id: String,
    secret_key: SecretBytes,
    password: SecretBytes,
    profile: PasswordProfile,
    transport: Arc<dyn SyncTransport>,
) -> Result<String, ObsidianError> {
    let server = server_url.trim_end_matches('/').to_owned();
    validate_server_url(&server)?;
    let account = AccountId::parse(&account_id).ok_or(ObsidianError::InvalidInput)?;
    let secret_key = SecretKey::parse(secret_key.text()?.trim(), account)
        .map_err(|_| ObsidianError::WrongCredential)?;
    let password_text = password.text()?;

    obsidian.open_with(true, || {
        if obsidian.exists() {
            return Err(VaultError::AlreadyExists.into());
        }
        let mut wire = PlainWire::new(transport.as_ref());
        let login = login_opaque(&mut wire, &server, account, &secret_key, password_text)?;
        let root_key = login.root_key()?;
        let identity = login
            .finished
            .identity
            .as_deref()
            .ok_or(ObsidianError::InvalidData)?;
        let sign_in = SignIn::new(
            server.clone(),
            obsidian_vault::AccountId(account.0),
            root_key,
            identity,
            login.finished.recovery.clone().map(ByteBuf::into_vec),
            now_ms()?,
        )?;
        let mut sync_session = SyncSession::new(PlainWire::new(transport.as_ref()));
        let registry_response = check_http_ok(
            sync_session
                .send(HttpRequest::from_proof(
                    &sign_in.registry_request(stamp_now()?)?,
                ))
                .map_err(|error| {
                    sync_session
                        .transport
                        .failure
                        .take()
                        .unwrap_or_else(|| error.into())
                })?,
        )?;
        let registry = RegistryResponse::from_cbor(&registry_response)?;
        let append = sign_in.append(registry.entries, stamp_now()?)?;
        let appended = check_http_ok(sync_session.send(append.request().clone()).map_err(
            |error| {
                sync_session
                    .transport
                    .failure
                    .take()
                    .unwrap_or_else(|| error.into())
            },
        )?)?;
        let verified = sync_session
            .join(append.accept(&appended)?, now_ms()?)
            .map_err(|error| {
                sync_session
                    .transport
                    .failure
                    .take()
                    .unwrap_or_else(|| error.into())
            })?;
        let anchor = obsidian.bound_anchor();
        let installed = verified.install(
            &obsidian.path,
            Protection::Account(
                AccountCredential {
                    secret_key: &secret_key,
                    password: password_text,
                },
                argon2(profile),
            ),
            anchor,
        )?;
        Ok(Session::new(installed, None))
    })?;
    Ok(server)
}

fn decode_deletion_status(bytes: &[u8]) -> Result<AccountDeletionStatusView, ObsidianError> {
    let status: AccountDeletionStatus =
        decode_canonical(bytes, MAX_DELETION_STATUS_LEN).map_err(|_| ObsidianError::InvalidData)?;
    Ok(AccountDeletionStatusView {
        due_at_unix_seconds: status.due_at,
        blocking_orgs: status
            .blocking_orgs
            .iter()
            .map(|org| hex(&org.into_array()))
            .collect(),
    })
}

pub(super) fn account_deletion_status(
    obsidian: &ObsidianStore,
    transport: Arc<dyn SyncTransport>,
) -> Result<AccountDeletionStatusView, ObsidianError> {
    obsidian.with(|session| {
        if session.store.linked_server().is_none() {
            return Err(ObsidianError::NotAllowed);
        }
        let client = Client::open(&session.store)?;
        let request = account_deletion_request(&client, &session.store, stamp_now()?)?;
        let mut wire = PlainWire::new(transport.as_ref());
        let response = wire.send_raw(SyncRequest::from(&request))?;
        let bytes = check_ok(&response)?;
        decode_deletion_status(bytes)
    })
}

pub(super) fn schedule_account_deletion(
    obsidian: &ObsidianStore,
    secret_key: SecretBytes,
    password: SecretBytes,
    transport: Arc<dyn SyncTransport>,
) -> Result<AccountDeletionStatusView, ObsidianError> {
    let account = VaultStore::account_id(&obsidian.path)?.ok_or(ObsidianError::InvalidInput)?;
    let secret_key = SecretKey::parse(secret_key.text()?.trim(), account)
        .map_err(|_| ObsidianError::WrongCredential)?;
    let password_text = password.text()?;

    obsidian.with(|session| {
        if session.store.linked_server().is_none() {
            return Err(ObsidianError::NotAllowed);
        }
        let client = Client::open(&session.store)?;
        let server = client
            .state()
            .server_pin()
            .ok_or(ObsidianError::NotAllowed)?
            .0
            .trim_end_matches('/')
            .to_owned();
        let mut wire = PlainWire::new(transport.as_ref());
        let login = login_opaque(&mut wire, &server, account, &secret_key, password_text)?;
        let request = schedule_account_deletion_request(
            &client,
            &session.store,
            account,
            login.login,
            &login.session_key,
            stamp_now()?,
        )?;
        let response = wire.send_raw(SyncRequest::from(&request))?;
        if response.status == 409
            && let Ok(view) = decode_deletion_status(&response.body)
            && !view.blocking_orgs.is_empty()
        {
            return Ok(view);
        }
        let bytes = check_ok(&response)?;
        let view = decode_deletion_status(bytes)?;
        if view.due_at_unix_seconds.is_none() {
            return Err(ObsidianError::InvalidData);
        }
        Ok(view)
    })
}

pub(super) fn cancel_account_deletion(
    obsidian: &ObsidianStore,
    transport: Arc<dyn SyncTransport>,
) -> Result<(), ObsidianError> {
    obsidian.with(|session| {
        if session.store.linked_server().is_none() {
            return Err(ObsidianError::NotAllowed);
        }
        let client = Client::open(&session.store)?;
        let request = cancel_account_deletion_request(&client, &session.store, stamp_now()?)?;
        let mut wire = PlainWire::new(transport.as_ref());
        let response = wire.send_raw(SyncRequest::from(&request))?;
        if response.status == 204 {
            return Ok(());
        }
        Err(ObsidianError::SyncHttp {
            status: response.status,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{format_recovery_kit_qr, parse_recovery_kit_qr, verify_secret_key};

    struct FailingTransport;

    impl SyncTransport for FailingTransport {
        fn send(&self, _request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
            Err(SyncTransportError::Failed)
        }
    }

    fn temp_store_path(label: &str) -> (PathBuf, PathBuf) {
        let suffix: [u8; 8] = obsidian_crypto::random_bytes().unwrap();
        let directory =
            std::env::temp_dir().join(format!("obsidian-ffi-auth-{label}-{}", hex(&suffix)));
        let path = directory.join("vault.sqlite");
        (directory, path)
    }

    #[test]
    fn create_account_unlock_with_secret_key_and_recovery_kit_roundtrip() {
        let (directory, path) = temp_store_path("account");
        let store = ObsidianStore::new(path.to_str().unwrap().to_owned());
        let password = b"correct horse battery staple";

        let created = store
            .create_account(
                SecretBytes::from(password.to_vec()),
                PasswordProfile::Constrained,
            )
            .unwrap();
        assert_eq!(created.account_id.len(), 32);
        assert_eq!(
            store.account_id().unwrap().as_deref(),
            Some(created.account_id.as_str())
        );
        let secret_key_bytes = created.secret_key.bytes().to_vec();
        assert!(
            verify_secret_key(
                SecretBytes::from(secret_key_bytes.clone()),
                created.account_id.clone(),
            )
            .is_ok()
        );

        let pending_rk = store
            .pending_new_recovery_key()
            .unwrap()
            .expect("pending recovery key");
        let rk_text = pending_rk.grouped();
        store.finish_new_recovery_key(true).unwrap();

        let qr = format_recovery_kit_qr(
            created.account_id.clone(),
            "https://vault.example".to_owned(),
            SecretBytes::from(secret_key_bytes.clone()),
            SecretBytes::from(rk_text.as_bytes().to_vec()),
        )
        .unwrap();
        let parsed = parse_recovery_kit_qr(qr).unwrap();
        assert_eq!(parsed.account_id, created.account_id);

        store.lock();
        assert!(store.is_locked());

        assert_eq!(
            store.unlock(Credential::Account {
                secret_key: SecretBytes::from(secret_key_bytes.clone()),
                password: SecretBytes::from(b"wrong password".to_vec()),
            }),
            Err(ObsidianError::WrongCredential)
        );
        assert_eq!(
            store.unlock(Credential::Account {
                secret_key: SecretBytes::from(b"S1-INVALID".to_vec()),
                password: SecretBytes::from(password.to_vec()),
            }),
            Err(ObsidianError::WrongCredential)
        );

        store
            .unlock(Credential::Account {
                secret_key: SecretBytes::from(secret_key_bytes.clone()),
                password: SecretBytes::from(password.to_vec()),
            })
            .unwrap();
        assert!(!store.is_locked());

        let transport: Arc<dyn SyncTransport> = Arc::new(FailingTransport);
        assert_eq!(
            store.sign_up_server(
                "http://vault.example.com".to_owned(),
                None,
                SecretBytes::from(secret_key_bytes.clone()),
                SecretBytes::from(password.to_vec()),
                Arc::clone(&transport),
            ),
            Err(ObsidianError::InvalidInput)
        );
        assert_eq!(
            store.sign_up_server(
                "https://vault.example.com".to_owned(),
                Some("not-an-email".to_owned()),
                SecretBytes::from(secret_key_bytes.clone()),
                SecretBytes::from(password.to_vec()),
                Arc::clone(&transport),
            ),
            Err(ObsidianError::InvalidInput)
        );
        assert_eq!(
            store.sign_up_server(
                "https://vault.example.com".to_owned(),
                Some("user@example.com".to_owned()),
                SecretBytes::from(secret_key_bytes),
                SecretBytes::from(password.to_vec()),
                transport,
            ),
            Err(ObsidianError::SyncTransport)
        );

        store.lock();
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn account_deletion_refuses_unlinked_store_and_decodes_status() {
        let (directory, path) = temp_store_path("deletion");
        let store = ObsidianStore::new(path.to_str().unwrap().to_owned());
        let password = b"correct horse battery staple";
        let created = store
            .create_account(
                SecretBytes::from(password.to_vec()),
                PasswordProfile::Constrained,
            )
            .unwrap();
        let secret_key_bytes = created.secret_key.bytes().to_vec();
        let transport: Arc<dyn SyncTransport> = Arc::new(FailingTransport);

        assert_eq!(
            store.account_deletion_status(Arc::clone(&transport)),
            Err(ObsidianError::NotAllowed)
        );
        assert_eq!(
            store.schedule_account_deletion(
                SecretBytes::from(secret_key_bytes),
                SecretBytes::from(password.to_vec()),
                Arc::clone(&transport),
            ),
            Err(ObsidianError::NotAllowed)
        );
        assert_eq!(
            store.cancel_account_deletion(transport),
            Err(ObsidianError::NotAllowed)
        );

        let encoded = encode(&AccountDeletionStatus {
            due_at: Some(1_765_000_000),
            blocking_orgs: vec![ByteArray::new([0xAB; 16])],
        });
        let decoded = decode_deletion_status(&encoded).unwrap();
        assert_eq!(decoded.due_at_unix_seconds, Some(1_765_000_000));
        assert_eq!(decoded.blocking_orgs, vec!["ab".repeat(16)]);

        store.lock();
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn sign_in_server_rejects_invalid_inputs() {
        let (_directory, path) = temp_store_path("signin");
        let store = ObsidianStore::new(path.to_str().unwrap().to_owned());
        let transport: Arc<dyn SyncTransport> = Arc::new(FailingTransport);

        assert_eq!(
            store.sign_in_server(
                "http://vault.example.com".to_owned(),
                "00".repeat(16),
                SecretBytes::from(b"S1-INVALID".to_vec()),
                SecretBytes::from(b"correct horse battery staple".to_vec()),
                PasswordProfile::Constrained,
                Arc::clone(&transport),
            ),
            Err(ObsidianError::InvalidInput)
        );
        assert_eq!(
            store.sign_in_server(
                "https://vault.example.com".to_owned(),
                "not-hex".to_owned(),
                SecretBytes::from(b"S1-INVALID".to_vec()),
                SecretBytes::from(b"correct horse battery staple".to_vec()),
                PasswordProfile::Constrained,
                Arc::clone(&transport),
            ),
            Err(ObsidianError::InvalidInput)
        );
        assert_eq!(
            store.sign_in_server(
                "https://vault.example.com".to_owned(),
                "11".repeat(16),
                SecretBytes::from(b"S1-INVALID".to_vec()),
                SecretBytes::from(b"correct horse battery staple".to_vec()),
                PasswordProfile::Constrained,
                transport,
            ),
            Err(ObsidianError::WrongCredential)
        );
    }
}
