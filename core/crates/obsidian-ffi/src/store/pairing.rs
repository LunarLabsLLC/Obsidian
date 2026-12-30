use obsidian_sync::session::{
    HttpRequest, HttpResponse, Session as SyncSession, SessionError, Transport,
};
use obsidian_sync::{PairingApproval, PairingJoin, validate_server_url};

use super::auth::PROFILE;
use super::sync::{fetch_server_info, now_ms, send, wire_error};
use super::*;

#[derive(uniffi::Object)]
pub struct PairingOffer {
    request: SecretBytes,
    expires_at: u64,
    cancelled: AtomicBool,
    join: Mutex<PairingJoin>,
}

#[derive(uniffi::Record)]
pub struct PairedAccount {
    pub account_id: String,
    pub secret_key: SecretBytes,
}

struct OfferWire<'a> {
    transport: &'a dyn SyncTransport,
    cancelled: &'a AtomicBool,
    failure: Option<ObsidianError>,
}

impl Transport for OfferWire<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(SessionError::Unreachable);
        }
        match send(self.transport, request.into()) {
            Ok(response) => Ok(HttpResponse {
                status: response.status,
                body: response.body,
            }),
            Err(error) => {
                self.failure = Some(error);
                Err(SessionError::Unreachable)
            }
        }
    }
}

fn clock() -> u64 {
    now_ms().unwrap_or(u64::MAX)
}

impl PairingOffer {
    fn run<T>(
        &self,
        transport: &dyn SyncTransport,
        run: impl FnOnce(&mut PairingJoin, &mut SyncSession<OfferWire<'_>>) -> Result<T, SessionError>,
    ) -> Result<T, ObsidianError> {
        let mut join = self.join.lock().map_err(|_| ObsidianError::Internal)?;
        let mut session = SyncSession::new(OfferWire {
            transport,
            cancelled: &self.cancelled,
            failure: None,
        });
        let result = run(&mut join, &mut session);
        if self.cancelled.load(Ordering::SeqCst) {
            join.end();
            return Err(ObsidianError::PairingUsed);
        }
        result.map_err(|error| wire_error(error, session.transport.failure.take()))
    }
}

#[uniffi::export]
impl PairingOffer {
    pub fn qr(&self) -> SecretBytes {
        SecretBytes::from(self.request.bytes().to_vec())
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at
    }

    pub fn pairing_code(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Option<String>, ObsidianError> {
        self.run(transport.as_ref(), |join, session| {
            Ok(join.code(session, clock)?.map(|code| code.formatted()))
        })
    }

    pub fn approved_account(
        &self,
        password: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Option<PairedAccount>, ObsidianError> {
        let password = password.text()?;
        let approved = self.run(transport.as_ref(), |join, session| {
            join.account(session, password, clock)
        })?;
        Ok(approved.map(|(account, secret_key)| PairedAccount {
            account_id: hex(&account.0),
            secret_key: SecretBytes::from(secret_key.encode(account).as_bytes().to_vec()),
        }))
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut join) = self.join.try_lock() {
            join.end();
        }
    }
}

#[uniffi::export]
pub fn pairing_offer(
    server_url: String,
    transport: Arc<dyn SyncTransport>,
) -> Result<Arc<PairingOffer>, ObsidianError> {
    let server = server_url.trim_end_matches('/').to_owned();
    validate_server_url(&server)?;
    let info = fetch_server_info(&server, |request| send(transport.as_ref(), request))?;
    let join = PairingJoin::new(server, &info, now_ms()?)?;
    Ok(Arc::new(PairingOffer {
        request: SecretBytes::from(join.request().as_bytes().to_vec()),
        expires_at: join.expires_at(),
        cancelled: AtomicBool::new(false),
        join: Mutex::new(join),
    }))
}

#[uniffi::export]
pub fn pairing_accept(
    offer: Arc<PairingOffer>,
    transport: Arc<dyn SyncTransport>,
    destination: Arc<ObsidianStore>,
) -> Result<(), ObsidianError> {
    destination.open_with(true, |_| {
        if destination.exists() {
            return Err(VaultError::AlreadyExists.into());
        }
        let paired = offer.run(transport.as_ref(), |join, session| {
            join.finish(session, clock)
        })?;
        let mut store = paired.pairing.install(
            &destination.path,
            Protection::Account(
                AccountCredential {
                    secret_key: &paired.secret_key,
                    password: &paired.password,
                },
                PROFILE,
            ),
            destination.bound_anchor(),
        )?;
        if offer.cancelled.load(Ordering::SeqCst) {
            store.discard();
            return Err(ObsidianError::PairingUsed);
        }
        let _ = destination.name_new_device(&mut store);
        Session::new(store, None)
    })
}

#[derive(uniffi::Object)]
pub struct PairingScan {
    device: String,
    needs_code: bool,
    approval: Mutex<PairingApproval>,
}

impl PairingScan {
    fn approval(&self) -> Result<MutexGuard<'_, PairingApproval>, ObsidianError> {
        self.approval.lock().map_err(|_| ObsidianError::Internal)
    }
}

#[uniffi::export]
impl PairingScan {
    pub fn device_id(&self) -> String {
        self.device.clone()
    }

    pub fn needs_code(&self) -> bool {
        self.needs_code
    }

    pub fn cancel(&self) -> Result<Option<String>, ObsidianError> {
        Ok(self.approval()?.end().map(|device| hex(&device.0)))
    }
}

#[uniffi::export]
impl ObsidianStore {
    pub fn pairing_scan(
        &self,
        qr: SecretBytes,
        secret_key: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Arc<PairingScan>, ObsidianError> {
        self.with_released_write(|session| {
            let store = &mut session.store;
            let account = VaultStore::account_id(&self.path)?.ok_or(ObsidianError::NotAllowed)?;
            let secret_key = SecretKey::parse(secret_key.text()?.trim(), account)
                .map_err(|_| ObsidianError::SecretKeyMismatch)?;
            let server = store
                .linked_server()
                .ok_or(ObsidianError::NotAllowed)?
                .to_owned();
            let info = fetch_server_info(&server, |request| {
                self.send_sync(transport.as_ref(), request)
            })?;
            let request = qr.text()?;
            let approval = self.over_sync(store, transport.as_ref(), |sync, client, store| {
                PairingApproval::start(sync, client, store, request, &info, &secret_key, clock)
            })?;
            Ok(Arc::new(PairingScan {
                device: hex(&approval.device().0),
                needs_code: approval.needs_code(),
                approval: Mutex::new(approval),
            }))
        })
    }

    pub fn pairing_scan_ready(
        &self,
        scan: Arc<PairingScan>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<bool, ObsidianError> {
        self.with_released_write(|session| {
            let mut approval = scan.approval()?;
            self.over_sync(
                &mut session.store,
                transport.as_ref(),
                |sync, client, store| approval.ready(sync, client, store, clock),
            )
        })
    }

    pub fn pairing_confirm(
        &self,
        scan: Arc<PairingScan>,
        typed_code: Option<String>,
        credential: Credential,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            require_hardware(session, &credential)?;
            let store = &mut session.store;
            let mut approval = scan.approval()?;
            let approved = with_credential(&self.path, credential, |unlock| {
                self.over_sync(store, transport.as_ref(), |sync, client, store| {
                    approval.approve(sync, client, store, typed_code.as_deref(), unlock, clock)
                })
            });
            if let Err(error) = approved {
                return Err(match error {
                    ObsidianError::NotFound if !scan.needs_code => {
                        ObsidianError::PairingUnconfirmed
                    }
                    ObsidianError::SyncTransport | ObsidianError::NotFound if approval.added() => {
                        ObsidianError::PairingIncomplete
                    }
                    error => error,
                });
            }
            self.over_sync(store, transport.as_ref(), |sync, client, store| {
                approval.publish(sync, client, store, clock)
            })
            .map_err(|error| match error {
                ObsidianError::PairingExpired
                | ObsidianError::PairingUnconfirmed
                | ObsidianError::Internal
                | ObsidianError::SyncHttp { status: 409 } => error,
                _ => ObsidianError::PairingIncomplete,
            })
        })
    }
}
