use std::collections::BTreeSet;

use super::*;
use obsidian_sync::hosted::{HOSTED_SERVER, is_foreign_hosted};
use obsidian_sync::session::{
    HttpRequest, HttpResponse, PROOF_HEADER, Session as SyncSession, SessionError, Transport,
};
use obsidian_sync::{
    BreachSource, Client, ClientRequest, CommitsReadResponse, HttpMethod, MAX_COMMIT_REQUEST_LEN,
    MAX_INVITE_LEN, MAX_RECORDS_PER_VAULT, PairingBootstrap, PendingPairing, PushOutcome,
    RegistryResponse, RequestProof, RequestStamp, ServerInfo, SignupMode, SnapshotPageResponse,
    SyncErrorBody, SyncErrorCode, VerifiedPairing, WIRE_VERSION, buffer_history,
    ensure_history_span, ensure_snapshot_capacity, validate_server_url,
};
use obsidian_vault::{DeviceId, VaultId};

#[derive(uniffi::Enum)]
pub enum SyncMethod {
    Get,
    Post,
    Delete,
}

#[derive(uniffi::Record)]
pub struct SyncRequest {
    pub method: SyncMethod,
    pub url: String,
    pub body: Vec<u8>,
    pub proof: Option<String>,
    pub mailbox_read_secret: Option<SecretBytes>,
    #[uniffi(default = None)]
    pub ticket: Option<SecretBytes>,
    #[uniffi(default = false)]
    pub json: bool,
}

pub(super) fn sync_method(method: HttpMethod) -> SyncMethod {
    match method {
        HttpMethod::Post => SyncMethod::Post,
        HttpMethod::Delete => SyncMethod::Delete,
        _ => SyncMethod::Get,
    }
}

impl From<&ClientRequest> for SyncRequest {
    fn from(request: &ClientRequest) -> Self {
        Self {
            method: sync_method(request.method()),
            url: request.url().to_owned(),
            body: request.body().to_vec(),
            proof: request.proof().map(str::to_owned),
            mailbox_read_secret: None,
            ticket: None,
            json: false,
        }
    }
}

impl From<&RequestProof> for SyncRequest {
    fn from(proof: &RequestProof) -> Self {
        Self {
            method: SyncMethod::Get,
            url: proof.htu().to_owned(),
            body: Vec::new(),
            proof: Some(proof.to_header()),
            mailbox_read_secret: None,
            ticket: None,
            json: false,
        }
    }
}

#[derive(uniffi::Record)]
pub struct SyncResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl SyncResponse {
    fn head_moved(&self) -> bool {
        self.status == 409
            && SyncErrorBody::from_cbor(&self.body).is_ok_and(|body| {
                matches!(
                    body.error,
                    SyncErrorCode::HeadMoved | SyncErrorCode::EpochRequired
                )
            })
    }

    fn body_for(&self, statuses: &[u16]) -> Result<&[u8], ObsidianError> {
        if self.body.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(ObsidianError::InvalidData);
        }
        if !statuses.contains(&self.status) {
            if self.status == 410
                && SyncErrorBody::from_cbor(&self.body)
                    .is_ok_and(|body| body.error == SyncErrorCode::AccountGone)
            {
                return Err(ObsidianError::AccountGone);
            }
            if self.status == 403
                && SyncErrorBody::from_cbor(&self.body)
                    .is_ok_and(|body| body.error == SyncErrorCode::AccountBlocked)
            {
                return Err(ObsidianError::AccountBlocked);
            }
            return Err(ObsidianError::SyncHttp {
                status: self.status,
            });
        }
        Ok(&self.body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum SyncTransportError {
    #[error("the sync request failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SyncTransportError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

#[uniffi::export(with_foreign)]
pub trait SyncTransport: Send + Sync {
    fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSignupMode {
    Invite,
    Open,
    Closed,
}

impl From<SignupMode> for SyncSignupMode {
    fn from(mode: SignupMode) -> Self {
        match mode {
            SignupMode::Invite => Self::Invite,
            SignupMode::Open => Self::Open,
            SignupMode::Closed => Self::Closed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncBreachSource {
    HaveIBeenPwned,
    Mirror { url: String },
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncServerInfo {
    pub signup_mode: SyncSignupMode,
    pub breach_source: Option<SyncBreachSource>,
}

pub(super) fn sync_status_of(session: &Session) -> Result<SyncStatus, ObsidianError> {
    let state = session.store.sync_checkpoint()?;
    Ok(SyncStatus {
        account_id: hex(&state.account().0),
        server_url: state.server_pin().map(|(server, _)| server.to_owned()),
        registered: state.registry_receipt().is_some(),
        vaults: state
            .vault_ids()
            .map(|vault| VaultSyncStatus {
                vault_id: hex(&vault.0),
                last_synced_ms: state.receipt(vault).map(|receipt| receipt.time),
            })
            .collect(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncNowOutcome {
    Synced,
    Maintenance { banner: Option<String> },
}

fn maintenance_banner(
    session: &mut SyncSession<LinkedWire<'_>>,
    client: &mut Client,
) -> Option<String> {
    session
        .maintenance_status(client)
        .ok()
        .filter(|status| status.enabled && !status.banner.trim().is_empty())
        .map(|status| status.banner)
}

#[derive(Clone, uniffi::Record)]
pub struct SyncStatus {
    pub account_id: String,
    pub server_url: Option<String>,
    pub registered: bool,
    pub vaults: Vec<VaultSyncStatus>,
}

#[derive(Clone, uniffi::Record)]
pub struct VaultSyncStatus {
    pub vault_id: String,
    pub last_synced_ms: Option<u64>,
}

#[derive(uniffi::Object)]
pub struct PairingOffer {
    state: Mutex<Option<ReceiverPairing>>,
}

enum ReceiverPairing {
    Offered(obsidian_sync::PairingOffer),
    Revealing(
        obsidian_sync::PairingOffer,
        Vec<u8>,
        obsidian_sync::VerificationCode,
    ),
    Pending(Box<PendingPairing>, String),
}

#[uniffi::export]
impl PairingOffer {
    pub fn qr(&self) -> Result<SecretBytes, ObsidianError> {
        let state = self.state.lock().map_err(|_| ObsidianError::Internal)?;
        let offer = match state.as_ref() {
            Some(ReceiverPairing::Offered(offer) | ReceiverPairing::Revealing(offer, _, _)) => {
                offer
            }
            _ => return Err(ObsidianError::PairingUsed),
        };
        let qr = offer.qr();
        Ok(SecretBytes::from(qr.to_cbor()?.to_vec()))
    }

    pub fn pairing_code(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Option<String>, ObsidianError> {
        let mut state = self.state.lock().map_err(|_| ObsidianError::Internal)?;
        let (mut offer, body, code) = match state.as_ref() {
            Some(ReceiverPairing::Offered(offer)) => {
                if let Ok(code) = offer.code() {
                    return Ok(Some(code.formatted()));
                }
                let read = offer.challenge_read(now_ms()?)?;
                let response = send(
                    transport.as_ref(),
                    pairing_bearer(read, SyncMethod::Get, Vec::new()),
                )?;
                if response.status == 404 {
                    return Ok(None);
                }
                let challenge = response.body_for(&[200])?;
                let Some(ReceiverPairing::Offered(mut offer)) = state.take() else {
                    return Err(ObsidianError::Internal);
                };
                let (_, body, code) = offer.reveal(challenge, now_ms()?)?;
                (offer, body, code)
            }
            Some(ReceiverPairing::Revealing(_, _, _)) => {
                let Some(ReceiverPairing::Revealing(offer, body, code)) = state.take() else {
                    return Err(ObsidianError::Internal);
                };
                (offer, body, code)
            }
            _ => return Err(ObsidianError::PairingUsed),
        };
        let reveal = offer.reveal_target(now_ms()?)?;
        let response = match send(
            transport.as_ref(),
            pairing_bearer(reveal, SyncMethod::Post, body.clone()),
        ) {
            Ok(response) => response,
            Err(error) => {
                if transient_sync(error) {
                    *state = Some(ReceiverPairing::Revealing(offer, body, code));
                }
                return Err(error);
            }
        };
        if response.status == 409 {
            return Err(ObsidianError::PairingUsed);
        }
        if let Err(error) = response.body_for(&[204]) {
            if transient_sync(error) {
                *state = Some(ReceiverPairing::Revealing(offer, body, code));
            }
            return Err(error);
        }
        offer.accept_reveal(response.status, code)?;
        *state = Some(ReceiverPairing::Offered(offer));
        Ok(Some(code.formatted()))
    }
}

#[derive(uniffi::Object)]
pub struct PairingScan {
    qr: Vec<u8>,
    state: Mutex<Option<SenderPairing>>,
}

enum SenderPairing {
    Scanned(Box<obsidian_sync::PairingScan>),
    Appended(String),
    Confirmed(Box<obsidian_sync::PairingMailbox>, String),
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CheckedServer {
    pub server_url: String,
    pub built_in: bool,
    pub signup_mode: SyncSignupMode,
}

#[uniffi::export]
pub fn check_server(
    server_url: String,
    transport: Arc<dyn SyncTransport>,
) -> Result<CheckedServer, ObsidianError> {
    let server_url = server_url.trim().trim_end_matches('/').to_owned();
    if let Err(error) = validate_server_url(&server_url) {
        return Err(match server_url.strip_prefix("http://") {
            Some(rest) if validate_server_url(&format!("https://{rest}")).is_ok() => {
                ObsidianError::InsecureAddress
            }
            _ => error.into(),
        });
    }
    let info = fetch_server_info(&server_url, |request| send(transport.as_ref(), request))
        .map_err(|error| match error {
            ObsidianError::InvalidData
            | ObsidianError::InvalidInput
            | ObsidianError::SyncHttp { status: ..500 } => ObsidianError::NotObsidianServer,
            error => error,
        })?;
    Ok(CheckedServer {
        built_in: server_url == HOSTED_SERVER,
        server_url,
        signup_mode: info.signup_mode.into(),
    })
}

#[uniffi::export]
pub fn sync_server_info(
    server_url: String,
    transport: Arc<dyn SyncTransport>,
) -> Result<SyncServerInfo, ObsidianError> {
    validate_server_url(&server_url)?;
    let info = fetch_server_info(&server_url, |request| send(transport.as_ref(), request))?;
    Ok(SyncServerInfo {
        signup_mode: info.signup_mode.into(),
        breach_source: info.breach_source.map(|source| match source {
            BreachSource::HaveIBeenPwned => SyncBreachSource::HaveIBeenPwned,
            BreachSource::Mirror(url) => SyncBreachSource::Mirror { url },
            BreachSource::Off => SyncBreachSource::Off,
        }),
    })
}

#[uniffi::export]
pub fn pairing_offer(
    server_url: String,
    transport: Arc<dyn SyncTransport>,
) -> Result<Arc<PairingOffer>, ObsidianError> {
    validate_server_url(&server_url)?;
    let info = fetch_server_info(&server_url, |request| send(transport.as_ref(), request))?;
    let offer = obsidian_sync::PairingOffer::new(server_url, now_ms()?, &info)?;
    Ok(Arc::new(PairingOffer {
        state: Mutex::new(Some(ReceiverPairing::Offered(offer))),
    }))
}

#[uniffi::export]
pub fn pairing_accept(
    offer: Arc<PairingOffer>,
    confirmed_code: String,
    transport: Arc<dyn SyncTransport>,
    destination: Arc<ObsidianStore>,
    protection: NewProtection,
) -> Result<(), ObsidianError> {
    destination.open_with(true, |_| {
        if destination.exists() {
            return Err(VaultError::AlreadyExists.into());
        }
        let pairing = verify_pairing(&offer, &confirmed_code, transport.as_ref())?;
        let anchor = destination.bound_anchor();
        let (store, level) = match protection {
            NewProtection::Device { key } => {
                let platform = PlatformKey::new(&key);
                let store = pairing
                    .install(&destination.path, Protection::Device(&platform), anchor)
                    .map_err(|error| device_error(&platform, error))?;
                (store, Some(platform.protection_level()))
            }
            NewProtection::Password { password, profile } => {
                let store = pairing.install(
                    &destination.path,
                    Protection::Password(password.bytes(), argon2(profile)),
                    anchor,
                )?;
                (store, None)
            }
        };
        Ok(Session::new(store, level))
    })
}

fn verify_pairing(
    offer: &PairingOffer,
    confirmed_code: &str,
    transport: &dyn SyncTransport,
) -> Result<VerifiedPairing, ObsidianError> {
    let state = {
        let mut state = offer.state.lock().map_err(|_| ObsidianError::Internal)?;
        let expected = match state.as_ref().ok_or(ObsidianError::PairingUsed)? {
            ReceiverPairing::Offered(offer) => offer.code()?.formatted(),
            ReceiverPairing::Revealing(_, _, _) => return Err(ObsidianError::InvalidInput),
            ReceiverPairing::Pending(_, code) => code.clone(),
        };
        check_code(confirmed_code, &expected)?;
        state.take().ok_or(ObsidianError::PairingUsed)?
    };
    let pending = match state {
        ReceiverPairing::Pending(pending, _) => *pending,
        ReceiverPairing::Revealing(_, _, _) => return Err(ObsidianError::InvalidInput),
        ReceiverPairing::Offered(session) => {
            let code = session.code()?;
            let read = session.read(code, now_ms()?)?;
            let response = send(transport, pairing_bearer(read, SyncMethod::Get, Vec::new()));
            match response
                .as_ref()
                .map_err(|error| *error)
                .and_then(|response| response.body_for(&[200]))
            {
                Ok(body) => session.accept(code, body, now_ms()?)?,
                Err(error) => {
                    if transient_sync(error) || error == (ObsidianError::SyncHttp { status: 404 }) {
                        *offer.state.lock().map_err(|_| ObsidianError::Internal)? =
                            Some(ReceiverPairing::Offered(session));
                    }
                    return Err(error);
                }
            }
        }
    };
    let entries = match pairing_registry(&pending, transport) {
        Ok(entries) => entries,
        Err(error) => {
            if transient_sync(error) {
                *offer.state.lock().map_err(|_| ObsidianError::Internal)? = Some(
                    ReceiverPairing::Pending(Box::new(pending), confirmed_code.to_owned()),
                );
            }
            return Err(error);
        }
    };
    let mut bootstrap = pending.verify_registry(entries, now_ms()?)?;
    if let Err(error) = pairing_snapshots(&mut bootstrap, transport) {
        if transient_sync(error) || error == ObsidianError::SyncHeadMoved {
            *offer.state.lock().map_err(|_| ObsidianError::Internal)? =
                Some(ReceiverPairing::Pending(
                    Box::new(bootstrap.into_pending()),
                    confirmed_code.to_owned(),
                ));
        }
        return Err(error);
    }
    Ok(bootstrap.finish(now_ms()?)?)
}

fn pairing_registry(
    pending: &PendingPairing,
    transport: &dyn SyncTransport,
) -> Result<Vec<Vec<u8>>, ObsidianError> {
    let last_seq = pending.registry().seq;
    let mut after = None;
    let mut entries = Vec::new();
    loop {
        let proof = pending.registry_request(after, now_ms()?, stamp()?)?;
        let response = send(transport, (&proof).into())?;
        let batch = RegistryResponse::from_cbor(response.body_for(&[200])?)?;
        if batch.entries.is_empty() {
            return Err(ObsidianError::SyncRollback);
        }
        let first = after.map_or(0, |seq| seq + 1);
        let remaining = last_seq - first;
        if remaining < batch.entries.len() as u64 {
            entries.extend(batch.entries.into_iter().take(remaining as usize + 1));
            return Ok(entries);
        }
        after = Some(first + batch.entries.len() as u64 - 1);
        entries.extend(batch.entries);
    }
}

fn pairing_snapshots(
    bootstrap: &mut PairingBootstrap,
    transport: &dyn SyncTransport,
) -> Result<(), ObsidianError> {
    for pin in bootstrap.vault_pins().to_vec() {
        let mut page = None;
        let mut tokens = BTreeSet::new();
        let mut snapshot = None;
        let mut records = Vec::new();
        loop {
            let proof =
                bootstrap.snapshot_request(pin.vault, page.as_deref(), now_ms()?, stamp()?)?;
            let response = send(transport, (&proof).into())?;
            if response.status == 409 {
                return Err(ObsidianError::SyncHeadMoved);
            }
            let batch = SnapshotPageResponse::from_cbor(response.body_for(&[200])?)?;
            let receipt = batch.parsed_receipt()?;
            if let Some(mut after) = bootstrap.snapshot_registry(&proof, &receipt)? {
                loop {
                    let proof = bootstrap.registry_request(after, now_ms()?, stamp()?)?;
                    let response = send(transport, (&proof).into())?;
                    let page = RegistryResponse::from_cbor(response.body_for(&[200])?)?;
                    if page.entries.is_empty() {
                        return Err(ObsidianError::SyncRollback);
                    }
                    match bootstrap.receive_registry_page(&page.entries, receipt.registry)? {
                        Some(next_after) => after = next_after,
                        None => break,
                    }
                }
            }
            bootstrap.verify_snapshot_receipt(&proof, &receipt)?;
            if snapshot.get_or_insert_with(|| batch.commit.clone()) != &batch.commit {
                return Err(ObsidianError::SyncHeadMoved);
            }
            ensure_snapshot_capacity(records.len(), batch.records.len())?;
            records.extend(batch.records);
            let Some(next) = batch.next_page else {
                let seq = receipt
                    .vaults
                    .iter()
                    .find(|head| head.vault == pin.vault)
                    .ok_or(ObsidianError::InvalidData)?
                    .seq;
                ensure_history_span(seq.saturating_add(1))?;
                let mut history = Vec::new();
                while (history.len() as u64) <= seq {
                    let after = (history.len() as u64).checked_sub(1);
                    let proof = bootstrap.history_request(pin.vault, after, now_ms()?, stamp()?)?;
                    let response = send(transport, (&proof).into())?;
                    let batch = CommitsReadResponse::from_cbor(response.body_for(&[200])?)?;
                    if batch.commits.is_empty() || !batch.records.is_empty() {
                        return Err(ObsidianError::SyncRollback);
                    }
                    buffer_history(&mut history, batch.commits, seq.saturating_add(1))?;
                }
                if history.last() != Some(&batch.commit) {
                    return Err(ObsidianError::SyncFork);
                }
                bootstrap.receive_snapshot(pin.vault, &history, records, receipt)?;
                break;
            };
            if tokens.len() >= MAX_RECORDS_PER_VAULT || !tokens.insert(next.clone()) {
                return Err(ObsidianError::InvalidData);
            }
            page = Some(next);
        }
    }
    Ok(())
}

#[uniffi::export]
impl ObsidianStore {
    pub fn sync_status(&self) -> Result<SyncStatus, ObsidianError> {
        self.with_reads(
            |session| sync_status_of(session),
            |reads| Ok(reads.sync.clone()),
        )
    }

    pub fn turn_on_sync(
        &self,
        server_url: String,
        invite: Option<SecretBytes>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<SyncNowOutcome, ObsidianError> {
        validate_server_url(&server_url)?;
        if invite.as_ref().is_some_and(|invite| {
            invite.bytes().is_empty() || invite.bytes().len() > MAX_INVITE_LEN
        }) {
            return Err(ObsidianError::InvalidInput);
        }
        self.with_released_write(|session| {
            let store = &mut session.store;
            let mut client = match store.sync_state()?.server_pin() {
                Some((server, _)) if server == server_url => Client::open(store)?,
                Some(_) => return Err(ObsidianError::NotAllowed),
                None => {
                    let info = fetch_server_info(&server_url, |request| {
                        self.send_sync(transport.as_ref(), request)
                    })?;
                    Client::turn_on_sync(store, &server_url, info.receipt_key)?
                }
            };
            if client.state().registry_receipt().is_none() {
                let request =
                    client.register(invite.map(|invite| invite.bytes().to_vec()), stamp()?)?;
                let response = self.send_sync(transport.as_ref(), (&request).into())?;
                client.accept_registration(store, &request, response.body_for(&[200, 201])?)?;
            }
            self.run_sync(store, &mut client, transport.as_ref())
        })
    }

    pub fn sync_now(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<SyncNowOutcome, ObsidianError> {
        self.with_released_write(|session| {
            let mut client = Client::open(&session.store)?;
            self.run_sync(&mut session.store, &mut client, transport.as_ref())
        })
    }

    pub fn pairing_scan(
        &self,
        qr: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Arc<PairingScan>, ObsidianError> {
        self.with_released_write(|session| {
            let client = Client::open(&session.store)?;
            let (server, _) = client
                .state()
                .server_pin()
                .ok_or(ObsidianError::NotAllowed)?;
            let info = fetch_server_info(server, |request| {
                self.send_sync(transport.as_ref(), request)
            })?;
            let mut scan = obsidian_sync::PairingScan::new(&client, qr.bytes(), now_ms()?, &info)?;
            let request = scan.challenge(&client, &session.store, stamp()?)?;
            let response = self.send_sync(transport.as_ref(), (&request).into())?;
            scan.accept_challenge(response.body_for(&[200, 201])?, now_ms()?)?;
            Ok(Arc::new(PairingScan {
                qr: qr.bytes().to_vec(),
                state: Mutex::new(Some(SenderPairing::Scanned(Box::new(scan)))),
            }))
        })
    }

    pub fn pairing_scan_code(
        &self,
        scan: Arc<PairingScan>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Option<String>, ObsidianError> {
        self.with_released_write(|session| {
            let client = Client::open(&session.store)?;
            let mut state = scan.state.lock().map_err(|_| ObsidianError::Internal)?;
            let Some(SenderPairing::Scanned(scanned)) = state.as_mut() else {
                return Err(ObsidianError::PairingUsed);
            };
            if let Ok(code) = scanned.code() {
                return Ok(Some(code.formatted()));
            }
            let request = scanned.reveal_read(&client, &session.store, now_ms()?, stamp()?)?;
            let response = self.send_sync(transport.as_ref(), (&request).into())?;
            if response.status == 404 {
                return Ok(None);
            }
            let body = response.body_for(&[200])?;
            if let Err(error) = scanned.accept_reveal(body, now_ms()?) {
                *state = None;
                return Err(error.into());
            }
            Ok(Some(scanned.code()?.formatted()))
        })
    }

    pub fn pairing_confirm(
        &self,
        scan: Arc<PairingScan>,
        confirmed_code: String,
        credential: Credential,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            let credential_check = require_hardware(session, &credential).err();
            let store = &mut session.store;
            let mut client = Client::open(store)?;
            let state = {
                let mut state = scan.state.lock().map_err(|_| ObsidianError::Internal)?;
                let expected = match state.as_ref().ok_or(ObsidianError::PairingUsed)? {
                    SenderPairing::Scanned(scan) => scan.code()?.formatted(),
                    SenderPairing::Appended(code) | SenderPairing::Confirmed(_, code) => {
                        code.clone()
                    }
                };
                check_code(&confirmed_code, &expected)?;
                state.take().ok_or(ObsidianError::PairingUsed)?
            };
            let mailbox = match state {
                SenderPairing::Confirmed(mut mailbox, _) => {
                    if let Err(error) = mailbox.refresh_request(&client, store, now_ms()?, stamp()?)
                    {
                        if error != obsidian_sync::SyncError::Expired {
                            *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                                Some(SenderPairing::Confirmed(mailbox, confirmed_code.clone()));
                        }
                        return Err(ObsidianError::from(error));
                    }
                    mailbox
                }
                SenderPairing::Scanned(scanned) => {
                    if let Some(error) = credential_check {
                        *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                            Some(SenderPairing::Scanned(scanned));
                        return Err(error);
                    }
                    let code = match scanned.code() {
                        Ok(code) => code,
                        Err(error) => {
                            if error != obsidian_sync::SyncError::Expired {
                                *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                                    Some(SenderPairing::Scanned(scanned));
                            }
                            return Err(error.into());
                        }
                    };
                    let mut pending = Some(scanned);
                    let result = with_credential(&self.path, credential, |unlock| {
                        let current = pending.take().ok_or(ObsidianError::Internal)?;
                        match current.try_confirm(&client, store, unlock, code, now_ms()?, stamp()?)
                        {
                            Ok(append) => Ok::<_, ObsidianError>(append),
                            Err((returned, error)) => {
                                pending = Some(returned);
                                Err(error.into())
                            }
                        }
                    });
                    let (append, _) = match result {
                        Ok(confirmed) => confirmed,
                        Err(error) => {
                            if error != ObsidianError::PairingExpired
                                && let Some(returned) = pending
                            {
                                *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                                    Some(SenderPairing::Scanned(returned));
                            }
                            return Err(error);
                        }
                    };
                    if self.is_locked() {
                        return Err(ObsidianError::Locked);
                    }
                    let appended = self
                        .send_sync(transport.as_ref(), append.request().into())
                        .map_err(|_| ObsidianError::PairingIncomplete)
                        .and_then(|response| {
                            let body = response.body_for(&[200, 201])?;
                            Ok(append.accept(&mut client, store, body, now_ms()?, stamp()?)?)
                        });
                    match appended {
                        Ok(mailbox) => Box::new(mailbox),
                        Err(error) => {
                            *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                                Some(SenderPairing::Appended(confirmed_code.clone()));
                            return Err(error);
                        }
                    }
                }
                SenderPairing::Appended(_) => {
                    let resumed = match credential_check {
                        Some(error) => Err(error),
                        None => self.resume_pairing(
                            store,
                            &mut client,
                            &scan.qr,
                            credential,
                            transport.as_ref(),
                        ),
                    };
                    match resumed {
                        Ok(mailbox) => mailbox,
                        Err(error) => {
                            *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                                Some(SenderPairing::Appended(confirmed_code.clone()));
                            return Err(error);
                        }
                    }
                }
            };
            if let Err(error) = self.publish_pairing(&mailbox, transport.as_ref()) {
                if transient_sync(error) || error == ObsidianError::Locked {
                    *scan.state.lock().map_err(|_| ObsidianError::Internal)? =
                        Some(SenderPairing::Confirmed(mailbox, confirmed_code));
                }
                return Err(pairing_publish_error(error));
            }
            Ok(())
        })
    }

    pub fn pairing_resume(
        &self,
        qr: SecretBytes,
        credential: Credential,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            require_hardware(session, &credential)?;
            let store = &mut session.store;
            let mut client = Client::open(store)?;
            let mailbox = self.resume_pairing(
                store,
                &mut client,
                qr.bytes(),
                credential,
                transport.as_ref(),
            )?;
            self.publish_pairing(&mailbox, transport.as_ref())
                .map_err(pairing_publish_error)
        })
    }
}

pub(super) struct LinkedWire<'a> {
    store: &'a ObsidianStore,
    transport: &'a dyn SyncTransport,
    failure: Option<ObsidianError>,
}

impl Transport for LinkedWire<'_> {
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
            ticket: None,
            json: false,
        };
        match self.store.send_sync(self.transport, request) {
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

impl ObsidianStore {
    pub(super) fn over_sync<T>(
        &self,
        store: &mut VaultStore,
        transport: &dyn SyncTransport,
        run: impl FnOnce(
            &mut SyncSession<LinkedWire<'_>>,
            &mut Client,
            &mut VaultStore,
        ) -> Result<T, SessionError>,
    ) -> Result<T, ObsidianError> {
        let mut client = Client::open(store)?;
        let mut session = SyncSession::new(LinkedWire {
            store: self,
            transport,
            failure: None,
        });
        run(&mut session, &mut client, store).map_err(|error| {
            match (error, session.transport.failure.take()) {
                (SessionError::Unreachable, Some(failure)) => failure,
                (error, _) => error.into(),
            }
        })
    }

    pub(super) fn revoke_over_sync(
        &self,
        store: &mut VaultStore,
        transport: &dyn SyncTransport,
        device: DeviceId,
        credential: Unlock<'_>,
        rotation: Rotation<'_>,
    ) -> Result<RecoveryKey, ObsidianError> {
        if device == store.device_id() {
            return Err(ObsidianError::NotFound);
        }
        store.reauthenticate(credential)?;
        self.over_sync(store, transport, |sync, client, store| {
            sync.rotate_keys(client, store, rotation, None, Some(device))?;
            if store.active_devices().contains(&device) {
                sync.rotate_keys(client, store, rotation, None, Some(device))?;
            }
            Ok(())
        })?;
        store.pending_recovery_key()?.ok_or(ObsidianError::Tampered)
    }

    pub(super) fn send_sync(
        &self,
        transport: &dyn SyncTransport,
        request: SyncRequest,
    ) -> Result<SyncResponse, ObsidianError> {
        if self.is_locked() {
            return Err(ObsidianError::Locked);
        }
        let response = send(transport, request)?;
        if self.is_locked() {
            return Err(ObsidianError::Locked);
        }
        Ok(response)
    }

    fn resume_pairing(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        qr: &[u8],
        credential: Credential,
        transport: &dyn SyncTransport,
    ) -> Result<Box<obsidian_sync::PairingMailbox>, ObsidianError> {
        let info = {
            let (server, _) = client
                .state()
                .server_pin()
                .ok_or(ObsidianError::NotAllowed)?;
            fetch_server_info(server, |request| self.send_sync(transport, request))?
        };
        let scan = obsidian_sync::PairingScan::new(client, qr, now_ms()?, &info)?;
        self.pull_sync(store, client, transport)?;
        let (mailbox, _) = with_credential(&self.path, credential, |unlock| {
            scan.resume(client, store, unlock, None, now_ms()?, stamp()?)
                .map_err(|error| match error {
                    obsidian_sync::SyncError::Vault(VaultError::NotFound) => {
                        ObsidianError::PairingIncomplete
                    }
                    error => error.into(),
                })
        })?;
        Ok(Box::new(mailbox))
    }

    fn publish_pairing(
        &self,
        mailbox: &obsidian_sync::PairingMailbox,
        transport: &dyn SyncTransport,
    ) -> Result<(), ObsidianError> {
        let request = mailbox.request(now_ms()?)?;
        let response = self.send_sync(transport, request.into())?;
        mailbox
            .accept(response.body_for(&[200, 201])?, now_ms()?)
            .map_err(|_| ObsidianError::PairingIncomplete)
    }

    fn run_sync(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        transport: &dyn SyncTransport,
    ) -> Result<SyncNowOutcome, ObsidianError> {
        if client.state().registry_receipt().is_none() {
            return Err(ObsidianError::NotAllowed);
        }
        let mut session = SyncSession::new(LinkedWire {
            store: self,
            transport,
            failure: None,
        });
        match session.maintenance_status(client) {
            Ok(status) if status.enabled => {
                self.pull_sync(store, client, transport)?;
                let banner = (!status.banner.trim().is_empty()).then_some(status.banner);
                return Ok(SyncNowOutcome::Maintenance { banner });
            }
            Ok(_) => {}
            Err(error) => {
                self.pull_sync(store, client, transport)?;
                return Err(session.transport.failure.unwrap_or_else(|| error.into()));
            }
        }
        let first_uploads: Vec<_> = client
            .state()
            .vault_ids()
            .filter(|vault| client.latest_receipt(*vault).is_none())
            .collect();
        for vault in first_uploads {
            match self.push_sync(store, client, transport, vault)? {
                Some(PushOutcome::Accepted) => {}
                Some(PushOutcome::HeadMoved) => break,
                None => {
                    self.pull_sync(store, client, transport)?;
                    return Ok(SyncNowOutcome::Maintenance {
                        banner: maintenance_banner(&mut session, client),
                    });
                }
            }
        }
        for _ in 0..2 {
            self.pull_sync(store, client, transport)?;
            if let Err(error) = session.settle_recovery_confirmation(client, store) {
                return Err(session.transport.failure.unwrap_or_else(|| error.into()));
            }
            let local = store.sync_state()?;
            let mut needs_pull = false;
            for vault in local.vault_ids() {
                if local.vault_head(vault) == client.state().vault_head(vault) {
                    continue;
                }
                match self.push_sync(store, client, transport, vault)? {
                    Some(PushOutcome::Accepted) => {}
                    Some(PushOutcome::HeadMoved) => {
                        needs_pull = true;
                        break;
                    }
                    None => {
                        self.pull_sync(store, client, transport)?;
                        return Ok(SyncNowOutcome::Maintenance {
                            banner: maintenance_banner(&mut session, client),
                        });
                    }
                }
            }
            if !needs_pull {
                return Ok(SyncNowOutcome::Synced);
            }
        }
        Err(ObsidianError::SyncHeadMoved)
    }

    fn push_sync(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        transport: &dyn SyncTransport,
        vault: VaultId,
    ) -> Result<Option<PushOutcome>, ObsidianError> {
        let push = {
            let signer = store.sync_signer()?;
            let mut push = client.push_vault(&signer, &store.sync_state()?, vault, stamp()?)?;
            while let Some(request) = client.next_upload(&signer, &mut push, stamp()?)? {
                let response = self.send_sync(transport, (&request).into())?;
                if SyncErrorBody::is_maintenance_response(response.status, &response.body) {
                    return Ok(None);
                }
                if request.starts_upload() && matches!(response.status, 404 | 405) {
                    return Err(ObsidianError::SyncUploadTooLarge);
                }
                client.accept_upload(&mut push, &request, response.body_for(&[200, 201])?)?;
            }
            push
        };
        let request = push.request().ok_or(ObsidianError::Internal)?;
        let response = self.send_sync(transport, request.into())?;
        if SyncErrorBody::is_maintenance_response(response.status, &response.body) {
            return Ok(None);
        }
        let statuses: &[_] = if response.head_moved() {
            &[409]
        } else {
            &[200, 201]
        };
        Ok(Some(client.accept_push(
            store,
            push,
            response.status,
            response.body_for(statuses)?,
        )?))
    }

    fn pull_sync(
        &self,
        store: &mut VaultStore,
        client: &mut Client,
        transport: &dyn SyncTransport,
    ) -> Result<(), ObsidianError> {
        'retry: for _ in 0..2 {
            let signer = store.sync_signer()?;
            let request = client.heads(&signer, stamp()?)?;
            let response = self.send_sync(transport, (&request).into())?;
            let mut pull = client.begin_pull(store, &request, response.body_for(&[200])?)?;
            while let Some(request) = pull.registry(&signer, stamp()?)? {
                let response = self.send_sync(transport, (&request).into())?;
                match pull.accept_registry(&request, response.body_for(&[200])?) {
                    Err(obsidian_sync::SyncError::HeadAdvanced) => continue 'retry,
                    result => result?,
                }
            }
            if let Some(request) = pull.epoch(&signer, stamp()?)? {
                let response = self.send_sync(transport, (&request).into())?;
                pull.accept_epoch(&request, response.body_for(&[200])?)?;
            }
            for vault in pull.vault_ids().collect::<Vec<_>>() {
                while let Some(request) = pull.vault(&signer, vault, stamp()?)? {
                    let response = self.send_sync(transport, (&request).into())?;
                    if response.status == 413 && pull.page_vault(&request)? {
                        continue;
                    }
                    if response.head_moved() {
                        continue 'retry;
                    }
                    match pull.accept_vault(&request, response.body_for(&[200])?) {
                        Err(obsidian_sync::SyncError::HeadAdvanced) => continue 'retry,
                        result => result?,
                    }
                }
            }
            return Ok(pull.finish(store)?);
        }
        Err(ObsidianError::SyncHeadMoved)
    }
}

fn transient_sync(error: ObsidianError) -> bool {
    matches!(
        error,
        ObsidianError::SyncTransport
            | ObsidianError::SyncHttp {
                status: 408 | 429 | 500..=599
            }
    )
}

fn pairing_publish_error(error: ObsidianError) -> ObsidianError {
    match error {
        ObsidianError::PairingExpired
        | ObsidianError::Internal
        | ObsidianError::SyncHttp { status: 409 } => error,
        _ => ObsidianError::PairingIncomplete,
    }
}

fn pairing_bearer(
    read: obsidian_sync::PairingRead<'_>,
    method: SyncMethod,
    body: Vec<u8>,
) -> SyncRequest {
    SyncRequest {
        method,
        url: read.url,
        body,
        proof: None,
        mailbox_read_secret: Some(SecretBytes::from(read.secret.to_vec())),
        ticket: None,
        json: false,
    }
}

pub(super) fn fetch_server_info(
    server_url: &str,
    send_request: impl FnOnce(SyncRequest) -> Result<SyncResponse, ObsidianError>,
) -> Result<ServerInfo, ObsidianError> {
    let response = send_request(SyncRequest {
        method: SyncMethod::Get,
        url: format!("{}/v1/info", server_url.trim_end_matches('/')),
        body: Vec::new(),
        proof: None,
        mailbox_read_secret: None,
        ticket: None,
        json: false,
    })?;
    let info = ServerInfo::from_cbor(response.body_for(&[200])?)?;
    if is_foreign_hosted(server_url, &info) {
        return Err(ObsidianError::HostedServerRefused);
    }
    if !info.versions.contains(&WIRE_VERSION) {
        return Err(ObsidianError::Unsupported);
    }
    Ok(info)
}

fn send(
    transport: &dyn SyncTransport,
    request: SyncRequest,
) -> Result<SyncResponse, ObsidianError> {
    transport
        .send(request)
        .map_err(|_| ObsidianError::SyncTransport)
}

fn check_code(input: &str, expected: &str) -> Result<(), ObsidianError> {
    if input == expected {
        Ok(())
    } else {
        Err(ObsidianError::SyncIntegrity)
    }
}

pub(super) fn now_ms() -> Result<u64, ObsidianError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ObsidianError::Internal)?
        .as_millis()
        .try_into()
        .map_err(|_| ObsidianError::Internal)
}

fn stamp() -> Result<RequestStamp, ObsidianError> {
    Ok(RequestStamp {
        now_secs: now_ms()? / 1000,
        jti: obsidian_crypto::random_bytes()?,
    })
}

#[test]
fn pairing_retries_registry_without_consuming_the_mailbox_again() {
    use obsidian_sync::{
        HeadRef, MailboxReadResponse, PairingPayload, PairingQr, RequestProof,
        SealedPairingPayload, ServerInfo, ServerLimits, SignupMode,
    };
    use zeroize::Zeroizing;

    struct RegistryTransport<F>(F);

    impl<F> SyncTransport for RegistryTransport<F>
    where
        F: Fn(SyncRequest) -> Result<SyncResponse, SyncTransportError> + Send + Sync,
    {
        fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
            (self.0)(request)
        }
    }

    const SYNC_SERVER: &str = "https://sync.example/obsidian";
    let server_info = ServerInfo {
        identity: obsidian_sync::AccountIdentity::Local,
        pairing_commit_reveal: true,
        versions: vec![WIRE_VERSION],
        signup_mode: SignupMode::Open,
        receipt_key: obsidian_crypto::SigningKey::generate()
            .unwrap()
            .verifying_key(),
        limits: ServerLimits::default(),
        breach_source: None,
    };
    let now = now_ms().unwrap();
    let mut session =
        obsidian_sync::PairingOffer::new(SYNC_SERVER.to_owned(), now, &server_info).unwrap();
    let approver = obsidian_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key()
        .to_bytes();
    let challenge = MailboxReadResponse {
        blob: [[7; 32], approver].concat(),
    }
    .to_cbor()
    .unwrap();
    let (_, _, code) = session.reveal(&challenge, now).unwrap();
    session.accept_reveal(204, code).unwrap();
    let offer = PairingOffer {
        state: Mutex::new(Some(ReceiverPairing::Offered(session))),
    };
    let code = code.formatted();
    let qr = PairingQr::from_cbor(offer.qr().unwrap().bytes()).unwrap();
    let payload = PairingPayload::new(
        Zeroizing::new([0x44; 32]),
        0,
        obsidian_vault::AccountId([0x22; 16]),
        HeadRef {
            seq: 0,
            hash: [0x33; 32],
        },
        vec![],
        vec![],
    )
    .unwrap();
    let mailbox = MailboxReadResponse {
        blob: SealedPairingPayload::seal(&qr, &payload).unwrap().to_cbor(),
    }
    .to_cbor()
    .unwrap();
    let proofs = Arc::new(Mutex::new(Vec::new()));
    let seen = proofs.clone();
    let transport: Arc<dyn SyncTransport> =
        Arc::new(RegistryTransport(move |request: SyncRequest| {
            let mut seen = seen.lock().unwrap();
            if request.mailbox_read_secret.is_some() {
                assert!(seen.is_empty());
                seen.push(None);
                return Ok(SyncResponse {
                    status: 200,
                    body: mailbox.clone(),
                });
            }
            assert_eq!(request.url, format!("{SYNC_SERVER}/v1/registry"));
            let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
            assert_eq!(proof.device().0, *qr.pairing_id());
            seen.push(Some(*proof.jti()));
            if seen.len() == 2 {
                return Err(SyncTransportError::Failed);
            }
            Ok(SyncResponse {
                status: 503,
                body: vec![],
            })
        }));
    assert_eq!(
        verify_pairing(&offer, &code, transport.as_ref()).err(),
        Some(ObsidianError::SyncTransport)
    );
    assert_eq!(
        verify_pairing(&offer, &code, transport.as_ref()).err(),
        Some(ObsidianError::SyncHttp { status: 503 })
    );
    let proofs = proofs.lock().unwrap();
    assert_eq!(proofs.len(), 3);
    assert_ne!(proofs[1], proofs[2]);
}

#[cfg(test)]
fn pair_snapshot_against(
    seq: u64,
    pages: Vec<Vec<obsidian_sync::WireRecord>>,
    history: impl Fn(usize) -> Option<Vec<Vec<u8>>> + Send + Sync,
) -> (ObsidianError, usize) {
    let (error, history_reads, _) = pair_snapshot_with_registry(seq, pages, history, 0, |_| None);
    (error, history_reads)
}

#[cfg(test)]
fn pair_snapshot_with_registry(
    seq: u64,
    pages: Vec<Vec<obsidian_sync::WireRecord>>,
    history: impl Fn(usize) -> Option<Vec<Vec<u8>>> + Send + Sync,
    registry_ahead: u64,
    registry_page: impl Fn(usize) -> Option<Vec<Vec<u8>>> + Send + Sync,
) -> (ObsidianError, usize, usize) {
    use obsidian_crypto::{SigningKey, SymmetricKey};
    use obsidian_sync::{
        AccountCreateResponse, CommitWriteResponse, MailboxCreateRequest, MailboxReadResponse,
        PairingScan, ReceiptVault, RegistryAppendRequest, RegistryAppendResponse, ServerReceipt,
    };

    struct PagedServer<F>(F);

    impl<F> SyncTransport for PagedServer<F>
    where
        F: Fn(SyncRequest) -> Result<SyncResponse, SyncTransportError> + Send + Sync,
    {
        fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
            (self.0)(request)
        }
    }

    const SERVER: &str = "https://sync.example/obsidian";
    let dir = std::env::temp_dir().join(format!(
        "obsidian-ffi-paged-{}",
        hex(&obsidian_crypto::random_bytes::<16>().unwrap())
    ));
    let mut store = VaultStore::create(
        &dir.join("vault.sqlite"),
        Protection::Password(b"correct horse battery", Argon2Profile::Constrained),
    )
    .unwrap();
    let vault = store.personal_vault();
    let key = SigningKey::from_seed(SymmetricKey::from_bytes([0x72; 32]));
    let now = now_ms().unwrap();
    let jti = std::sync::atomic::AtomicU8::new(0);
    let stamp = || {
        let next = jti.fetch_add(1, Ordering::Relaxed) + 1;
        RequestStamp {
            now_secs: now / 1000,
            jti: [next; 16],
        }
    };
    let sign = |client: &Client, jti, registry, vaults| {
        ServerReceipt::sign(
            &key,
            SERVER,
            client.state().account(),
            client.state().device(),
            jti,
            now,
            registry,
            vaults,
        )
        .unwrap()
        .to_cbor()
    };
    let mut client = Client::turn_on_sync(&mut store, SERVER, key.verifying_key()).unwrap();
    let registry = client.state().registry_head();
    let request = client.register(None, stamp()).unwrap();
    let response = AccountCreateResponse {
        receipt: sign(&client, [1; 16], registry, vec![]),
    };
    client
        .accept_registration(&mut store, &request, &response.to_cbor().unwrap())
        .unwrap();
    let push = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            stamp(),
        )
        .unwrap();
    let (head_seq, head_hash, counter) = client.state().vault_head(vault).unwrap();
    let response = CommitWriteResponse {
        receipt: sign(
            &client,
            [2; 16],
            registry,
            vec![ReceiptVault {
                vault,
                seq: head_seq,
                hash: head_hash,
                counter,
            }],
        ),
    };
    client
        .accept_push(&mut store, push, 201, &response.to_cbor().unwrap())
        .unwrap();

    let info = ServerInfo {
        identity: obsidian_sync::AccountIdentity::Local,
        pairing_commit_reveal: true,
        versions: vec![WIRE_VERSION],
        signup_mode: SignupMode::Open,
        receipt_key: obsidian_crypto::SigningKey::generate()
            .unwrap()
            .verifying_key(),
        limits: obsidian_sync::ServerLimits::default(),
        breach_source: None,
    };
    let mut offer = obsidian_sync::PairingOffer::new(SERVER.to_owned(), now, &info).unwrap();
    let mut scan = PairingScan::new(&client, &offer.qr().to_cbor().unwrap(), now, &info).unwrap();
    let challenge =
        MailboxCreateRequest::from_cbor(scan.challenge(&client, &store, stamp()).unwrap().body())
            .unwrap();
    let body = MailboxReadResponse {
        blob: challenge.blob,
    }
    .to_cbor()
    .unwrap();
    let (_, reveal, revealed) = offer.reveal(&body, now).unwrap();
    scan.accept_reveal(&reveal, now).unwrap();
    offer.accept_reveal(204, revealed).unwrap();
    let code = scan.code().unwrap();
    let pairing = scan
        .confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            code,
            now,
            stamp(),
        )
        .unwrap();
    let appended = RegistryAppendRequest::from_cbor(pairing.request().body())
        .unwrap()
        .entries;
    let mut extended = client.state().clone();
    extended.receive_registry(&appended).unwrap();
    let pin = extended.registry_head();
    let entries = extended.registry_entries().to_vec();
    let response = RegistryAppendResponse {
        receipt: sign(&client, [4; 16], pin, vec![]),
    };
    let mailbox = pairing
        .accept(
            &mut client,
            &mut store,
            &response.to_cbor().unwrap(),
            now,
            stamp(),
        )
        .unwrap();
    let blob = MailboxCreateRequest::from_cbor(mailbox.request(now).unwrap().body())
        .unwrap()
        .blob;
    let mut bootstrap = offer
        .accept(code, &MailboxReadResponse { blob }.to_cbor().unwrap(), now)
        .unwrap()
        .verify_registry(entries, now)
        .unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);

    let claimed = (
        pin.0 + registry_ahead,
        if registry_ahead == 0 {
            pin.1
        } else {
            [0x77; 32]
        },
    );
    let served = Mutex::new(0);
    let reads = Mutex::new(0);
    let registry_reads = Mutex::new(0);
    let transport = PagedServer(|request: SyncRequest| {
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        if request.url.contains("/registry") {
            let mut registry_reads = registry_reads.lock().unwrap();
            *registry_reads += 1;
            return Ok(match registry_page(*registry_reads) {
                Some(entries) => SyncResponse {
                    status: 200,
                    body: RegistryResponse {
                        entries,
                        receipt: None,
                    }
                    .to_cbor()
                    .unwrap(),
                },
                None => SyncResponse {
                    status: 503,
                    body: Vec::new(),
                },
            });
        }
        if request.url.contains("/snapshot") {
            let mut served = served.lock().unwrap();
            *served += 1;
            let body = SnapshotPageResponse {
                commit: vec![0x55],
                records: pages[*served - 1].clone(),
                next_page: (*served < pages.len()).then(|| format!("page{served}")),
                receipt: ServerReceipt::sign(
                    &key,
                    SERVER,
                    proof.account(),
                    proof.device(),
                    *proof.jti(),
                    now,
                    claimed,
                    vec![ReceiptVault {
                        vault,
                        seq,
                        hash: [0x99; 32],
                        counter: 0,
                    }],
                )
                .unwrap()
                .to_cbor(),
            };
            return Ok(SyncResponse {
                status: 200,
                body: body.to_cbor().unwrap(),
            });
        }
        assert!(request.url.contains("/commits?history"));
        let mut reads = reads.lock().unwrap();
        *reads += 1;
        Ok(match history(*reads) {
            Some(commits) => SyncResponse {
                status: 200,
                body: CommitsReadResponse {
                    commits,
                    records: Vec::new(),
                    receipt: None,
                }
                .to_cbor()
                .unwrap(),
            },
            None => SyncResponse {
                status: 503,
                body: Vec::new(),
            },
        })
    });
    let error = pairing_snapshots(&mut bootstrap, &transport).err().unwrap();
    let reads = *reads.lock().unwrap();
    let registry_reads = *registry_reads.lock().unwrap();
    (error, reads, registry_reads)
}

#[cfg(test)]
fn deleted_records(range: std::ops::Range<u32>) -> Vec<obsidian_sync::WireRecord> {
    range
        .map(|index| {
            let mut item = [0; 16];
            item[12..].copy_from_slice(&index.to_be_bytes());
            obsidian_sync::WireRecord {
                item: obsidian_vault::ItemId(item),
                version: 1,
                state: obsidian_sync::WireRecordState::Deleted,
            }
        })
        .collect()
}

#[test]
fn pairing_accepts_snapshot_records_up_to_the_vault_limit() {
    let limit = MAX_RECORDS_PER_VAULT as u32;
    let (error, reads) = pair_snapshot_against(1000, vec![deleted_records(0..limit)], |_| None);
    assert_eq!(error, ObsidianError::SyncHttp { status: 503 });
    assert_eq!(reads, 1);
    let (error, reads) = pair_snapshot_against(
        1000,
        vec![deleted_records(0..limit), deleted_records(limit..limit + 1)],
        |_| None,
    );
    assert_eq!(error, obsidian_sync::SyncError::TooLarge.into());
    assert_eq!(reads, 0);
}

#[test]
fn pairing_accepts_history_up_to_the_commit_limit() {
    const MAX_PAGED_HISTORY_COMMITS: u64 = 100_000;

    let page = |reads| (reads == 1).then(|| vec![vec![0x42]]);
    let (error, reads) = pair_snapshot_against(MAX_PAGED_HISTORY_COMMITS - 1, vec![vec![]], page);
    assert_eq!(error, ObsidianError::SyncHttp { status: 503 });
    assert_eq!(reads, 2);
    let (error, reads) = pair_snapshot_against(MAX_PAGED_HISTORY_COMMITS, vec![vec![]], page);
    assert_eq!(error, obsidian_sync::SyncError::TooLarge.into());
    assert_eq!(reads, 0);
}

#[test]
fn pairing_refuses_history_beyond_the_byte_limit() {
    let mebibyte = 1024 * 1024;
    let full = 64;
    let (error, reads) = pair_snapshot_against(1000, vec![vec![]], |reads| {
        Some(if reads <= full {
            vec![vec![0x42; mebibyte]]
        } else {
            vec![vec![0x42]]
        })
    });
    assert_eq!(error, obsidian_sync::SyncError::TooLarge.into());
    assert_eq!(reads, full + 1);
}

#[test]
fn pairing_verifies_a_registry_advance_before_reading_further_pages() {
    const MAX_REGISTRY_READS: usize = 50;

    let invalid_page = |reads| (reads <= MAX_REGISTRY_READS).then(|| vec![vec![0x42; 64]; 256]);
    let (error, _, registry_reads) =
        pair_snapshot_with_registry(1000, vec![vec![]], |_| None, 1_000_000, invalid_page);
    assert_eq!(error, ObsidianError::InvalidData);
    assert_eq!(registry_reads, 1);
}
