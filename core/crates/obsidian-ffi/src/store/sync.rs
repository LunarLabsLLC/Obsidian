use super::*;
use data_encoding::BASE64URL_NOPAD;
use obsidian_sync::auth::HOSTED_TICKET_HEADER;
use obsidian_sync::hosted::{HOSTED_SERVER, is_foreign_hosted};
use obsidian_sync::session::{
    HttpRequest, HttpResponse, MAILBOX_HEADER, PROOF_HEADER, Session as SyncSession, SessionError,
    Transport,
};
use obsidian_sync::{
    BreachSource, Client, ClientRequest, HttpMethod, MAX_COMMIT_REQUEST_LEN, MAX_INVITE_LEN,
    PushOutcome, RequestStamp, ServerInfo, SignupMode, SyncErrorBody, SyncErrorCode, WIRE_VERSION,
    validate_server_url,
};
use obsidian_vault::{DeviceId, VaultId};
use zeroize::Zeroizing;

#[derive(uniffi::Enum)]
pub enum SyncMethod {
    Get,
    Post,
    Put,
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
        HttpMethod::Get => SyncMethod::Get,
        HttpMethod::Post => SyncMethod::Post,
        HttpMethod::Put => SyncMethod::Put,
        HttpMethod::Delete => SyncMethod::Delete,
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

impl From<HttpRequest> for SyncRequest {
    fn from(request: HttpRequest) -> Self {
        let mut converted = Self {
            method: sync_method(request.method),
            url: request.url,
            body: request.body,
            proof: None,
            mailbox_read_secret: None,
            ticket: None,
            json: false,
        };
        for (name, value) in request.headers {
            match name {
                PROOF_HEADER => converted.proof = Some(value),
                MAILBOX_HEADER => {
                    converted.mailbox_read_secret = Zeroizing::new(value)
                        .strip_prefix("Bearer ")
                        .and_then(|token| BASE64URL_NOPAD.decode(token.as_bytes()).ok())
                        .map(SecretBytes::from);
                }
                HOSTED_TICKET_HEADER => {
                    converted.ticket = BASE64URL_NOPAD
                        .decode(Zeroizing::new(value).as_bytes())
                        .ok()
                        .map(SecretBytes::from);
                }
                _ => {}
            }
        }
        converted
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
}

pub(super) fn wire_error(error: SessionError, failure: Option<ObsidianError>) -> ObsidianError {
    match (error, failure) {
        (SessionError::Unreachable, Some(failure)) => failure,
        (error, _) => error.into(),
    }
}

pub(super) struct LinkedWire<'a> {
    store: &'a ObsidianStore,
    transport: &'a dyn SyncTransport,
    failure: Option<ObsidianError>,
}

impl Transport for LinkedWire<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        match self.store.send_sync(self.transport, request.into()) {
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
        run(&mut session, &mut client, store)
            .map_err(|error| wire_error(error, session.transport.failure.take()))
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
        removal::new_recovery_key(store, ObsidianError::Tampered)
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
        store.mark_sent(vault)?;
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

pub(super) fn send(
    transport: &dyn SyncTransport,
    request: SyncRequest,
) -> Result<SyncResponse, ObsidianError> {
    transport
        .send(request)
        .map_err(|_| ObsidianError::SyncTransport)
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
