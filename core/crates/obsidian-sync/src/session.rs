use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::{DeviceWrappingKey, random_bytes};
use obsidian_keys::ServiceWrite;
use obsidian_vault::{
    AccountCredential, BackupContents, DeviceId, MAX_VAULTS, PendingEpoch, RestoreReport, Rotation,
    RotationSeals, SyncState, UnansweredPush, Unlock, VaultId, VaultStore, Via,
};
use serde::Serialize;

use crate::{
    Client, ClientRequest, CommitsReadResponse, EpochRotation, HttpMethod, IdentityRotation,
    MAX_COMMIT_REQUEST_LEN, MAX_RECORDS_PER_VAULT, MaintenanceStatus, PairingBootstrap,
    PairingRead, PendingPairing, Pull, PushOutcome, RegistryResponse, RequestProof, RequestStamp,
    SnapshotPageResponse, SyncError, SyncErrorBody, SyncErrorCode, VaultCreate, VaultRemoval,
    VerifiedPairing, buffer_history, ensure_history_span, ensure_snapshot_capacity,
    latest_landing_secs,
};

use crate::account_keys::NextCredential;
use crate::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use crate::cbor::encode;
use crate::pairing_session::pairing_credential_error;
use crate::recovery::{RecoveryConfirmationResponse, confirm_request, confirmation_request};
use crate::service_account::{
    PendingServiceWrites, SettledServiceWrites, list_writes, settle_writes,
};

pub const PROOF_HEADER: &str = "obsidian-proof";
pub const MAX_SYNC_ATTEMPTS: usize = 5;
const PUSH_REPEAT_SECS: u64 = 10 * 60;
const PUSH_LANDING_SECS: u64 = latest_landing_secs(MAX_COMMIT_REQUEST_LEN);
pub const MAILBOX_HEADER: &str = "authorization";
const CBOR_MEDIA_TYPE: &str = "application/cbor";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    Synced,
    Maintenance { banner: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn from_client(request: &ClientRequest) -> Self {
        let mut headers = Vec::new();
        if !request.body().is_empty() {
            headers.push(("content-type", CBOR_MEDIA_TYPE.to_owned()));
        }
        if let Some(proof) = request.proof() {
            headers.push((PROOF_HEADER, proof.to_owned()));
        }
        Self {
            method: request.method(),
            url: request.url().to_owned(),
            headers,
            body: request.body().to_vec(),
        }
    }

    pub fn from_recovery(proof: &crate::RecoveryProof, body: Vec<u8>) -> Self {
        Self {
            method: proof.htm(),
            url: proof.htu().to_owned(),
            headers: vec![
                ("content-type", CBOR_MEDIA_TYPE.to_owned()),
                (PROOF_HEADER, proof.to_header()),
            ],
            body,
        }
    }

    pub fn from_proof(proof: &RequestProof) -> Self {
        Self {
            method: HttpMethod::Get,
            url: proof.htu().to_owned(),
            headers: vec![(PROOF_HEADER, proof.to_header())],
            body: Vec::new(),
        }
    }

    pub(crate) fn cbor(url: String, body: &impl Serialize) -> Self {
        Self {
            method: HttpMethod::Post,
            url,
            headers: vec![("content-type", CBOR_MEDIA_TYPE.to_owned())],
            body: encode(body),
        }
    }

    pub(crate) fn from_mailbox(method: HttpMethod, read: PairingRead<'_>, body: Vec<u8>) -> Self {
        Self {
            method,
            url: read.url,
            headers: vec![(
                MAILBOX_HEADER,
                format!("Bearer {}", BASE64URL_NOPAD.encode(read.secret)),
            )],
            body,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub trait Transport {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError>;
}

impl<T: Transport> Transport for &mut T {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        (**self).send(request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Sync(#[from] SyncError),
    #[error("the server refused the request with status {status}")]
    Refused {
        status: u16,
        code: Option<SyncErrorCode>,
    },
    #[error("the request did not reach the server")]
    Unreachable,
    #[error("the vault head kept moving after {MAX_SYNC_ATTEMPTS} attempts")]
    Contended,
}

impl From<obsidian_vault::VaultError> for SessionError {
    fn from(error: obsidian_vault::VaultError) -> Self {
        Self::Sync(error.into())
    }
}

impl From<obsidian_crypto::CryptoError> for SessionError {
    fn from(error: obsidian_crypto::CryptoError) -> Self {
        Self::Sync(error.into())
    }
}

pub fn stamp() -> Result<RequestStamp, SessionError> {
    Ok(RequestStamp {
        now_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SessionError::Sync(SyncError::Expired))?
            .as_secs(),
        jti: random_bytes()?,
    })
}

pub struct Session<T> {
    pub transport: T,
}

impl<T: Transport> Session<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        self.transport.send(request)
    }

    pub fn maintenance_status(
        &mut self,
        client: &Client,
    ) -> Result<MaintenanceStatus, SessionError> {
        let request = client.maintenance_status(stamp()?)?;
        let response = self.send(HttpRequest::from_client(&request))?;
        match response.status {
            200 => Ok(MaintenanceStatus::from_cbor(&response.body)?),
            404 => Ok(MaintenanceStatus {
                banner: String::new(),
                enabled: false,
            }),
            _ => Err(refused(&response)),
        }
    }

    pub(crate) fn expect_ok(&mut self, request: HttpRequest) -> Result<Vec<u8>, SessionError> {
        let response = self.send(request)?;
        if matches!(response.status, 200 | 201) {
            Ok(response.body)
        } else {
            Err(refused(&response))
        }
    }

    pub(crate) fn poll(&mut self, request: HttpRequest) -> Result<Option<Vec<u8>>, SessionError> {
        let response = self.send(request)?;
        match response.status {
            200 => Ok(Some(response.body)),
            404 => Ok(None),
            _ => Err(refused(&response)),
        }
    }

    pub fn register(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        owner_proof: impl FnOnce(&HttpRequest) -> Result<String, SessionError>,
    ) -> Result<(), SessionError> {
        let request = client.register(None, stamp()?)?;
        let mut http = HttpRequest::from_client(&request);
        let proof = owner_proof(&http)?;
        http.headers.push((PROOF_HEADER, proof));
        let body = self.expect_ok(http)?;
        client.accept_registration(store, &request, &body)?;
        Ok(())
    }

    pub fn join(
        &mut self,
        pending: PendingPairing,
        now_ms: u64,
    ) -> Result<VerifiedPairing, SessionError> {
        self.try_join(pending, &|| now_ms)
            .map_err(|(_, error)| error)
    }

    pub(crate) fn try_join(
        &mut self,
        pending: PendingPairing,
        clock: &impl Fn() -> u64,
    ) -> Result<VerifiedPairing, (Option<Box<PendingPairing>>, SessionError)> {
        let entries = match self.join_registry(&pending, clock) {
            Ok(entries) => entries,
            Err(error) => return Err((Some(Box::new(pending)), error)),
        };
        let mut bootstrap = pending
            .verify_registry(entries, clock())
            .map_err(|error| (None, error.into()))?;
        if let Err(error) = self.join_vaults(&mut bootstrap, clock) {
            return Err((Some(Box::new(bootstrap.into_pending())), error));
        }
        bootstrap
            .finish(clock())
            .map_err(|error| (None, error.into()))
    }

    fn join_registry(
        &mut self,
        pending: &PendingPairing,
        clock: &impl Fn() -> u64,
    ) -> Result<Vec<Vec<u8>>, SessionError> {
        let target = pending.registry().seq;
        let mut entries: Vec<Vec<u8>> = Vec::new();
        while (entries.len() as u64) <= target {
            let after = entries.len().checked_sub(1).map(|last| last as u64);
            let proof = pending.registry_request(after, clock(), stamp()?)?;
            let page =
                RegistryResponse::from_cbor(&self.expect_ok(HttpRequest::from_proof(&proof))?)?;
            if page.entries.is_empty() {
                return Err(SyncError::StaleResponse.into());
            }
            let missing = (target + 1).saturating_sub(entries.len() as u64);
            entries.extend(
                page.entries
                    .into_iter()
                    .take(usize::try_from(missing).unwrap_or(usize::MAX)),
            );
        }
        Ok(entries)
    }

    fn advance_registry(
        &mut self,
        bootstrap: &mut PairingBootstrap,
        mut after: u64,
        target: (u64, crate::Hash),
        clock: &impl Fn() -> u64,
    ) -> Result<(), SessionError> {
        loop {
            let proof = bootstrap.registry_request(after, clock(), stamp()?)?;
            let page =
                RegistryResponse::from_cbor(&self.expect_ok(HttpRequest::from_proof(&proof))?)?;
            match bootstrap.receive_registry_page(&page.entries, target)? {
                Some(next) => after = next,
                None => return Ok(()),
            }
        }
    }

    pub(crate) fn join_vaults(
        &mut self,
        bootstrap: &mut PairingBootstrap,
        clock: &impl Fn() -> u64,
    ) -> Result<(), SessionError> {
        for pin in bootstrap.vault_pins().to_vec() {
            let mut token: Option<String> = None;
            let mut tokens = BTreeSet::new();
            let mut first = None;
            let mut records = Vec::new();
            let (commit, receipt) = loop {
                let proof =
                    bootstrap.snapshot_request(pin.vault, token.as_deref(), clock(), stamp()?)?;
                let page = SnapshotPageResponse::from_cbor(
                    &self.expect_ok(HttpRequest::from_proof(&proof))?,
                )?;
                let receipt = page.parsed_receipt()?;
                if let Some(after) = bootstrap.snapshot_registry(&proof, &receipt)? {
                    self.advance_registry(bootstrap, after, receipt.registry, clock)?;
                }
                bootstrap.verify_snapshot_receipt(&proof, &receipt)?;
                if first.get_or_insert_with(|| page.commit.clone()) != &page.commit {
                    return Err(SyncError::HeadAdvanced.into());
                }
                ensure_snapshot_capacity(records.len(), page.records.len())?;
                records.extend(page.records);
                let Some(next) = page.next_page else {
                    break (page.commit, receipt);
                };
                if tokens.len() >= MAX_RECORDS_PER_VAULT || !tokens.insert(next.clone()) {
                    return Err(SyncError::InvalidField.into());
                }
                token = Some(next);
            };
            let head = receipt
                .vaults
                .iter()
                .find(|head| head.vault == pin.vault)
                .ok_or(SyncError::MissingVault)?
                .seq;
            ensure_history_span(head.saturating_add(1))?;
            let mut history: Vec<Vec<u8>> = Vec::new();
            while history.last() != Some(&commit) {
                if history.len() as u64 > head {
                    return Err(SyncError::Tampered.into());
                }
                let after = history.len().checked_sub(1).map(|last| last as u64);
                let proof = bootstrap.history_request(pin.vault, after, clock(), stamp()?)?;
                let page = CommitsReadResponse::from_cbor(
                    &self.expect_ok(HttpRequest::from_proof(&proof))?,
                )?;
                if page.commits.is_empty() {
                    return Err(SyncError::StaleResponse.into());
                }
                buffer_history(&mut history, page.commits, head.saturating_add(1))?;
            }
            bootstrap.receive_snapshot(pin.vault, &history, records, receipt)?;
        }
        Ok(())
    }

    pub fn sync(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<(), SessionError> {
        self.pull(client, store)?;
        let settled = self.receive_service_writes(client, store)?;
        if self.push_pending(client, store)? {
            self.pull(client, store)?;
            return Ok(());
        }
        self.settle_service_writes(client, store, &settled)
    }

    pub fn sync_unless_maintenance(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        system_name: Option<&str>,
    ) -> Result<SyncOutcome, SessionError> {
        let mut refused = None;
        self.finish_identity_rotation(client, store, &mut refused)?;
        let status = self.maintenance_status(client);
        self.pull(client, store)?;
        let status = status?;
        if status.enabled {
            return Ok(SyncOutcome::Maintenance {
                banner: Some(status.banner).filter(|banner| !banner.trim().is_empty()),
            });
        }
        let settled = self.receive_service_writes(client, store)?;
        store.settle_device_labels(system_name, None)?;
        match self.push(client, store) {
            Ok(()) => {
                self.settle_service_writes(client, store, &settled)?;
                if store.pending_identity_rotation()?.is_some() {
                    return Err(refused
                        .unwrap_or_else(|| obsidian_vault::VaultError::RotationRequired.into()));
                }
                Ok(SyncOutcome::Synced)
            }
            Err(SessionError::Refused {
                status: 503,
                code: Some(SyncErrorCode::Maintenance),
            }) => {
                self.pull(client, store)?;
                let banner = self
                    .maintenance_status(client)
                    .ok()
                    .filter(|status| status.enabled && !status.banner.trim().is_empty())
                    .map(|status| status.banner);
                Ok(SyncOutcome::Maintenance { banner })
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn sync_for_write(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<(), SessionError> {
        self.pull(client, store)?;
        let settled = self.receive_service_writes(client, store)?;
        self.push(client, store)?;
        self.settle_service_writes(client, store, &settled)
    }

    fn receive_service_writes(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
    ) -> Result<SettledServiceWrites, SessionError> {
        let mut settled = SettledServiceWrites::default();
        let request = list_writes(client, store, stamp()?)?;
        let response = self.send(HttpRequest::from_client(&request))?;
        if response.status != 200 {
            return Ok(settled);
        }
        for pending in PendingServiceWrites::from_cbor(&response.body)?.0 {
            let (Ok(write), Some(service)) = (
                ServiceWrite::from_cbor(&pending.write),
                &pending.live.service,
            ) else {
                continue;
            };
            match store.receive_service_write(&pending.live.grant, service, &write) {
                Ok(true) => settled.applied.push(write.id()),
                Ok(false) => settled.refused.push(write.id()),
                Err(_) => {}
            }
        }
        Ok(settled)
    }

    fn settle_service_writes(
        &mut self,
        client: &Client,
        store: &VaultStore,
        settled: &SettledServiceWrites,
    ) -> Result<(), SessionError> {
        if !settled.is_empty() {
            let request = settle_writes(client, store, settled, stamp()?)?;
            self.send(HttpRequest::from_client(&request))?;
        }
        Ok(())
    }

    pub fn pull(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<(), SessionError> {
        for _ in 0..MAX_SYNC_ATTEMPTS {
            match self.pull_once(client, store) {
                Err(SessionError::Sync(SyncError::HeadAdvanced)) => {}
                outcome => return outcome,
            }
        }
        Err(SessionError::Contended)
    }

    fn pull_once(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<(), SessionError> {
        let pull = self.read(client, store)?;
        pull.finish(store)?;
        Ok(())
    }

    fn verified_state(
        &mut self,
        client: &mut Client,
        store: &VaultStore,
    ) -> Result<SyncState, SessionError> {
        for _ in 0..MAX_SYNC_ATTEMPTS {
            match self.read(client, store) {
                Err(SessionError::Sync(SyncError::HeadAdvanced)) => {}
                Err(error) => return Err(error),
                Ok(pull) => return Ok(pull.verified()?),
            }
        }
        Err(SessionError::Contended)
    }

    fn read<'c>(
        &mut self,
        client: &'c mut Client,
        store: &VaultStore,
    ) -> Result<Pull<'c>, SessionError> {
        let signer = store.sync_signer()?;
        let heads = client.heads(&signer, stamp()?)?;
        let body = self.expect_ok(HttpRequest::from_client(&heads))?;
        let mut pull = client.begin_pull(store, &heads, &body)?;
        while let Some(request) = pull.registry(&signer, stamp()?)? {
            let body = self.expect_ok(HttpRequest::from_client(&request))?;
            pull.accept_registry(&request, &body)?;
        }
        if let Some(request) = pull.epoch(&signer, stamp()?)? {
            let body = self.expect_ok(HttpRequest::from_client(&request))?;
            pull.accept_epoch(&request, &body)?;
        }
        let vaults: Vec<VaultId> = pull.vault_ids().collect();
        for vault in vaults {
            while let Some(request) = pull.vault(&signer, vault, stamp()?)? {
                let response = self.send(HttpRequest::from_client(&request))?;
                if response.status == 413 && pull.page_vault(&request)? {
                    continue;
                }
                if head_moved(&response) {
                    return Err(SyncError::HeadAdvanced.into());
                }
                if !matches!(response.status, 200 | 201) {
                    return Err(refused(&response));
                }
                pull.accept_vault(&request, &response.body)?;
            }
        }
        Ok(pull)
    }

    pub fn push(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<(), SessionError> {
        if self.push_pending(client, store)? {
            return Err(SessionError::Refused {
                status: 503,
                code: Some(SyncErrorCode::Maintenance),
            });
        }
        Ok(())
    }

    pub fn push_pending(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<bool, SessionError> {
        self.settle_recovery_confirmation(client, store)?;
        let mut tried = BTreeSet::new();
        let mut repeats = 0;
        let mut outcome = Ok(false);
        loop {
            let local = store.sync_state()?;
            let unsent: Vec<VaultId> = local
                .vault_ids()
                .filter(|vault| !synced(client, &local, *vault))
                .collect();
            if outcome.is_ok() {
                repeats += unsent.iter().filter(|vault| tried.remove(*vault)).count();
                if repeats > MAX_SYNC_ATTEMPTS {
                    outcome = Err(SessionError::Contended);
                }
            }
            let pending = || unsent.iter().filter(|vault| !tried.contains(*vault));
            let next = match pending().find(|vault| !store.moved_items_into(**vault, &unsent)) {
                None if outcome.is_ok() => {
                    pending().min_by_key(|vault| match unanswered_push(client, store, **vault) {
                        Ok(Some(sent)) if sent.refused => 0,
                        Ok(Some(_)) => 1,
                        _ => 2,
                    })
                }
                free => free,
            };
            let Some(vault) = next.copied() else {
                return outcome;
            };
            tried.insert(vault);
            match self.push_vault(client, store, vault) {
                Ok(false) => {}
                Err(SessionError::Contended) => outcome = outcome.and(Err(SessionError::Contended)),
                Err(
                    full @ SessionError::Refused {
                        code: Some(SyncErrorCode::QuotaExceeded),
                        ..
                    },
                ) => outcome = Err(full),
                stopped => return stopped,
            }
        }
    }

    pub fn settle_recovery_confirmation(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
    ) -> Result<(), SessionError> {
        let Some(setter) = store.unsettled_recovery_setter()? else {
            return Ok(());
        };
        let confirmed = if setter.device == store.device_id() {
            let request = confirm_request(client, store, setter.recovery, stamp()?)?;
            self.send(HttpRequest::from_client(&request))?.status == 204
        } else {
            let request = confirmation_request(client, store, stamp()?)?;
            let response = self.send(HttpRequest::from_client(&request))?;
            response.status == 200
                && RecoveryConfirmationResponse::from_cbor(&response.body)
                    .and_then(|stored| stored.verify(client, &setter))
                    .is_ok()
        };
        if confirmed {
            store.record_recovery_confirmation(&setter)?;
        }
        Ok(())
    }

    pub fn push_vault(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        vault: VaultId,
    ) -> Result<bool, SessionError> {
        for _ in 0..MAX_SYNC_ATTEMPTS {
            let local = store.sync_state()?;
            if synced(client, &local, vault) {
                return Ok(false);
            }
            let unanswered = unanswered_push(client, store, vault)?;
            let expiry = stamp()?.now_secs + PUSH_LANDING_SECS;
            let earlier = unanswered.as_ref().map(|sent| sent.until.min(expiry));
            if store.awaits_first_upload(vault, expiry)? {
                self.pull(client, store)?;
                if store.awaits_first_upload(vault, expiry)? {
                    return Err(SessionError::Contended);
                }
                continue;
            }
            let signer = store.sync_signer()?;
            let (mut push, repeated) = match client.push_vault(&signer, &local, vault, stamp()?) {
                Err(SyncError::StaleResponse) => match unanswered {
                    Some(sent) if !sent.refused && expiry < sent.since + PUSH_REPEAT_SECS => {
                        (client.repeat_push(&signer, vault, sent, stamp()?)?, true)
                    }
                    held => {
                        self.pull(client, store)?;
                        if held.is_some() && unanswered_push(client, store, vault)?.is_some() {
                            return Err(SessionError::Contended);
                        }
                        continue;
                    }
                },
                push => (push?, false),
            };
            while let Some(request) = client.next_upload(&signer, &mut push, stamp()?)? {
                let response = self.send(HttpRequest::from_client(&request))?;
                if SyncErrorBody::is_maintenance_response(response.status, &response.body) {
                    return Ok(true);
                }
                if !matches!(response.status, 200 | 201) {
                    settle_refusal(store, vault, earlier, &response)?;
                    if request.starts_upload() && matches!(response.status, 404 | 405) {
                        return Err(SyncError::UploadTooLarge.into());
                    }
                    return Err(refused(&response));
                }
                client.accept_upload(&mut push, &request, &response.body)?;
            }
            let until = stamp()?.now_secs + PUSH_LANDING_SECS;
            let marks = store.mark_sent(vault, push.repeatable(), until)?;
            let request = push.request().ok_or(SyncError::InvalidField)?;
            let response = self.send(HttpRequest::from_client(request))?;
            if SyncErrorBody::is_maintenance_response(response.status, &response.body) {
                return Ok(true);
            }
            if !matches!(response.status, 200 | 201) && !head_moved(&response) {
                settle_refusal(store, vault, earlier, &response)?;
                if refused_by_server(&response) {
                    store.unmark_sent(vault, marks)?;
                }
                if response.status == 400 && client.latest_receipt(vault).is_none() {
                    self.pull(client, store)?;
                    if client.latest_receipt(vault).is_some() {
                        continue;
                    }
                }
                return Err(refused(&response));
            }
            if repeated {
                self.pull(client, store)?;
                continue;
            }
            match client.accept_push(store, push, response.status, &response.body)? {
                PushOutcome::Accepted => return Ok(false),
                PushOutcome::HeadMoved => self.pull(client, store)?,
            }
        }
        Err(SessionError::Contended)
    }

    pub fn create_vault(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        name: &str,
    ) -> Result<VaultId, SessionError> {
        for _ in 0..MAX_SYNC_ATTEMPTS {
            self.pull(client, store)?;
            let earlier = store.pending_vault()?;
            let create = VaultCreate::prepare(client, store, name, stamp()?)?;
            let response = self.send(HttpRequest::from_client(create.request()))?;
            if refused_by_server(&response) {
                store.set_pending_vault(earlier.as_ref())?;
            }
            match response.status {
                200 | 201 => {
                    let vault = create.accept(client, &response.body)?;
                    self.pull(client, store)?;
                    return Ok(vault);
                }
                409 => {}
                _ => return Err(refused(&response)),
            }
        }
        Err(SessionError::Contended)
    }

    pub fn restore(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        contents: &BackupContents,
    ) -> Result<RestoreReport, SessionError> {
        let mut created = 0;
        let mut conflicts = 0;
        for _ in 0..MAX_VAULTS + MAX_SYNC_ATTEMPTS {
            self.pull(client, store)?;
            let preview = store.preview_restore(contents)?;
            let earlier = store.pending_vault()?;
            let Some(create) = VaultCreate::prepare_restored(client, store, &preview, stamp()?)?
            else {
                let mut report = store.apply_restore(preview)?;
                self.sync(client, store)?;
                report.vaults_created = created;
                return Ok(report);
            };
            let response = self.send(HttpRequest::from_client(create.request()))?;
            if refused_by_server(&response) {
                store.set_pending_vault(earlier.as_ref())?;
            }
            match response.status {
                200 | 201 => {
                    create.accept(client, &response.body)?;
                    created += 1;
                }
                409 if conflicts < MAX_SYNC_ATTEMPTS => conflicts += 1,
                _ => return Err(refused(&response)),
            }
        }
        Err(SessionError::Contended)
    }

    pub fn delete_vault(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        vault: VaultId,
        into_trash: bool,
    ) -> Result<(), SessionError> {
        let mut sent = false;
        for _ in 0..MAX_SYNC_ATTEMPTS {
            self.sync_for_write(client, store)?;
            if client.state().vault_head(vault).is_none() {
                return if sent {
                    Ok(())
                } else {
                    Err(obsidian_vault::VaultError::NotFound.into())
                };
            }
            store.empty_vault(vault, into_trash)?;
            self.push(client, store)?;
            let removal = VaultRemoval::prepare(client, store, vault, stamp()?)?;
            let response = self.send(HttpRequest::from_client(removal.request()))?;
            sent = true;
            match response.status {
                200 | 201 => {
                    removal.accept(client, &response.body)?;
                    return self.pull(client, store);
                }
                409 => {}
                _ => return Err(refused(&response)),
            }
        }
        Err(SessionError::Contended)
    }

    pub fn rotate_identity(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        credential: AccountCredential<'_>,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<(), SessionError> {
        let proven = store
            .prove(Unlock::Account(credential))
            .map_err(pairing_credential_error)?;
        self.rotate_identity_then(client, store, Via::PasswordCredential, |store| {
            store.complete_identity_rotation(proven, device_key)
        })
    }

    pub fn rotate_identity_then<V>(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        via: Via,
        finish: impl FnOnce(&mut VaultStore) -> Result<V, obsidian_vault::VaultError>,
    ) -> Result<V, SessionError> {
        self.land_identity(client, store, via)?;
        let value = finish(store)?;
        *client = Client::open(store)?;
        self.pull(client, store)?;
        Ok(value)
    }

    fn resume_identity_rotation(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<bool, SessionError> {
        let Some(pending) = store.pending_identity_rotation()? else {
            return Ok(false);
        };
        let response = self.send(IdentityRotation::probe(client, &pending, stamp()?)?)?;
        if !matches!(response.status, 200 | 401 | 403 | 404) {
            return Err(refused(&response));
        }
        if IdentityRotation::landed(&pending, response.status, &response.body)? {
            return Ok(true);
        }
        for _ in 0..MAX_SYNC_ATTEMPTS {
            if pending.superseded_in(&self.verified_state(client, store)?)? {
                store.discard_identity_rotation()?;
                return Ok(false);
            }
            let resent = IdentityRotation::resume(client, store, stamp()?)?;
            let response = self.send(HttpRequest::from_client(resent.request()))?;
            match response.status {
                200 | 201 => {
                    resent.accept(client, &response.body)?;
                    return Ok(true);
                }
                409 => {}
                _ => return Err(refused(&response)),
            }
        }
        Err(SessionError::Contended)
    }

    pub fn finish_identity_rotation(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        refused: &mut Option<SessionError>,
    ) -> Result<bool, SessionError> {
        if !store.can_finish_identity_rotation()? {
            return Ok(false);
        }
        match self.settle_identity(client, store) {
            Ok(true) if store.finish_identity_rotation()? => {
                *client = Client::open(store)?;
                Ok(true)
            }
            Err(error @ (SessionError::Refused { .. } | SessionError::Contended)) => {
                *refused = Some(error);
                Ok(false)
            }
            settled => settled.map(|_| false),
        }
    }

    fn settle_identity(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
    ) -> Result<bool, SessionError> {
        if self.resume_identity_rotation(client, store)? {
            return Ok(true);
        }
        if !store.device_unlock_left_identity()? {
            return Ok(false);
        }
        self.pull(client, store)?;
        if !store.can_finish_identity_rotation()? {
            return Ok(false);
        }
        self.land_identity(client, store, Via::PasswordCredential)?;
        Ok(true)
    }

    fn land_identity(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        via: Via,
    ) -> Result<(), SessionError> {
        store.mark_waiting_identity()?;
        for _ in 0..MAX_SYNC_ATTEMPTS {
            if self.resume_identity_rotation(client, store)? {
                return Ok(());
            }
            self.sync_for_write(client, store)?;
            let rotation = IdentityRotation::prepare(client, store, via, stamp()?)?;
            let response = self.send(HttpRequest::from_client(rotation.request()))?;
            match response.status {
                200 | 201 => return Ok(rotation.accept(client, &response.body)?),
                _ if refused_as_full(&response) => {
                    store.discard_identity_rotation()?;
                    return Err(refused(&response));
                }
                status if status >= 500 => return Err(refused(&response)),
                _ => {}
            }
        }
        Err(SessionError::Contended)
    }
}

impl<T: Transport> Session<T> {
    pub fn resume_key_rotation(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        seals: &RotationSeals<'_>,
    ) -> Result<bool, SessionError> {
        let landed = self.resume_landing(client, store, &mut None)?;
        if landed {
            self.complete_sealed_rotation(client, store, seals)?;
        } else if store.device_unlock_left_identity()? {
            self.pull(client, store)?;
            store.hold_sealed_identity_key(seals)?;
            self.finish_identity_rotation(client, store, &mut None)?;
        }
        Ok(landed)
    }

    pub(crate) fn keys_landed(
        &mut self,
        client: &Client,
        pending: &PendingEpoch,
    ) -> Result<bool, SessionError> {
        let response = self.send(EpochRotation::probe(client, pending, stamp()?)?)?;
        Ok(EpochRotation::landed(
            pending,
            response.status,
            &response.body,
        )?)
    }

    pub fn waiting_keys_landed(
        &mut self,
        client: &Client,
        store: &VaultStore,
    ) -> Result<bool, SessionError> {
        if let Some(pending) = store.pending_linked_epoch()? {
            return self.keys_landed(client, &pending);
        }
        let Some(pending) = store.pending_identity_rotation()? else {
            return Ok(false);
        };
        let response = self.send(IdentityRotation::probe(client, &pending, stamp()?)?)?;
        Ok(IdentityRotation::landed(
            &pending,
            response.status,
            &response.body,
        )?)
    }

    pub(crate) fn resume_landing(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        with: &mut Option<&mut NextCredential<'_>>,
    ) -> Result<bool, SessionError> {
        let Some(pending) = store.pending_linked_epoch()? else {
            return Ok(false);
        };
        if self.keys_landed(client, &pending)? {
            return Ok(true);
        }
        let mut refused_whole = false;
        for _ in 0..MAX_SYNC_ATTEMPTS {
            let state = self.verified_state(client, store)?;
            let unmoved = state.registry_head().0 == pending.after();
            if pending.superseded_in(&state)? || (refused_whole && unmoved) {
                store.discard_linked_epoch()?;
                return Ok(false);
            }
            let (resent, response) = self.send_epoch(client, store, with)?;
            refused_whole = with.is_some()
                && refused_as_invalid(&response)
                && !may_land_without_credential(store)?;
            match response.status {
                200 | 201 => {
                    resent.accept(client, &response.body)?;
                    return Ok(true);
                }
                409 => {}
                _ if refused_whole => {}
                _ => return Err(refused(&response)),
            }
        }
        Err(SessionError::Contended)
    }

    pub fn rotate_keys(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        rotation: Rotation<'_>,
        sign_in: Option<DeviceId>,
        revoke: Option<DeviceId>,
    ) -> Result<(), SessionError> {
        self.land_keys(client, store, rotation, (sign_in, revoke), &mut None)?;
        self.complete_key_rotation(client, store, rotation)
    }

    pub(crate) fn land_keys(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        rotation: Rotation<'_>,
        (sign_in, revoke): (Option<DeviceId>, Option<DeviceId>),
        with: &mut Option<&mut NextCredential<'_>>,
    ) -> Result<(), SessionError> {
        for _ in 0..MAX_SYNC_ATTEMPTS {
            if self.resume_landing(client, store, with)? {
                return Ok(());
            }
            let known = sign_in.filter(|device| store.active_devices().contains(device));
            self.sync_for_write(client, store)?;
            if known.is_some_and(|device| !store.active_devices().contains(&device)) {
                return Err(SessionError::Contended);
            }
            self.pin_owned_orgs(client, store)?;
            EpochRotation::stage(client, store, rotation, sign_in, revoke)?;
            let at_once = with.is_some();
            let (prepared, response) = self.send_epoch(client, store, with)?;
            let sent_once = at_once == with.is_some();
            match response.status {
                200 | 201 => return Ok(prepared.accept(client, &response.body)?),
                _ if sent_once && refused_as_full(&response) => {
                    store.discard_linked_epoch()?;
                    return Err(refused(&response));
                }
                status if status >= 500 => return Err(refused(&response)),
                _ if refused_as_invalid(&response) => {
                    let pending = store
                        .pending_linked_epoch()?
                        .ok_or(SyncError::InvalidField)?;
                    if !pending.superseded_in(&self.verified_state(client, store)?)? {
                        return Err(refused(&response));
                    }
                }
                _ => {}
            }
        }
        Err(SessionError::Contended)
    }

    fn send_epoch(
        &mut self,
        client: &Client,
        store: &mut VaultStore,
        with: &mut Option<&mut NextCredential<'_>>,
    ) -> Result<(EpochRotation, HttpResponse), SessionError> {
        if let Some(next) = with {
            let (root_key, epoch) = store.next_account_root_key(next.credential)?;
            let credential = self.finish_credential(next, (&root_key, epoch))?;
            let earlier = store.linked_epoch_sent_alone()?;
            let stamp = stamp()?;
            store.note_linked_epoch_sent_alone(stamp.now_secs)?;
            let rotation = EpochRotation::resume(client, store, Some(credential), stamp)?;
            let response = self.send(HttpRequest::from_client(rotation.request()))?;
            if refused_as_invalid(&response)
                && let Some(earlier) = earlier
            {
                store.reset_linked_epoch_sent_alone(earlier)?;
            }
            next.stored = matches!(response.status, 200 | 201);
            if credential_refused(&response) {
                return Err(SyncError::WrongCredential.into());
            }
            if !matches!(response.status, 404 | 405) {
                return Ok((rotation, response));
            }
            *with = None;
        }
        let stamp = stamp()?;
        store.note_linked_epoch_sent_alone(stamp.now_secs)?;
        let rotation = EpochRotation::resume(client, store, None, stamp)?;
        let response = self.send(HttpRequest::from_client(rotation.request()))?;
        Ok((rotation, response))
    }

    pub(crate) fn complete_key_rotation(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        rotation: Rotation<'_>,
    ) -> Result<(), SessionError> {
        let seals = store.rotation_seals(&rotation)?;
        self.complete_sealed_rotation(client, store, &seals)
    }

    fn complete_sealed_rotation(
        &mut self,
        client: &mut Client,
        store: &mut VaultStore,
        seals: &RotationSeals<'_>,
    ) -> Result<(), SessionError> {
        store.complete_sealed_epoch(seals)?;
        *client = Client::open(store)?;
        match self.pull(client, store) {
            Err(
                SessionError::Unreachable | SessionError::Contended | SessionError::Refused { .. },
            ) => Ok(()),
            read => read,
        }
    }
}

fn synced(client: &Client, local: &SyncState, vault: VaultId) -> bool {
    let head = local.vault_head(vault);
    head.is_none()
        || (client.latest_receipt(vault).is_some() && head == client.state().vault_head(vault))
}

fn unanswered_push(
    client: &Client,
    store: &VaultStore,
    vault: VaultId,
) -> Result<Option<UnansweredPush>, SessionError> {
    Ok(match client.state().vault_head(vault) {
        Some((base, ..)) => store.unanswered_push(vault, base)?,
        None => None,
    })
}

fn settle_refusal(
    store: &mut VaultStore,
    vault: VaultId,
    earlier: Option<u64>,
    response: &HttpResponse,
) -> Result<(), SessionError> {
    if refused_as_full(response) {
        store.mark_full(vault, earlier)?;
    } else if turned_down(response.status) {
        store.mark_refused(vault, earlier)?;
    }
    Ok(())
}

fn refused_as_full(response: &HttpResponse) -> bool {
    matches!(
        refused(response),
        SessionError::Refused {
            code: Some(SyncErrorCode::QuotaExceeded),
            ..
        }
    )
}

fn refused_by_server(response: &HttpResponse) -> bool {
    turned_down(response.status) && SyncErrorBody::from_cbor(&response.body).is_ok()
}

fn turned_down(status: u16) -> bool {
    matches!(status, 400..=499) && !matches!(status, 401 | 408 | 425 | 429)
}

fn head_moved(response: &HttpResponse) -> bool {
    response.status == 409
        && SyncErrorBody::from_cbor(&response.body).is_ok_and(|body| {
            matches!(
                body.error,
                SyncErrorCode::HeadMoved | SyncErrorCode::EpochRequired
            )
        })
}

fn credential_refused(response: &HttpResponse) -> bool {
    response.status == 401
        && SyncErrorBody::from_cbor(&response.body)
            .is_ok_and(|body| body.error.as_str() == "unauthorized")
}

fn may_land_without_credential(store: &mut VaultStore) -> Result<bool, SessionError> {
    let now = stamp()?.now_secs;
    let sent = store.linked_epoch_sent_alone()?;
    let Some(sent) = sent.filter(|sent| *sent <= now) else {
        store.reset_linked_epoch_sent_alone(now)?;
        return Ok(true);
    };
    Ok(now <= sent.saturating_add(latest_landing_secs(MAX_KEY_CHANGE_REQUEST_LEN)))
}

fn refused_as_invalid(response: &HttpResponse) -> bool {
    response.status == 400
        && SyncErrorBody::from_cbor(&response.body)
            .is_ok_and(|body| body.error == SyncErrorCode::InvalidRequest)
}

pub(crate) fn refused(response: &HttpResponse) -> SessionError {
    SessionError::Refused {
        status: response.status,
        code: SyncErrorBody::from_cbor(&response.body)
            .ok()
            .map(|body| body.error),
    }
}
