use std::collections::BTreeMap;

use obsidian_vault::{
    ID_LEN, SyncScope, SyncSigner, SyncState, UnansweredPush, VaultId, VaultStore,
};
use percent_encoding::utf8_percent_encode;

use crate::{
    AccountCreateRequest, AccountCreateResponse, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, EpochBlobResponse, HeadRef, HeadsResponse, HttpMethod, JTI_LEN,
    MAX_COMMIT_REQUEST_LEN, MAX_RECORDS_PER_VAULT, RegistryResponse, RequestProof, ServerReceipt,
    SnapshotPageResponse, SyncError, SyncErrorBody, SyncErrorCode, UploadChunkRequest,
    UploadCreateResponse, WireRecord, WireRecordState, counter_drift, pairing_session::QUERY_VALUE,
    validate_server_url,
};

const UPLOAD_CHUNK_BUDGET: usize = MAX_COMMIT_REQUEST_LEN - 4096;
const UPLOAD_ITEM_OVERHEAD: usize = 128;
const MAX_PAGED_HISTORY_COMMITS: u64 = 100_000;
const MAX_PAGED_HISTORY_BYTES: usize = 64 * 1024 * 1024;

pub struct Client {
    pub(crate) state: SyncState,
    pub(crate) needs_pull: bool,
    moving_heads: Option<[ServerReceipt; 2]>,
}

const RECEIPT_AHEAD_LIMIT_SECS: u64 = 300;

#[derive(Clone, Copy)]
pub struct RequestStamp {
    pub now_secs: u64,
    pub jti: [u8; JTI_LEN],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    MaintenanceStatus,
    PairingAppend,
    PairingMailbox,
    PairingReveal,
    SignInIdentity,
    AccountEmail,
    ConfirmRecovery,
    RecoveryConfirmation,
    AccountDeletion,
    ScheduleAccountDeletion,
    CancelAccountDeletion,
    IssueAccountDeletion,
    ExecuteAccountDeletion,
    LookupAccountDeletion,
    Register,
    Heads,
    SyncedDevices,
    Registry(HeadRef),
    ReadVault(VaultId, Option<HeadRef>),
    ReadHistory(VaultId, Option<u64>),
    ReadSnapshot(VaultId, bool),
    StartUpload(VaultId),
    UploadChunk(VaultId, usize),
    WriteVault(VaultId),
    CreateVault(VaultId),
    DeleteVault(VaultId),
    RotateIdentity,
    RotateEpoch,
    ReadEpoch(u64),
    RecoveryClaims,
    CancelRecovery,
    CreateAttachment,
    ListAttachments,
    AttachmentStatus,
    UploadPart,
    DownloadPart,
    DeleteAttachment,
    CreateLink,
    ListLinks,
    RevokeLink,
    CreateOrg,
    ListOwnedOrgs,
    HandOverOrg,
    RestartOrgOwner,
    ReadOrgRoster,
    ReadOrgPolicy,
    ReadOrgAudit,
    ReadOrgAuditReport,
    WriteOrgPolicy,
    CreateOrgGroup,
    ListOrgGroups,
    DeleteOrgGroup,
    AddOrgGroupMember,
    RemoveOrgGroupMember,
    BindOrgGroupVault,
    UnbindOrgGroupVault,
    ListOrgGroupVaults,
    CreateEmergencyGrant,
    RequestEmergencyAccess,
    DenyEmergencyAccess,
    ReleaseEmergencyGrant,
    ReadEmergencyRegistry,
    ReadEmergencySnapshot,
    RevokeEmergencyGrant,
    ListEmergencyRequests,
    CreateServiceGrant,
    ReadServiceGrant,
    ReadServiceRegistry,
    ReadServiceSnapshot,
    RevokeServiceGrant,
    StoreServiceWrite,
    ListServiceWrites,
    SettleServiceWrites,
    AppendMembership,
    ReadMembership,
    StoreVaultGrants,
    ReadVaultGrant,
    ListOrgGroupVaultPending,
    ReadOrgRecoveryKey,
    ListOrgRecoveryEnrolments,
    RevokeOrgRecoveryEnrolment,
}

pub struct ClientRequest {
    method: HttpMethod,
    url: String,
    body: Vec<u8>,
    proof: Option<String>,
    stamp: RequestStamp,
    operation: Operation,
}

impl ClientRequest {
    pub fn method(&self) -> HttpMethod {
        self.method
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn proof(&self) -> Option<&str> {
        self.proof.as_deref()
    }

    pub fn starts_upload(&self) -> bool {
        matches!(self.operation, Operation::StartUpload(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Accepted,
    HeadMoved,
}

pub struct VaultPush {
    request: Option<ClientRequest>,
    vault: VaultId,
    commit: Vec<u8>,
    records: Vec<WireRecord>,
    chunks: Vec<Vec<u8>>,
    sent: usize,
    upload: Option<[u8; ID_LEN]>,
    first_upload: bool,
    base: Option<(u64, crate::Hash, u64)>,
    registry: (u64, crate::Hash),
}

impl VaultPush {
    pub fn request(&self) -> Option<&ClientRequest> {
        self.request.as_ref()
    }

    pub(crate) fn repeatable(&self) -> Option<(&[u8], &[WireRecord])> {
        (!self.first_upload).then_some((&self.commit, &self.records))
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }
}

pub struct Pull<'a> {
    client: &'a mut Client,
    local_epoch: u64,
    candidate: SyncState,
    receipt: ServerReceipt,
    paged: Option<PagedRead>,
    landed: Vec<crate::ReceiptVault>,
}

pub fn ensure_history_span(wanted: u64) -> Result<(), SyncError> {
    if wanted > MAX_PAGED_HISTORY_COMMITS {
        return Err(SyncError::TooLarge);
    }
    Ok(())
}

pub fn buffer_history(
    buffered: &mut Vec<Vec<u8>>,
    incoming: Vec<Vec<u8>>,
    wanted: u64,
) -> Result<(), SyncError> {
    let total =
        buffered.iter().map(Vec::len).sum::<usize>() + incoming.iter().map(Vec::len).sum::<usize>();
    if total > MAX_PAGED_HISTORY_BYTES {
        return Err(SyncError::TooLarge);
    }
    buffered.extend(incoming);
    buffered.truncate(usize::try_from(wanted).map_err(|_| SyncError::TooLarge)?);
    Ok(())
}

pub fn ensure_snapshot_capacity(buffered: usize, incoming: usize) -> Result<(), SyncError> {
    if buffered.saturating_add(incoming) > MAX_RECORDS_PER_VAULT {
        return Err(SyncError::TooLarge);
    }
    Ok(())
}

struct PagedRead {
    vault: VaultId,
    base: Option<HeadRef>,
    commits: Vec<Vec<u8>>,
    records: Vec<WireRecord>,
    snapshot: Option<Vec<u8>>,
    next_page: Option<String>,
}

impl Client {
    pub fn open(store: &VaultStore) -> Result<Self, SyncError> {
        let state = store.sync_checkpoint()?;
        let (server, _) = state.server_pin().ok_or(SyncError::InvalidField)?;
        validate_server_url(server)?;
        Ok(Self {
            state,
            needs_pull: false,
            moving_heads: None,
        })
    }

    pub fn state(&self) -> &SyncState {
        &self.state
    }

    pub fn turn_on_sync(
        store: &mut VaultStore,
        server: &str,
        receipt_key: obsidian_crypto::VerifyingKey,
    ) -> Result<Self, SyncError> {
        validate_server_url(server)?;
        let state = store.prepare_server_pin(server, receipt_key)?;
        Ok(Self {
            state,
            needs_pull: false,
            moving_heads: None,
        })
    }

    pub fn latest_receipt(&self, vault: VaultId) -> Option<&ServerReceipt> {
        self.state.receipt(vault)
    }

    pub fn last_synced(&self, vault: VaultId) -> Option<u64> {
        self.latest_receipt(vault).map(|receipt| receipt.time)
    }

    pub fn maintenance_status(&self, stamp: RequestStamp) -> Result<ClientRequest, SyncError> {
        self.request(
            None,
            Operation::MaintenanceStatus,
            "/instance/maintenance",
            stamp,
            Vec::new(),
        )
    }

    pub fn register(
        &self,
        invite: Option<Vec<u8>>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_some() {
            return Err(SyncError::InvalidField);
        }
        let body = AccountCreateRequest {
            entries: self.state.registry_entries().to_vec(),
            invite,
            restored_vault_keyring: true,
        }
        .to_cbor()?;
        self.request(None, Operation::Register, "/accounts", stamp, body)
    }

    pub fn accept_registration(
        &mut self,
        store: &mut VaultStore,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        if self.state.registry_receipt().is_some() || request.operation != Operation::Register {
            return Err(SyncError::InvalidField);
        }
        let receipt = AccountCreateResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(request, &receipt)?;
        exact_head(self.state.registry_head(), receipt.registry)?;
        if !receipt.vaults.is_empty() {
            return Err(SyncError::InvalidField);
        }
        store.persist_sync(&mut self.state, &receipt.to_cbor(), SyncScope::Registration)?;
        Ok(())
    }

    pub fn push_vault(
        &self,
        signer: &SyncSigner<'_>,
        local: &SyncState,
        vault: VaultId,
        stamp: RequestStamp,
    ) -> Result<VaultPush, SyncError> {
        if self.state.registry_receipt().is_none() || self.needs_pull {
            return Err(SyncError::InvalidField);
        }
        if local.account() != self.state.account() || local.device() != self.state.device() {
            return Err(SyncError::InvalidField);
        }
        let registry = self.state.registry_head();
        exact_head(registry, local.registry_head())?;
        let (commit, mut records) = local.vault_snapshot(vault).ok_or(SyncError::InvalidField)?;
        let base = self.state.vault_head(vault);
        let first_upload = self.state.receipt(vault).is_none();
        let mut candidate = self.state.clone();
        if !first_upload {
            let local_head = local.vault_head(vault).ok_or(SyncError::MissingVault)?;
            let base_head = base.ok_or(SyncError::MissingVault)?;
            if base_head.0.checked_add(1) != Some(local_head.0) {
                return Err(SyncError::StaleResponse);
            }
            let (_, baseline) = self
                .state
                .vault_snapshot(vault)
                .ok_or(SyncError::MissingVault)?;
            let baseline: BTreeMap<_, _> = baseline
                .into_iter()
                .map(|record| (record.item, record))
                .collect();
            records.retain(|record| baseline.get(&record.item) != Some(record));
            candidate.receive_vault(vault, std::slice::from_ref(&commit), records.clone())?;
        }
        let history = if first_upload {
            signer.first_upload_history(vault, &commit)?
        } else {
            Vec::new()
        };
        self.write_vault(
            signer,
            vault,
            (commit, records, history),
            first_upload,
            stamp,
        )
    }

    pub fn repeat_push(
        &self,
        signer: &SyncSigner<'_>,
        vault: VaultId,
        push: UnansweredPush,
        stamp: RequestStamp,
    ) -> Result<VaultPush, SyncError> {
        let UnansweredPush {
            commit, records, ..
        } = push;
        let mut candidate = self.state.clone();
        candidate.receive_vault(vault, std::slice::from_ref(&commit), records.clone())?;
        self.write_vault(signer, vault, (commit, records, Vec::new()), false, stamp)
    }

    fn write_vault(
        &self,
        signer: &SyncSigner<'_>,
        vault: VaultId,
        (commit, records, history): (Vec<u8>, Vec<WireRecord>, Vec<Vec<u8>>),
        first_upload: bool,
        stamp: RequestStamp,
    ) -> Result<VaultPush, SyncError> {
        let payload = CommitWriteRequest {
            history,
            commit,
            records,
            upload: None,
            registry: Vec::new(),
        };
        let (request, chunks) = match payload.to_cbor() {
            Ok(body) => (
                Some(self.request(
                    Some(signer),
                    Operation::WriteVault(vault),
                    &commits_path(vault),
                    stamp,
                    body,
                )?),
                Vec::new(),
            ),
            Err(SyncError::TooLarge) => (
                None,
                upload_chunks(&payload.history, &payload.records).map_err(upload_too_large)?,
            ),
            Err(error) => return Err(error),
        };
        Ok(VaultPush {
            request,
            vault,
            commit: payload.commit,
            records: payload.records,
            chunks,
            sent: 0,
            upload: None,
            first_upload,
            base: self.state.vault_head(vault),
            registry: self.state.registry_head(),
        })
    }

    pub fn next_upload(
        &self,
        signer: &SyncSigner<'_>,
        push: &mut VaultPush,
        stamp: RequestStamp,
    ) -> Result<Option<ClientRequest>, SyncError> {
        if push.request.is_some() {
            return Ok(None);
        }
        let vault = push.vault;
        let uploads = format!("/vaults/{}/uploads", vault_path(vault));
        let Some(upload) = push.upload else {
            return self
                .request(
                    Some(signer),
                    Operation::StartUpload(vault),
                    &uploads,
                    stamp,
                    Vec::new(),
                )
                .map(Some);
        };
        if let Some(chunk) = push.chunks.get(push.sent) {
            return self
                .request(
                    Some(signer),
                    Operation::UploadChunk(vault, push.sent),
                    &format!("{uploads}/{}", data_encoding::HEXLOWER.encode(&upload)),
                    stamp,
                    chunk.clone(),
                )
                .map(Some);
        }
        let body = CommitWriteRequest {
            commit: push.commit.clone(),
            history: Vec::new(),
            records: Vec::new(),
            upload: Some(upload),
            registry: Vec::new(),
        }
        .to_cbor()
        .map_err(upload_too_large)?;
        push.request = Some(self.request(
            Some(signer),
            Operation::WriteVault(vault),
            &commits_path(vault),
            stamp,
            body,
        )?);
        Ok(None)
    }

    pub fn accept_upload(
        &self,
        push: &mut VaultPush,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let response = UploadCreateResponse::from_cbor(bytes)?;
        match request.operation {
            Operation::StartUpload(vault) if vault == push.vault && push.upload.is_none() => {
                push.upload = Some(response.id);
            }
            Operation::UploadChunk(vault, index)
                if vault == push.vault
                    && index == push.sent
                    && push.upload == Some(response.id) =>
            {
                push.sent += 1;
            }
            _ => return Err(SyncError::StaleResponse),
        }
        Ok(())
    }

    pub fn accept_push(
        &mut self,
        store: &mut VaultStore,
        push: VaultPush,
        status: u16,
        bytes: &[u8],
    ) -> Result<PushOutcome, SyncError> {
        let VaultPush {
            request,
            commit,
            records,
            first_upload,
            base,
            registry,
            ..
        } = push;
        let request = request.ok_or(SyncError::InvalidField)?;
        let Operation::WriteVault(vault) = request.operation else {
            return Err(SyncError::InvalidField);
        };
        if self.state.registry_receipt().is_none()
            || first_upload == self.state.receipt(vault).is_some()
            || base != self.state.vault_head(vault)
            || registry != self.state.registry_head()
        {
            return Err(SyncError::StaleResponse);
        }
        if status == 409
            && matches!(
                SyncErrorBody::from_cbor(bytes)?.error,
                SyncErrorCode::HeadMoved | SyncErrorCode::EpochRequired
            )
        {
            self.needs_pull = true;
            return Ok(PushOutcome::HeadMoved);
        }
        if !matches!(status, 200 | 201) {
            return Err(SyncError::InvalidField);
        }
        let receipt = CommitWriteResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(&request, &receipt)?;
        exact_head(registry, receipt.registry)?;
        let mut candidate = self.state.clone();
        if first_upload {
            let local = store.sync_state()?;
            if local.vault_snapshot(vault) != Some((commit, records)) {
                return Err(SyncError::StaleResponse);
            }
            candidate.stage_first_upload(&local, vault)?;
        } else {
            candidate.receive_vault(vault, &[commit], records)?;
        }
        if !receipt.vaults.iter().any(|head| head.vault == vault) {
            return Err(SyncError::MissingVault);
        }
        for head in &receipt.vaults {
            if head.vault != vault && self.state.receipt(head.vault).is_none() {
                if self.state.vault_head(head.vault).is_none() {
                    return Err(SyncError::MissingVault);
                }
                self.needs_pull = true;
                return Ok(PushOutcome::HeadMoved);
            }
            let expected = candidate
                .vault_head(head.vault)
                .ok_or(SyncError::MissingVault)?;
            exact_head(head_only(expected), (head.seq, head.hash))?;
            check_counter(expected.2, head.counter)?;
        }
        if self
            .latest_receipt(vault)
            .is_some_and(|previous| receipt.time < previous.time)
        {
            return Err(SyncError::StaleResponse);
        }
        store.persist_sync(&mut candidate, &receipt.to_cbor(), SyncScope::Push(vault))?;
        self.state = candidate;
        Ok(PushOutcome::Accepted)
    }

    pub fn heads(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        if self.state.registry_receipt().is_none() {
            return Err(SyncError::InvalidField);
        }
        self.request(Some(signer), Operation::Heads, "/heads", stamp, Vec::new())
    }

    pub fn synced_devices(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<ClientRequest, SyncError> {
        self.request(
            Some(signer),
            Operation::SyncedDevices,
            "/account/synced-devices",
            stamp,
            Vec::new(),
        )
    }

    pub fn begin_pull(
        &mut self,
        store: &VaultStore,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<Pull<'_>, SyncError> {
        if self.state.registry_receipt().is_none() || request.operation != Operation::Heads {
            return Err(SyncError::InvalidField);
        }
        let receipt = HeadsResponse::from_cbor(bytes)?.parsed_receipt()?;
        self.verify_receipt(request, &receipt)?;
        check_pin(self.state.registry_head(), receipt.registry)?;
        for previous in self.moving_heads.iter().flatten() {
            check_receipt_progress(previous, &receipt)?;
        }
        if self
            .state
            .registry_receipt()
            .is_some_and(|previous| receipt.time < previous.time)
        {
            return Err(SyncError::StaleResponse);
        }
        let mut candidate = self.state.clone();
        let mut landed = self.landed_first_uploads(store, &mut candidate, &receipt)?;
        let mut local = None;
        for head in &receipt.vaults {
            if landed.iter().any(|first| first.vault == head.vault) {
                continue;
            }
            if let Some((seq, hash, counter)) = candidate.vault_head(head.vault) {
                check_pin((seq, hash), (head.seq, head.hash))?;
                if let Some(drift) = counter_drift(counter, head.counter) {
                    if counter >= head.counter {
                        return Err(SyncError::Counter(drift));
                    }
                    if local.is_none() {
                        local = Some(store.sync_state()?);
                    }
                    let matches_pending = local.as_ref().is_some_and(|local| {
                        local.account() == self.state.account()
                            && local.device() == self.state.device()
                            && local.vault_head(head.vault)
                                == Some((head.seq, head.hash, head.counter))
                    });
                    if !matches_pending {
                        let (own_seq, own_hash) = store
                            .own_commit_with_counter(
                                head.vault,
                                seq.saturating_add(1),
                                head.counter,
                            )?
                            .filter(|(own_seq, _)| *own_seq <= head.seq)
                            .ok_or(SyncError::Counter(drift))?;
                        landed.push(crate::ReceiptVault {
                            vault: head.vault,
                            seq: own_seq,
                            hash: own_hash,
                            counter: head.counter,
                        });
                    }
                }
            } else if let Some(pending) = store.pending_vault()?
                && pending.vault == head.vault
                && pending.counter == head.counter
            {
                check_pin((pending.seq, pending.hash), (head.seq, head.hash))?;
                landed.push(pending);
            } else {
                check_counter(0, head.counter)?;
            }
        }
        if self.state.registry_head() == receipt.registry {
            check_vault_set(&self.state, &self.state, &receipt)?;
        }
        Ok(Pull {
            client: self,
            local_epoch: store.epoch(),
            candidate,
            receipt,
            paged: None,
            landed,
        })
    }

    fn landed_first_uploads(
        &self,
        store: &VaultStore,
        candidate: &mut SyncState,
        receipt: &ServerReceipt,
    ) -> Result<Vec<crate::ReceiptVault>, SyncError> {
        let mut landed = Vec::new();
        let unconfirmed: Vec<_> = self
            .state
            .vault_ids()
            .filter(|vault| self.state.receipt(*vault).is_none())
            .filter_map(|vault| Some((vault, self.state.vault_head(vault)?)))
            .collect();
        if unconfirmed.is_empty() {
            return Ok(landed);
        }
        let local = store.sync_state()?;
        for (vault, staged) in unconfirmed {
            let held = local.vault_head(vault).unwrap_or(staged);
            let head = receipt.vaults.iter().find(|head| head.vault == vault);
            if let Some(head) = head.filter(|head| held != (head.seq, head.hash, head.counter)) {
                let (seq, hash) = store
                    .own_commit_with_counter(vault, 0, head.counter)?
                    .filter(|(seq, _)| *seq <= head.seq)
                    .ok_or_else(|| match counter_drift(held.2, head.counter) {
                        Some(drift) => SyncError::Counter(drift),
                        None => obsidian_vault::VaultError::Rollback.into(),
                    })?;
                landed.push(crate::ReceiptVault {
                    vault,
                    seq,
                    hash,
                    counter: head.counter,
                });
                candidate.drop_first_upload(vault)?;
            } else if held != staged && local.registry_head() == candidate.registry_head() {
                candidate.stage_first_upload(&local, vault)?;
            }
        }
        Ok(landed)
    }

    pub(crate) fn url(&self, path: &str) -> Result<String, SyncError> {
        let server = self.state.server_pin().ok_or(SyncError::InvalidField)?.0;
        Ok(format!("{}/v1{path}", server.trim_end_matches('/')))
    }

    pub(crate) fn request(
        &self,
        signer: Option<&SyncSigner<'_>>,
        operation: Operation,
        path: &str,
        stamp: RequestStamp,
        body: Vec<u8>,
    ) -> Result<ClientRequest, SyncError> {
        let server = self.state.server_pin().ok_or(SyncError::InvalidField)?.0;
        let url = self.url(path)?;
        let method = match operation {
            Operation::Register
            | Operation::StartUpload(_)
            | Operation::UploadChunk(..)
            | Operation::WriteVault(_)
            | Operation::CreateVault(_)
            | Operation::DeleteVault(_)
            | Operation::RotateIdentity
            | Operation::RotateEpoch
            | Operation::PairingAppend
            | Operation::PairingMailbox
            | Operation::SignInIdentity
            | Operation::CreateAttachment
            | Operation::UploadPart
            | Operation::CreateLink
            | Operation::CreateOrg
            | Operation::CreateOrgGroup
            | Operation::CreateEmergencyGrant
            | Operation::RequestEmergencyAccess
            | Operation::DenyEmergencyAccess
            | Operation::RevokeEmergencyGrant
            | Operation::CreateServiceGrant
            | Operation::RevokeServiceGrant
            | Operation::RevokeOrgRecoveryEnrolment
            | Operation::StoreServiceWrite
            | Operation::SettleServiceWrites
            | Operation::AppendMembership
            | Operation::StoreVaultGrants
            | Operation::ScheduleAccountDeletion
            | Operation::IssueAccountDeletion
            | Operation::ExecuteAccountDeletion => HttpMethod::Post,
            Operation::AccountEmail
            | Operation::ConfirmRecovery
            | Operation::WriteOrgPolicy
            | Operation::HandOverOrg
            | Operation::RestartOrgOwner
            | Operation::AddOrgGroupMember
            | Operation::BindOrgGroupVault => HttpMethod::Put,
            Operation::CancelRecovery
            | Operation::CancelAccountDeletion
            | Operation::DeleteAttachment
            | Operation::RevokeLink
            | Operation::DeleteOrgGroup
            | Operation::RemoveOrgGroupMember
            | Operation::UnbindOrgGroupVault => HttpMethod::Delete,
            _ => HttpMethod::Get,
        };
        let proof = signer
            .map(|signer| {
                let account = self.state.account();
                let device = self.state.device();
                RequestProof::sign_with(
                    method,
                    &url,
                    stamp.now_secs,
                    stamp.jti,
                    &body,
                    account,
                    device,
                    |body| Ok(signer.sign_proof(server, account, device, body)?),
                )
                .map(|proof| proof.to_header())
            })
            .transpose()?;
        Ok(ClientRequest {
            method,
            url,
            body,
            proof,
            stamp,
            operation,
        })
    }

    pub(crate) fn verify_receipt(
        &self,
        request: &ClientRequest,
        receipt: &ServerReceipt,
    ) -> Result<(), SyncError> {
        let (server, key) = self.state.server_pin().ok_or(SyncError::InvalidField)?;
        receipt.verify_for_pin(server, &key, self.state.account())?;
        if receipt.device != self.state.device()
            || (request.proof.is_some() && receipt.jti != request.stamp.jti)
        {
            return Err(SyncError::Tampered);
        }
        check_receipt_time(request.stamp.now_secs, receipt)
    }
}

pub(crate) fn check_receipt_time(now_secs: u64, receipt: &ServerReceipt) -> Result<(), SyncError> {
    let latest = now_secs
        .saturating_add(RECEIPT_AHEAD_LIMIT_SECS)
        .saturating_mul(1000);
    if receipt.time > latest {
        return Err(SyncError::Expired);
    }
    Ok(())
}

impl Pull<'_> {
    pub fn vault_ids(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.receipt.vaults.iter().map(|head| head.vault)
    }

    pub fn registry(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<Option<ClientRequest>, SyncError> {
        let (seq, hash) = self.candidate.registry_head();
        if self.receipt.registry == (seq, hash) {
            return Ok(None);
        }
        self.client
            .request(
                Some(signer),
                Operation::Registry(HeadRef { seq, hash }),
                &format!("/registry?after={seq}"),
                stamp,
                Vec::new(),
            )
            .map(Some)
    }

    pub fn accept_registry(
        &mut self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let (seq, hash) = self.candidate.registry_head();
        if request.operation != Operation::Registry(HeadRef { seq, hash }) {
            return Err(SyncError::StaleResponse);
        }
        let response = RegistryResponse::from_cbor(bytes)?;
        if let Some(bytes) = response.receipt {
            self.verify_read_receipt(request, &bytes)?;
        }
        if response.entries.is_empty() {
            return Err(SyncError::StaleResponse);
        }
        let mut candidate = self.candidate.clone();
        let remaining = self.receipt.registry.0 - seq;
        let count = response
            .entries
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        candidate.receive_registry_page(&response.entries[..count], count as u64 == remaining)?;
        let head = candidate.registry_head();
        check_pin(head, self.receipt.registry)?;
        for previous in self.client.moving_heads.iter().flatten() {
            if head.0 >= previous.registry.0
                && candidate.registry_entry_hash(previous.registry.0) != Some(previous.registry.1)
            {
                return Err(SyncError::Fork);
            }
        }
        if head == self.receipt.registry {
            check_vault_set(&self.client.state, &candidate, &self.receipt)?;
        }
        self.candidate = candidate;
        Ok(())
    }

    pub fn epoch(
        &self,
        signer: &SyncSigner<'_>,
        stamp: RequestStamp,
    ) -> Result<Option<ClientRequest>, SyncError> {
        exact_head(self.receipt.registry, self.candidate.registry_head())?;
        let epoch = self.candidate.epoch();
        if epoch <= self.local_epoch || self.candidate.has_epoch_blob() {
            return Ok(None);
        }
        self.client
            .request(
                Some(signer),
                Operation::ReadEpoch(epoch),
                &format!("/epochs/{epoch}"),
                stamp,
                Vec::new(),
            )
            .map(Some)
    }

    pub fn accept_epoch(&mut self, request: &ClientRequest, bytes: &[u8]) -> Result<(), SyncError> {
        let epoch = self.candidate.epoch();
        if request.operation != Operation::ReadEpoch(epoch) {
            return Err(SyncError::StaleResponse);
        }
        let response = EpochBlobResponse::from_cbor(bytes)?;
        if response.epoch != epoch {
            return Err(SyncError::Tampered);
        }
        self.candidate
            .receive_epoch_blob(response.blob, response.recovery)?;
        Ok(())
    }

    pub fn vault(
        &self,
        signer: &SyncSigner<'_>,
        vault: VaultId,
        stamp: RequestStamp,
    ) -> Result<Option<ClientRequest>, SyncError> {
        exact_head(self.receipt.registry, self.candidate.registry_head())?;
        check_vault_set(&self.client.state, &self.candidate, &self.receipt)?;
        let target = self
            .receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .ok_or(SyncError::MissingVault)?;
        let base = self
            .candidate
            .vault_head(vault)
            .map(|(seq, hash, _)| HeadRef { seq, hash });
        if base
            == Some(HeadRef {
                seq: target.seq,
                hash: target.hash,
            })
        {
            return Ok(None);
        }
        let (operation, path) = match self.paged.as_ref().filter(|paged| paged.vault == vault) {
            Some(paged) if (paged.commits.len() as u64) < paged.wanted(target.seq) => {
                let after = paged.after();
                let query = after.map_or_else(
                    || "?history".to_owned(),
                    |after| format!("?history={after}"),
                );
                (
                    Operation::ReadHistory(vault, after),
                    format!("{}{query}", commits_path(vault)),
                )
            }
            Some(paged) => {
                let mut path = format!("/vaults/{}/snapshot", vault_path(vault));
                if let Some(page) = &paged.next_page {
                    path.push_str("?page=");
                    path.push_str(&utf8_percent_encode(page, QUERY_VALUE).to_string());
                }
                (
                    Operation::ReadSnapshot(vault, paged.snapshot.is_none()),
                    path,
                )
            }
            None => {
                let mut path = commits_path(vault);
                if let Some(base) = base {
                    path.push_str(&format!("?after={}", base.seq));
                }
                (Operation::ReadVault(vault, base), path)
            }
        };
        self.client
            .request(Some(signer), operation, &path, stamp, Vec::new())
            .map(Some)
    }

    pub fn page_vault(&mut self, request: &ClientRequest) -> Result<bool, SyncError> {
        let Operation::ReadVault(vault, base) = request.operation else {
            return Ok(false);
        };
        if self.paged.is_some() {
            return Ok(false);
        }
        if base != self.candidate_head(vault) {
            return Err(SyncError::StaleResponse);
        }
        let target = self.target(vault)?;
        let wanted = match base {
            Some(base) => target.seq.saturating_sub(base.seq),
            None => target.seq.saturating_add(1),
        };
        ensure_history_span(wanted)?;
        self.paged = Some(PagedRead {
            vault,
            base,
            commits: Vec::new(),
            records: Vec::new(),
            snapshot: None,
            next_page: None,
        });
        Ok(true)
    }

    fn candidate_head(&self, vault: VaultId) -> Option<HeadRef> {
        self.candidate
            .vault_head(vault)
            .map(|(seq, hash, _)| HeadRef { seq, hash })
    }

    fn target(&self, vault: VaultId) -> Result<crate::ReceiptVault, SyncError> {
        self.receipt
            .vaults
            .iter()
            .find(|head| head.vault == vault)
            .cloned()
            .ok_or(SyncError::MissingVault)
    }

    pub fn accept_vault(&mut self, request: &ClientRequest, bytes: &[u8]) -> Result<(), SyncError> {
        match request.operation {
            Operation::ReadHistory(vault, after) => {
                self.accept_history(request, vault, after, bytes)
            }
            Operation::ReadSnapshot(vault, first) => {
                self.accept_snapshot(request, vault, first, bytes)
            }
            Operation::ReadVault(vault, base) => self.accept_commits(request, vault, base, bytes),
            _ => Err(SyncError::InvalidField),
        }
    }

    fn accept_history(
        &mut self,
        request: &ClientRequest,
        vault: VaultId,
        after: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let target = self.target(vault)?;
        let paged = self.paged.as_ref().ok_or(SyncError::StaleResponse)?;
        if paged.vault != vault || paged.after() != after || paged.snapshot.is_some() {
            return Err(SyncError::StaleResponse);
        }
        let wanted = paged.wanted(target.seq);
        let response = CommitsReadResponse::from_cbor(bytes)?;
        if let Some(bytes) = response.receipt {
            self.verify_read_receipt(request, &bytes)?;
        }
        if response.commits.is_empty() || !response.records.is_empty() {
            return Err(SyncError::InvalidField);
        }
        let paged = self.paged.as_mut().ok_or(SyncError::StaleResponse)?;
        buffer_history(&mut paged.commits, response.commits, wanted)
    }

    fn accept_snapshot(
        &mut self,
        request: &ClientRequest,
        vault: VaultId,
        first: bool,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let target = self.target(vault)?;
        let paged = self.paged.as_ref().ok_or(SyncError::StaleResponse)?;
        if paged.vault != vault
            || (paged.commits.len() as u64) != paged.wanted(target.seq)
            || first != paged.snapshot.is_none()
        {
            return Err(SyncError::StaleResponse);
        }
        let response = SnapshotPageResponse::from_cbor(bytes)?;
        self.verify_read_receipt(request, &response.receipt)?;
        if response.next_page.is_some() && response.records.is_empty() {
            return Err(SyncError::InvalidField);
        }
        let paged = self.paged.as_mut().ok_or(SyncError::StaleResponse)?;
        if first && paged.commits.last() != Some(&response.commit) {
            return Err(SyncError::HeadAdvanced);
        }
        ensure_snapshot_capacity(paged.records.len(), response.records.len())?;
        if paged.commits.last() != Some(&response.commit)
            || paged
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot != &response.commit)
            || paged
                .records
                .last()
                .zip(response.records.first())
                .is_some_and(|(last, first)| last.item >= first.item)
        {
            return Err(SyncError::Tampered);
        }
        paged.snapshot = Some(response.commit);
        paged.records.extend(response.records);
        paged.next_page = response.next_page;
        if paged.next_page.is_some() {
            return Ok(());
        }
        let paged = self.paged.take().ok_or(SyncError::StaleResponse)?;
        let baseline: BTreeMap<_, _> = self
            .candidate
            .vault_snapshot(vault)
            .map(|(_, records)| records)
            .unwrap_or_default()
            .into_iter()
            .map(|record| (record.item, record))
            .collect();
        let mut records = paged.records;
        records.retain(|record| baseline.get(&record.item) != Some(record));
        self.receive(vault, &paged.commits, records)
    }

    fn accept_commits(
        &mut self,
        request: &ClientRequest,
        vault: VaultId,
        base: Option<HeadRef>,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        if base
            != self
                .candidate
                .vault_head(vault)
                .map(|(seq, hash, _)| HeadRef { seq, hash })
        {
            return Err(SyncError::StaleResponse);
        }
        let response = CommitsReadResponse::from_cbor(bytes)?;
        if let Some(bytes) = response.receipt {
            self.verify_read_receipt(request, &bytes)?;
        }
        self.receive(vault, &response.commits, response.records)
    }

    fn receive(
        &mut self,
        vault: VaultId,
        commits: &[Vec<u8>],
        records: Vec<WireRecord>,
    ) -> Result<(), SyncError> {
        let target = self.target(vault)?;
        let mut candidate = self.candidate.clone();
        let pins: Vec<_> = self
            .client
            .moving_heads
            .iter()
            .flatten()
            .flat_map(|previous| &previous.vaults)
            .chain(&self.landed)
            .filter(|head| head.vault == vault)
            .cloned()
            .collect();
        candidate.receive_vault_with_pins(vault, commits, records, &pins)?;
        let (seq, hash, counter) = candidate.vault_head(vault).ok_or(SyncError::MissingVault)?;
        check_pin((seq, hash), (target.seq, target.hash))?;
        check_counter(counter, target.counter)?;
        self.candidate = candidate;
        Ok(())
    }

    fn verify_read_receipt(
        &mut self,
        request: &ClientRequest,
        bytes: &[u8],
    ) -> Result<(), SyncError> {
        let receipt = ServerReceipt::from_cbor(bytes)?;
        self.client.verify_receipt(request, &receipt)?;
        let advanced = check_receipt_progress(&self.receipt, &receipt)?;
        if receipt.registry == self.candidate.registry_head() {
            check_vault_set(&self.client.state, &self.candidate, &receipt)?;
        }
        if advanced {
            if self.client.moving_heads.is_none() {
                self.client.moving_heads = Some([self.receipt.clone(), receipt]);
            }
            self.client.needs_pull = true;
            return Err(SyncError::HeadAdvanced);
        }
        Ok(())
    }

    pub fn verified(self) -> Result<SyncState, SyncError> {
        self.check_complete()?;
        Ok(self.candidate)
    }

    fn check_complete(&self) -> Result<(), SyncError> {
        exact_head(self.receipt.registry, self.candidate.registry_head())?;
        check_vault_set(&self.client.state, &self.candidate, &self.receipt)?;
        for head in &self.receipt.vaults {
            let (seq, hash, counter) = self
                .candidate
                .vault_head(head.vault)
                .ok_or(SyncError::MissingVault)?;
            exact_head((seq, hash), (head.seq, head.hash))?;
            check_counter(counter, head.counter)?;
            if self
                .client
                .latest_receipt(head.vault)
                .is_some_and(|previous| self.receipt.time < previous.time)
            {
                return Err(SyncError::StaleResponse);
            }
        }
        Ok(())
    }

    pub fn finish(mut self, store: &mut VaultStore) -> Result<(), SyncError> {
        self.check_complete()?;
        store.persist_sync(
            &mut self.candidate,
            &self.receipt.to_cbor(),
            SyncScope::Pull,
        )?;
        self.client.state = self.candidate;
        self.client.needs_pull = false;
        self.client.moving_heads = None;
        Ok(())
    }
}

impl PagedRead {
    fn wanted(&self, target: u64) -> u64 {
        match self.base {
            Some(base) => target.saturating_sub(base.seq),
            None => target.saturating_add(1),
        }
    }

    fn after(&self) -> Option<u64> {
        let fetched = self.commits.len() as u64;
        match self.base {
            Some(base) => Some(base.seq + fetched),
            None => fetched.checked_sub(1),
        }
    }
}

pub(crate) fn vault_path(vault: VaultId) -> String {
    data_encoding::HEXLOWER.encode(&vault.0)
}

fn commits_path(vault: VaultId) -> String {
    format!("/vaults/{}/commits", vault_path(vault))
}

fn upload_too_large(error: SyncError) -> SyncError {
    match error {
        SyncError::TooLarge => SyncError::UploadTooLarge,
        error => error,
    }
}

fn upload_chunks(history: &[Vec<u8>], records: &[WireRecord]) -> Result<Vec<Vec<u8>>, SyncError> {
    let mut chunks = Vec::new();
    let mut chunk = UploadChunkRequest {
        history: Vec::new(),
        records: Vec::new(),
    };
    let mut size = 0;
    let mut flush = |chunk: &mut UploadChunkRequest, size: &mut usize| {
        let full = std::mem::replace(
            chunk,
            UploadChunkRequest {
                history: Vec::new(),
                records: Vec::new(),
            },
        );
        *size = 0;
        full.to_cbor().map(|bytes| chunks.push(bytes))
    };
    for entry in history {
        let len = entry.len() + UPLOAD_ITEM_OVERHEAD;
        if size > 0 && size + len > UPLOAD_CHUNK_BUDGET {
            flush(&mut chunk, &mut size)?;
        }
        chunk.history.push(entry.clone());
        size += len;
    }
    for record in records {
        let len = UPLOAD_ITEM_OVERHEAD
            + match &record.state {
                WireRecordState::Live {
                    envelope,
                    wrapped_key,
                } => envelope.len() + wrapped_key.len(),
                WireRecordState::Deleted => 0,
            };
        if size > 0 && size + len > UPLOAD_CHUNK_BUDGET {
            flush(&mut chunk, &mut size)?;
        }
        chunk.records.push(record.clone());
        size += len;
    }
    if size > 0 {
        flush(&mut chunk, &mut size)?;
    }
    Ok(chunks)
}

fn head_only((seq, hash, _): (u64, crate::Hash, u64)) -> (u64, crate::Hash) {
    (seq, hash)
}

fn check_receipt_progress(
    previous: &ServerReceipt,
    current: &ServerReceipt,
) -> Result<bool, SyncError> {
    check_pin(previous.registry, current.registry)?;
    let mut advanced = current.registry.0 > previous.registry.0;
    for old in &previous.vaults {
        if let Some(new) = current.vaults.iter().find(|head| head.vault == old.vault) {
            check_pin((old.seq, old.hash), (new.seq, new.hash))?;
            advanced |= new.seq > old.seq;
            if old.seq == new.seq || new.counter < old.counter {
                check_counter(old.counter, new.counter)?;
            }
        }
    }
    if current.time < previous.time {
        return Err(SyncError::StaleResponse);
    }
    Ok(advanced)
}

fn check_vault_set(
    base: &SyncState,
    verified: &SyncState,
    receipt: &ServerReceipt,
) -> Result<(), SyncError> {
    if !base.matches_pull_vaults(verified, receipt) {
        return Err(SyncError::MissingVault);
    }
    Ok(())
}

fn check_pin(pin: (u64, crate::Hash), head: (u64, crate::Hash)) -> Result<(), SyncError> {
    if head.0 < pin.0 {
        return Err(SyncError::Vault(obsidian_vault::VaultError::Rollback));
    }
    if head.0 == pin.0 && head.1 != pin.1 {
        return Err(SyncError::Fork);
    }
    Ok(())
}

pub(crate) fn exact_head(
    pin: (u64, crate::Hash),
    head: (u64, crate::Hash),
) -> Result<(), SyncError> {
    check_pin(pin, head)?;
    if pin != head {
        return Err(SyncError::StaleResponse);
    }
    Ok(())
}

fn check_counter(local: u64, server: u64) -> Result<(), SyncError> {
    if let Some(drift) = counter_drift(local, server) {
        return Err(SyncError::Counter(drift));
    }
    Ok(())
}
