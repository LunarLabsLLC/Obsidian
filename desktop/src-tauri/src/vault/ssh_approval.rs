#![cfg_attr(not(test), allow(dead_code))]

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use obsidian_model::{Field, ItemKind};
use obsidian_ssh::{SshError, SshKey};
use obsidian_vault::{AccountCredential, ItemId, Record, Revision, Unlock, VaultId};
use serde::Serialize;
use zeroize::Zeroizing;

use super::{Session, hex};
use crate::error::AppError;

pub const UNKNOWN_REQUESTER: &str = "Unknown requester";
pub const MAX_PENDING_APPROVALS: usize = 64;
pub const MAX_SIGNING_PAYLOAD_LEN: usize = 256 * 1024;
const REQUEST_ID_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequesterIdentity {
    Verified(String),
    Unverified(String),
    Unknown,
}

impl RequesterIdentity {
    pub fn from_verified(label: Option<&str>) -> Self {
        match label {
            Some(label) => Self::Verified(label.to_owned()),
            None => Self::Unknown,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Verified(label) => {
                let trimmed = label.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    UNKNOWN_REQUESTER.to_owned()
                } else {
                    trimmed.to_owned()
                }
            }
            Self::Unverified(_) | Self::Unknown => UNKNOWN_REQUESTER.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyItemRevision {
    pub updated: u64,
    pub history_len: usize,
    pub last_history_saved: Option<u64>,
    pub item_digest: [u8; 32],
}

impl KeyItemRevision {
    pub fn from_record(record: &Record) -> Result<Self, SshApprovalError> {
        let encoded = record
            .item()
            .to_cbor()
            .map_err(|_| SshApprovalError::KeyChanged)?;
        Ok(Self {
            updated: record.updated(),
            history_len: record.history().len(),
            last_history_saved: record.history().last().map(Revision::saved),
            item_digest: obsidian_crypto::sha256(&encoded),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBinding {
    pub vault_id: VaultId,
    pub key_item_id: ItemId,
    pub public_key_fingerprint: String,
    pub public_key_identity: Vec<u8>,
    pub key_item_revision: KeyItemRevision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshApprovalError {
    Locked,
    InvalidRequest,
    NotFound,
    Expired,
    KeyChanged,
    CapacityReached,
    ReauthenticationFailed,
    Signing(SshError),
    Internal(String),
}

impl fmt::Display for SshApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => write!(formatter, "vault is locked"),
            Self::InvalidRequest => write!(formatter, "invalid ssh signing approval request"),
            Self::NotFound => write!(formatter, "pending ssh signing approval not found"),
            Self::Expired => write!(formatter, "ssh signing approval request expired"),
            Self::KeyChanged => write!(formatter, "ssh key changed before approval"),
            Self::CapacityReached => write!(formatter, "too many pending ssh signing approvals"),
            Self::ReauthenticationFailed => write!(formatter, "reauthentication failed"),
            Self::Signing(error) => write!(formatter, "{error}"),
            Self::Internal(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for SshApprovalError {}

pub enum SshReauthCredential<'a> {
    LocalPassword(&'a [u8]),
    Account(AccountCredential<'a>),
}

impl fmt::Debug for SshReauthCredential<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalPassword(_) => formatter.write_str("SshReauthCredential::LocalPassword(..)"),
            Self::Account(_) => formatter.write_str("SshReauthCredential::Account(..)"),
        }
    }
}

impl<'a> SshReauthCredential<'a> {
    fn as_unlock(&self) -> Unlock<'a> {
        match self {
            Self::LocalPassword(password) => Unlock::Password(password),
            Self::Account(credential) => Unlock::Account(*credential),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshApprovalSummary {
    pub request_id: String,
    pub key_name: String,
    pub fingerprint: String,
    pub requester_label: String,
    pub deadline_ms: u64,
}

pub struct SshApprovalInput {
    pub vault_id: VaultId,
    pub key_item_id: ItemId,
    pub public_key_fingerprint: String,
    pub public_key_identity: Vec<u8>,
    pub signing_payload: Zeroizing<Vec<u8>>,
    pub signing_flags: u32,
    pub requester: RequesterIdentity,
    pub deadline: Instant,
}

impl fmt::Debug for SshApprovalInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshApprovalInput")
            .field("vault_id", &self.vault_id)
            .field("key_item_id", &self.key_item_id)
            .field("public_key_fingerprint", &self.public_key_fingerprint)
            .field("public_key_identity_len", &self.public_key_identity.len())
            .field("signing_payload_len", &self.signing_payload.len())
            .field("signing_flags", &self.signing_flags)
            .field("requester", &self.requester)
            .field("deadline", &self.deadline)
            .finish()
    }
}

pub struct ApprovedSshSigning {
    pub request_id: String,
    pub key: KeyBinding,
    pub key_name: String,
    pub signing_payload: Zeroizing<Vec<u8>>,
    pub signing_flags: u32,
    pub requester_label: String,
    pub lock_generation: u64,
}

impl fmt::Debug for ApprovedSshSigning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovedSshSigning")
            .field("request_id", &self.request_id)
            .field("key", &self.key)
            .field("key_name", &self.key_name)
            .field("signing_payload_len", &self.signing_payload.len())
            .field("signing_flags", &self.signing_flags)
            .field("requester_label", &self.requester_label)
            .field("lock_generation", &self.lock_generation)
            .finish_non_exhaustive()
    }
}

struct PendingSshApproval {
    request_id: String,
    key: KeyBinding,
    key_name: String,
    signing_payload: Zeroizing<Vec<u8>>,
    signing_flags: u32,
    requester_label: String,
    deadline: Instant,
    lock_generation: u64,
}

impl fmt::Debug for PendingSshApproval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingSshApproval")
            .field("request_id", &self.request_id)
            .field("key", &self.key)
            .field("key_name", &self.key_name)
            .field("signing_payload_len", &self.signing_payload.len())
            .field("signing_flags", &self.signing_flags)
            .field("requester_label", &self.requester_label)
            .field("deadline", &self.deadline)
            .field("lock_generation", &self.lock_generation)
            .finish_non_exhaustive()
    }
}

impl PendingSshApproval {
    fn summary_at(&self, now: Instant) -> SshApprovalSummary {
        let remaining = self.deadline.saturating_duration_since(now);
        SshApprovalSummary {
            request_id: self.request_id.clone(),
            key_name: self.key_name.clone(),
            fingerprint: self.key.public_key_fingerprint.clone(),
            requester_label: self.requester_label.clone(),
            deadline_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn into_approved(self) -> ApprovedSshSigning {
        ApprovedSshSigning {
            request_id: self.request_id,
            key: self.key,
            key_name: self.key_name,
            signing_payload: self.signing_payload,
            signing_flags: self.signing_flags,
            requester_label: self.requester_label,
            lock_generation: self.lock_generation,
        }
    }
}

#[derive(Default)]
pub struct SshApprovalStore {
    entries: Mutex<HashMap<String, PendingSshApproval>>,
}

impl SshApprovalStore {
    fn guard(&self) -> MutexGuard<'_, HashMap<String, PendingSshApproval>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn clear(&self) {
        self.guard().clear();
    }

    pub fn pending_count(&self) -> usize {
        self.guard().len()
    }

    fn insert_if_generation(
        &self,
        mut pending: PendingSshApproval,
        now: Instant,
        still_live: impl FnOnce() -> bool,
    ) -> Result<SshApprovalSummary, SshApprovalError> {
        let mut entries = self.guard();
        if !still_live() {
            entries.clear();
            return Err(SshApprovalError::Locked);
        }
        let lock_generation = pending.lock_generation;
        entries.retain(|_, entry| now < entry.deadline && entry.lock_generation == lock_generation);
        if entries.len() >= MAX_PENDING_APPROVALS {
            return Err(SshApprovalError::CapacityReached);
        }
        while entries.contains_key(&pending.request_id) {
            pending.request_id = generate_request_id()?;
        }
        let summary = pending.summary_at(now);
        entries.insert(pending.request_id.clone(), pending);
        Ok(summary)
    }

    pub fn summary_at(
        &self,
        request_id: &str,
        current_lock_generation: u64,
        now: Instant,
    ) -> Result<SshApprovalSummary, SshApprovalError> {
        let mut entries = self.guard();
        let state = match entries.get(request_id) {
            None => return Err(SshApprovalError::NotFound),
            Some(entry) if entry.lock_generation != current_lock_generation => {
                Err(SshApprovalError::Locked)
            }
            Some(entry) if now >= entry.deadline => Err(SshApprovalError::Expired),
            Some(entry) => Ok(entry.summary_at(now)),
        };
        if state.is_err() {
            entries.remove(request_id);
        }
        state
    }

    fn take_pending(
        &self,
        request_id: &str,
        current_lock_generation: u64,
        now: Instant,
    ) -> Result<PendingSshApproval, SshApprovalError> {
        let entry = self
            .guard()
            .remove(request_id)
            .ok_or(SshApprovalError::NotFound)?;
        if entry.lock_generation != current_lock_generation {
            return Err(SshApprovalError::Locked);
        }
        if now >= entry.deadline {
            return Err(SshApprovalError::Expired);
        }
        Ok(entry)
    }

    pub fn approve_with_binding(
        &self,
        request_id: &str,
        current_lock_generation: u64,
        current_key: &KeyBinding,
        now: Instant,
    ) -> Result<ApprovedSshSigning, SshApprovalError> {
        let entry = self.take_pending(request_id, current_lock_generation, now)?;
        if entry.key != *current_key {
            return Err(SshApprovalError::KeyChanged);
        }
        Ok(entry.into_approved())
    }

    pub fn deny_at(
        &self,
        request_id: &str,
        current_lock_generation: u64,
        now: Instant,
    ) -> Result<(), SshApprovalError> {
        let _consumed = self.take_pending(request_id, current_lock_generation, now)?;
        Ok(())
    }

    pub fn withdraw_at(
        &self,
        request_id: &str,
        current_lock_generation: u64,
        now: Instant,
    ) -> Result<(), SshApprovalError> {
        let _consumed = self.take_pending(request_id, current_lock_generation, now)?;
        Ok(())
    }
}

fn generate_request_id() -> Result<String, SshApprovalError> {
    let bytes = obsidian_crypto::random_bytes::<REQUEST_ID_BYTES>()
        .map_err(|error| SshApprovalError::Internal(error.to_string()))?;
    Ok(hex(bytes))
}

fn verify_ssh_key_record(
    record: &Record,
    expected_fingerprint: &str,
) -> Result<KeyItemRevision, SshApprovalError> {
    if record.trashed().is_some() || *record.item().kind() != ItemKind::SshKey {
        return Err(SshApprovalError::KeyChanged);
    }
    if let Some(stored) = record
        .item()
        .field("fingerprint")
        .and_then(Field::as_text)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && stored != expected_fingerprint
    {
        return Err(SshApprovalError::KeyChanged);
    }
    KeyItemRevision::from_record(record)
}

fn extract_private_key(record: &Record) -> Result<Zeroizing<String>, SshApprovalError> {
    let value = record
        .item()
        .field("private-key")
        .and_then(Field::as_text)
        .filter(|value| !value.trim().is_empty())
        .ok_or(SshApprovalError::Signing(SshError::Malformed))?;
    Ok(Zeroizing::new(value.to_owned()))
}

fn extract_passphrase(record: &Record) -> Option<Zeroizing<String>> {
    record
        .item()
        .field("passphrase")
        .and_then(Field::as_text)
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
}

fn sign_with_record(
    record: &Record,
    pending: &PendingSshApproval,
) -> Result<Vec<u8>, SshApprovalError> {
    let private_key = extract_private_key(record)?;
    let passphrase = extract_passphrase(record);
    let key = SshKey::import(
        private_key.as_str(),
        passphrase.as_deref().map(String::as_str),
    )
    .map_err(SshApprovalError::Signing)?;
    let canonical_identity = key.public_key_blob().map_err(SshApprovalError::Signing)?;
    if canonical_identity != pending.key.public_key_identity
        || key.fingerprint() != pending.key.public_key_fingerprint
    {
        return Err(SshApprovalError::KeyChanged);
    }
    key.sign(
        &pending.key.public_key_identity,
        &pending.signing_payload,
        pending.signing_flags,
    )
    .map_err(|error| match error {
        SshError::PublicKeyMismatch => SshApprovalError::KeyChanged,
        other => SshApprovalError::Signing(other),
    })
}

fn validate_input(input: &SshApprovalInput, now: Instant) -> Result<String, SshApprovalError> {
    if input.deadline <= now
        || input.public_key_identity.is_empty()
        || input.signing_payload.len() > MAX_SIGNING_PAYLOAD_LEN
    {
        return Err(SshApprovalError::InvalidRequest);
    }
    let fingerprint = input.public_key_fingerprint.trim();
    if fingerprint.is_empty() || fingerprint.chars().any(char::is_control) {
        return Err(SshApprovalError::InvalidRequest);
    }
    Ok(fingerprint.to_owned())
}

impl Session {
    pub fn pending_ssh_approval_count(&self) -> usize {
        self.ssh_approvals.pending_count()
    }

    pub fn create_ssh_approval(
        &self,
        input: SshApprovalInput,
    ) -> Result<SshApprovalSummary, SshApprovalError> {
        self.create_ssh_approval_at(input, Instant::now())
    }

    pub fn create_ssh_approval_at(
        &self,
        input: SshApprovalInput,
        now: Instant,
    ) -> Result<SshApprovalSummary, SshApprovalError> {
        let fingerprint = validate_input(&input, now)?;
        let (key_name, key_item_revision, lock_generation) = self
            .with(|open| {
                let record = open
                    .store
                    .item(input.vault_id, input.key_item_id)
                    .map_err(|_| AppError::Invalid("ssh key not found".to_owned()))?;
                let revision = verify_ssh_key_record(record, &fingerprint)
                    .map_err(|_| AppError::Invalid("invalid ssh key".to_owned()))?;
                Ok((record.item().title().to_owned(), revision, open.generation))
            })
            .map_err(|error| match error {
                AppError::Locked => SshApprovalError::Locked,
                _ => SshApprovalError::InvalidRequest,
            })?;
        let pending = PendingSshApproval {
            request_id: generate_request_id()?,
            key: KeyBinding {
                vault_id: input.vault_id,
                key_item_id: input.key_item_id,
                public_key_fingerprint: fingerprint,
                public_key_identity: input.public_key_identity,
                key_item_revision,
            },
            key_name,
            signing_payload: input.signing_payload,
            signing_flags: input.signing_flags,
            requester_label: input.requester.label(),
            deadline: input.deadline,
            lock_generation,
        };
        self.ssh_approvals.insert_if_generation(pending, now, || {
            self.unlocked_generation() == Some(lock_generation)
        })
    }

    pub fn ssh_approval_summary(
        &self,
        request_id: &str,
    ) -> Result<SshApprovalSummary, SshApprovalError> {
        self.ssh_approval_summary_at(request_id, Instant::now())
    }

    pub fn ssh_approval_summary_at(
        &self,
        request_id: &str,
        now: Instant,
    ) -> Result<SshApprovalSummary, SshApprovalError> {
        let Some(generation) = self.unlocked_generation() else {
            self.ssh_approvals.clear();
            return Err(SshApprovalError::Locked);
        };
        self.ssh_approvals.summary_at(request_id, generation, now)
    }

    pub fn approve_ssh_request(
        &self,
        request_id: &str,
    ) -> Result<ApprovedSshSigning, SshApprovalError> {
        self.approve_ssh_request_at(request_id, None, Instant::now())
    }

    pub fn approve_ssh_request_at(
        &self,
        request_id: &str,
        expected_identity: Option<&[u8]>,
        now: Instant,
    ) -> Result<ApprovedSshSigning, SshApprovalError> {
        let Some(generation) = self.unlocked_generation() else {
            self.ssh_approvals.clear();
            return Err(SshApprovalError::Locked);
        };
        let pending = self
            .ssh_approvals
            .take_pending(request_id, generation, now)?;
        if let Some(expected_identity) = expected_identity
            && pending.key.public_key_identity.as_slice() != expected_identity
        {
            return Err(SshApprovalError::KeyChanged);
        }
        let verified = self.with(|open| {
            if open.generation != pending.lock_generation {
                return Err(AppError::Locked);
            }
            let Ok(record) = open
                .store
                .item(pending.key.vault_id, pending.key.key_item_id)
            else {
                return Ok(Err(SshApprovalError::KeyChanged));
            };
            let current_revision =
                match verify_ssh_key_record(record, &pending.key.public_key_fingerprint) {
                    Ok(revision) => revision,
                    Err(error) => return Ok(Err(error)),
                };
            if current_revision != pending.key.key_item_revision {
                return Ok(Err(SshApprovalError::KeyChanged));
            }
            Ok(Ok(()))
        });
        match verified {
            Ok(Ok(())) => Ok(pending.into_approved()),
            Ok(Err(error)) => Err(error),
            Err(AppError::Locked) => Err(SshApprovalError::Locked),
            Err(other) => Err(SshApprovalError::Internal(other.to_string())),
        }
    }

    pub fn approve_and_sign_ssh_request(
        &self,
        request_id: &str,
        credential: SshReauthCredential<'_>,
    ) -> Result<Vec<u8>, SshApprovalError> {
        self.approve_and_sign_ssh_request_with_clock(request_id, credential, None, Instant::now)
    }

    pub fn approve_and_sign_ssh_request_at(
        &self,
        request_id: &str,
        credential: SshReauthCredential<'_>,
        expected_identity: Option<&[u8]>,
        now: Instant,
    ) -> Result<Vec<u8>, SshApprovalError> {
        self.approve_and_sign_ssh_request_with_clock(
            request_id,
            credential,
            expected_identity,
            || now,
        )
    }

    fn approve_and_sign_ssh_request_with_clock(
        &self,
        request_id: &str,
        credential: SshReauthCredential<'_>,
        expected_identity: Option<&[u8]>,
        mut clock: impl FnMut() -> Instant,
    ) -> Result<Vec<u8>, SshApprovalError> {
        let Some(generation) = self.unlocked_generation() else {
            self.ssh_approvals.clear();
            return Err(SshApprovalError::Locked);
        };
        let pending = self
            .ssh_approvals
            .take_pending(request_id, generation, clock())?;
        if let Some(expected_identity) = expected_identity
            && pending.key.public_key_identity.as_slice() != expected_identity
        {
            return Err(SshApprovalError::KeyChanged);
        }
        let outcome = self.with(|open| {
            if open.generation != pending.lock_generation || !self.live(open).holds() {
                return Err(AppError::Locked);
            }
            if clock() >= pending.deadline {
                return Ok(Err(SshApprovalError::Expired));
            }
            if open.store.reauthenticate(credential.as_unlock()).is_err() {
                return Ok(Err(SshApprovalError::ReauthenticationFailed));
            }
            if open.generation != pending.lock_generation || !self.live(open).holds() {
                return Err(AppError::Locked);
            }
            if clock() >= pending.deadline {
                return Ok(Err(SshApprovalError::Expired));
            }
            let Ok(record) = open
                .store
                .item(pending.key.vault_id, pending.key.key_item_id)
            else {
                return Ok(Err(SshApprovalError::KeyChanged));
            };
            let current_revision =
                match verify_ssh_key_record(record, &pending.key.public_key_fingerprint) {
                    Ok(revision) => revision,
                    Err(error) => return Ok(Err(error)),
                };
            if current_revision != pending.key.key_item_revision {
                return Ok(Err(SshApprovalError::KeyChanged));
            }
            let signature = match sign_with_record(record, &pending) {
                Ok(signature) => signature,
                Err(error) => return Ok(Err(error)),
            };
            if open.generation != pending.lock_generation || !self.live(open).holds() {
                return Err(AppError::Locked);
            }
            if clock() >= pending.deadline {
                return Ok(Err(SshApprovalError::Expired));
            }
            Ok(Ok(signature))
        });
        match outcome {
            Ok(Ok(signature)) => Ok(signature),
            Ok(Err(error)) => Err(error),
            Err(AppError::Locked) => Err(SshApprovalError::Locked),
            Err(other) => Err(SshApprovalError::Internal(other.to_string())),
        }
    }

    pub fn deny_ssh_request(&self, request_id: &str) -> Result<(), SshApprovalError> {
        self.deny_ssh_request_at(request_id, Instant::now())
    }

    pub fn deny_ssh_request_at(
        &self,
        request_id: &str,
        now: Instant,
    ) -> Result<(), SshApprovalError> {
        let Some(generation) = self.unlocked_generation() else {
            self.ssh_approvals.clear();
            return Err(SshApprovalError::Locked);
        };
        self.ssh_approvals.deny_at(request_id, generation, now)
    }

    pub fn withdraw_ssh_request(&self, request_id: &str) -> Result<(), SshApprovalError> {
        self.withdraw_ssh_request_at(request_id, Instant::now())
    }

    pub fn withdraw_ssh_request_at(
        &self,
        request_id: &str,
        now: Instant,
    ) -> Result<(), SshApprovalError> {
        let Some(generation) = self.unlocked_generation() else {
            self.ssh_approvals.clear();
            return Err(SshApprovalError::Locked);
        };
        self.ssh_approvals.withdraw_at(request_id, generation, now)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Barrier, OnceLock};
    use std::time::{Duration, Instant};

    use obsidian_account::SecretKey;
    use obsidian_crypto::Argon2Profile;
    use obsidian_model::{Field, FieldKind, Item, ItemKind};
    use obsidian_ssh::{NewKey, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SshError, SshKey};
    use obsidian_vault::{AccountCredential, ItemId, Protection, RecordEdit, VaultId, VaultStore};
    use zeroize::Zeroizing;

    use super::{
        KeyBinding, RequesterIdentity, SshApprovalError, SshApprovalInput, SshApprovalStore,
        SshReauthCredential, UNKNOWN_REQUESTER,
    };
    use crate::vault::testing::{PASSWORD, Scratch};
    use crate::vault::{Open, Session};

    const FINGERPRINT: &str = "SHA256:syntheticFingerprintForApprovalTests0123456";
    const SECOND_FINGERPRINT: &str = "SHA256:differentFingerprintForIdentityCheck9876";
    const PRIVATE_KEY_SENTINEL: &str = "synthetic-private-key-material-never-exposed";
    const PUBLIC_KEY_TEXT: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticKeyBlob";
    const PUBLIC_KEY_IDENTITY: &[u8] =
        b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20synthetic-identity-bytes-0123456";
    const PAYLOAD_BYTES: &[u8] = b"exact-ssh-signing-payload-bytes-must-stay-backend-only";
    const SIGNING_FLAGS: u32 = 0x02;

    fn unlocked_session_with_ssh_key(name: &str) -> (Scratch, VaultId, ItemId) {
        let scratch = Scratch::new(name);
        scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch.session.confirm_kit(false).unwrap();
        let (vault_id, item_id) = add_ssh_key(&scratch.session, "Work SSH Key", FINGERPRINT);
        (scratch, vault_id, item_id)
    }

    fn add_ssh_key(session: &Session, title: &str, fingerprint: &str) -> (VaultId, ItemId) {
        session
            .with(|open| {
                let vault = open.store.personal_vault();
                let mut item = Item::new(ItemKind::SshKey, title)?;
                item.push(Field::text(
                    "private-key",
                    FieldKind::Hidden,
                    PRIVATE_KEY_SENTINEL,
                )?)?;
                item.push(Field::text(
                    "public-key",
                    FieldKind::Multiline,
                    PUBLIC_KEY_TEXT,
                )?)?;
                item.push(Field::text("fingerprint", FieldKind::Text, fingerprint)?)?;
                let id = open.store.add_item(vault, item)?;
                Ok((vault, id))
            })
            .unwrap()
    }

    fn sample_input(
        vault_id: VaultId,
        key_item_id: ItemId,
        requester: RequesterIdentity,
        deadline: Instant,
    ) -> SshApprovalInput {
        SshApprovalInput {
            vault_id,
            key_item_id,
            public_key_fingerprint: FINGERPRINT.to_owned(),
            public_key_identity: PUBLIC_KEY_IDENTITY.to_vec(),
            signing_payload: Zeroizing::new(PAYLOAD_BYTES.to_vec()),
            signing_flags: SIGNING_FLAGS,
            requester,
            deadline,
        }
    }

    #[test]
    fn create_summary_omits_signing_bytes_and_single_use_approve_succeeds_once() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-approve-once");
        let session = &scratch.session;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);

        let summary = session
            .create_ssh_approval_at(
                sample_input(
                    vault_id,
                    item_id,
                    RequesterIdentity::Verified("Visual Studio Code".to_owned()),
                    deadline,
                ),
                now,
            )
            .unwrap();

        assert_eq!(summary.request_id.len(), 32);
        assert!(
            summary
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        );
        assert_eq!(summary.key_name, "Work SSH Key");
        assert_eq!(summary.fingerprint, FINGERPRINT);
        assert_eq!(summary.requester_label, "Visual Studio Code");
        assert_eq!(summary.deadline_ms, 30_000);
        assert_eq!(session.pending_ssh_approval_count(), 1);

        let serialized_value = serde_json::to_value(&summary).unwrap();
        let object = serialized_value.as_object().unwrap();
        let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
        let expected_keys: BTreeSet<&str> = [
            "requestId",
            "keyName",
            "fingerprint",
            "requesterLabel",
            "deadlineMs",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected_keys);

        let serialized_text = serde_json::to_string(&summary).unwrap();
        assert!(!serialized_text.contains(std::str::from_utf8(PAYLOAD_BYTES).unwrap()));
        assert!(!serialized_text.contains(PRIVATE_KEY_SENTINEL));
        assert!(!serialized_text.contains(PUBLIC_KEY_TEXT));

        let refreshed = session
            .ssh_approval_summary_at(&summary.request_id, now + Duration::from_secs(5))
            .unwrap();
        assert_eq!(refreshed.deadline_ms, 25_000);

        let approved = session
            .approve_ssh_request_at(
                &summary.request_id,
                Some(PUBLIC_KEY_IDENTITY),
                now + Duration::from_secs(10),
            )
            .unwrap();

        assert_eq!(approved.request_id, summary.request_id);
        assert_eq!(approved.key.vault_id, vault_id);
        assert_eq!(approved.key.key_item_id, item_id);
        assert_eq!(approved.key.public_key_fingerprint, FINGERPRINT);
        assert_eq!(approved.key.public_key_identity, PUBLIC_KEY_IDENTITY);
        assert_eq!(approved.key_name, "Work SSH Key");
        assert_eq!(approved.signing_payload.as_slice(), PAYLOAD_BYTES);
        assert_eq!(approved.signing_flags, SIGNING_FLAGS);
        assert_eq!(approved.requester_label, "Visual Studio Code");
        assert_eq!(session.pending_ssh_approval_count(), 0);

        let debug_text = format!("{approved:?}");
        assert!(!debug_text.contains(std::str::from_utf8(PAYLOAD_BYTES).unwrap()));

        assert_eq!(
            session
                .approve_ssh_request_at(
                    &summary.request_id,
                    Some(PUBLIC_KEY_IDENTITY),
                    now + Duration::from_secs(11),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );
    }

    #[test]
    fn deny_consumes_and_invalidates_pending_request() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-deny");
        let session = &scratch.session;
        let now = Instant::now();
        let summary = session
            .create_ssh_approval_at(
                sample_input(
                    vault_id,
                    item_id,
                    RequesterIdentity::Verified("git".to_owned()),
                    now + Duration::from_secs(30),
                ),
                now,
            )
            .unwrap();

        assert_eq!(
            session.deny_ssh_request_at(&summary.request_id, now + Duration::from_secs(1)),
            Ok(())
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_ssh_request_at(&summary.request_id, None, now + Duration::from_secs(2))
                .unwrap_err(),
            SshApprovalError::NotFound
        );
        assert_eq!(
            session.deny_ssh_request_at(&summary.request_id, now + Duration::from_secs(2)),
            Err(SshApprovalError::NotFound)
        );
    }

    #[test]
    fn withdraw_consumes_and_invalidates_pending_request() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-withdraw");
        let session = &scratch.session;
        let now = Instant::now();
        let summary = session
            .create_ssh_approval_at(
                sample_input(
                    vault_id,
                    item_id,
                    RequesterIdentity::Verified("ssh".to_owned()),
                    now + Duration::from_secs(30),
                ),
                now,
            )
            .unwrap();

        assert_eq!(
            session.withdraw_ssh_request_at(&summary.request_id, now + Duration::from_secs(1)),
            Ok(())
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_ssh_request_at(&summary.request_id, None, now + Duration::from_secs(2))
                .unwrap_err(),
            SshApprovalError::NotFound
        );
    }

    #[test]
    fn expiry_at_and_past_deadline_invalidates_pending_request() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-expiry");
        let session = &scratch.session;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);

        let at_deadline = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        let past_deadline = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        let summary_expired = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        assert_ne!(at_deadline.request_id, past_deadline.request_id);

        assert_eq!(
            session
                .approve_ssh_request_at(&at_deadline.request_id, None, deadline)
                .unwrap_err(),
            SshApprovalError::Expired
        );
        assert_eq!(
            session
                .approve_ssh_request_at(&at_deadline.request_id, None, now + Duration::from_secs(1))
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        assert_eq!(
            session
                .approve_ssh_request_at(
                    &past_deadline.request_id,
                    None,
                    deadline + Duration::from_millis(1),
                )
                .unwrap_err(),
            SshApprovalError::Expired
        );
        assert_eq!(
            session.ssh_approval_summary_at(&summary_expired.request_id, deadline),
            Err(SshApprovalError::Expired)
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
    }

    #[test]
    fn vault_lock_and_lock_generation_change_invalidate_pending_requests() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-lock");
        let session = &scratch.session;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);

        let first = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        let second = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        assert_eq!(session.pending_ssh_approval_count(), 2);

        assert!(session.lock());
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_ssh_request_at(&first.request_id, None, now + Duration::from_secs(1))
                .unwrap_err(),
            SshApprovalError::Locked
        );
        assert_eq!(
            session.create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            ),
            Err(SshApprovalError::Locked)
        );

        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(
            session
                .approve_ssh_request_at(&first.request_id, None, now + Duration::from_secs(2))
                .unwrap_err(),
            SshApprovalError::NotFound
        );
        assert_eq!(
            session
                .approve_ssh_request_at(&second.request_id, None, now + Duration::from_secs(2))
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let store = SshApprovalStore::default();
        let binding = session
            .with(|open| {
                let record = open.store.item(vault_id, item_id)?;
                Ok(KeyBinding {
                    vault_id,
                    key_item_id: item_id,
                    public_key_fingerprint: FINGERPRINT.to_owned(),
                    public_key_identity: PUBLIC_KEY_IDENTITY.to_vec(),
                    key_item_revision: super::KeyItemRevision::from_record(record).unwrap(),
                })
            })
            .unwrap();
        let pending = super::PendingSshApproval {
            request_id: "0123456789abcdef0123456789abcdef".to_owned(),
            key: binding.clone(),
            key_name: "Work SSH Key".to_owned(),
            signing_payload: Zeroizing::new(PAYLOAD_BYTES.to_vec()),
            signing_flags: SIGNING_FLAGS,
            requester_label: UNKNOWN_REQUESTER.to_owned(),
            deadline,
            lock_generation: 7,
        };
        let created = store.insert_if_generation(pending, now, || true).unwrap();
        assert_eq!(
            store
                .approve_with_binding(
                    &created.request_id,
                    8,
                    &binding,
                    now + Duration::from_secs(1)
                )
                .unwrap_err(),
            SshApprovalError::Locked
        );
        assert_eq!(store.pending_count(), 0);
    }

    #[test]
    fn changed_key_revision_and_deleted_or_trashed_key_invalidate_pending_request() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-key-revision");
        let session = &scratch.session;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);

        let summary = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();

        session
            .with(|open| {
                let mut edited = Item::new(ItemKind::SshKey, "Renamed SSH Key")?;
                edited.push(Field::text(
                    "private-key",
                    FieldKind::Hidden,
                    PRIVATE_KEY_SENTINEL,
                )?)?;
                edited.push(Field::text(
                    "public-key",
                    FieldKind::Multiline,
                    PUBLIC_KEY_TEXT,
                )?)?;
                edited.push(Field::text("fingerprint", FieldKind::Text, FINGERPRINT)?)?;
                open.store
                    .edit_item(vault_id, item_id, RecordEdit::Item(edited))?;
                Ok(())
            })
            .unwrap();

        assert_eq!(
            session
                .approve_ssh_request_at(&summary.request_id, None, now + Duration::from_secs(1))
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );
        assert_eq!(
            session
                .approve_ssh_request_at(&summary.request_id, None, now + Duration::from_secs(2))
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let trashed_summary = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        session
            .with(|open| {
                open.store.trash_item(vault_id, item_id)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session
                .approve_ssh_request_at(
                    &trashed_summary.request_id,
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        let (vault_id, deleted_item_id) = add_ssh_key(session, "Temporary SSH Key", FINGERPRINT);
        let deleted_summary = session
            .create_ssh_approval_at(
                sample_input(
                    vault_id,
                    deleted_item_id,
                    RequesterIdentity::Unknown,
                    deadline,
                ),
                now,
            )
            .unwrap();
        session
            .with(|open| {
                open.store.trash_item(vault_id, deleted_item_id)?;
                open.store.delete_forever(vault_id, deleted_item_id)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session
                .approve_ssh_request_at(
                    &deleted_summary.request_id,
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );
    }

    #[test]
    fn changed_key_identity_invalidates_pending_request() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-key-identity");
        let session = &scratch.session;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);

        let mismatched_identity = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_ssh_request_at(
                    &mismatched_identity.request_id,
                    Some(b"different-public-key-identity"),
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);

        let changed_fingerprint = session
            .create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, deadline),
                now,
            )
            .unwrap();
        session
            .with(|open| {
                let mut replaced = Item::new(ItemKind::SshKey, "Work SSH Key")?;
                replaced.push(Field::text(
                    "private-key",
                    FieldKind::Hidden,
                    PRIVATE_KEY_SENTINEL,
                )?)?;
                replaced.push(Field::text(
                    "public-key",
                    FieldKind::Multiline,
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDifferentSyntheticKey",
                )?)?;
                replaced.push(Field::text(
                    "fingerprint",
                    FieldKind::Text,
                    SECOND_FINGERPRINT,
                )?)?;
                open.store
                    .edit_item(vault_id, item_id, RecordEdit::Item(replaced))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session
                .approve_ssh_request_at(
                    &changed_fingerprint.request_id,
                    Some(PUBLIC_KEY_IDENTITY),
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        let store = SshApprovalStore::default();
        let original_binding = session
            .with(|open| {
                let record = open.store.item(vault_id, item_id)?;
                Ok(KeyBinding {
                    vault_id,
                    key_item_id: item_id,
                    public_key_fingerprint: SECOND_FINGERPRINT.to_owned(),
                    public_key_identity: PUBLIC_KEY_IDENTITY.to_vec(),
                    key_item_revision: super::KeyItemRevision::from_record(record).unwrap(),
                })
            })
            .unwrap();
        let mut altered_binding = original_binding.clone();
        altered_binding.public_key_identity = b"altered-identity-same-revision".to_vec();
        let pending = super::PendingSshApproval {
            request_id: "fedcba9876543210fedcba9876543210".to_owned(),
            key: original_binding,
            key_name: "Work SSH Key".to_owned(),
            signing_payload: Zeroizing::new(PAYLOAD_BYTES.to_vec()),
            signing_flags: SIGNING_FLAGS,
            requester_label: UNKNOWN_REQUESTER.to_owned(),
            deadline,
            lock_generation: 1,
        };
        let summary = store.insert_if_generation(pending, now, || true).unwrap();
        assert_eq!(
            store
                .approve_with_binding(
                    &summary.request_id,
                    1,
                    &altered_binding,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );
        assert_eq!(store.pending_count(), 0);
    }

    #[test]
    fn unknown_missing_or_unverified_os_requester_defaults_to_unknown_requester() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-requester");
        let session = &scratch.session;
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);

        let fallback_cases = [
            RequesterIdentity::Unknown,
            RequesterIdentity::from_verified(None),
            RequesterIdentity::Unverified("Terminal".to_owned()),
            RequesterIdentity::Verified("   ".to_owned()),
            RequesterIdentity::Verified("git\nspoof".to_owned()),
        ];

        for requester in fallback_cases {
            let summary = session
                .create_ssh_approval_at(sample_input(vault_id, item_id, requester, deadline), now)
                .unwrap();
            assert_eq!(summary.requester_label, UNKNOWN_REQUESTER);
            let approved = session
                .approve_ssh_request_at(&summary.request_id, None, now + Duration::from_secs(1))
                .unwrap();
            assert_eq!(approved.requester_label, UNKNOWN_REQUESTER);
        }

        let verified = session
            .create_ssh_approval_at(
                sample_input(
                    vault_id,
                    item_id,
                    RequesterIdentity::Verified("  OpenSSH  ".to_owned()),
                    deadline,
                ),
                now,
            )
            .unwrap();
        assert_eq!(verified.requester_label, "OpenSSH");
    }

    #[test]
    fn concurrent_approve_consumes_request_atomically_once() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-concurrent-approve");
        let session = &scratch.session;
        let now = Instant::now();
        let summary = session
            .create_ssh_approval_at(
                sample_input(
                    vault_id,
                    item_id,
                    RequesterIdentity::Verified("ssh".to_owned()),
                    now + Duration::from_secs(30),
                ),
                now,
            )
            .unwrap();
        let barrier = Barrier::new(2);
        let request_id = summary.request_id.as_str();
        let (first, second) = std::thread::scope(|scope| {
            let one = scope.spawn(|| {
                barrier.wait();
                session.approve_ssh_request_at(request_id, None, now + Duration::from_secs(1))
            });
            let two = scope.spawn(|| {
                barrier.wait();
                session.approve_ssh_request_at(request_id, None, now + Duration::from_secs(1))
            });
            (one.join().unwrap(), two.join().unwrap())
        });

        let outcomes = [first.is_ok(), second.is_ok()];
        assert_eq!(outcomes.into_iter().filter(|ok| *ok).count(), 1);
        assert!(
            matches!(first, Err(SshApprovalError::NotFound))
                || matches!(second, Err(SshApprovalError::NotFound))
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
    }

    #[test]
    fn wall_clock_helpers_and_invalid_inputs_behave_as_expected() {
        let (scratch, vault_id, item_id) = unlocked_session_with_ssh_key("ssh-realtime-helpers");
        let session = &scratch.session;
        let deadline = Instant::now() + Duration::from_secs(30);

        let approved_summary = session
            .create_ssh_approval(sample_input(
                vault_id,
                item_id,
                RequesterIdentity::Verified("git".to_owned()),
                deadline,
            ))
            .unwrap();
        let fetched = session
            .ssh_approval_summary(&approved_summary.request_id)
            .unwrap();
        assert_eq!(fetched.request_id, approved_summary.request_id);
        let approved = session
            .approve_ssh_request(&approved_summary.request_id)
            .unwrap();
        assert_eq!(approved.signing_payload.as_slice(), PAYLOAD_BYTES);

        let denied_summary = session
            .create_ssh_approval(sample_input(
                vault_id,
                item_id,
                RequesterIdentity::Unknown,
                deadline,
            ))
            .unwrap();
        assert_eq!(session.deny_ssh_request(&denied_summary.request_id), Ok(()));

        let withdrawn_summary = session
            .create_ssh_approval(sample_input(
                vault_id,
                item_id,
                RequesterIdentity::Unknown,
                deadline,
            ))
            .unwrap();
        assert_eq!(
            session.withdraw_ssh_request(&withdrawn_summary.request_id),
            Ok(())
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);

        let now = Instant::now();
        assert_eq!(
            session.create_ssh_approval_at(
                sample_input(vault_id, item_id, RequesterIdentity::Unknown, now),
                now,
            ),
            Err(SshApprovalError::InvalidRequest)
        );
        let mut empty_identity = sample_input(
            vault_id,
            item_id,
            RequesterIdentity::Unknown,
            now + Duration::from_secs(30),
        );
        empty_identity.public_key_identity.clear();
        assert_eq!(
            session.create_ssh_approval_at(empty_identity, now),
            Err(SshApprovalError::InvalidRequest)
        );
        let mut bad_fingerprint = sample_input(
            vault_id,
            item_id,
            RequesterIdentity::Unknown,
            now + Duration::from_secs(30),
        );
        bad_fingerprint.public_key_fingerprint = "SHA256:bad\nfingerprint".to_owned();
        assert_eq!(
            session.create_ssh_approval_at(bad_fingerprint, now),
            Err(SshApprovalError::InvalidRequest)
        );
        let mut oversized_payload = sample_input(
            vault_id,
            item_id,
            RequesterIdentity::Unknown,
            now + Duration::from_secs(30),
        );
        oversized_payload.signing_payload =
            Zeroizing::new(vec![0u8; super::MAX_SIGNING_PAYLOAD_LEN + 1]);
        assert_eq!(
            session.create_ssh_approval_at(oversized_payload, now),
            Err(SshApprovalError::InvalidRequest)
        );
    }

    fn shared_rsa_3072() -> &'static SshKey {
        static KEY: OnceLock<SshKey> = OnceLock::new();
        KEY.get_or_init(|| SshKey::generate(NewKey::Rsa3072, "desktop-approval-rsa").unwrap())
    }

    fn local_password_session(name: &str) -> Scratch {
        let scratch = Scratch::new(name);
        std::fs::create_dir_all(&scratch.session.dir).unwrap();
        let store = VaultStore::create(
            &scratch.session.store_path(),
            Protection::Password(PASSWORD.as_bytes(), Argon2Profile::Constrained),
        )
        .unwrap();
        scratch
            .session
            .opening()
            .finish_open(Open::new(store).unwrap())
            .unwrap();
        scratch
    }

    fn account_slot_session(name: &str) -> (Scratch, SecretKey) {
        let scratch = Scratch::new(name);
        let kit = scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch.session.confirm_kit(false).unwrap();
        let account = VaultStore::account_id(&scratch.session.store_path())
            .unwrap()
            .unwrap();
        let secret_key = SecretKey::parse(&kit.secret_key, account).unwrap();
        (scratch, secret_key)
    }

    fn add_real_ssh_key(
        session: &Session,
        title: &str,
        key: &SshKey,
        passphrase: Option<&str>,
    ) -> (VaultId, ItemId) {
        let private_pem = match passphrase {
            Some(passphrase) => key.private_openssh(passphrase).unwrap(),
            None => key.private_openssh_unencrypted().unwrap(),
        };
        let public_text = key.public_openssh().unwrap();
        let fingerprint = key.fingerprint();
        session
            .with(|open| {
                let vault = open.store.personal_vault();
                let mut item = Item::new(ItemKind::SshKey, title)?;
                item.push(Field::text(
                    "private-key",
                    FieldKind::Hidden,
                    private_pem.as_str(),
                )?)?;
                item.push(Field::text(
                    "public-key",
                    FieldKind::Multiline,
                    &public_text,
                )?)?;
                item.push(Field::text("fingerprint", FieldKind::Text, &fingerprint)?)?;
                if let Some(passphrase) = passphrase {
                    item.push(Field::text("passphrase", FieldKind::Hidden, passphrase)?)?;
                }
                let id = open.store.add_item(vault, item)?;
                Ok((vault, id))
            })
            .unwrap()
    }

    fn real_signing_input(
        vault_id: VaultId,
        key_item_id: ItemId,
        key: &SshKey,
        payload: &[u8],
        signing_flags: u32,
        deadline: Instant,
    ) -> SshApprovalInput {
        SshApprovalInput {
            vault_id,
            key_item_id,
            public_key_fingerprint: key.fingerprint(),
            public_key_identity: key.public_key_blob().unwrap(),
            signing_payload: Zeroizing::new(payload.to_vec()),
            signing_flags,
            requester: RequesterIdentity::Verified("ssh".to_owned()),
            deadline,
        }
    }

    fn parse_wire_signature(wire: &[u8]) -> (String, Vec<u8>) {
        let algo_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        let algo_end = 4 + algo_len;
        let algo = std::str::from_utf8(&wire[4..algo_end]).unwrap().to_owned();
        let sig_len = u32::from_be_bytes(wire[algo_end..algo_end + 4].try_into().unwrap()) as usize;
        let sig_start = algo_end + 4;
        assert_eq!(wire.len(), sig_start + sig_len);
        (algo, wire[sig_start..].to_vec())
    }

    fn synthetic_ecdsa_public_blob() -> Vec<u8> {
        let mut blob = Vec::new();
        let algorithm = b"ecdsa-sha2-nistp256";
        let curve = b"nistp256";
        let mut point = vec![0x04; 65];
        point[1] = 0x11;
        for part in [algorithm.as_slice(), curve.as_slice(), point.as_slice()] {
            blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(part);
        }
        blob
    }

    #[cfg(unix)]
    fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        out.extend_from_slice(bytes);
    }

    #[cfg(unix)]
    fn sshsig_sha256_signed_data(namespace: &str, message: &[u8]) -> Vec<u8> {
        let digest = obsidian_crypto::sha256(message);
        let mut out = Vec::new();
        out.extend_from_slice(b"SSHSIG");
        ssh_string(&mut out, namespace.as_bytes());
        ssh_string(&mut out, b"");
        ssh_string(&mut out, b"sha256");
        ssh_string(&mut out, &digest);
        out
    }

    #[cfg(unix)]
    fn verify_sshsig_sha256_with_openssh(
        label: &str,
        key: &SshKey,
        namespace: &str,
        message: &[u8],
        wire_signature: &[u8],
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(b"SSHSIG");
        blob.extend_from_slice(&1u32.to_be_bytes());
        ssh_string(&mut blob, &key.public_key_blob().unwrap());
        ssh_string(&mut blob, namespace.as_bytes());
        ssh_string(&mut blob, b"");
        ssh_string(&mut blob, b"sha256");
        ssh_string(&mut blob, wire_signature);

        let encoded = data_encoding::BASE64.encode(&blob);
        let mut pem = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for chunk in encoded.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END SSH SIGNATURE-----\n");

        let sig_file = dir.path().join(format!("{label}.sig"));
        std::fs::write(&sig_file, pem).unwrap();

        let allowed = dir.path().join(format!("{label}.allowed_signers"));
        std::fs::write(
            &allowed,
            format!(
                "test@obsidian {}\n",
                key.canonical_public_openssh().unwrap()
            ),
        )
        .unwrap();

        let msg_file = dir.path().join(format!("{label}.msg"));
        std::fs::write(&msg_file, message).unwrap();

        let verified = std::process::Command::new("ssh-keygen")
            .args([
                "-Y",
                "verify",
                "-f",
                allowed.to_str().unwrap(),
                "-I",
                "test@obsidian",
                "-n",
                namespace,
                "-s",
                sig_file.to_str().unwrap(),
            ])
            .stdin(std::fs::File::open(&msg_file).unwrap())
            .output()
            .expect("ssh-keygen must be installed to verify OpenSSH signatures");
        assert!(
            verified.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
    }

    #[test]
    fn local_password_reauth_signs_ed25519_and_rsa_sha256_sha512_and_verifies() {
        let scratch = local_password_session("ssh-reauth-local");
        let session = &scratch.session;
        let ed_key = SshKey::generate(NewKey::Ed25519, "ed-local").unwrap();
        let encrypted_ed_key = SshKey::generate(NewKey::Ed25519, "ed-encrypted").unwrap();
        let rsa_key = shared_rsa_3072();
        let (ed_vault, ed_item) = add_real_ssh_key(session, "Ed25519 Key", &ed_key, None);
        let (enc_vault, enc_item) = add_real_ssh_key(
            session,
            "Encrypted Ed25519 Key",
            &encrypted_ed_key,
            Some("key-passphrase-local-test"),
        );
        let (rsa_vault, rsa_item) = add_real_ssh_key(session, "RSA Key", rsa_key, None);

        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        let credential = SshReauthCredential::LocalPassword(PASSWORD.as_bytes());
        assert!(!format!("{credential:?}").contains(PASSWORD));

        #[cfg(unix)]
        let message = b"obsidian desktop local password reauth message";
        #[cfg(unix)]
        let payload = sshsig_sha256_signed_data("file", message);
        #[cfg(not(unix))]
        let payload = b"obsidian desktop local password reauth payload".to_vec();

        let ed_summary = session
            .create_ssh_approval_at(
                real_signing_input(ed_vault, ed_item, &ed_key, &payload, 0, deadline),
                now,
            )
            .unwrap();
        let ed_wire = session
            .approve_and_sign_ssh_request_at(
                &ed_summary.request_id,
                credential,
                Some(&ed_key.public_key_blob().unwrap()),
                now + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            ed_wire,
            ed_key
                .sign(&ed_key.public_key_blob().unwrap(), &payload, 0)
                .unwrap()
        );
        let (ed_algo, ed_raw) = parse_wire_signature(&ed_wire);
        assert_eq!(ed_algo, "ssh-ed25519");
        assert_eq!(ed_raw.len(), 64);
        #[cfg(unix)]
        verify_sshsig_sha256_with_openssh("desktop-ed25519", &ed_key, "file", message, &ed_wire);
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &ed_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let enc_summary = session
            .create_ssh_approval(real_signing_input(
                enc_vault,
                enc_item,
                &encrypted_ed_key,
                &payload,
                0,
                Instant::now() + Duration::from_secs(30),
            ))
            .unwrap();
        let enc_wire = session
            .approve_and_sign_ssh_request(
                &enc_summary.request_id,
                SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
            )
            .unwrap();
        assert_eq!(
            enc_wire,
            encrypted_ed_key
                .sign(&encrypted_ed_key.public_key_blob().unwrap(), &payload, 0)
                .unwrap()
        );

        let rsa256_summary = session
            .create_ssh_approval_at(
                real_signing_input(
                    rsa_vault,
                    rsa_item,
                    rsa_key,
                    &payload,
                    SSH_AGENT_RSA_SHA2_256,
                    deadline,
                ),
                now,
            )
            .unwrap();
        let rsa256_wire = session
            .approve_and_sign_ssh_request_at(
                &rsa256_summary.request_id,
                SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                Some(&rsa_key.public_key_blob().unwrap()),
                now + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            rsa256_wire,
            rsa_key
                .sign(
                    &rsa_key.public_key_blob().unwrap(),
                    &payload,
                    SSH_AGENT_RSA_SHA2_256,
                )
                .unwrap()
        );
        let (rsa256_algo, rsa256_raw) = parse_wire_signature(&rsa256_wire);
        assert_eq!(rsa256_algo, "rsa-sha2-256");
        assert_eq!(rsa256_raw.len(), 384);
        #[cfg(unix)]
        verify_sshsig_sha256_with_openssh(
            "desktop-rsa-sha256",
            rsa_key,
            "file",
            message,
            &rsa256_wire,
        );

        let rsa512_summary = session
            .create_ssh_approval_at(
                real_signing_input(
                    rsa_vault,
                    rsa_item,
                    rsa_key,
                    &payload,
                    SSH_AGENT_RSA_SHA2_512,
                    deadline,
                ),
                now,
            )
            .unwrap();
        let rsa512_wire = session
            .approve_and_sign_ssh_request_at(
                &rsa512_summary.request_id,
                SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                Some(&rsa_key.public_key_blob().unwrap()),
                now + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            rsa512_wire,
            rsa_key
                .sign(
                    &rsa_key.public_key_blob().unwrap(),
                    &payload,
                    SSH_AGENT_RSA_SHA2_512,
                )
                .unwrap()
        );
        let (rsa512_algo, rsa512_raw) = parse_wire_signature(&rsa512_wire);
        assert_eq!(rsa512_algo, "rsa-sha2-512");
        assert_eq!(rsa512_raw.len(), 384);

        let wrong_slot_summary = session
            .create_ssh_approval_at(
                real_signing_input(ed_vault, ed_item, &ed_key, &payload, 0, deadline),
                now,
            )
            .unwrap();
        let random_secret_key = SecretKey::generate().unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &wrong_slot_summary.request_id,
                    SshReauthCredential::Account(AccountCredential {
                        secret_key: &random_secret_key,
                        password: PASSWORD,
                    }),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::ReauthenticationFailed
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &wrong_slot_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );
    }

    #[test]
    fn account_credential_reauth_signs_and_rejects_wrong_or_local_credentials() {
        let (scratch, secret_key) = account_slot_session("ssh-reauth-account");
        let session = &scratch.session;
        let ed_key = SshKey::generate(NewKey::Ed25519, "ed-account").unwrap();
        let (vault_id, item_id) = add_real_ssh_key(session, "Account SSH Key", &ed_key, None);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        let payload = b"obsidian desktop account reauth payload";

        let account_credential = SshReauthCredential::Account(AccountCredential {
            secret_key: &secret_key,
            password: PASSWORD,
        });
        assert!(!format!("{account_credential:?}").contains(PASSWORD));

        let local_attempt = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &local_attempt.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::ReauthenticationFailed
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &local_attempt.request_id,
                    SshReauthCredential::Account(AccountCredential {
                        secret_key: &secret_key,
                        password: PASSWORD,
                    }),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let wrong_password_attempt = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &wrong_password_attempt.request_id,
                    SshReauthCredential::Account(AccountCredential {
                        secret_key: &secret_key,
                        password: "incorrect-account-password",
                    }),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::ReauthenticationFailed
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &wrong_password_attempt.request_id,
                    SshReauthCredential::Account(AccountCredential {
                        secret_key: &secret_key,
                        password: PASSWORD,
                    }),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let wrong_key = SecretKey::generate().unwrap();
        let wrong_key_attempt = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &wrong_key_attempt.request_id,
                    SshReauthCredential::Account(AccountCredential {
                        secret_key: &wrong_key,
                        password: PASSWORD,
                    }),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::ReauthenticationFailed
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);

        let valid_summary = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        let signature = session
            .approve_and_sign_ssh_request_at(
                &valid_summary.request_id,
                account_credential,
                Some(&ed_key.public_key_blob().unwrap()),
                now + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            signature,
            ed_key
                .sign(&ed_key.public_key_blob().unwrap(), payload, 0)
                .unwrap()
        );
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &valid_summary.request_id,
                    SshReauthCredential::Account(AccountCredential {
                        secret_key: &secret_key,
                        password: PASSWORD,
                    }),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );
    }

    #[test]
    fn wrong_local_password_refuses_signing_and_consumes_pending_request() {
        let scratch = local_password_session("ssh-reauth-wrong-local");
        let session = &scratch.session;
        let ed_key = SshKey::generate(NewKey::Ed25519, "ed-wrong-pw").unwrap();
        let (vault_id, item_id) = add_real_ssh_key(session, "Local Key", &ed_key, None);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        let payload = b"wrong-password-consumes-request";

        let summary = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &summary.request_id,
                    SshReauthCredential::LocalPassword(b"wrong-master-password"),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::ReauthenticationFailed
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let concurrent = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        let barrier = Barrier::new(2);
        let request_id = concurrent.request_id.as_str();
        let (first, second) = std::thread::scope(|scope| {
            let one = scope.spawn(|| {
                barrier.wait();
                session.approve_and_sign_ssh_request_at(
                    request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
            });
            let two = scope.spawn(|| {
                barrier.wait();
                session.approve_and_sign_ssh_request_at(
                    request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
            });
            (one.join().unwrap(), two.join().unwrap())
        });
        let successes = [first.is_ok(), second.is_ok()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(successes, 1);
        assert!(
            matches!(first, Err(SshApprovalError::NotFound))
                || matches!(second, Err(SshApprovalError::NotFound))
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
    }

    #[test]
    fn signing_refuses_changed_trashed_deleted_or_mismatched_keys() {
        let scratch = local_password_session("ssh-reauth-key-changes");
        let session = &scratch.session;
        let key_a = SshKey::generate(NewKey::Ed25519, "key-a").unwrap();
        let key_b = SshKey::generate(NewKey::Ed25519, "key-b").unwrap();
        let (vault_id, item_id) = add_real_ssh_key(session, "Primary Key", &key_a, None);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        let payload = b"key-integrity-check";

        let edited_summary = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &key_a, payload, 0, deadline),
                now,
            )
            .unwrap();
        let key_a_private = key_a.private_openssh_unencrypted().unwrap();
        let key_a_public = key_a.public_openssh().unwrap();
        let key_a_fingerprint = key_a.fingerprint();
        session
            .with(|open| {
                let mut edited = Item::new(ItemKind::SshKey, "Renamed Primary Key")?;
                edited.push(Field::text(
                    "private-key",
                    FieldKind::Hidden,
                    key_a_private.as_str(),
                )?)?;
                edited.push(Field::text(
                    "public-key",
                    FieldKind::Multiline,
                    key_a_public.as_str(),
                )?)?;
                edited.push(Field::text(
                    "fingerprint",
                    FieldKind::Text,
                    key_a_fingerprint.as_str(),
                )?)?;
                open.store
                    .edit_item(vault_id, item_id, RecordEdit::Item(edited))?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &edited_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &edited_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let trashed_summary = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &key_a, payload, 0, deadline),
                now,
            )
            .unwrap();
        session
            .with(|open| {
                open.store.trash_item(vault_id, item_id)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &trashed_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        let (del_vault, del_item) = add_real_ssh_key(session, "Deleted Key", &key_a, None);
        let deleted_summary = session
            .create_ssh_approval_at(
                real_signing_input(del_vault, del_item, &key_a, payload, 0, deadline),
                now,
            )
            .unwrap();
        session
            .with(|open| {
                open.store.trash_item(del_vault, del_item)?;
                open.store.delete_forever(del_vault, del_item)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &deleted_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        let (mismatch_vault, mismatch_item) =
            add_real_ssh_key(session, "Mismatched Key", &key_b, None);
        let wrong_expected = session
            .create_ssh_approval_at(
                real_signing_input(mismatch_vault, mismatch_item, &key_b, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &wrong_expected.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    Some(&key_a.public_key_blob().unwrap()),
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        let mut bound_wrong_identity =
            real_signing_input(mismatch_vault, mismatch_item, &key_b, payload, 0, deadline);
        bound_wrong_identity.public_key_identity = key_a.public_key_blob().unwrap();
        let bad_binding_summary = session
            .create_ssh_approval_at(bound_wrong_identity, now)
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &bad_binding_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        let encrypted_pem = key_a.private_openssh("secret-ssh-passphrase").unwrap();
        let (no_pass_vault, no_pass_item) = session
            .with(|open| {
                let vault = open.store.personal_vault();
                let mut item = Item::new(ItemKind::SshKey, "Missing Passphrase Key")?;
                item.push(Field::text(
                    "private-key",
                    FieldKind::Hidden,
                    encrypted_pem.as_str(),
                )?)?;
                item.push(Field::text(
                    "fingerprint",
                    FieldKind::Text,
                    &key_a.fingerprint(),
                )?)?;
                let id = open.store.add_item(vault, item)?;
                Ok((vault, id))
            })
            .unwrap();
        let no_pass_summary = session
            .create_ssh_approval_at(
                real_signing_input(no_pass_vault, no_pass_item, &key_a, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &no_pass_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::Signing(SshError::PassphraseRequired)
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);
    }

    #[test]
    fn signing_refuses_lock_generation_advance_and_expiry_before_or_during_reauth() {
        let scratch = local_password_session("ssh-reauth-lock-expiry");
        let session = &scratch.session;
        let ed_key = SshKey::generate(NewKey::Ed25519, "ed-lock-expiry").unwrap();
        let (vault_id, item_id) = add_real_ssh_key(session, "Lock Expiry Key", &ed_key, None);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        let payload = b"lock-and-expiry-check";

        let at_deadline = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &at_deadline.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    deadline,
                )
                .unwrap_err(),
            SshApprovalError::Expired
        );
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &at_deadline.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );

        let past_deadline = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &past_deadline.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    deadline + Duration::from_millis(1),
                )
                .unwrap_err(),
            SshApprovalError::Expired
        );

        let expires_during_reauth = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        let mut ticks = 0usize;
        assert_eq!(
            session
                .approve_and_sign_ssh_request_with_clock(
                    &expires_during_reauth.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    || {
                        ticks += 1;
                        if ticks <= 2 {
                            now + Duration::from_secs(1)
                        } else {
                            deadline
                        }
                    },
                )
                .unwrap_err(),
            SshApprovalError::Expired
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);

        let current_generation = session.unlocked_generation().unwrap();
        let stale_binding = session
            .with(|open| {
                let record = open.store.item(vault_id, item_id)?;
                Ok(KeyBinding {
                    vault_id,
                    key_item_id: item_id,
                    public_key_fingerprint: ed_key.fingerprint(),
                    public_key_identity: ed_key.public_key_blob().unwrap(),
                    key_item_revision: super::KeyItemRevision::from_record(record).unwrap(),
                })
            })
            .unwrap();
        let stale_pending = super::PendingSshApproval {
            request_id: "11223344556677889900aabbccddeeff".to_owned(),
            key: stale_binding,
            key_name: "Lock Expiry Key".to_owned(),
            signing_payload: Zeroizing::new(payload.to_vec()),
            signing_flags: 0,
            requester_label: UNKNOWN_REQUESTER.to_owned(),
            deadline,
            lock_generation: current_generation.wrapping_add(1),
        };
        let stale_summary = session
            .ssh_approvals
            .insert_if_generation(stale_pending, now, || true)
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &stale_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::Locked
        );
        assert_eq!(session.pending_ssh_approval_count(), 0);

        let locked_summary = session
            .create_ssh_approval_at(
                real_signing_input(vault_id, item_id, &ed_key, payload, 0, deadline),
                now,
            )
            .unwrap();
        assert!(session.lock());
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &locked_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::Locked
        );
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &locked_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(2),
                )
                .unwrap_err(),
            SshApprovalError::NotFound
        );
    }

    #[test]
    fn signing_refuses_sha1_unsupported_flags_and_ecdsa_keys() {
        let scratch = local_password_session("ssh-reauth-flags-ecdsa");
        let session = &scratch.session;
        let ed_key = SshKey::generate(NewKey::Ed25519, "ed-flags").unwrap();
        let rsa_key = shared_rsa_3072();
        let (ed_vault, ed_item) = add_real_ssh_key(session, "Ed25519 Flags Key", &ed_key, None);
        let (rsa_vault, rsa_item) = add_real_ssh_key(session, "RSA Flags Key", rsa_key, None);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        let payload = b"flags-and-algorithm-check";

        for flags in [
            0,
            0x01,
            SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
            u32::MAX,
        ] {
            let summary = session
                .create_ssh_approval_at(
                    real_signing_input(rsa_vault, rsa_item, rsa_key, payload, flags, deadline),
                    now,
                )
                .unwrap();
            assert_eq!(
                session
                    .approve_and_sign_ssh_request_at(
                        &summary.request_id,
                        SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                        None,
                        now + Duration::from_secs(1),
                    )
                    .unwrap_err(),
                SshApprovalError::Signing(SshError::UnsupportedFlags)
            );
            assert_eq!(
                session
                    .approve_and_sign_ssh_request_at(
                        &summary.request_id,
                        SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                        None,
                        now + Duration::from_secs(2),
                    )
                    .unwrap_err(),
                SshApprovalError::NotFound
            );
        }

        for flags in [0x01, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] {
            let summary = session
                .create_ssh_approval_at(
                    real_signing_input(ed_vault, ed_item, &ed_key, payload, flags, deadline),
                    now,
                )
                .unwrap();
            assert_eq!(
                session
                    .approve_and_sign_ssh_request_at(
                        &summary.request_id,
                        SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                        None,
                        now + Duration::from_secs(1),
                    )
                    .unwrap_err(),
                SshApprovalError::Signing(SshError::UnsupportedFlags)
            );
        }

        let mut ecdsa_identity_input =
            real_signing_input(ed_vault, ed_item, &ed_key, payload, 0, deadline);
        ecdsa_identity_input.public_key_identity = synthetic_ecdsa_public_blob();
        let ecdsa_blob_summary = session
            .create_ssh_approval_at(ecdsa_identity_input, now)
            .unwrap();
        assert_eq!(
            session
                .approve_and_sign_ssh_request_at(
                    &ecdsa_blob_summary.request_id,
                    SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                    None,
                    now + Duration::from_secs(1),
                )
                .unwrap_err(),
            SshApprovalError::KeyChanged
        );

        #[cfg(unix)]
        {
            let dir = tempfile::TempDir::new().unwrap();
            let ecdsa_path = dir.path().join("ecdsa_test");
            let generated = std::process::Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ecdsa",
                    "-b",
                    "256",
                    "-N",
                    "",
                    "-f",
                    ecdsa_path.to_str().unwrap(),
                ])
                .output()
                .expect("ssh-keygen must be installed");
            assert!(generated.status.success());
            let ecdsa_private = std::fs::read_to_string(&ecdsa_path).unwrap();
            let ecdsa_public = std::fs::read_to_string(ecdsa_path.with_extension("pub")).unwrap();
            let (ecdsa_vault, ecdsa_item) = session
                .with(|open| {
                    let vault = open.store.personal_vault();
                    let mut item = Item::new(ItemKind::SshKey, "Unsupported ECDSA Key")?;
                    item.push(Field::text(
                        "private-key",
                        FieldKind::Hidden,
                        ecdsa_private.as_str(),
                    )?)?;
                    item.push(Field::text(
                        "public-key",
                        FieldKind::Multiline,
                        ecdsa_public.trim(),
                    )?)?;
                    item.push(Field::text("fingerprint", FieldKind::Text, FINGERPRINT)?)?;
                    let id = open.store.add_item(vault, item)?;
                    Ok((vault, id))
                })
                .unwrap();
            let ecdsa_summary = session
                .create_ssh_approval_at(
                    SshApprovalInput {
                        vault_id: ecdsa_vault,
                        key_item_id: ecdsa_item,
                        public_key_fingerprint: FINGERPRINT.to_owned(),
                        public_key_identity: synthetic_ecdsa_public_blob(),
                        signing_payload: Zeroizing::new(payload.to_vec()),
                        signing_flags: 0,
                        requester: RequesterIdentity::Unknown,
                        deadline,
                    },
                    now,
                )
                .unwrap();
            assert_eq!(
                session
                    .approve_and_sign_ssh_request_at(
                        &ecdsa_summary.request_id,
                        SshReauthCredential::LocalPassword(PASSWORD.as_bytes()),
                        None,
                        now + Duration::from_secs(1),
                    )
                    .unwrap_err(),
                SshApprovalError::Signing(SshError::Unsupported)
            );
            assert_eq!(session.pending_ssh_approval_count(), 0);
        }
    }
}
