use obsidian_crypto::{KEY_LEN, PUBLIC_KEY_LEN, VerifyingKey};
use obsidian_vault::{
    DeviceId, Hash, ID_LEN, ItemId, MAX_ACTIVE_DEVICES, MAX_ENTRY_LEN, MAX_RECEIPT_LEN,
    MAX_REGISTRY_ENTRIES, MAX_VAULTS, ServerReceipt, VaultId,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::SyncError;
use crate::cbor::{decode_canonical, encode};

pub const WIRE_VERSION: u64 = 1;
pub const MAX_ENVELOPE_WIRE_LEN: usize = 64 * 1024;
pub const MAX_WRAPPED_KEY_WIRE_LEN: usize = 1024;
pub const MAX_COMMIT_REQUEST_LEN: usize = 2 * 1024 * 1024;
pub const MAX_RECORDS_PER_VAULT: usize = 10_000;
pub const MAX_VAULTS_PER_ACCOUNT: usize = MAX_VAULTS;
pub const MAX_DEVICES_PER_ACCOUNT: usize = MAX_ACTIVE_DEVICES;
pub const DEFAULT_STORAGE_QUOTA_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_INVITE_LEN: usize = 512;
pub const MAX_MAILBOX_BLOB_LEN: usize = 64 * 1024;
pub const MAX_PAIRING_CHALLENGE_LEN: usize = 256;
pub const MAX_PAIRING_REVEAL_LEN: usize = 128;
pub const MAX_REGISTRY_BATCH_ENTRIES: usize = 256;
pub const MAX_COMMIT_BATCH: usize = 1000;
pub const MAX_PAGE_TOKEN_LEN: usize = 256;
pub const MAX_VERSIONS_LEN: usize = 16;
const MAX_SERVER_INFO_LEN: usize = 4 * 1024;
const MAX_MAINTENANCE_STATUS_LEN: usize = 4 * 1024;
const MAX_ERROR_BODY_LEN: usize = 4 * 1024;
const MAX_MAILBOX_RESPONSE_LEN: usize = MAX_MAILBOX_BLOB_LEN + 256;
const MAX_ERROR_CODE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadRef {
    pub seq: u64,
    pub hash: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultHead {
    pub vault: VaultId,
    pub seq: u64,
    pub hash: Hash,
    pub counter: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultPin {
    pub vault: VaultId,
    pub seq: u64,
    pub hash: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupMode {
    Invite,
    Open,
    Closed,
}

impl SignupMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, SyncError> {
        match value {
            "invite" => Ok(Self::Invite),
            "open" => Ok(Self::Open),
            "closed" => Ok(Self::Closed),
            _ => Err(SyncError::InvalidField),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountIdentity {
    Local,
    Hosted,
}

const HOSTED_IDENTITY: &str = "hosted";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreachSource {
    HaveIBeenPwned,
    Mirror(String),
    Off,
}

impl BreachSource {
    pub fn as_str(&self) -> &str {
        match self {
            Self::HaveIBeenPwned => "hibp",
            Self::Mirror(url) => url,
            Self::Off => "off",
        }
    }

    pub fn parse(value: &str) -> Result<Self, SyncError> {
        match value {
            "hibp" => Ok(Self::HaveIBeenPwned),
            "off" => Ok(Self::Off),
            mirror => {
                let mirror = mirror.trim_end_matches('/');
                crate::validate_server_url(mirror)?;
                Ok(Self::Mirror(mirror.to_owned()))
            }
        }
    }

    pub fn resolve(
        pinned: Option<&Self>,
        asked: Option<&str>,
        default: &str,
    ) -> Result<Option<String>, SyncError> {
        let Some(pinned) = pinned else {
            return Ok(Some(asked.unwrap_or(default).to_owned()));
        };
        if matches!(pinned, Self::Off) {
            return Ok(None);
        }
        if let Some(asked) = asked
            && asked.trim_end_matches('/') != pinned.as_str()
        {
            return Err(SyncError::InvalidField);
        }
        Ok(Some(match pinned {
            Self::Mirror(mirror) => mirror.clone(),
            _ => default.to_owned(),
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    pub max_envelope: u64,
    pub max_request: u64,
    pub max_records: u64,
    pub max_vaults: u64,
    pub max_devices: u64,
    pub max_storage: u64,
    pub max_mailbox_blob: u64,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_envelope: MAX_ENVELOPE_WIRE_LEN as u64,
            max_request: MAX_COMMIT_REQUEST_LEN as u64,
            max_records: MAX_RECORDS_PER_VAULT as u64,
            max_vaults: MAX_VAULTS_PER_ACCOUNT as u64,
            max_devices: MAX_DEVICES_PER_ACCOUNT as u64,
            max_storage: DEFAULT_STORAGE_QUOTA_BYTES,
            max_mailbox_blob: MAX_MAILBOX_BLOB_LEN as u64,
        }
    }
}

impl ServerLimits {
    fn validate(&self) -> Result<(), SyncError> {
        if self.max_envelope == 0
            || self.max_request == 0
            || self.max_records == 0
            || self.max_vaults == 0
            || self.max_devices == 0
            || self.max_storage == 0
            || self.max_mailbox_blob == 0
        {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub versions: Vec<u64>,
    pub pairing_commit_reveal: bool,
    pub signup_mode: SignupMode,
    pub receipt_key: VerifyingKey,
    pub limits: ServerLimits,
    pub breach_source: Option<BreachSource>,
    pub identity: AccountIdentity,
}

impl ServerInfo {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireServerInfo {
            v: WIRE_VERSION,
            limits: WireServerLimits::from_limits(self.limits),
            identity: match self.identity {
                AccountIdentity::Local => None,
                AccountIdentity::Hosted => Some(HOSTED_IDENTITY.to_owned()),
            },
            versions: self.versions.clone(),
            receipt_key: ByteArray::new(self.receipt_key.to_bytes()),
            signup_mode: self.signup_mode.as_str().to_owned(),
            pairing_commit_reveal: self.pairing_commit_reveal.then_some(true),
            breach_source: self
                .breach_source
                .as_ref()
                .map(|source| source.as_str().to_owned()),
        });
        if bytes.len() > MAX_SERVER_INFO_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireServerInfo = decode_canonical(bytes, MAX_SERVER_INFO_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let info = Self {
            versions: wire.versions,
            pairing_commit_reveal: wire.pairing_commit_reveal.unwrap_or(false),
            signup_mode: SignupMode::parse(&wire.signup_mode)?,
            receipt_key: VerifyingKey::from_bytes(&wire.receipt_key.into_array())?,
            limits: wire.limits.into_limits(),
            breach_source: wire
                .breach_source
                .as_deref()
                .map(BreachSource::parse)
                .transpose()?,
            identity: match wire.identity.as_deref() {
                None => AccountIdentity::Local,
                Some(HOSTED_IDENTITY) => AccountIdentity::Hosted,
                Some(_) => return Err(SyncError::InvalidField),
            },
        };
        info.validate()?;
        Ok(info)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.versions.is_empty() {
            return Err(SyncError::InvalidField);
        }
        if self.versions.len() > MAX_VERSIONS_LEN {
            return Err(SyncError::TooLarge);
        }
        if self.versions.contains(&0) {
            return Err(SyncError::InvalidField);
        }
        if !self.versions.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(SyncError::NonCanonical);
        }
        if let Some(BreachSource::Mirror(mirror)) = &self.breach_source {
            crate::validate_server_url(mirror)?;
        }
        self.limits.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceStatus {
    pub banner: String,
    pub enabled: bool,
}

impl MaintenanceStatus {
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        decode_canonical(bytes, MAX_MAINTENANCE_STATUS_LEN)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCreateRequest {
    pub entries: Vec<Vec<u8>>,
    pub invite: Option<Vec<u8>>,
    pub restored_vault_keyring: bool,
}

impl AccountCreateRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireAccountCreateRequest {
            v: WIRE_VERSION,
            invite: self.invite.clone().map(ByteBuf::from),
            entries: self.entries.iter().cloned().map(ByteBuf::from).collect(),
            restored_vault_keyring: self.restored_vault_keyring.then_some(true),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireAccountCreateRequest = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.restored_vault_keyring == Some(false) {
            return Err(SyncError::InvalidField);
        }
        let request = Self {
            entries: wire.entries.into_iter().map(ByteBuf::into_vec).collect(),
            invite: wire.invite.map(ByteBuf::into_vec),
            restored_vault_keyring: wire.restored_vault_keyring.unwrap_or(false),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), SyncError> {
        validate_entries(&self.entries, false, MAX_REGISTRY_ENTRIES)?;
        if let Some(invite) = &self.invite {
            if invite.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if invite.len() > MAX_INVITE_LEN {
                return Err(SyncError::TooLarge);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCreateResponse {
    pub receipt: Vec<u8>,
}

impl AccountCreateResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        encode_receipt_response(&self.receipt)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        Ok(Self {
            receipt: decode_receipt_response(bytes)?,
        })
    }

    pub fn parsed_receipt(&self) -> Result<ServerReceipt, SyncError> {
        Ok(ServerReceipt::from_cbor(&self.receipt)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedDevicesResponse {
    pub synced: Vec<DeviceId>,
    pub unsynced: Vec<DeviceId>,
}

impl SyncedDevicesResponse {
    pub fn to_cbor(&self) -> Vec<u8> {
        let wire = |ids: &[DeviceId]| ids.iter().map(|id| ByteArray::new(id.0)).collect();
        encode(&WireSyncedDevices {
            v: WIRE_VERSION,
            synced: wire(&self.synced),
            unsynced: wire(&self.unsynced),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSyncedDevices = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let ids = |wire: Vec<ByteArray<ID_LEN>>| {
            wire.into_iter()
                .map(|id| DeviceId(id.into_array()))
                .collect()
        };
        Ok(Self {
            synced: ids(wire.synced),
            unsynced: ids(wire.unsynced),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryResponse {
    pub entries: Vec<Vec<u8>>,
    pub receipt: Option<Vec<u8>>,
}

impl RegistryResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireRegistryResponse {
            v: WIRE_VERSION,
            entries: self.entries.iter().cloned().map(ByteBuf::from).collect(),
            receipt: self.receipt.clone().map(ByteBuf::from),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireRegistryResponse = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let response = Self {
            entries: wire.entries.into_iter().map(ByteBuf::into_vec).collect(),
            receipt: wire.receipt.map(ByteBuf::into_vec),
        };
        response.validate()?;
        Ok(response)
    }

    fn validate(&self) -> Result<(), SyncError> {
        validate_registry_entries(&self.entries, true)?;
        if let Some(receipt) = &self.receipt {
            ServerReceipt::from_cbor(receipt)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAppendRequest {
    pub entries: Vec<Vec<u8>>,
    pub deleted: Vec<VaultPin>,
}

impl RegistryAppendRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        validate_registry_entries(&self.entries, false)?;
        let bytes = encode(&WireRegistryAppendRequest {
            v: WIRE_VERSION,
            deleted: self
                .deleted
                .iter()
                .copied()
                .map(WireVaultPin::from_pin)
                .collect(),
            entries: self.entries.iter().cloned().map(ByteBuf::from).collect(),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireRegistryAppendRequest = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let request = Self {
            entries: wire.entries.into_iter().map(ByteBuf::into_vec).collect(),
            deleted: wire
                .deleted
                .into_iter()
                .map(WireVaultPin::into_pin)
                .collect(),
        };
        validate_registry_entries(&request.entries, false)?;
        Ok(request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAppendResponse {
    pub receipt: Vec<u8>,
}

impl RegistryAppendResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        encode_receipt_response(&self.receipt)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        Ok(Self {
            receipt: decode_receipt_response(bytes)?,
        })
    }

    pub fn parsed_receipt(&self) -> Result<ServerReceipt, SyncError> {
        Ok(ServerReceipt::from_cbor(&self.receipt)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadsResponse {
    pub registry: HeadRef,
    pub vaults: Vec<VaultHead>,
    pub receipt: Vec<u8>,
}

impl HeadsResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireHeadsResponse {
            v: WIRE_VERSION,
            vaults: self
                .vaults
                .iter()
                .copied()
                .map(WireVaultHead::from_head)
                .collect(),
            receipt: ByteBuf::from(self.receipt.clone()),
            registry: WireHeadRef::from_ref(self.registry),
        });
        if bytes.len() > MAX_RECEIPT_LEN * 2 {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireHeadsResponse = decode_canonical(bytes, MAX_RECEIPT_LEN * 2)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let response = Self {
            registry: wire.registry.into_ref(),
            vaults: wire
                .vaults
                .into_iter()
                .map(WireVaultHead::into_head)
                .collect(),
            receipt: wire.receipt.into_vec(),
        };
        response.validate()?;
        Ok(response)
    }

    pub fn parsed_receipt(&self) -> Result<ServerReceipt, SyncError> {
        Ok(ServerReceipt::from_cbor(&self.receipt)?)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.vaults.len() > MAX_VAULTS_PER_ACCOUNT {
            return Err(SyncError::TooLarge);
        }
        if !self
            .vaults
            .windows(2)
            .all(|pair| pair[0].vault < pair[1].vault)
        {
            return Err(SyncError::NonCanonical);
        }
        let receipt = ServerReceipt::from_cbor(&self.receipt)?;
        if receipt.registry != (self.registry.seq, self.registry.hash)
            || receipt.vaults.len() != self.vaults.len()
            || !receipt.vaults.iter().zip(&self.vaults).all(|(rv, vh)| {
                rv.vault == vh.vault
                    && rv.seq == vh.seq
                    && rv.hash == vh.hash
                    && rv.counter == vh.counter
            })
        {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

pub use obsidian_vault::{SyncRecord as WireRecord, SyncRecordState as WireRecordState};

fn validate_record(record: &WireRecord) -> Result<(), SyncError> {
    match &record.state {
        WireRecordState::Live {
            envelope,
            wrapped_key,
        } => {
            if envelope.is_empty() || wrapped_key.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if envelope.len() > MAX_ENVELOPE_WIRE_LEN
                || wrapped_key.len() > MAX_WRAPPED_KEY_WIRE_LEN
            {
                return Err(SyncError::TooLarge);
            }
            Ok(())
        }
        WireRecordState::Deleted => Ok(()),
    }
}

fn record_to_wire(record: &WireRecord) -> WireRecordItem {
    match &record.state {
        WireRecordState::Live {
            envelope,
            wrapped_key,
        } => WireRecordItem {
            item: ByteArray::new(record.item.0),
            live: true,
            version: record.version,
            envelope: Some(ByteBuf::from(envelope.clone())),
            wrapped_key: Some(ByteBuf::from(wrapped_key.clone())),
        },
        WireRecordState::Deleted => WireRecordItem {
            item: ByteArray::new(record.item.0),
            live: false,
            version: record.version,
            envelope: None,
            wrapped_key: None,
        },
    }
}

fn record_from_wire(wire: WireRecordItem) -> Result<WireRecord, SyncError> {
    let state = match (wire.live, wire.envelope, wire.wrapped_key) {
        (true, Some(envelope), Some(wrapped_key)) => WireRecordState::Live {
            envelope: envelope.into_vec(),
            wrapped_key: wrapped_key.into_vec(),
        },
        (false, None, None) => WireRecordState::Deleted,
        _ => return Err(SyncError::InvalidField),
    };
    let record = WireRecord {
        item: ItemId(wire.item.into_array()),
        version: wire.version,
        state,
    };
    validate_record(&record)?;
    Ok(record)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitsReadResponse {
    pub commits: Vec<Vec<u8>>,
    pub records: Vec<WireRecord>,
    pub receipt: Option<Vec<u8>>,
}

impl CommitsReadResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireCommitsReadResponse {
            v: WIRE_VERSION,
            commits: self.commits.iter().cloned().map(ByteBuf::from).collect(),
            receipt: self.receipt.clone().map(ByteBuf::from),
            records: self.records.iter().map(record_to_wire).collect(),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireCommitsReadResponse = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let records = wire
            .records
            .into_iter()
            .map(record_from_wire)
            .collect::<Result<Vec<_>, _>>()?;
        let response = Self {
            commits: wire.commits.into_iter().map(ByteBuf::into_vec).collect(),
            records,
            receipt: wire.receipt.map(ByteBuf::into_vec),
        };
        response.validate()?;
        Ok(response)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.commits.len() > MAX_COMMIT_BATCH {
            return Err(SyncError::TooLarge);
        }
        for commit in &self.commits {
            if commit.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if commit.len() > MAX_COMMIT_REQUEST_LEN {
                return Err(SyncError::TooLarge);
            }
        }
        validate_records(&self.records)?;
        if let Some(receipt) = &self.receipt {
            ServerReceipt::from_cbor(receipt)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitWriteRequest {
    pub commit: Vec<u8>,
    pub history: Vec<Vec<u8>>,
    pub records: Vec<WireRecord>,
    pub upload: Option<[u8; ID_LEN]>,
    pub registry: Vec<Vec<u8>>,
}

impl CommitWriteRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireCommitWriteRequest {
            v: WIRE_VERSION,
            commit: ByteBuf::from(self.commit.clone()),
            history: self.history.iter().cloned().map(ByteBuf::from).collect(),
            upload: self.upload.map(ByteArray::new),
            records: self.records.iter().map(record_to_wire).collect(),
            registry: self.registry.iter().cloned().map(ByteBuf::from).collect(),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireCommitWriteRequest = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let records = wire
            .records
            .into_iter()
            .map(record_from_wire)
            .collect::<Result<Vec<_>, _>>()?;
        let request = Self {
            commit: wire.commit.into_vec(),
            records,
            history: wire.history.into_iter().map(ByteBuf::into_vec).collect(),
            upload: wire.upload.map(ByteArray::into_array),
            registry: wire.registry.into_iter().map(ByteBuf::into_vec).collect(),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.commit.is_empty()
            || self.history.iter().any(Vec::is_empty)
            || self.registry.iter().any(Vec::is_empty)
            || self.registry.len() > 2
        {
            return Err(SyncError::InvalidField);
        }
        if self.commit.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        if (self.upload.is_some() || !self.registry.is_empty()) && !self.history.is_empty() {
            return Err(SyncError::InvalidField);
        }
        if self.upload.is_some() && (!self.records.is_empty() || !self.registry.is_empty()) {
            return Err(SyncError::InvalidField);
        }
        validate_records(&self.records)
    }
}

pub const MAX_EPOCH_REQUEST_LEN: usize = 16 * 1024 * 1024;
pub const MAX_EPOCH_BLOB_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochVault {
    pub vault: VaultId,
    pub commit: Vec<u8>,
    pub records: Vec<WireRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochWriteRequest {
    pub entries: Vec<Vec<u8>>,
    pub blobs: Vec<(DeviceId, Vec<u8>)>,
    pub recovery: Option<Vec<u8>>,
    pub account_recovery: Option<Vec<u8>>,
    pub sign_in: Option<Vec<u8>>,
    pub vaults: Vec<EpochVault>,
}

impl EpochWriteRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireEpochWriteRequest {
            v: WIRE_VERSION,
            entries: self.entries.iter().cloned().map(ByteBuf::from).collect(),
            blobs: self
                .blobs
                .iter()
                .map(|(device, blob)| WireEpochBlob {
                    blob: ByteBuf::from(blob.clone()),
                    device: ByteArray::new(device.0),
                })
                .collect(),
            vaults: self
                .vaults
                .iter()
                .map(|vault| WireEpochVault {
                    vault: ByteArray::new(vault.vault.0),
                    commit: ByteBuf::from(vault.commit.clone()),
                    records: vault.records.iter().map(record_to_wire).collect(),
                })
                .collect(),
            sign_in: self.sign_in.clone().map(ByteBuf::from),
            recovery: self.recovery.clone().map(ByteBuf::from),
            account_recovery: self.account_recovery.clone().map(ByteBuf::from),
        });
        if bytes.len() > MAX_EPOCH_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireEpochWriteRequest = decode_canonical(bytes, MAX_EPOCH_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let vaults = wire
            .vaults
            .into_iter()
            .map(|vault| {
                Ok(EpochVault {
                    vault: VaultId(vault.vault.into_array()),
                    commit: vault.commit.into_vec(),
                    records: vault
                        .records
                        .into_iter()
                        .map(record_from_wire)
                        .collect::<Result<Vec<_>, SyncError>>()?,
                })
            })
            .collect::<Result<Vec<_>, SyncError>>()?;
        let request = Self {
            entries: wire.entries.into_iter().map(ByteBuf::into_vec).collect(),
            blobs: wire
                .blobs
                .into_iter()
                .map(|blob| (DeviceId(blob.device.into_array()), blob.blob.into_vec()))
                .collect(),
            recovery: wire.recovery.map(ByteBuf::into_vec),
            account_recovery: wire.account_recovery.map(ByteBuf::into_vec),
            sign_in: wire.sign_in.map(ByteBuf::into_vec),
            vaults,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), SyncError> {
        validate_registry_entries(&self.entries, false)?;
        if self.blobs.len() > MAX_DEVICES_PER_ACCOUNT || self.vaults.len() > MAX_VAULTS_PER_ACCOUNT
        {
            return Err(SyncError::TooLarge);
        }
        if !self.blobs.windows(2).all(|pair| pair[0].0 < pair[1].0)
            || !self
                .vaults
                .windows(2)
                .all(|pair| pair[0].vault < pair[1].vault)
        {
            return Err(SyncError::NonCanonical);
        }
        for blob in self
            .blobs
            .iter()
            .map(|(_, blob)| blob)
            .chain(&self.recovery)
            .chain(&self.account_recovery)
            .chain(&self.sign_in)
        {
            if blob.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if blob.len() > MAX_EPOCH_BLOB_LEN {
                return Err(SyncError::TooLarge);
            }
        }
        for vault in &self.vaults {
            if vault.commit.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if vault.commit.len() > MAX_COMMIT_REQUEST_LEN {
                return Err(SyncError::TooLarge);
            }
            validate_records(&vault.records)?;
        }
        Ok(())
    }
}

pub type EpochWriteResponse = CommitWriteResponse;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochBlobResponse {
    pub epoch: u64,
    pub blob: Vec<u8>,
    pub recovery: Option<Vec<u8>>,
}

impl EpochBlobResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireEpochBlobResponse {
            v: WIRE_VERSION,
            blob: ByteBuf::from(self.blob.clone()),
            epoch: self.epoch,
            recovery: self.recovery.clone().map(ByteBuf::from),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireEpochBlobResponse = decode_canonical(bytes, 4 * MAX_EPOCH_BLOB_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let response = Self {
            epoch: wire.epoch,
            blob: wire.blob.into_vec(),
            recovery: wire.recovery.map(ByteBuf::into_vec),
        };
        response.validate()?;
        Ok(response)
    }

    fn validate(&self) -> Result<(), SyncError> {
        for blob in std::iter::once(&self.blob).chain(&self.recovery) {
            if blob.is_empty() {
                return Err(SyncError::InvalidField);
            }
            if blob.len() > MAX_EPOCH_BLOB_LEN {
                return Err(SyncError::TooLarge);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadChunkRequest {
    pub history: Vec<Vec<u8>>,
    pub records: Vec<WireRecord>,
}

impl UploadChunkRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireUploadChunkRequest {
            v: WIRE_VERSION,
            history: self.history.iter().cloned().map(ByteBuf::from).collect(),
            records: self.records.iter().map(record_to_wire).collect(),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireUploadChunkRequest = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let records = wire
            .records
            .into_iter()
            .map(record_from_wire)
            .collect::<Result<Vec<_>, _>>()?;
        let request = Self {
            history: wire.history.into_iter().map(ByteBuf::into_vec).collect(),
            records,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if (self.history.is_empty() && self.records.is_empty())
            || self.history.iter().any(Vec::is_empty)
        {
            return Err(SyncError::InvalidField);
        }
        validate_records(&self.records)
    }
}

pub type UploadCreateResponse = MailboxCreateResponse;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitWriteResponse {
    pub receipt: Vec<u8>,
}

impl CommitWriteResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        encode_receipt_response(&self.receipt)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        Ok(Self {
            receipt: decode_receipt_response(bytes)?,
        })
    }

    pub fn parsed_receipt(&self) -> Result<ServerReceipt, SyncError> {
        Ok(ServerReceipt::from_cbor(&self.receipt)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPageResponse {
    pub commit: Vec<u8>,
    pub records: Vec<WireRecord>,
    pub next_page: Option<String>,
    pub receipt: Vec<u8>,
}

impl SnapshotPageResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let bytes = encode(&WireSnapshotPageResponse {
            v: WIRE_VERSION,
            commit: ByteBuf::from(self.commit.clone()),
            receipt: ByteBuf::from(self.receipt.clone()),
            records: self.records.iter().map(record_to_wire).collect(),
            next_page: self.next_page.clone(),
        });
        if bytes.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSnapshotPageResponse = decode_canonical(bytes, MAX_COMMIT_REQUEST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let records = wire
            .records
            .into_iter()
            .map(record_from_wire)
            .collect::<Result<Vec<_>, _>>()?;
        let response = Self {
            commit: wire.commit.into_vec(),
            records,
            next_page: wire.next_page,
            receipt: wire.receipt.into_vec(),
        };
        response.validate()?;
        Ok(response)
    }

    pub fn parsed_receipt(&self) -> Result<ServerReceipt, SyncError> {
        Ok(ServerReceipt::from_cbor(&self.receipt)?)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.commit.is_empty() {
            return Err(SyncError::InvalidField);
        }
        if self.commit.len() > MAX_COMMIT_REQUEST_LEN {
            return Err(SyncError::TooLarge);
        }
        validate_records(&self.records)?;
        if let Some(page) = &self.next_page {
            if page.is_empty() || page.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                return Err(SyncError::InvalidField);
            }
            if page.len() > MAX_PAGE_TOKEN_LEN {
                return Err(SyncError::TooLarge);
            }
        }
        ServerReceipt::from_cbor(&self.receipt)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxKind {
    Pairing {
        id: [u8; ID_LEN],
        read_secret_hash: Hash,
    },
    PairingChallenge {
        id: [u8; ID_LEN],
        read_secret_hash: Hash,
    },
    Rotation {
        device: DeviceId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxCreateRequest {
    pub kind: MailboxKind,
    pub blob: Vec<u8>,
}

impl MailboxCreateRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let wire = match self.kind {
            MailboxKind::Pairing {
                id,
                read_secret_hash,
            }
            | MailboxKind::PairingChallenge {
                id,
                read_secret_hash,
            } => WireMailboxCreateRequest {
                v: WIRE_VERSION,
                id: Some(ByteArray::new(id)),
                blob: ByteBuf::from(self.blob.clone()),
                kind: if matches!(self.kind, MailboxKind::PairingChallenge { .. }) {
                    "pairing-challenge"
                } else {
                    "pairing"
                }
                .to_owned(),
                device: None,
                read_secret_hash: Some(ByteArray::new(read_secret_hash)),
            },
            MailboxKind::Rotation { device } => WireMailboxCreateRequest {
                v: WIRE_VERSION,
                id: None,
                blob: ByteBuf::from(self.blob.clone()),
                kind: "rotation".to_owned(),
                device: Some(ByteArray::new(device.0)),
                read_secret_hash: None,
            },
        };
        Ok(encode(&wire))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireMailboxCreateRequest = decode_canonical(bytes, MAX_MAILBOX_RESPONSE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let kind = match (
            wire.kind.as_str(),
            wire.id,
            wire.read_secret_hash,
            wire.device,
        ) {
            ("pairing", Some(id), Some(read_secret_hash), None) => MailboxKind::Pairing {
                id: id.into_array(),
                read_secret_hash: read_secret_hash.into_array(),
            },
            ("pairing-challenge", Some(id), Some(read_secret_hash), None) => {
                MailboxKind::PairingChallenge {
                    id: id.into_array(),
                    read_secret_hash: read_secret_hash.into_array(),
                }
            }
            ("rotation", None, None, Some(device)) => MailboxKind::Rotation {
                device: DeviceId(device.into_array()),
            },
            _ => return Err(SyncError::InvalidField),
        };
        let request = Self {
            kind,
            blob: wire.blob.into_vec(),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if matches!(self.kind, MailboxKind::PairingChallenge { .. })
            && self.blob.len() > MAX_PAIRING_CHALLENGE_LEN
        {
            return Err(SyncError::TooLarge);
        }
        validate_mailbox_blob(&self.blob)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingRevealRequest {
    pub nonce: Hash,
}

impl PairingRevealRequest {
    pub fn to_cbor(self) -> Vec<u8> {
        encode(&WirePairingRevealRequest {
            v: WIRE_VERSION,
            nonce: ByteArray::new(self.nonce),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WirePairingRevealRequest = decode_canonical(bytes, MAX_PAIRING_REVEAL_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            nonce: wire.nonce.into_array(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxCreateResponse {
    pub id: [u8; ID_LEN],
    pub expires_at: Option<u64>,
}

impl MailboxCreateResponse {
    pub fn to_cbor(self) -> Vec<u8> {
        encode(&WireMailboxCreateResponse {
            v: WIRE_VERSION,
            id: ByteArray::new(self.id),
            expires_at: self.expires_at,
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireMailboxCreateResponse = decode_canonical(bytes, 256)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            id: wire.id.into_array(),
            expires_at: wire.expires_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxReadResponse {
    pub blob: Vec<u8>,
}

impl MailboxReadResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        validate_mailbox_blob(&self.blob)?;
        Ok(encode(&WireMailboxReadResponse {
            v: WIRE_VERSION,
            blob: ByteBuf::from(self.blob.clone()),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireMailboxReadResponse = decode_canonical(bytes, MAX_MAILBOX_RESPONSE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let blob = wire.blob.into_vec();
        validate_mailbox_blob(&blob)?;
        Ok(Self { blob })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncErrorCode {
    AccountGone,
    AccountBlocked,
    HeadMoved,
    Proof,
    RateLimited,
    QuotaExceeded,
    Maintenance,
    NotFound,
    Conflict,
    InvalidRequest,
    TooLarge,
    InviteRequired,
    InviteInvalid,
    EpochRequired,
    Unsupported,
    PlanLimitAliases,
    PlanLimitAttachmentTotal,
    PlanLimitAttachmentFile,
    PlanLimitTeamHosting,
    Other(String),
}

impl SyncErrorCode {
    pub fn as_str(&self) -> &str {
        match self {
            Self::AccountGone => "account-gone",
            Self::AccountBlocked => "account-blocked",
            Self::HeadMoved => "head-moved",
            Self::Proof => "proof",
            Self::RateLimited => "rate-limited",
            Self::QuotaExceeded => "quota-exceeded",
            Self::Maintenance => "maintenance",
            Self::NotFound => "not-found",
            Self::Conflict => "conflict",
            Self::InvalidRequest => "invalid-request",
            Self::TooLarge => "too-large",
            Self::InviteRequired => "invite-required",
            Self::InviteInvalid => "invite-invalid",
            Self::EpochRequired => "epoch-required",
            Self::Unsupported => "unsupported",
            Self::PlanLimitAliases => "plan-limit-aliases",
            Self::PlanLimitAttachmentTotal => "plan-limit-attachment-total",
            Self::PlanLimitAttachmentFile => "plan-limit-attachment-file",
            Self::PlanLimitTeamHosting => "plan-limit-team-hosting",
            Self::Other(code) => code.as_str(),
        }
    }

    pub fn parse(value: &str) -> Result<Self, SyncError> {
        if value.is_empty()
            || value.len() > MAX_ERROR_CODE_LEN
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || value.starts_with('-')
            || value.ends_with('-')
        {
            return Err(SyncError::InvalidField);
        }
        Ok(match value {
            "account-gone" => Self::AccountGone,
            "account-blocked" => Self::AccountBlocked,
            "head-moved" => Self::HeadMoved,
            "proof" => Self::Proof,
            "rate-limited" => Self::RateLimited,
            "quota-exceeded" => Self::QuotaExceeded,
            "maintenance" => Self::Maintenance,
            "not-found" => Self::NotFound,
            "conflict" => Self::Conflict,
            "invalid-request" => Self::InvalidRequest,
            "too-large" => Self::TooLarge,
            "invite-required" => Self::InviteRequired,
            "invite-invalid" => Self::InviteInvalid,
            "epoch-required" => Self::EpochRequired,
            "unsupported" => Self::Unsupported,
            "plan-limit-aliases" => Self::PlanLimitAliases,
            "plan-limit-attachment-total" => Self::PlanLimitAttachmentTotal,
            "plan-limit-attachment-file" => Self::PlanLimitAttachmentFile,
            "plan-limit-team-hosting" => Self::PlanLimitTeamHosting,
            other => Self::Other(other.to_owned()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncErrorBody {
    pub error: SyncErrorCode,
    pub head: Option<HeadRef>,
    pub retry_after: Option<u64>,
}

impl SyncErrorBody {
    pub const fn head_moved(head: HeadRef) -> Self {
        Self {
            error: SyncErrorCode::HeadMoved,
            head: Some(head),
            retry_after: None,
        }
    }

    pub fn is_maintenance_response(status: u16, bytes: &[u8]) -> bool {
        status == 503
            && Self::from_cbor(bytes).is_ok_and(|body| body.error == SyncErrorCode::Maintenance)
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        SyncErrorCode::parse(self.error.as_str())?;
        Ok(encode(&WireSyncErrorBody {
            v: WIRE_VERSION,
            head: self.head.map(WireHeadRef::from_ref),
            error: self.error.as_str().to_owned(),
            retry_after: self.retry_after,
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSyncErrorBody = decode_canonical(bytes, MAX_ERROR_BODY_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            error: SyncErrorCode::parse(&wire.error)?,
            head: wire.head.map(WireHeadRef::into_ref),
            retry_after: wire.retry_after,
        })
    }
}

fn validate_registry_entries(entries: &[Vec<u8>], allow_empty: bool) -> Result<(), SyncError> {
    validate_entries(entries, allow_empty, MAX_REGISTRY_BATCH_ENTRIES)
}

fn validate_entries(entries: &[Vec<u8>], allow_empty: bool, most: usize) -> Result<(), SyncError> {
    if !allow_empty && entries.is_empty() {
        return Err(SyncError::InvalidField);
    }
    if entries.len() > most {
        return Err(SyncError::TooLarge);
    }
    for entry in entries {
        if entry.is_empty() {
            return Err(SyncError::InvalidField);
        }
        if entry.len() > MAX_ENTRY_LEN {
            return Err(SyncError::TooLarge);
        }
    }
    Ok(())
}

fn validate_records(records: &[WireRecord]) -> Result<(), SyncError> {
    if records.len() > MAX_RECORDS_PER_VAULT {
        return Err(SyncError::TooLarge);
    }
    if !records.windows(2).all(|pair| pair[0].item < pair[1].item) {
        return Err(SyncError::NonCanonical);
    }
    for record in records {
        validate_record(record)?;
    }
    Ok(())
}

fn validate_mailbox_blob(blob: &[u8]) -> Result<(), SyncError> {
    if blob.is_empty() {
        return Err(SyncError::InvalidField);
    }
    if blob.len() > MAX_MAILBOX_BLOB_LEN {
        return Err(SyncError::TooLarge);
    }
    Ok(())
}

fn encode_receipt_response(receipt: &[u8]) -> Result<Vec<u8>, SyncError> {
    ServerReceipt::from_cbor(receipt)?;
    Ok(encode(&WireReceiptResponse {
        v: WIRE_VERSION,
        receipt: ByteBuf::from(receipt.to_vec()),
    }))
}

fn decode_receipt_response(bytes: &[u8]) -> Result<Vec<u8>, SyncError> {
    let wire: WireReceiptResponse = decode_canonical(bytes, MAX_RECEIPT_LEN + 64)?;
    if wire.v != WIRE_VERSION {
        return Err(SyncError::UnsupportedVersion);
    }
    let receipt = wire.receipt.into_vec();
    ServerReceipt::from_cbor(&receipt)?;
    Ok(receipt)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireHeadRef {
    pub(crate) seq: u64,
    pub(crate) hash: ByteArray<KEY_LEN>,
}

impl WireHeadRef {
    pub(crate) fn from_ref(head: HeadRef) -> Self {
        Self {
            seq: head.seq,
            hash: ByteArray::new(head.hash),
        }
    }

    pub(crate) fn into_ref(self) -> HeadRef {
        HeadRef {
            seq: self.seq,
            hash: self.hash.into_array(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireVaultHead {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
    vault: ByteArray<ID_LEN>,
    counter: u64,
}

impl WireVaultHead {
    fn from_head(head: VaultHead) -> Self {
        Self {
            seq: head.seq,
            hash: ByteArray::new(head.hash),
            vault: ByteArray::new(head.vault.0),
            counter: head.counter,
        }
    }

    fn into_head(self) -> VaultHead {
        VaultHead {
            vault: VaultId(self.vault.into_array()),
            seq: self.seq,
            hash: self.hash.into_array(),
            counter: self.counter,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireVaultPin {
    pub(crate) seq: u64,
    pub(crate) hash: ByteArray<KEY_LEN>,
    pub(crate) vault: ByteArray<ID_LEN>,
}

impl WireVaultPin {
    pub(crate) fn from_pin(pin: VaultPin) -> Self {
        Self {
            seq: pin.seq,
            hash: ByteArray::new(pin.hash),
            vault: ByteArray::new(pin.vault.0),
        }
    }

    pub(crate) fn into_pin(self) -> VaultPin {
        VaultPin {
            vault: VaultId(self.vault.into_array()),
            seq: self.seq,
            hash: self.hash.into_array(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireServerLimits {
    max_vaults: u64,
    max_devices: u64,
    max_records: u64,
    max_request: u64,
    max_storage: u64,
    max_envelope: u64,
    max_mailbox_blob: u64,
}

impl WireServerLimits {
    fn from_limits(limits: ServerLimits) -> Self {
        Self {
            max_vaults: limits.max_vaults,
            max_devices: limits.max_devices,
            max_records: limits.max_records,
            max_request: limits.max_request,
            max_storage: limits.max_storage,
            max_envelope: limits.max_envelope,
            max_mailbox_blob: limits.max_mailbox_blob,
        }
    }

    fn into_limits(self) -> ServerLimits {
        ServerLimits {
            max_envelope: self.max_envelope,
            max_request: self.max_request,
            max_records: self.max_records,
            max_vaults: self.max_vaults,
            max_devices: self.max_devices,
            max_storage: self.max_storage,
            max_mailbox_blob: self.max_mailbox_blob,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireServerInfo {
    v: u64,
    limits: WireServerLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    versions: Vec<u64>,
    receipt_key: ByteArray<PUBLIC_KEY_LEN>,
    signup_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    breach_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pairing_commit_reveal: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAccountCreateRequest {
    v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite: Option<ByteBuf>,
    entries: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restored_vault_keyring: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReceiptResponse {
    v: u64,
    receipt: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRegistryResponse {
    v: u64,
    entries: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRegistryAppendRequest {
    v: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deleted: Vec<WireVaultPin>,
    entries: Vec<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHeadsResponse {
    v: u64,
    vaults: Vec<WireVaultHead>,
    receipt: ByteBuf,
    registry: WireHeadRef,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSyncedDevices {
    v: u64,
    synced: Vec<ByteArray<ID_LEN>>,
    unsynced: Vec<ByteArray<ID_LEN>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEpochBlob {
    blob: ByteBuf,
    device: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEpochVault {
    vault: ByteArray<ID_LEN>,
    commit: ByteBuf,
    records: Vec<WireRecordItem>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEpochWriteRequest {
    v: u64,
    blobs: Vec<WireEpochBlob>,
    vaults: Vec<WireEpochVault>,
    entries: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign_in: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_recovery: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEpochBlobResponse {
    v: u64,
    blob: ByteBuf,
    epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecordItem {
    item: ByteArray<ID_LEN>,
    live: bool,
    version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    envelope: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapped_key: Option<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCommitsReadResponse {
    v: u64,
    commits: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<ByteBuf>,
    records: Vec<WireRecordItem>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCommitWriteRequest {
    v: u64,
    commit: ByteBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upload: Option<ByteArray<ID_LEN>>,
    records: Vec<WireRecordItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    registry: Vec<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireUploadChunkRequest {
    v: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history: Vec<ByteBuf>,
    records: Vec<WireRecordItem>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSnapshotPageResponse {
    v: u64,
    commit: ByteBuf,
    receipt: ByteBuf,
    records: Vec<WireRecordItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_page: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMailboxCreateRequest {
    v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<ByteArray<ID_LEN>>,
    blob: ByteBuf,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    read_secret_hash: Option<ByteArray<KEY_LEN>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMailboxCreateResponse {
    v: u64,
    id: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePairingRevealRequest {
    v: u64,
    nonce: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMailboxReadResponse {
    v: u64,
    blob: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSyncErrorBody {
    v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    head: Option<WireHeadRef>,
    error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
}
