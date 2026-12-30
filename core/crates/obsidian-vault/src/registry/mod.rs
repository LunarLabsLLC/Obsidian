use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use obsidian_crypto::{
    KEY_LEN, NONCE_LEN, Nonce, PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SIGNATURE_LEN,
    SealingPublicKey, Signature, SignatureAlgorithm, SigningKey, Suite, TAG_LEN, VerifyingKey,
    sha256,
};
use obsidian_keys::{Fingerprint, IdentityPublic, IssuerHead, VerifiedIdentity};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::{AccountId, DeviceId, ID_LEN, VaultError, VaultId, VaultKind};

pub(crate) const ENTRY_SIGNATURE_LABEL: &[u8] = b"obsidian/v1/registry-entry";
pub(crate) const REGISTRY_VERSION: u64 = 3;
pub const MAX_ENTRY_LEN: usize = 16 * 1024;
pub const MAX_ACTIVE_DEVICES: usize = 50;
pub const MAX_VAULTS: usize = 100;
pub const MAX_REGISTRY_ENTRIES: usize = 4_096;
pub const MAX_REGISTRY_BYTES: u64 = 4 * 1024 * 1024;
pub const SIGN_UP_RESERVED_ENTRIES: usize = 64;
pub const MAX_SIGN_UP_BYTES: usize = (2 * 1024 - 64) * 1024;
pub(crate) const LOCAL_SERVER: &str = "local";

pub type Hash = [u8; KEY_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Pairing,
    Recovery,
    PasswordCredential,
    DeviceCredential,
}

impl Via {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pairing => "pairing",
            Self::Recovery => "recovery",
            Self::PasswordCredential => "password-credential",
            Self::DeviceCredential => "device-credential",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            Self::Pairing,
            Self::Recovery,
            Self::PasswordCredential,
            Self::DeviceCredential,
        ]
        .into_iter()
        .find(|via| via.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedDevice {
    pub device: DeviceId,
    pub joined: Option<Via>,
    pub via: Option<Via>,
    pub added: u64,
    pub revoked: Option<u64>,
    pub continues: Vec<ListedDevice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signer {
    Device(DeviceId),
    Recovery(Hash),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoveryInfo {
    pub(crate) id: Hash,
    pub(crate) sign: VerifyingKey,
    pub(crate) blob: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedKeyring {
    pub(crate) nonce: Nonce,
    pub(crate) ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Genesis {
        device: DeviceId,
        key: VerifyingKey,
        encryption: Option<SealingPublicKey>,
        personal: VaultId,
        server: String,
        recovery: Option<Box<RecoveryInfo>>,
        account_keys: Option<Box<(SealingPublicKey, VerifyingKey)>>,
    },
    AddDevice {
        device: DeviceId,
        key: VerifyingKey,
        encryption: Option<SealingPublicKey>,
        via: Via,
        browser: bool,
    },
    RevokeDevice {
        device: DeviceId,
        last: BTreeMap<VaultId, u64>,
    },
    ReplaceDevice {
        old: DeviceId,
        new: DeviceId,
        last: BTreeMap<VaultId, u64>,
    },
    SetRecovery {
        recovery: Option<Box<RecoveryInfo>>,
    },
    Keyring {
        keyring: SealedKeyring,
    },
    Epoch {
        user_key: Hash,
        uek: SealingPublicKey,
        ask: VerifyingKey,
        keyring: SealedKeyring,
        sealed: BTreeMap<DeviceId, Hash>,
        recovery_blob: Option<Hash>,
    },
    VaultAdd {
        vault: VaultId,
        kind: VaultKind,
    },
    VaultDelete {
        vault: VaultId,
    },
    Server {
        url: String,
        receipt_key: VerifyingKey,
    },
}

impl EntryKind {
    const fn name(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "genesis",
            Self::AddDevice { .. } => "add-device",
            Self::RevokeDevice { .. } => "revoke-device",
            Self::ReplaceDevice { .. } => "replace-device",
            Self::SetRecovery { .. } => "set-recovery",
            Self::Keyring { .. } => "keyring",
            Self::Epoch { .. } => "epoch",
            Self::VaultAdd { .. } => "vault-add",
            Self::VaultDelete { .. } => "vault-delete",
            Self::Server { .. } => "server",
        }
    }

    fn to_wire(&self) -> WireFields {
        let mut wire = WireFields::default();
        match self {
            Self::Genesis {
                device,
                key,
                encryption,
                personal,
                server,
                recovery,
                account_keys,
            } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.dsk_pub = Some(ByteArray::new(key.to_bytes()));
                wire.dek_pub = encryption
                    .as_ref()
                    .map(|key| ByteArray::new(key.to_bytes()));
                wire.personal = Some(ByteArray::new(personal.0));
                wire.server = Some(server.clone());
                wire.recovery = recovery.as_deref().map(WireRecovery::from_info);
                if let Some((uek, ask)) = account_keys.as_deref() {
                    wire.uek_pub = Some(ByteArray::new(uek.to_bytes()));
                    wire.ask_pub = Some(ByteArray::new(ask.to_bytes()));
                }
            }
            Self::AddDevice {
                device,
                key,
                encryption,
                via,
                browser,
            } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.dsk_pub = Some(ByteArray::new(key.to_bytes()));
                wire.dek_pub = encryption
                    .as_ref()
                    .map(|key| ByteArray::new(key.to_bytes()));
                wire.via = Some(via.name().to_owned());
                wire.browser = browser.then_some(true);
            }
            Self::RevokeDevice { device, last } => {
                wire.device = Some(ByteArray::new(device.0));
                wire.last = Some(last_to_wire(last));
            }
            Self::ReplaceDevice { old, new, last } => {
                wire.old = Some(ByteArray::new(old.0));
                wire.new = Some(ByteArray::new(new.0));
                wire.last = Some(last_to_wire(last));
            }
            Self::SetRecovery { recovery } => {
                wire.recovery = recovery.as_deref().map(WireRecovery::from_info);
            }
            Self::Keyring { keyring } => wire.keyring = Some(WireSealed::from_keyring(keyring)),
            Self::Epoch {
                user_key,
                uek,
                ask,
                keyring,
                sealed,
                recovery_blob,
            } => {
                wire.uk_id = Some(ByteArray::new(*user_key));
                wire.uek_pub = Some(ByteArray::new(uek.to_bytes()));
                wire.ask_pub = Some(ByteArray::new(ask.to_bytes()));
                wire.sealed = Some(
                    sealed
                        .iter()
                        .map(|(device, blob)| WireBlobHash {
                            device: ByteArray::new(device.0),
                            blob_hash: ByteArray::new(*blob),
                        })
                        .collect(),
                );
                wire.keyring = Some(WireSealed::from_keyring(keyring));
                wire.recovery_blob_hash = recovery_blob.map(ByteArray::new);
            }
            Self::VaultAdd { vault, kind } => {
                wire.vault = Some(ByteArray::new(vault.0));
                wire.kind = Some(kind.name().to_owned());
            }
            Self::VaultDelete { vault } => wire.vault = Some(ByteArray::new(vault.0)),
            Self::Server { url, receipt_key } => {
                wire.url = Some(url.clone());
                wire.receipt_key = Some(ByteArray::new(receipt_key.to_bytes()));
            }
        }
        wire
    }

    fn from_wire(name: &str, wire: &WireFields) -> Result<Self, VaultError> {
        let id = |field: &Option<ByteArray<ID_LEN>>| {
            field
                .as_ref()
                .map(|bytes| bytes.into_array())
                .ok_or(VaultError::Malformed)
        };
        let key = || {
            VerifyingKey::from_bytes(&wire.dsk_pub.ok_or(VaultError::Malformed)?.into_array())
                .map_err(VaultError::from)
        };
        let encryption = || {
            let key = wire.dek_pub.ok_or(VaultError::Malformed)?.into_array();
            Ok::<_, VaultError>(Some(SealingPublicKey::from_bytes(key)?))
        };
        let recovery = || {
            wire.recovery
                .as_ref()
                .map(|recovery| recovery.to_info().map(Box::new))
                .transpose()
        };
        let kind = match name {
            "genesis" => Self::Genesis {
                device: DeviceId(id(&wire.device)?),
                key: key()?,
                encryption: encryption()?,
                personal: VaultId(id(&wire.personal)?),
                server: wire.server.clone().ok_or(VaultError::Malformed)?,
                recovery: recovery()?,
                account_keys: match (wire.uek_pub, wire.ask_pub) {
                    (Some(uek), Some(ask)) => Some(Box::new((
                        SealingPublicKey::from_bytes(uek.into_array())?,
                        VerifyingKey::from_bytes(&ask.into_array())?,
                    ))),
                    (None, None) => None,
                    _ => return Err(VaultError::Malformed),
                },
            },
            "add-device" => Self::AddDevice {
                device: DeviceId(id(&wire.device)?),
                key: key()?,
                encryption: encryption()?,
                via: Via::from_name(wire.via.as_deref().ok_or(VaultError::Malformed)?)
                    .ok_or(VaultError::InvalidField)?,
                browser: wire.browser == Some(true),
            },
            "revoke-device" => Self::RevokeDevice {
                device: DeviceId(id(&wire.device)?),
                last: last_from_wire(wire)?,
            },
            "replace-device" => Self::ReplaceDevice {
                old: DeviceId(id(&wire.old)?),
                new: DeviceId(id(&wire.new)?),
                last: last_from_wire(wire)?,
            },
            "set-recovery" => Self::SetRecovery {
                recovery: recovery()?,
            },
            "keyring" => Self::Keyring {
                keyring: sealed_keyring(wire)?,
            },
            "epoch" => Self::Epoch {
                user_key: wire.uk_id.ok_or(VaultError::Malformed)?.into_array(),
                uek: SealingPublicKey::from_bytes(
                    wire.uek_pub.ok_or(VaultError::Malformed)?.into_array(),
                )?,
                ask: VerifyingKey::from_bytes(
                    &wire.ask_pub.ok_or(VaultError::Malformed)?.into_array(),
                )?,
                keyring: sealed_keyring(wire)?,
                sealed: sealed_from_wire(wire)?,
                recovery_blob: wire.recovery_blob_hash.map(ByteArray::into_array),
            },
            "vault-add" => Self::VaultAdd {
                vault: VaultId(id(&wire.vault)?),
                kind: VaultKind::from_name(wire.kind.as_deref().ok_or(VaultError::Malformed)?)
                    .ok_or(VaultError::InvalidField)?,
            },
            "vault-delete" => Self::VaultDelete {
                vault: VaultId(id(&wire.vault)?),
            },
            "server" => Self::Server {
                url: wire.url.clone().ok_or(VaultError::Malformed)?,
                receipt_key: VerifyingKey::from_bytes(
                    &wire.receipt_key.ok_or(VaultError::Malformed)?.into_array(),
                )?,
            },
            _ => return Err(VaultError::UnsupportedVersion),
        };
        if kind.to_wire() != *wire {
            return Err(VaultError::Malformed);
        }
        Ok(kind)
    }
}

#[cfg(test)]
pub(crate) const TEST_SUITE: u64 = 0x7e57;

pub(crate) fn known_suite(id: u64) -> bool {
    #[cfg(test)]
    if id == TEST_SUITE {
        return true;
    }
    Suite::from_id(id).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) version: u64,
    pub(crate) account: AccountId,
    pub(crate) seq: u64,
    pub(crate) prev: Hash,
    pub(crate) epoch: u64,
    pub(crate) suite: u64,
    pub(crate) min_suite: u64,
    pub(crate) kind: EntryKind,
    pub(crate) signer: Signer,
    body: Vec<u8>,
    signatures: Vec<Signature>,
}

impl Entry {
    #[allow(clippy::too_many_arguments)]
    fn sign(
        version: u64,
        account: AccountId,
        seq: u64,
        prev: Hash,
        epoch: u64,
        (suite, min_suite): (u64, u64),
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Self {
        let body = encode(&WireBody {
            v: version,
            seq,
            body: kind.to_wire(),
            prev: ByteArray::new(prev),
            kind: kind.name().to_owned(),
            epoch,
            suite,
            signer: WireSigner::from_signer(signer),
            account: ByteArray::new(account.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            min_suite,
        });
        let signatures = keys
            .iter()
            .map(|key| key.sign(&signed_message(&body)))
            .collect();
        Self {
            version,
            account,
            seq,
            prev,
            epoch,
            suite,
            min_suite,
            kind,
            signer,
            body,
            signatures,
        }
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let signed: WireEntry = decode_canonical(bytes, MAX_ENTRY_LEN)?;
        let wire: WireBody = decode_canonical(&signed.body, MAX_ENTRY_LEN)?;
        if wire.v != REGISTRY_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        if !known_suite(wire.suite) || !known_suite(wire.min_suite) {
            return Err(VaultError::UnsupportedSuite);
        }
        if wire.min_suite > wire.suite {
            return Err(VaultError::InvalidField);
        }
        SignatureAlgorithm::from_id(wire.sig_alg).ok_or(VaultError::UnsupportedSuite)?;
        if signed.sigs.is_empty() || signed.sigs.len() > 2 {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            version: wire.v,
            account: AccountId(wire.account.into_array()),
            seq: wire.seq,
            prev: wire.prev.into_array(),
            epoch: wire.epoch,
            suite: wire.suite,
            min_suite: wire.min_suite,
            kind: EntryKind::from_wire(&wire.kind, &wire.body)?,
            signer: wire.signer.to_signer()?,
            body: signed.body.into_vec(),
            signatures: signed
                .sigs
                .into_iter()
                .map(|signature| Signature::from_bytes(signature.into_array()))
                .collect(),
        })
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireEntry {
            body: ByteBuf::from(self.body.clone()),
            sigs: self
                .signatures
                .iter()
                .map(|signature| ByteArray::new(signature.to_bytes()))
                .collect(),
        })
    }

    pub(crate) fn hash(&self) -> Hash {
        sha256(&self.body)
    }

    fn verify(&self, keys: &[VerifyingKey]) -> Result<(), VaultError> {
        if keys.len() != self.signatures.len() {
            return Err(VaultError::UnknownSigner);
        }
        let message = signed_message(&self.body);
        for (key, signature) in keys.iter().zip(&self.signatures) {
            key.verify(&message, signature)
                .map_err(|_| VaultError::Tampered)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceRecord {
    key: VerifyingKey,
    encryption: Option<SealingPublicKey>,
    via: Option<Via>,
    adder: Option<DeviceId>,
    browser: bool,
    added: u64,
    removed: Option<u64>,
    last: BTreeMap<VaultId, u64>,
    successor: Option<DeviceId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registry {
    over_cap: bool,
    floors: Vec<u64>,
    awaiting_epoch: bool,
    account: AccountId,
    server: String,
    receipt_key: Option<VerifyingKey>,
    epoch: u64,
    personal: VaultId,
    hashes: Vec<Hash>,
    devices: BTreeMap<DeviceId, DeviceRecord>,
    recovery: Option<RecoveryInfo>,
    recovery_setter: Option<DeviceId>,
    vaults: BTreeMap<VaultId, VaultKind>,
    retired: BTreeSet<VaultId>,
    keyring: Option<SealedKeyring>,
    user_key: Option<Hash>,
    uek: Option<SealingPublicKey>,
    ask: Option<VerifyingKey>,
    key_history: Vec<(u64, SealingPublicKey, VerifyingKey)>,
}

impl Registry {
    pub(crate) fn genesis(
        account: AccountId,
        kind: EntryKind,
        keys: &[&SigningKey],
    ) -> Result<(Self, Vec<u8>), VaultError> {
        let signer = match &kind {
            EntryKind::Genesis { device, .. } => Signer::Device(*device),
            _ => return Err(VaultError::InvalidField),
        };
        let entry = Entry::sign(
            REGISTRY_VERSION,
            account,
            0,
            [0; KEY_LEN],
            0,
            (Suite::Two.id(), Suite::Two.id()),
            kind,
            signer,
            keys,
        );
        let bytes = entry.to_cbor();
        Ok((Self::from_genesis(&entry)?, bytes))
    }

    pub(crate) fn from_entries<'a>(
        mut entries: impl Iterator<Item = &'a [u8]>,
    ) -> Result<Self, VaultError> {
        let first = entries.next().ok_or(VaultError::NotFound)?;
        let mut registry = Self::from_genesis(&Entry::from_cbor(first)?)?;
        registry.accept_stored(entries)?;
        Ok(registry)
    }

    pub(crate) fn accept_stored<'a>(
        &mut self,
        entries: impl Iterator<Item = &'a [u8]>,
    ) -> Result<(), VaultError> {
        let mut next = self.clone();
        for bytes in entries {
            next.accept(&Entry::from_cbor(bytes)?)?;
        }
        if next.over_cap {
            return Err(VaultError::Tampered);
        }
        *self = next;
        Ok(())
    }

    fn from_genesis(entry: &Entry) -> Result<Self, VaultError> {
        let EntryKind::Genesis {
            device,
            key,
            encryption,
            personal,
            server,
            recovery,
            account_keys,
        } = &entry.kind
        else {
            return Err(VaultError::InvalidField);
        };
        if entry.seq != 0
            || entry.prev != [0; KEY_LEN]
            || entry.epoch != 0
            || entry.signer != Signer::Device(*device)
        {
            return Err(VaultError::InvalidField);
        }
        let mut keys = vec![*key];
        keys.extend(recovery.as_deref().map(|recovery| recovery.sign));
        entry.verify(&keys)?;
        Ok(Self {
            over_cap: false,
            floors: vec![entry.min_suite],
            awaiting_epoch: false,
            account: entry.account,
            server: server.clone(),
            receipt_key: None,
            epoch: 0,
            personal: *personal,
            hashes: vec![entry.hash()],
            devices: BTreeMap::from([(
                *device,
                DeviceRecord {
                    key: *key,
                    encryption: encryption.clone(),
                    via: None,
                    adder: None,
                    browser: false,
                    added: 0,
                    removed: None,
                    last: BTreeMap::new(),
                    successor: None,
                },
            )]),
            recovery: recovery.as_deref().copied(),
            recovery_setter: recovery.as_ref().map(|_| *device),
            vaults: BTreeMap::from([(*personal, VaultKind::Personal)]),
            retired: BTreeSet::new(),
            keyring: None,
            user_key: None,
            uek: account_keys.as_deref().map(|(uek, _)| uek.clone()),
            ask: account_keys.as_deref().map(|(_, ask)| *ask),
            key_history: account_keys
                .as_deref()
                .map(|(uek, ask)| vec![(0, uek.clone(), *ask)])
                .unwrap_or_default(),
        })
    }

    pub(crate) fn append(
        &mut self,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Result<Vec<u8>, VaultError> {
        let (seq, prev) = self.head();
        let epoch = self.epoch_after(&kind)?;
        let entry = Entry::sign(
            REGISTRY_VERSION,
            self.account,
            seq.checked_add(1).ok_or(VaultError::InvalidField)?,
            prev,
            epoch,
            (self.suite_floor(), self.suite_floor()),
            kind,
            signer,
            keys,
        );
        self.accept(&entry)?;
        Ok(entry.to_cbor())
    }

    #[cfg(test)]
    pub(crate) fn signed_unchecked(
        &self,
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Vec<u8> {
        self.signed_at((self.suite_floor(), self.suite_floor()), kind, signer, keys)
    }

    #[cfg(test)]
    pub(crate) fn signed_at(
        &self,
        suites: (u64, u64),
        kind: EntryKind,
        signer: Signer,
        keys: &[&SigningKey],
    ) -> Vec<u8> {
        let (seq, prev) = self.head();
        let epoch = self.epoch_after(&kind).unwrap();
        Entry::sign(
            REGISTRY_VERSION,
            self.account,
            seq + 1,
            prev,
            epoch,
            suites,
            kind,
            signer,
            keys,
        )
        .to_cbor()
    }

    pub(crate) fn receive(
        &mut self,
        entries: &[Entry],
        pinned: &BTreeMap<VaultId, BTreeMap<DeviceId, u64>>,
    ) -> Result<(), VaultError> {
        self.receive_page(entries, pinned, true)
    }

    pub(crate) fn receive_page(
        &mut self,
        entries: &[Entry],
        pinned: &BTreeMap<VaultId, BTreeMap<DeviceId, u64>>,
        last: bool,
    ) -> Result<(), VaultError> {
        let mut next = self.clone();
        let mut epoch_signer = None;
        for entry in entries {
            let replaces_recovery =
                matches!(entry.kind, EntryKind::SetRecovery { recovery: Some(_) })
                    && next.recovery().is_some();
            next.accept(entry)?;
            if let EntryKind::RevokeDevice { device, last }
            | EntryKind::ReplaceDevice {
                old: device, last, ..
            } = &entry.kind
                && pinned.iter().any(|(vault, counters)| {
                    !next.retired(*vault)
                        && counters
                            .get(device)
                            .is_some_and(|seen| last.get(vault).is_none_or(|last| last < seen))
                })
            {
                return Err(VaultError::RetirementBelowPin);
            }
            match &entry.kind {
                EntryKind::RevokeDevice { .. } => {
                    next.awaiting_epoch = true;
                    epoch_signer = None;
                }
                EntryKind::SetRecovery { .. } if replaces_recovery => {
                    next.awaiting_epoch = true;
                    epoch_signer = None;
                }
                EntryKind::Epoch { .. } => {
                    next.awaiting_epoch = false;
                    epoch_signer = match entry.signer {
                        Signer::Device(device) => Some(device),
                        Signer::Recovery(_) => None,
                    };
                }
                EntryKind::ReplaceDevice { old, new, .. } if epoch_signer == Some(*old) => {
                    epoch_signer = Some(*new);
                }
                _ => {}
            }
        }
        if last && next.awaiting_epoch {
            return Err(VaultError::InvalidField);
        }
        if epoch_signer.is_some_and(|device| next.active(device).is_none()) {
            return Err(VaultError::UnknownSigner);
        }
        if next.over_cap {
            return Err(VaultError::TooLarge);
        }
        *self = next;
        Ok(())
    }

    pub(crate) fn accept(&mut self, entry: &Entry) -> Result<(), VaultError> {
        let (seq, prev) = self.head();
        if entry.account != self.account {
            return Err(VaultError::InvalidField);
        }
        if entry.seq != seq + 1 || entry.prev != prev {
            return Err(VaultError::Tampered);
        }
        let floor = self.suite_floor();
        if entry.suite < floor || entry.min_suite < floor {
            return Err(VaultError::Downgrade);
        }
        if entry.epoch != self.epoch_after(&entry.kind)? {
            return Err(VaultError::UnsupportedVersion);
        }
        if self.over_cap
            && !matches!(
                entry.kind,
                EntryKind::ReplaceDevice { .. } | EntryKind::RevokeDevice { .. }
            )
        {
            return Err(VaultError::TooLarge);
        }
        let signer = match (entry.signer, &entry.kind) {
            (
                Signer::Device(_),
                EntryKind::AddDevice {
                    via: Via::Recovery, ..
                },
            ) => return Err(VaultError::InvalidField),
            (Signer::Device(device), _) => self
                .devices
                .get(&device)
                .filter(|record| record.removed.is_none() && !record.browser)
                .map(|record| record.key)
                .ok_or(VaultError::UnknownSigner)?,
            (
                Signer::Recovery(id),
                EntryKind::AddDevice {
                    via: Via::Recovery, ..
                }
                | EntryKind::RevokeDevice { .. },
            ) => {
                self.recovery
                    .filter(|recovery| recovery.id == id)
                    .ok_or(VaultError::UnknownSigner)?
                    .sign
            }
            (Signer::Recovery(_), _) => return Err(VaultError::UnknownSigner),
        };
        let mut keys = vec![signer];
        match &entry.kind {
            EntryKind::SetRecovery {
                recovery: Some(recovery),
            } => keys.push(recovery.sign),
            EntryKind::ReplaceDevice { old, .. } => {
                keys.push(self.active(*old).ok_or(VaultError::UnknownSigner)?);
            }
            _ => {}
        }
        entry.verify(&keys)?;
        self.apply(entry)?;
        self.hashes.push(entry.hash());
        self.floors.push(floor.max(entry.min_suite));
        Ok(())
    }

    fn epoch_after(&self, kind: &EntryKind) -> Result<u64, VaultError> {
        match kind {
            EntryKind::Epoch { .. } => self.epoch.checked_add(1).ok_or(VaultError::InvalidField),
            _ => Ok(self.epoch),
        }
    }

    fn apply(&mut self, entry: &Entry) -> Result<(), VaultError> {
        match &entry.kind {
            EntryKind::Genesis { .. } => return Err(VaultError::InvalidField),
            EntryKind::AddDevice {
                device,
                key,
                encryption,
                via,
                browser,
            } => {
                if self.devices.contains_key(device)
                    || (*via == Via::Pairing && self.receipt_key.is_some() && encryption.is_none())
                    || (*via == Via::Recovery && !self.is_local())
                {
                    return Err(VaultError::InvalidField);
                }
                if self.over_cap {
                    return Err(VaultError::TooLarge);
                }
                self.over_cap = self.active_devices().count() >= MAX_ACTIVE_DEVICES;
                self.devices.insert(
                    *device,
                    DeviceRecord {
                        key: *key,
                        encryption: encryption.clone(),
                        via: Some(*via),
                        adder: match entry.signer {
                            Signer::Device(adder) => Some(adder),
                            Signer::Recovery(_) => None,
                        },
                        browser: *browser,
                        added: entry.seq,
                        removed: None,
                        last: BTreeMap::new(),
                        successor: None,
                    },
                );
            }
            EntryKind::RevokeDevice { device, last } => {
                self.retire(*device, entry.seq, last.clone())?;
            }
            EntryKind::ReplaceDevice { old, new, last } => {
                if old == new || entry.signer != Signer::Device(*new) || self.active(*new).is_none()
                {
                    return Err(VaultError::InvalidField);
                }
                self.retire(*old, entry.seq, last.clone())?;
                if let Some(record) = self.devices.get_mut(old) {
                    record.successor = Some(*new);
                }
                if self.recovery_setter == Some(*old) {
                    self.recovery_setter = Some(*new);
                }
            }
            EntryKind::SetRecovery { recovery } => {
                let Signer::Device(setter) = entry.signer else {
                    return Err(VaultError::UnknownSigner);
                };
                self.recovery = Some(*recovery.as_deref().ok_or(VaultError::InvalidField)?);
                self.recovery_setter = Some(setter);
            }
            EntryKind::Keyring { keyring } => self.keyring = Some(keyring.clone()),
            EntryKind::Epoch {
                user_key,
                uek,
                ask,
                keyring,
                sealed,
                recovery_blob,
            } => {
                let Signer::Device(signer) = entry.signer else {
                    return Err(VaultError::UnknownSigner);
                };
                if !sealed
                    .keys()
                    .copied()
                    .eq(self.active_devices().filter(|device| *device != signer))
                {
                    return Err(VaultError::InvalidField);
                }
                match (&mut self.recovery, recovery_blob) {
                    (Some(recovery), Some(blob)) => recovery.blob = *blob,
                    (None, None) => {}
                    _ => return Err(VaultError::InvalidField),
                }
                self.keyring = Some(keyring.clone());
                self.user_key = Some(*user_key);
                self.uek = Some(uek.clone());
                self.ask = Some(*ask);
                self.key_history.push((entry.seq, uek.clone(), *ask));
                self.epoch = entry.epoch;
            }
            EntryKind::VaultAdd { vault, kind } => {
                if *kind != VaultKind::Personal
                    || self.vaults.contains_key(vault)
                    || self.retired.contains(vault)
                {
                    return Err(VaultError::InvalidField);
                }
                if self.vaults.len() >= MAX_VAULTS {
                    return Err(VaultError::TooLarge);
                }
                self.vaults.insert(*vault, *kind);
            }
            EntryKind::VaultDelete { vault } => {
                if *vault == self.personal || self.vaults.remove(vault).is_none() {
                    return Err(VaultError::InvalidField);
                }
                self.retired.insert(*vault);
            }
            EntryKind::Server { url, receipt_key } => {
                if self.server != LOCAL_SERVER || self.receipt_key.is_some() {
                    return Err(VaultError::InvalidField);
                }
                server_url(url)?;
                self.server = url.clone();
                self.receipt_key = Some(*receipt_key);
                if self.epoch == 0 {
                    self.recovery_setter = None;
                }
            }
        }
        Ok(())
    }

    fn retire(
        &mut self,
        device: DeviceId,
        seq: u64,
        last: BTreeMap<VaultId, u64>,
    ) -> Result<(), VaultError> {
        let record = self
            .devices
            .get_mut(&device)
            .filter(|record| record.removed.is_none())
            .ok_or(VaultError::InvalidField)?;
        record.removed = Some(seq);
        record.last = last;
        self.over_cap = false;
        Ok(())
    }

    pub(crate) fn within_cap(&self) -> bool {
        !self.over_cap
    }

    pub(crate) fn head(&self) -> (u64, Hash) {
        let seq = self.hashes.len() as u64 - 1;
        (seq, self.hashes[self.hashes.len() - 1])
    }

    pub(crate) fn account(&self) -> AccountId {
        self.account
    }

    pub(crate) fn hash_at(&self, seq: u64) -> Option<Hash> {
        self.hashes.get(usize::try_from(seq).ok()?).copied()
    }

    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    pub(crate) fn receipt_key(&self) -> Option<VerifyingKey> {
        self.receipt_key
    }

    pub(crate) fn is_local(&self) -> bool {
        self.server == LOCAL_SERVER
    }

    pub(crate) fn encryption_key(&self, device: DeviceId) -> Option<SealingPublicKey> {
        self.devices
            .get(&device)
            .filter(|record| record.removed.is_none())
            .and_then(|record| record.encryption.clone())
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn personal(&self) -> VaultId {
        self.personal
    }

    pub(crate) fn recovery(&self) -> Option<RecoveryInfo> {
        self.recovery
    }

    pub(crate) fn recovery_setter(&self) -> Option<DeviceId> {
        self.recovery_setter
    }

    pub(crate) fn keyring(&self) -> Option<&SealedKeyring> {
        self.keyring.as_ref()
    }

    pub(crate) fn user_key_id(&self) -> Option<Hash> {
        self.user_key
    }

    pub(crate) fn account_keys(&self) -> Option<(SealingPublicKey, VerifyingKey)> {
        self.uek.clone().zip(self.ask)
    }

    pub(crate) fn account_key_at(
        &self,
        at: (u64, Hash),
    ) -> Result<Option<(SealingPublicKey, VerifyingKey)>, VaultError> {
        let seq = usize::try_from(at.0).map_err(|_| VaultError::InvalidField)?;
        if self.hashes.get(seq) != Some(&at.1) {
            return Err(VaultError::Tampered);
        }
        Ok(self
            .key_history
            .iter()
            .rev()
            .find(|(published, _, _)| *published <= at.0)
            .map(|(_, uek, ask)| (uek.clone(), *ask)))
    }

    pub(crate) fn identity_at(&self, head: IssuerHead) -> Option<VerifiedIdentity> {
        let (uek, ask) = self.account_key_at((head.seq, head.hash)).ok()??;
        self.identity_of(&uek, &ask)
    }

    pub(crate) fn published_identities(&self) -> impl Iterator<Item = VerifiedIdentity> + '_ {
        self.key_history
            .iter()
            .filter_map(|(_, uek, ask)| self.identity_of(uek, ask))
    }

    pub(crate) fn identity_history(&self) -> Vec<Fingerprint> {
        self.published_identities()
            .map(|identity| identity.fingerprint())
            .collect()
    }

    pub(crate) fn successor(
        &self,
        pinned: Fingerprint,
        current: Fingerprint,
    ) -> Option<VerifiedIdentity> {
        self.published_identities()
            .skip_while(|identity| identity.fingerprint() != pinned)
            .find(|identity| identity.fingerprint() == current)
    }

    fn identity_of(&self, uek: &SealingPublicKey, ask: &VerifyingKey) -> Option<VerifiedIdentity> {
        let keys = IdentityPublic::from_bytes(
            uek.to_bytes(),
            &ask.to_bytes(),
            (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
        )
        .ok()?;
        Some(VerifiedIdentity::registered(
            obsidian_account::AccountId(self.account().0),
            keys,
        ))
    }

    pub(crate) fn vaults(&self) -> &BTreeMap<VaultId, VaultKind> {
        &self.vaults
    }

    pub(crate) fn retired(&self, vault: VaultId) -> bool {
        self.retired.contains(&vault)
    }

    pub(crate) fn active(&self, device: DeviceId) -> Option<VerifyingKey> {
        self.devices
            .get(&device)
            .filter(|record| record.removed.is_none())
            .map(|record| record.key)
    }

    pub(crate) fn predecessors(&self, device: DeviceId) -> BTreeSet<DeviceId> {
        let mut lineage = BTreeSet::from([device]);
        loop {
            let before = lineage.len();
            lineage.extend(
                self.devices
                    .iter()
                    .filter(|(_, record)| {
                        record.successor.is_some_and(|next| lineage.contains(&next))
                    })
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>(),
            );
            if lineage.len() == before {
                lineage.remove(&device);
                return lineage;
            }
        }
    }

    fn latest(&self, mut device: DeviceId) -> DeviceId {
        while let Some(next) = self.devices.get(&device).and_then(|it| it.successor) {
            device = next;
        }
        device
    }

    pub(crate) fn current(&self, device: DeviceId) -> Option<DeviceId> {
        let device = self.latest(device);
        self.active(device).map(|_| device)
    }

    pub(crate) fn lineage(&self, device: DeviceId) -> Vec<DeviceId> {
        let latest = self.latest(device);
        let mut lineage: Vec<_> = self.predecessors(latest).into_iter().collect();
        lineage.sort_by_key(|id| Reverse(self.devices.get(id).and_then(|it| it.removed)));
        lineage.insert(0, latest);
        lineage
    }

    fn renewed_from(&self, device: DeviceId) -> Option<DeviceId> {
        let record = self.devices.get(&device)?;
        let adder = record.adder?;
        let old = self.devices.get(&adder)?;
        (old.successor == Some(device) && old.removed == Some(record.added + 1)).then_some(adder)
    }

    pub(crate) fn renewals(&self, device: DeviceId) -> Vec<DeviceId> {
        std::iter::successors(Some(device), |id| self.renewed_from(*id)).collect()
    }

    fn continued(&self, device: DeviceId) -> Option<ListedDevice> {
        let record = self.devices.get(&device)?;
        if self.renewed_from(record.successor?) == Some(device) {
            return None;
        }
        let first = self.devices.get(self.renewals(device).last()?)?;
        Some(ListedDevice {
            device,
            joined: first.via,
            via: record.via,
            added: first.added,
            revoked: record.removed,
            continues: Vec::new(),
        })
    }

    fn password_adder(&self, device: DeviceId) -> Option<DeviceId> {
        let record = self.devices.get(&device)?;
        let renewed = self.renewed_from(device).is_some();
        (record.via == Some(Via::PasswordCredential) && !renewed).then_some(record.adder?)
    }

    pub(crate) fn joined_as_sign_in_identity(&self, device: DeviceId) -> bool {
        self.password_adder(device)
            .is_some_and(|adder| self.password_adder(adder).is_none())
    }

    pub(crate) fn signed_in_with_an_identity(&self) -> bool {
        self.devices.keys().any(|device| {
            self.password_adder(*device)
                .is_some_and(|adder| self.password_adder(adder).is_some())
        })
    }

    pub(crate) fn listed_devices(&self) -> Vec<ListedDevice> {
        self.devices
            .iter()
            .filter(|(_, record)| record.successor.is_none())
            .map(|(device, record)| {
                let predecessors = self.predecessors(*device);
                let first = predecessors
                    .iter()
                    .filter_map(|id| self.devices.get(id))
                    .chain(std::iter::once(record))
                    .min_by_key(|record| record.added)
                    .unwrap_or(record);
                ListedDevice {
                    device: *device,
                    joined: first.via,
                    via: record.via,
                    added: first.added,
                    revoked: record.removed,
                    continues: predecessors
                        .into_iter()
                        .filter_map(|id| self.continued(id))
                        .collect(),
                }
            })
            .collect()
    }

    pub(crate) fn device_keys(
        &self,
    ) -> impl Iterator<Item = (DeviceId, VerifyingKey, bool, bool)> + '_ {
        self.devices.iter().map(|(device, record)| {
            (
                *device,
                record.key,
                record.removed.is_none(),
                record.browser,
            )
        })
    }

    pub(crate) fn active_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices
            .iter()
            .filter(|(_, record)| record.removed.is_none())
            .map(|(device, _)| *device)
    }

    pub(crate) fn suite_floor(&self) -> u64 {
        self.floors.last().copied().unwrap_or(Suite::Two.id())
    }

    pub(crate) fn suite_floor_at(&self, seq: u64) -> Option<u64> {
        self.floors.get(usize::try_from(seq).ok()?).copied()
    }

    pub(crate) fn commit_signer(
        &self,
        device: DeviceId,
        at: (u64, Hash),
        vault: VaultId,
        counter: u64,
    ) -> Result<VerifyingKey, VaultError> {
        let seq = usize::try_from(at.0).map_err(|_| VaultError::InvalidField)?;
        if self.hashes.get(seq) != Some(&at.1) {
            return Err(VaultError::Tampered);
        }
        let record = self.devices.get(&device).ok_or(VaultError::UnknownSigner)?;
        let active_then =
            record.added <= at.0 && record.removed.is_none_or(|removed| removed > at.0);
        let within_last = record.removed.is_none()
            || record.last.get(&vault).is_some_and(|last| counter <= *last);
        if !active_then || !within_last {
            return Err(VaultError::UnknownSigner);
        }
        Ok(record.key)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn registered_key(&self, device: DeviceId) -> Option<VerifyingKey> {
        self.devices.get(&device).map(|record| record.key)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn beyond_final(&self, device: DeviceId, vault: VaultId, counter: u64) -> bool {
        self.devices.get(&device).is_some_and(|record| {
            record.removed.is_some() && record.last.get(&vault).is_none_or(|last| counter > *last)
        })
    }
}

fn signed_message(body: &[u8]) -> Vec<u8> {
    [ENTRY_SIGNATURE_LABEL, body].concat()
}

pub(crate) fn server_url(url: &str) -> Result<(), VaultError> {
    const MAX_SERVER_URL: usize = 2048;
    let (rest, secure) = match url.strip_prefix("https://") {
        Some(rest) => (rest, true),
        None => (
            url.strip_prefix("http://")
                .ok_or(VaultError::InvalidField)?,
            false,
        ),
    };
    if rest.is_empty()
        || url.len() > MAX_SERVER_URL
        || rest.contains(['@', '#', '?', ' '])
        || rest.chars().any(char::is_control)
    {
        return Err(VaultError::InvalidField);
    }
    let authority = rest
        .split('/')
        .next()
        .filter(|part| !part.is_empty())
        .ok_or(VaultError::InvalidField)?;
    if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or(VaultError::InvalidField)?;
        if host.is_empty() || !(after.is_empty() || after.starts_with(':')) {
            return Err(VaultError::InvalidField);
        }
    } else if authority.split(':').next().is_none_or(str::is_empty) {
        return Err(VaultError::InvalidField);
    }
    let host = match authority.split_once(']') {
        Some((host, _)) => &authority[..=host.len()],
        None => authority.split(':').next().unwrap_or(authority),
    };
    if secure || ["127.0.0.1", "localhost", "[::1]"].contains(&host) {
        Ok(())
    } else {
        Err(VaultError::InvalidField)
    }
}

fn sealed_keyring(wire: &WireFields) -> Result<SealedKeyring, VaultError> {
    let sealed = wire.keyring.as_ref().ok_or(VaultError::Malformed)?;
    if sealed.ct.len() < TAG_LEN {
        return Err(VaultError::Malformed);
    }
    Ok(SealedKeyring {
        nonce: Nonce::from_bytes(sealed.nonce.into_array()),
        ciphertext: sealed.ct.to_vec(),
    })
}

fn sealed_from_wire(wire: &WireFields) -> Result<BTreeMap<DeviceId, Hash>, VaultError> {
    let list = wire.sealed.as_ref().ok_or(VaultError::Malformed)?;
    if !list
        .windows(2)
        .all(|pair| pair[0].device.into_array() < pair[1].device.into_array())
    {
        return Err(VaultError::NonCanonical);
    }
    Ok(list
        .iter()
        .map(|item| {
            (
                DeviceId(item.device.into_array()),
                item.blob_hash.into_array(),
            )
        })
        .collect())
}

fn last_to_wire(last: &BTreeMap<VaultId, u64>) -> Vec<WireLast> {
    last.iter()
        .map(|(vault, counter)| WireLast {
            vault: ByteArray::new(vault.0),
            counter: *counter,
        })
        .collect()
}

fn last_from_wire(wire: &WireFields) -> Result<BTreeMap<VaultId, u64>, VaultError> {
    let list = wire.last.as_ref().ok_or(VaultError::Malformed)?;
    if !list
        .windows(2)
        .all(|pair| pair[0].vault.into_array() < pair[1].vault.into_array())
    {
        return Err(VaultError::NonCanonical);
    }
    Ok(list
        .iter()
        .map(|item| (VaultId(item.vault.into_array()), item.counter))
        .collect())
}

#[derive(Serialize, Deserialize)]
struct WireEntry {
    body: ByteBuf,
    sigs: Vec<ByteArray<SIGNATURE_LEN>>,
}

#[derive(Serialize, Deserialize)]
struct WireBody {
    v: u64,
    seq: u64,
    body: WireFields,
    prev: ByteArray<KEY_LEN>,
    #[serde(rename = "type")]
    kind: String,
    epoch: u64,
    suite: u64,
    signer: WireSigner,
    account: ByteArray<ID_LEN>,
    sig_alg: u64,
    min_suite: u64,
}

#[derive(Serialize, Deserialize)]
struct WireSigner {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<ByteArray<KEY_LEN>>,
}

impl WireSigner {
    fn from_signer(signer: Signer) -> Self {
        match signer {
            Signer::Device(device) => Self {
                device: Some(ByteArray::new(device.0)),
                recovery: None,
            },
            Signer::Recovery(id) => Self {
                device: None,
                recovery: Some(ByteArray::new(id)),
            },
        }
    }

    fn to_signer(&self) -> Result<Signer, VaultError> {
        match (self.device, self.recovery) {
            (Some(device), None) => Ok(Signer::Device(DeviceId(device.into_array()))),
            (None, Some(id)) => Ok(Signer::Recovery(id.into_array())),
            _ => Err(VaultError::Malformed),
        }
    }
}

#[derive(Serialize, Deserialize, Default, PartialEq, Eq)]
struct WireFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "final")]
    last: Option<Vec<WireLast>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uk_id: Option<ByteArray<KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<Vec<WireBlobHash>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ask_pub: Option<ByteArray<PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dek_pub: Option<ByteArray<SEALING_PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dsk_pub: Option<ByteArray<PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keyring: Option<WireSealed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uek_pub: Option<ByteArray<SEALING_PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    personal: Option<ByteArray<ID_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<WireRecovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_blob_hash: Option<ByteArray<KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_key: Option<ByteArray<PUBLIC_KEY_LEN>>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireLast {
    vault: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireBlobHash {
    device: ByteArray<ID_LEN>,
    blob_hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireSealed {
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
}

impl WireSealed {
    fn from_keyring(keyring: &SealedKeyring) -> Self {
        Self {
            ct: ByteBuf::from(keyring.ciphertext.clone()),
            nonce: ByteArray::new(*keyring.nonce.as_bytes()),
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct WireRecovery {
    id: ByteArray<KEY_LEN>,
    sign_pub: ByteArray<PUBLIC_KEY_LEN>,
    blob_hash: ByteArray<KEY_LEN>,
}

impl WireRecovery {
    fn from_info(info: &RecoveryInfo) -> Self {
        Self {
            id: ByteArray::new(info.id),
            sign_pub: ByteArray::new(info.sign.to_bytes()),
            blob_hash: ByteArray::new(info.blob),
        }
    }

    fn to_info(&self) -> Result<RecoveryInfo, VaultError> {
        Ok(RecoveryInfo {
            id: self.id.into_array(),
            sign: VerifyingKey::from_bytes(&self.sign_pub.into_array())?,
            blob: self.blob_hash.into_array(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::error_name;
    use obsidian_account::AccountId as OwnerId;
    use obsidian_crypto::{RecoveryKey, SealingKey, SymmetricKey};
    use obsidian_keys::{
        DirectoryEntry, IdentityKeys, IssuerHead, KeyError, MembershipChange, MembershipEntry,
        MembershipLog, Pin, Role, VerifiedIdentity,
    };
    use serde_json::{Value, json};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const ACCOUNT: AccountId = AccountId([0x0a; ID_LEN]);
    const FIRST: DeviceId = DeviceId([0x11; ID_LEN]);
    const SECOND: DeviceId = DeviceId([0x22; ID_LEN]);
    const THIRD: DeviceId = DeviceId([0x33; ID_LEN]);
    const FOURTH: DeviceId = DeviceId([0x44; ID_LEN]);
    const PERSONAL: VaultId = VaultId([0xa0; ID_LEN]);
    const WORK: VaultId = VaultId([0xa1; ID_LEN]);
    const SERVER_URL: &str = "https://sync.example.com/obsidian";

    struct Keys {
        first: SigningKey,
        second: SigningKey,
        third: SigningKey,
        fourth: SigningKey,
        recovery: SigningKey,
        recovery_id: Hash,
        next_recovery: SigningKey,
        next_recovery_id: Hash,
    }

    fn keys() -> Keys {
        let recovery = RecoveryKey::from_key(SymmetricKey::from_bytes([5; KEY_LEN]));
        let next_recovery = RecoveryKey::from_key(SymmetricKey::from_bytes([6; KEY_LEN]));
        Keys {
            first: SigningKey::from_seed(SymmetricKey::from_bytes([1; KEY_LEN])),
            second: SigningKey::from_seed(SymmetricKey::from_bytes([2; KEY_LEN])),
            third: SigningKey::from_seed(SymmetricKey::from_bytes([3; KEY_LEN])),
            fourth: SigningKey::from_seed(SymmetricKey::from_bytes([4; KEY_LEN])),
            recovery: recovery.signing_key(),
            recovery_id: *recovery.recovery_id().as_bytes(),
            next_recovery: next_recovery.signing_key(),
            next_recovery_id: *next_recovery.recovery_id().as_bytes(),
        }
    }

    fn next_recovery_info(keys: &Keys) -> RecoveryInfo {
        RecoveryInfo {
            id: keys.next_recovery_id,
            sign: keys.next_recovery.verifying_key(),
            blob: [0xbd; KEY_LEN],
        }
    }

    fn uek() -> SealingPublicKey {
        dek(0x51)
    }

    fn ask() -> VerifyingKey {
        SigningKey::from_seed(SymmetricKey::from_bytes([0x52; KEY_LEN])).verifying_key()
    }

    fn epoch_kind(sealed: &[DeviceId], recovery_blob: Option<Hash>) -> EntryKind {
        EntryKind::Epoch {
            user_key: [0x66; KEY_LEN],
            uek: uek(),
            ask: ask(),
            keyring: next_keyring(),
            sealed: sealed
                .iter()
                .map(|device| (*device, [0xb1; KEY_LEN]))
                .collect(),
            recovery_blob,
        }
    }

    fn dek(byte: u8) -> SealingPublicKey {
        SealingKey::from_seed(&SymmetricKey::from_bytes([byte; KEY_LEN]))
            .unwrap()
            .public_key()
    }

    fn recovery_info(keys: &Keys) -> RecoveryInfo {
        RecoveryInfo {
            id: keys.recovery_id,
            sign: keys.recovery.verifying_key(),
            blob: [0xbb; KEY_LEN],
        }
    }

    type Push<'a> = dyn FnMut(&'static str, u64, EntryKind, Signer, &[&SigningKey]) + 'a;

    fn build(rows: impl FnOnce(&mut Push<'_>)) -> Vec<(&'static str, Entry)> {
        let mut entries: Vec<(&'static str, Entry)> = Vec::new();
        let mut push = |name, entry_version: u64, kind, signer, signing: &[&SigningKey]| {
            let prev = entries
                .last()
                .map_or([0; KEY_LEN], |(_, entry)| entry.hash());
            let seq = entries.len() as u64;
            let epoch = entries.last().map_or(0, |(_, entry)| entry.epoch)
                + u64::from(matches!(kind, EntryKind::Epoch { .. }));
            entries.push((
                name,
                Entry::sign(
                    entry_version,
                    ACCOUNT,
                    seq,
                    prev,
                    epoch,
                    (Suite::Two.id(), Suite::Two.id()),
                    kind,
                    signer,
                    signing,
                ),
            ));
        };
        rows(&mut push);
        entries
    }

    fn account_keys_genesis(keys: &Keys) -> Entry {
        build(|push| {
            push(
                "genesis carrying the account keys",
                REGISTRY_VERSION,
                EntryKind::Genesis {
                    device: FIRST,
                    key: keys.first.verifying_key(),
                    encryption: Some(dek(0x41)),
                    personal: PERSONAL,
                    server: LOCAL_SERVER.to_owned(),
                    recovery: None,
                    account_keys: Some(Box::new((uek(), ask()))),
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
        })
        .remove(0)
        .1
    }

    fn chain(keys: &Keys) -> Vec<(&'static str, Entry)> {
        build(|push| {
            push(
                "genesis with a recovery key",
                REGISTRY_VERSION,
                EntryKind::Genesis {
                    device: FIRST,
                    key: keys.first.verifying_key(),
                    encryption: Some(dek(0x41)),
                    personal: PERSONAL,
                    server: LOCAL_SERVER.to_owned(),
                    recovery: Some(Box::new(recovery_info(keys))),
                    account_keys: None,
                },
                Signer::Device(FIRST),
                &[&keys.first, &keys.recovery],
            );
            push(
                "keyring",
                REGISTRY_VERSION,
                EntryKind::Keyring {
                    keyring: SealedKeyring {
                        nonce: Nonce::from_bytes([0x24; NONCE_LEN]),
                        ciphertext: vec![0xcc; 48],
                    },
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
            push(
                "vault-add",
                REGISTRY_VERSION,
                EntryKind::VaultAdd {
                    vault: WORK,
                    kind: VaultKind::Personal,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            );
            push(
                "add-device signed by the recovery key",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via: Via::Recovery,
                    browser: false,
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
            );
            push(
                "replace-device",
                REGISTRY_VERSION,
                EntryKind::ReplaceDevice {
                    old: FIRST,
                    new: SECOND,
                    last: BTreeMap::from([(PERSONAL, 9)]),
                },
                Signer::Device(SECOND),
                &[&keys.second, &keys.first],
            );
            push(
                "add-device by pairing",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: THIRD,
                    key: keys.third.verifying_key(),
                    encryption: Some(dek(0x43)),
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "revoke-device with last counters",
                REGISTRY_VERSION,
                EntryKind::RevokeDevice {
                    device: THIRD,
                    last: BTreeMap::from([(PERSONAL, 3), (WORK, 7)]),
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
            );
            push(
                "vault-delete",
                REGISTRY_VERSION,
                EntryKind::VaultDelete { vault: WORK },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "set-recovery to a new recovery key",
                REGISTRY_VERSION,
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(next_recovery_info(keys))),
                },
                Signer::Device(SECOND),
                &[&keys.second, &keys.next_recovery],
            );
            push(
                "add-device for a rotated identity",
                REGISTRY_VERSION,
                EntryKind::AddDevice {
                    device: FOURTH,
                    key: keys.fourth.verifying_key(),
                    encryption: Some(dek(0x44)),
                    via: Via::PasswordCredential,
                    browser: false,
                },
                Signer::Device(SECOND),
                &[&keys.second],
            );
            push(
                "replace-device co-signed by the old device",
                REGISTRY_VERSION,
                EntryKind::ReplaceDevice {
                    old: SECOND,
                    new: FOURTH,
                    last: BTreeMap::from([(PERSONAL, 2)]),
                },
                Signer::Device(FOURTH),
                &[&keys.fourth, &keys.second],
            );
            push(
                "epoch",
                REGISTRY_VERSION,
                epoch_kind(&[], Some([0xbe; KEY_LEN])),
                Signer::Device(FOURTH),
                &[&keys.fourth],
            );
            push(
                "vault-add at epoch 1",
                REGISTRY_VERSION,
                EntryKind::VaultAdd {
                    vault: VaultId([0xa3; ID_LEN]),
                    kind: VaultKind::Personal,
                },
                Signer::Device(FOURTH),
                &[&keys.fourth],
            );
            push(
                "server pin",
                REGISTRY_VERSION,
                EntryKind::Server {
                    url: SERVER_URL.to_owned(),
                    receipt_key: receipt_signing_key(),
                },
                Signer::Device(FOURTH),
                &[&keys.fourth],
            );
        })
    }

    fn receipt_signing_key() -> VerifyingKey {
        SigningKey::from_seed(SymmetricKey::from_bytes([0x71; KEY_LEN])).verifying_key()
    }

    fn next_keyring() -> SealedKeyring {
        SealedKeyring {
            nonce: Nonce::from_bytes([0x25; NONCE_LEN]),
            ciphertext: vec![0xcd; 48],
        }
    }

    fn after(
        entries: &[(&str, Entry)],
        prefix: usize,
        version: u64,
        kind: EntryKind,
        signer: Signer,
        signing: &[&SigningKey],
    ) -> Entry {
        let previous = &entries[prefix - 1].1;
        let epoch = previous.epoch + u64::from(matches!(kind, EntryKind::Epoch { .. }));
        Entry::sign(
            version,
            ACCOUNT,
            prefix as u64,
            previous.hash(),
            epoch,
            (Suite::Two.id(), Suite::Two.id()),
            kind,
            signer,
            signing,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn raw_entry(
        version: u64,
        (suite, sig_alg): (u64, u64),
        seq: u64,
        prev: Hash,
        kind: &str,
        body: WireFields,
        signer: Signer,
        key: &SigningKey,
    ) -> Vec<u8> {
        let body = encode(&WireBody {
            v: version,
            seq,
            body,
            prev: ByteArray::new(prev),
            kind: kind.to_owned(),
            epoch: 0,
            suite,
            signer: WireSigner::from_signer(signer),
            account: ByteArray::new(ACCOUNT.0),
            sig_alg,
            min_suite: suite,
        });
        encode(&WireEntry {
            sigs: vec![ByteArray::new(key.sign(&signed_message(&body)).to_bytes())],
            body: ByteBuf::from(body),
        })
    }

    type Failure = (&'static str, usize, Vec<u8>, &'static str);

    fn failures(keys: &Keys, entries: &[(&str, Entry)]) -> Vec<Failure> {
        let vault_add = |vault: VaultId| EntryKind::VaultAdd {
            vault,
            kind: VaultKind::Personal,
        };
        let add = |device: DeviceId, key: &SigningKey, via: Via| EntryKind::AddDevice {
            device,
            key: key.verifying_key(),
            encryption: Some(dek(0x44)),
            via,
            browser: false,
        };
        let current = |name, prefix, kind, signer, signing: &[&SigningKey], error| {
            (
                name,
                prefix,
                after(entries, prefix, REGISTRY_VERSION, kind, signer, signing).to_cbor(),
                error,
            )
        };
        let mut forged = after(
            entries,
            5,
            REGISTRY_VERSION,
            vault_add(VaultId([0xa2; ID_LEN])),
            Signer::Device(SECOND),
            &[&keys.second],
        );
        forged.signatures[0] = Signature::from_bytes([7; SIGNATURE_LEN]);
        let other = |account, seq, prev, epoch| {
            Entry::sign(
                REGISTRY_VERSION,
                account,
                seq,
                prev,
                epoch,
                (Suite::Two.id(), Suite::Two.id()),
                vault_add(VaultId([0xa2; ID_LEN])),
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .to_cbor()
        };
        let mut rows = vec![
            (
                "a wrong prev",
                3,
                other(ACCOUNT, 3, [0; KEY_LEN], 0),
                "tampered",
            ),
            ("a replayed seq", 3, entries[2].1.to_cbor(), "tampered"),
            (
                "another account",
                3,
                other(AccountId([0x0b; ID_LEN]), 3, entries[2].1.hash(), 0),
                "invalid_field",
            ),
            (
                "a later epoch",
                3,
                other(ACCOUNT, 3, entries[2].1.hash(), 1),
                "unsupported_version",
            ),
            current(
                "a replaced device signs",
                5,
                vault_add(VaultId([0xa2; ID_LEN])),
                Signer::Device(FIRST),
                &[&keys.first],
                "unknown_signer",
            ),
            ("a forged signature", 5, forged.to_cbor(), "tampered"),
        ];
        for (name, via, error) in [
            (
                "a self-signed password-credential enrolment",
                Via::PasswordCredential,
                "unknown_signer",
            ),
            (
                "a self-signed device-credential enrolment",
                Via::DeviceCredential,
                "unknown_signer",
            ),
            (
                "a self-signed pairing enrolment",
                Via::Pairing,
                "unknown_signer",
            ),
            (
                "a self-signed recovery enrolment",
                Via::Recovery,
                "invalid_field",
            ),
        ] {
            rows.push(current(
                name,
                5,
                add(DeviceId([0x44; ID_LEN]), &keys.third, via),
                Signer::Device(DeviceId([0x44; ID_LEN])),
                &[&keys.third],
                error,
            ));
        }
        rows.extend([
            current(
                "a recovery enrolment signed by the replaced recovery key",
                9,
                add(DeviceId([0x44; ID_LEN]), &keys.third, Via::Recovery),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "a recovery enrolment signed by an active device",
                5,
                add(DeviceId([0x44; ID_LEN]), &keys.third, Via::Recovery),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "a pairing enrolment signed by the recovery key",
                5,
                add(DeviceId([0x44; ID_LEN]), &keys.third, Via::Pairing),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "set-recovery without the new recovery key",
                5,
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(recovery_info(keys))),
                },
                Signer::Device(SECOND),
                &[&keys.second],
                "unknown_signer",
            ),
            current(
                "set-recovery to none",
                5,
                EntryKind::SetRecovery { recovery: None },
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "set-recovery signed by the recovery key",
                5,
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(next_recovery_info(keys))),
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery, &keys.next_recovery],
                "unknown_signer",
            ),
            current(
                "the recovery key adds a vault",
                5,
                vault_add(VaultId([0xa2; ID_LEN])),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "an organisation vault-add",
                5,
                EntryKind::VaultAdd {
                    vault: VaultId([0xa2; ID_LEN]),
                    kind: VaultKind::Organisation,
                },
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "a device id used twice",
                5,
                add(FIRST, &keys.third, Via::Pairing),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "the personal vault deleted",
                5,
                EntryKind::VaultDelete { vault: PERSONAL },
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "a deleted vault id added again",
                8,
                vault_add(WORK),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            (
                "an older entry version",
                5,
                after(
                    entries,
                    5,
                    REGISTRY_VERSION - 1,
                    vault_add(VaultId([0xa2; ID_LEN])),
                    Signer::Device(SECOND),
                    &[&keys.second],
                )
                .to_cbor(),
                "unsupported_version",
            ),
            current(
                "a replace-device signed only by the new device",
                6,
                EntryKind::ReplaceDevice {
                    old: SECOND,
                    new: THIRD,
                    last: BTreeMap::new(),
                },
                Signer::Device(THIRD),
                &[&keys.third],
                "unknown_signer",
            ),
            current(
                "a replace-device co-signed by a key other than the old device",
                10,
                EntryKind::ReplaceDevice {
                    old: SECOND,
                    new: FOURTH,
                    last: BTreeMap::new(),
                },
                Signer::Device(FOURTH),
                &[&keys.fourth, &keys.third],
                "tampered",
            ),
            current(
                "a replace-device signed by a device that is not the new one",
                6,
                EntryKind::ReplaceDevice {
                    old: THIRD,
                    new: SECOND,
                    last: BTreeMap::new(),
                },
                Signer::Device(THIRD),
                &[&keys.third, &keys.third],
                "invalid_field",
            ),
        ]);
        let genesis = &entries[0].1;
        let mut extra = genesis.to_cbor();
        let fields = encode(&WireFields {
            via: Some("recovery".to_owned()),
            ..genesis.kind.to_wire()
        });
        let body = genesis.body.clone();
        let at = body
            .windows(5)
            .position(|window| window == b"\x64body")
            .unwrap()
            + 5;
        let original = encode(&genesis.kind.to_wire());
        assert_eq!(&body[at..at + original.len()], original);
        let mut changed = body[..at].to_vec();
        changed.extend(&fields);
        changed.extend(&body[at + original.len()..]);
        extra = encode(&WireEntry {
            body: ByteBuf::from(changed),
            sigs: decode_canonical::<WireEntry>(&extra, MAX_ENTRY_LEN)
                .unwrap()
                .sigs,
        });
        rows.push(("an extra field", 0, extra, "malformed"));
        let keyed = || account_keys_genesis(keys).kind.to_wire();
        for (name, fields) in [
            (
                "a genesis with uek_pub but no ask_pub",
                WireFields {
                    ask_pub: None,
                    ..keyed()
                },
            ),
            (
                "a genesis with ask_pub but no uek_pub",
                WireFields {
                    uek_pub: None,
                    ..keyed()
                },
            ),
        ] {
            let entry = raw_entry(
                REGISTRY_VERSION,
                (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
                0,
                [0; KEY_LEN],
                "genesis",
                fields,
                Signer::Device(FIRST),
                &keys.first,
            );
            rows.push((name, 0, entry, "malformed"));
        }
        rows.extend([
            (
                "an epoch entry that keeps the epoch",
                11,
                Entry::sign(
                    REGISTRY_VERSION,
                    ACCOUNT,
                    11,
                    entries[10].1.hash(),
                    0,
                    (Suite::Two.id(), Suite::Two.id()),
                    epoch_kind(&[], Some([0xbe; KEY_LEN])),
                    Signer::Device(FOURTH),
                    &[&keys.fourth],
                )
                .to_cbor(),
                "unsupported_version",
            ),
            (
                "an entry at the old epoch after an epoch entry",
                12,
                Entry::sign(
                    REGISTRY_VERSION,
                    ACCOUNT,
                    12,
                    entries[11].1.hash(),
                    0,
                    (Suite::Two.id(), Suite::Two.id()),
                    vault_add(VaultId([0xa2; ID_LEN])),
                    Signer::Device(FOURTH),
                    &[&keys.fourth],
                )
                .to_cbor(),
                "unsupported_version",
            ),
            current(
                "an epoch entry signed by the recovery key",
                5,
                epoch_kind(&[], Some([0xbc; KEY_LEN])),
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
                "unknown_signer",
            ),
            current(
                "an epoch entry without a recovery blob while a recovery key is set",
                5,
                epoch_kind(&[], None),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "an epoch entry that leaves out an active device",
                6,
                epoch_kind(&[], Some([0xbc; KEY_LEN])),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "an epoch entry sealed to a retired device",
                6,
                epoch_kind(&[FIRST, THIRD], Some([0xbc; KEY_LEN])),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
            current(
                "an epoch entry sealed to its own signer",
                6,
                epoch_kind(&[SECOND, THIRD], Some([0xbc; KEY_LEN])),
                Signer::Device(SECOND),
                &[&keys.second],
                "invalid_field",
            ),
        ]);
        let epoch_fields = || WireFields {
            uk_id: Some(ByteArray::new([0x66; KEY_LEN])),
            uek_pub: Some(ByteArray::new(uek().to_bytes())),
            ask_pub: Some(ByteArray::new(ask().to_bytes())),
            keyring: Some(WireSealed::from_keyring(&next_keyring())),
            sealed: Some(Vec::new()),
            recovery_blob_hash: Some(ByteArray::new([0xbc; KEY_LEN])),
            ..WireFields::default()
        };
        let epoch_raw = |fields| {
            raw_entry(
                REGISTRY_VERSION,
                (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
                5,
                entries[4].1.hash(),
                "epoch",
                fields,
                Signer::Device(SECOND),
                &keys.second,
            )
        };
        rows.extend([
            (
                "a classical suite 1 entry",
                5,
                raw_entry(
                    REGISTRY_VERSION,
                    (1, SignatureAlgorithm::Ed25519.id()),
                    5,
                    entries[4].1.hash(),
                    "epoch",
                    epoch_fields(),
                    Signer::Device(SECOND),
                    &keys.second,
                ),
                "unsupported_suite",
            ),
            (
                "a future suite 3 entry",
                5,
                raw_entry(
                    REGISTRY_VERSION,
                    (3, SignatureAlgorithm::Ed25519.id()),
                    5,
                    entries[4].1.hash(),
                    "epoch",
                    epoch_fields(),
                    Signer::Device(SECOND),
                    &keys.second,
                ),
                "unsupported_suite",
            ),
            (
                "an entry with an unknown signature algorithm",
                5,
                raw_entry(
                    REGISTRY_VERSION,
                    (Suite::Two.id(), 2),
                    5,
                    entries[4].1.hash(),
                    "epoch",
                    epoch_fields(),
                    Signer::Device(SECOND),
                    &keys.second,
                ),
                "unsupported_suite",
            ),
            (
                "an epoch entry without uek_pub",
                5,
                epoch_raw(WireFields {
                    uek_pub: None,
                    ..epoch_fields()
                }),
                "malformed",
            ),
            (
                "an epoch entry without ask_pub",
                5,
                epoch_raw(WireFields {
                    ask_pub: None,
                    ..epoch_fields()
                }),
                "malformed",
            ),
            (
                "an epoch entry without a sealed list",
                5,
                epoch_raw(WireFields {
                    sealed: None,
                    ..epoch_fields()
                }),
                "malformed",
            ),
            (
                "an epoch entry with an unsorted sealed list",
                5,
                epoch_raw(WireFields {
                    sealed: Some(
                        [THIRD, SECOND]
                            .into_iter()
                            .map(|device| WireBlobHash {
                                device: ByteArray::new(device.0),
                                blob_hash: ByteArray::new([0xb1; KEY_LEN]),
                            })
                            .collect(),
                    ),
                    ..epoch_fields()
                }),
                "non_canonical",
            ),
        ]);
        rows.push((
            "a replace-device without final counters",
            5,
            raw_entry(
                REGISTRY_VERSION,
                (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
                5,
                entries[4].1.hash(),
                "replace-device",
                WireFields {
                    old: Some(ByteArray::new(THIRD.0)),
                    new: Some(ByteArray::new(SECOND.0)),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "malformed",
        ));
        rows.push((
            "an add-device without dek_pub",
            5,
            raw_entry(
                REGISTRY_VERSION,
                (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
                5,
                entries[4].1.hash(),
                "add-device",
                WireFields {
                    device: Some(ByteArray::new([0x44; ID_LEN])),
                    dsk_pub: Some(ByteArray::new(keys.third.verifying_key().to_bytes())),
                    via: Some("pairing".to_owned()),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "malformed",
        ));
        rows.push((
            "an unknown entry version",
            5,
            raw_entry(
                REGISTRY_VERSION + 1,
                (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
                5,
                entries[4].1.hash(),
                "vault-delete",
                WireFields {
                    vault: Some(ByteArray::new(WORK.0)),
                    ..WireFields::default()
                },
                Signer::Device(SECOND),
                &keys.second,
            ),
            "unsupported_version",
        ));
        rows.push((
            "trailing bytes",
            0,
            [genesis.to_cbor(), vec![0]].concat(),
            "non_canonical",
        ));
        let server = |url: &str| EntryKind::Server {
            url: url.to_owned(),
            receipt_key: receipt_signing_key(),
        };
        rows.push(current(
            "a server pin signed by the recovery key",
            13,
            server(SERVER_URL),
            Signer::Recovery(keys.recovery_id),
            &[&keys.recovery],
            "unknown_signer",
        ));
        rows.push(current(
            "a server pin signed by a replaced device",
            13,
            server(SERVER_URL),
            Signer::Device(FIRST),
            &[&keys.first],
            "unknown_signer",
        ));
        let mut forged = after(
            entries,
            13,
            REGISTRY_VERSION,
            server(SERVER_URL),
            Signer::Device(FOURTH),
            &[&keys.fourth],
        );
        forged.signatures[0] = Signature::from_bytes([7; SIGNATURE_LEN]);
        rows.push((
            "a server pin with a forged signature",
            13,
            forged.to_cbor(),
            "tampered",
        ));
        rows.push(current(
            "a second server pin",
            14,
            server("https://other.example/obsidian"),
            Signer::Device(FOURTH),
            &[&keys.fourth],
            "invalid_field",
        ));
        rows.push(current(
            "a server pin with an http url",
            13,
            server("http://sync.example.com/obsidian"),
            Signer::Device(FOURTH),
            &[&keys.fourth],
            "invalid_field",
        ));
        rows
    }

    fn suite_floor(base: &[(&str, Entry)], listed: impl Fn(&[(&str, Entry)]) -> Value) -> Value {
        const PREFIX: usize = 3;
        let two = Suite::Two.id();
        let mut chain: Vec<_> = base[..PREFIX]
            .iter()
            .map(|(_, entry)| entry.to_cbor())
            .collect();
        let add = |chain: &[Vec<u8>], byte, suites| {
            Entry::from_cbor(&vault_add(&rebuilt(chain).unwrap(), byte, suites)).unwrap()
        };
        let rewritten = add(&chain, 0xc1, (two, two));
        let raise = add(&chain, 0xc1, (TEST_SUITE, TEST_SUITE));
        chain.push(raise.to_cbor());
        json!({
            "description": "Suite floor cases. No second real suite exists, so test_suite is a reserved id that only tests accept; every other decoder refuses it as unsupported. entries continue the first prefix entries of this file. Each refused entry follows the first after entries of this section. Each stale case is a valid chain, prefix entries plus its own, served to a device that already accepted entries[0] and kept pinned_floor.",
            "test_suite": TEST_SUITE,
            "prefix": PREFIX,
            "entries": listed(&[
                ("vault-add that raises the floor", raise),
                ("vault-add at the raised floor", add(&chain, 0xc2, (TEST_SUITE, TEST_SUITE))),
            ]),
            "refused": {
                "after": 1,
                "error": "downgrade",
                "entries": listed(&[
                    ("an entry made with the older suite", add(&chain, 0xc2, (two, two))),
                    ("an entry that only lowers min_suite", add(&chain, 0xc2, (TEST_SUITE, two))),
                ]),
            },
            "stale": {
                "pinned_floor": TEST_SUITE,
                "error": "downgrade",
                "chains": [
                    {"name": "the chain from before the raise", "entries": []},
                    {"name": "the raise replaced by an older suite entry", "entries": listed(&[("vault-add at the old floor", rewritten)])},
                ],
            },
        })
    }

    fn render(keys: &Keys) -> Value {
        let entries = chain(keys);
        let key = |key: &SigningKey| hex::encode(key.verifying_key().to_bytes());
        let listed = |entries: &[(&str, Entry)]| -> Value {
            entries
                .iter()
                .map(|(name, entry)| {
                    json!({
                        "name": name,
                        "v": entry.version,
                        "entry_hex": hex::encode(entry.to_cbor()),
                        "body_hex": hex::encode(&entry.body),
                        "hash_hex": hex::encode(entry.hash()),
                        "signatures_hex": entry.signatures.iter().map(|signature| hex::encode(signature.to_bytes())).collect::<Vec<_>>(),
                    })
                })
                .collect()
        };
        json!({
            "description": "Account registry entries, version 3: deterministic CBOR {body: bstr(entry_body), sigs: [ed25519]}; entry_body is {v, seq, body, prev, type, epoch, signer, account}; prev is SHA-256 of the previous entry_body; each signature covers \"obsidian/v1/registry-entry\" || entry_body. Genesis and add-device carry dek_pub (X-Wing, 1216 bytes) and are never self-signed. Genesis may also carry uek_pub (X-Wing, 1216 bytes) and ask_pub (Ed25519), both or neither, which publish the account keys until the first epoch entry; a genesis without them is unchanged. replace-device is always co-signed by the device it retires. An epoch entry carries uk_id, uek_pub (X-Wing, 1216 bytes), ask_pub (Ed25519), keyring and sealed, the blob hash for every device active after the entry other than its signer, sorted by device id. set-recovery always names a key, and vault-add only adds personal vaults. A server entry, signed by an active device, pins {url, receipt_key} once",
            "confirmed_by": "SHA-256 of each body, every Ed25519 signature and every Ed25519 and X-Wing public key from its seed checked with the Python cryptography package; every body and entry rebuilt from field values by the standard-library CBOR encoder in spec/tools/check_vectors.py, which takes the public keys, the recovery id and the signatures from this file",
            "keys": {
                "first": {"seed_hex": hex::encode([1u8; KEY_LEN]), "public_hex": key(&keys.first), "dek_seed_hex": hex::encode([0x41u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x41).to_bytes())},
                "second": {"seed_hex": hex::encode([2u8; KEY_LEN]), "public_hex": key(&keys.second), "dek_seed_hex": hex::encode([0x42u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x42).to_bytes())},
                "third": {"seed_hex": hex::encode([3u8; KEY_LEN]), "public_hex": key(&keys.third), "dek_seed_hex": hex::encode([0x43u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x43).to_bytes())},
                "fourth": {"seed_hex": hex::encode([4u8; KEY_LEN]), "public_hex": key(&keys.fourth), "dek_seed_hex": hex::encode([0x44u8; KEY_LEN]), "dek_public_hex": hex::encode(dek(0x44).to_bytes())},
                "recovery": {"recovery_key_hex": hex::encode([5u8; KEY_LEN]), "public_hex": key(&keys.recovery), "recovery_id_hex": hex::encode(keys.recovery_id)},
                "next_recovery": {"recovery_key_hex": hex::encode([6u8; KEY_LEN]), "public_hex": key(&keys.next_recovery), "recovery_id_hex": hex::encode(keys.next_recovery_id)},
                "uek": {"seed_hex": hex::encode([0x51u8; KEY_LEN]), "public_hex": hex::encode(uek().to_bytes())},
                "ask": {"seed_hex": hex::encode([0x52u8; KEY_LEN]), "public_hex": hex::encode(ask().to_bytes())},
                "receipt": {"seed_hex": hex::encode([0x71u8; KEY_LEN]), "public_hex": hex::encode(receipt_signing_key().to_bytes())},
            },
            "entries": listed(&entries),
            "account_keys_genesis": listed(&[("genesis carrying the account keys", account_keys_genesis(keys))]),
            "suite_floor": suite_floor(&entries, listed),
            "failures": failures(keys, &entries).into_iter().map(|(name, prefix, entry, error)| json!({
                "name": name,
                "prefix": prefix,
                "entry_hex": hex::encode(entry),
                "error": error,
            })).collect::<Vec<_>>(),
        })
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/registry.json"
        ))
        .unwrap()
    }

    fn decoded(text: &Value) -> Vec<u8> {
        hex::decode(text.as_str().unwrap()).unwrap()
    }

    fn stored(vectors: &Value, chain: &str) -> Vec<Vec<u8>> {
        vectors[chain]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| decoded(&entry["entry_hex"]))
            .collect()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!(
            "{}",
            serde_json::to_string_pretty(&render(&keys())).unwrap()
        );
    }

    #[test]
    fn entries_match_the_shared_vectors() {
        assert_eq!(render(&keys()), vectors());
    }

    fn vault_add(registry: &Registry, byte: u8, suites: (u64, u64)) -> Vec<u8> {
        registry.signed_at(
            suites,
            EntryKind::VaultAdd {
                vault: VaultId([byte; ID_LEN]),
                kind: VaultKind::Personal,
            },
            Signer::Device(FIRST),
            &[&keys().first],
        )
    }

    fn rebuilt(chain: &[Vec<u8>]) -> Result<Registry, VaultError> {
        Registry::from_entries(chain.iter().map(Vec::as_slice))
    }

    #[test]
    fn the_signed_suite_floor_only_rises() {
        let two = Suite::Two.id();
        let mut chain = stored(&vectors(), "entries")[..3].to_vec();
        let base = rebuilt(&chain).unwrap();
        assert_eq!(base.suite_floor(), two);
        chain.push(vault_add(&base, 0xc1, (TEST_SUITE, TEST_SUITE)));
        let raised = rebuilt(&chain).unwrap();
        assert_eq!(raised.suite_floor(), TEST_SUITE);
        assert_eq!(raised.suite_floor_at(2), Some(two));
        assert_eq!(raised.suite_floor_at(3), Some(TEST_SUITE));
        for suites in [(two, two), (TEST_SUITE, two)] {
            let lower = [chain.clone(), vec![vault_add(&raised, 0xc2, suites)]].concat();
            assert_eq!(rebuilt(&lower).err(), Some(VaultError::Downgrade));
        }
        let kept = [
            chain.clone(),
            vec![vault_add(&raised, 0xc2, (TEST_SUITE, TEST_SUITE))],
        ]
        .concat();
        assert_eq!(rebuilt(&kept).unwrap().suite_floor(), TEST_SUITE);
        assert_eq!(
            Entry::from_cbor(&vault_add(&base, 0xc3, (two, TEST_SUITE))).err(),
            Some(VaultError::InvalidField)
        );
    }

    #[test]
    fn the_shared_suite_floor_cases_are_decided_as_stored() {
        let vectors = vectors();
        let cases = &vectors["suite_floor"];
        assert_eq!(cases["test_suite"], TEST_SUITE);
        let prefix = cases["prefix"].as_u64().unwrap() as usize;
        let base = &stored(&vectors, "entries")[..prefix];
        let entries = stored(cases, "entries");
        let accepted = rebuilt(&[base, &entries].concat()).unwrap();
        assert_eq!(accepted.suite_floor(), TEST_SUITE);
        let refused = &cases["refused"];
        let after = refused["after"].as_u64().unwrap() as usize;
        let refusals = stored(refused, "entries");
        assert_eq!(refusals.len(), 2);
        for entry in refusals {
            assert_eq!(
                rebuilt(&[base, &entries[..after], &[entry]].concat())
                    .err()
                    .map(error_name),
                refused["error"].as_str()
            );
        }
    }

    #[test]
    fn the_relay_refuses_a_registry_append_below_the_floor() {
        let mut chain = stored(&vectors(), "entries")[..3].to_vec();
        let base = rebuilt(&chain).unwrap();
        chain.push(vault_add(&base, 0xc1, (TEST_SUITE, TEST_SUITE)));
        let raised = rebuilt(&chain).unwrap();
        let mut relay = crate::relay::RelayRegistry::from_stored(&chain).unwrap();
        let two = Suite::Two.id();
        assert_eq!(
            relay
                .append(&[vault_add(&raised, 0xc2, (two, two))], &[])
                .err(),
            Some(crate::relay::RelayError::Invalid(VaultError::Downgrade))
        );
        relay
            .append(&[vault_add(&raised, 0xc2, (TEST_SUITE, TEST_SUITE))], &[])
            .unwrap();
    }

    #[test]
    fn the_relay_adds_a_vault_alone_or_after_one_keyring_and_nothing_else() {
        use crate::relay::{RelayError, RelayRegistry};
        let keys = keys();
        let (registry, genesis) = genesis(&keys, SERVER_URL);
        let keyring = |registry: &mut Registry| {
            registry
                .append(
                    EntryKind::Keyring {
                        keyring: next_keyring(),
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap()
        };
        let vault_add = |registry: &mut Registry, vault: VaultId| {
            registry
                .append(
                    EntryKind::VaultAdd {
                        vault,
                        kind: VaultKind::Personal,
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap()
        };
        let mut ahead = registry.clone();
        let ring = keyring(&mut ahead);
        let added = vault_add(&mut ahead, WORK);
        let mut swapped = registry.clone();
        let swapped = [vault_add(&mut swapped, WORK), keyring(&mut swapped)];
        let mut relay = RelayRegistry::from_stored(&[genesis]).unwrap();
        let refused = Some(RelayError::Invalid(VaultError::InvalidField));
        assert_eq!(relay.add_vault(WORK, &swapped).err(), refused);
        assert_eq!(
            relay.add_vault(WORK, std::slice::from_ref(&ring)).err(),
            refused
        );
        assert_eq!(
            relay
                .add_vault(PERSONAL, &[ring.clone(), added.clone()])
                .err(),
            refused
        );
        let other = VaultId([0xa2; ID_LEN]);
        let mut moved = relay.clone();
        moved
            .add_vault(other, &[vault_add(&mut registry.clone(), other)])
            .unwrap();
        assert_eq!(
            moved.add_vault(WORK, &[ring.clone(), added.clone()]).err(),
            Some(RelayError::HeadMoved)
        );
        relay.add_vault(WORK, &[ring, added]).unwrap();
    }

    #[test]
    fn the_shared_emergency_anchor_holds_only_on_a_registry_that_contains_it() {
        let emergency: Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/keys/emergency.json"
        ))
        .unwrap();
        let grant =
            obsidian_keys::EmergencyGrant::from_cbor(&decoded(&emergency["grant"]["grant_hex"]))
                .unwrap();
        let anchor = grant.registry_anchor();
        let vectors = vectors();
        let entries = stored(&vectors, "entries");
        let forks = stored(&vectors["suite_floor"], "entries");
        let cases = emergency["anchor_chains"].as_array().unwrap();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let chain: Vec<Vec<u8>> = case["chain"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|segment| {
                    let source = match segment[0].as_str().unwrap() {
                        "entries" => &entries,
                        "suite_floor" => &forks,
                        other => panic!("unknown chain {other}"),
                    };
                    source[..segment[1].as_u64().unwrap() as usize].to_vec()
                })
                .collect();
            let served = rebuilt(&chain).unwrap();
            let found = served.account_key_at((anchor.seq, anchor.hash));
            match case["result"].as_str().unwrap() {
                "accepted" => assert!(found.is_ok(), "{case}"),
                "tampered" => assert_eq!(found.err(), Some(VaultError::Tampered), "{case}"),
                other => panic!("unknown result {other}"),
            }
        }
    }

    #[test]
    fn the_shared_chain_verifies_and_ends_in_the_expected_state() {
        let vectors = vectors();
        let entries = stored(&vectors, "entries");
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice)).unwrap();
        let keys = keys();
        assert_eq!(registry.head().0, 13);
        assert_eq!(registry.server(), SERVER_URL);
        assert_eq!(registry.receipt_key(), Some(receipt_signing_key()));
        assert_eq!(registry.epoch(), 1);
        assert_eq!(registry.user_key_id(), Some([0x66; KEY_LEN]));
        assert_eq!(registry.keyring(), Some(&next_keyring()));
        assert_eq!(registry.active_devices().collect::<Vec<_>>(), [FOURTH]);
        assert_eq!(registry.encryption_key(FOURTH), Some(dek(0x44)));
        assert_eq!(registry.encryption_key(SECOND), None);
        assert_eq!(registry.encryption_key(THIRD), None);
        assert_eq!(registry.account_keys(), Some((uek(), ask())));
        assert_eq!(
            registry.recovery(),
            Some(RecoveryInfo {
                blob: [0xbe; KEY_LEN],
                ..next_recovery_info(&keys)
            })
        );
        assert_eq!(
            registry.vaults().keys().copied().collect::<Vec<_>>(),
            [PERSONAL, VaultId([0xa3; ID_LEN])]
        );
        let at = |seq: usize| (seq as u64, Entry::from_cbor(&entries[seq]).unwrap().hash());
        assert_eq!(
            registry.commit_signer(FIRST, at(3), PERSONAL, 9),
            Ok(keys.first.verifying_key())
        );
        assert_eq!(
            registry.commit_signer(FIRST, at(4), PERSONAL, 9).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry.commit_signer(FIRST, at(3), PERSONAL, 10).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry.commit_signer(FIRST, at(3), WORK, 1).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry.commit_signer(THIRD, at(5), WORK, 7),
            Ok(keys.third.verifying_key())
        );
        assert_eq!(
            registry.commit_signer(THIRD, at(5), WORK, 8).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry
                .commit_signer(THIRD, at(5), VaultId([0xa2; ID_LEN]), 1)
                .err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(
            registry
                .commit_signer(SECOND, (5, [0; KEY_LEN]), WORK, 1)
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            registry
                .commit_signer(SECOND, (13, at(12).1), WORK, 1)
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            registry.commit_signer(SECOND, at(9), PERSONAL, 2),
            Ok(keys.second.verifying_key())
        );
        for entry in &entries {
            assert_eq!(Entry::from_cbor(entry).unwrap().to_cbor(), *entry);
        }
    }

    #[test]
    fn invalid_entries_are_refused_with_the_shared_errors() {
        let vectors = vectors();
        for failure in vectors["failures"].as_array().unwrap() {
            let entries = stored(&vectors, "entries");
            let prefix = failure["prefix"].as_u64().unwrap() as usize;
            let candidate = decoded(&failure["entry_hex"]);
            let result = Entry::from_cbor(&candidate).and_then(|entry| {
                let mut registry = match prefix {
                    0 => return Registry::from_genesis(&entry).map(|_| ()),
                    _ => Registry::from_entries(entries[..prefix].iter().map(Vec::as_slice))?,
                };
                registry.accept(&entry)
            });
            assert_eq!(
                result.err().map(error_name),
                failure["error"].as_str(),
                "{}",
                failure["name"]
            );
        }
    }

    fn genesis(keys: &Keys, server: &str) -> (Registry, Vec<u8>) {
        Registry::genesis(
            ACCOUNT,
            EntryKind::Genesis {
                device: FIRST,
                key: keys.first.verifying_key(),
                encryption: Some(dek(0x41)),
                personal: PERSONAL,
                server: server.to_owned(),
                recovery: None,
                account_keys: None,
            },
            &[&keys.first],
        )
        .unwrap()
    }

    fn genesis_with_recovery(keys: &Keys, server: &str) -> Registry {
        Registry::genesis(
            ACCOUNT,
            EntryKind::Genesis {
                device: FIRST,
                key: keys.first.verifying_key(),
                encryption: Some(dek(0x41)),
                personal: PERSONAL,
                server: server.to_owned(),
                recovery: Some(Box::new(recovery_info(keys))),
                account_keys: None,
            },
            &[&keys.first, &keys.recovery],
        )
        .unwrap()
        .0
    }

    #[test]
    fn a_genesis_publishes_the_account_keys_only_when_it_carries_both() {
        let vectors = vectors();
        let keyed = Registry::from_entries(
            stored(&vectors, "account_keys_genesis")
                .iter()
                .map(Vec::as_slice),
        )
        .unwrap();
        assert_eq!(keyed.epoch(), 0);
        assert_eq!(keyed.account_keys(), Some((uek(), ask())));
        let entries = stored(&vectors, "entries");
        let old = Registry::from_entries(entries[..2].iter().map(Vec::as_slice)).unwrap();
        assert_eq!(old.epoch(), 0);
        assert_eq!(old.account_keys(), None);
    }

    fn published(owner: u8) -> (IdentityKeys, SealingPublicKey, VerifyingKey) {
        let keys = IdentityKeys::from_seeds(
            &SymmetricKey::from_bytes([owner; KEY_LEN]),
            SymmetricKey::from_bytes([owner + 1; KEY_LEN]),
        )
        .unwrap();
        let public = keys.public_at(Suite::Two.id());
        let uek = public.uek().clone();
        let ask = public.ask();
        (keys, uek, ask)
    }

    fn verified_identity(keys: &IdentityKeys) -> VerifiedIdentity {
        Pin::trust_on_first_use(&DirectoryEntry::first(OwnerId(ACCOUNT.0), keys))
            .unwrap()
            .1
    }

    #[test]
    fn the_account_key_at_a_head_is_the_key_published_there() {
        let device = keys();
        let (old_keys, old_uek, old_ask) = published(0x61);
        let (new_keys, new_uek, new_ask) = published(0x71);
        let (mut registry, genesis_bytes) = Registry::genesis(
            ACCOUNT,
            EntryKind::Genesis {
                device: FIRST,
                key: device.first.verifying_key(),
                encryption: Some(dek(0x41)),
                personal: PERSONAL,
                server: LOCAL_SERVER.to_owned(),
                recovery: None,
                account_keys: Some(Box::new((old_uek.clone(), old_ask))),
            },
            &[&device.first],
        )
        .unwrap();
        let genesis_head = registry.head();
        assert_eq!(
            registry.account_key_at(genesis_head).unwrap(),
            Some((old_uek.clone(), old_ask))
        );
        let epoch_bytes = registry
            .append(
                EntryKind::Epoch {
                    user_key: [0x66; KEY_LEN],
                    uek: new_uek.clone(),
                    ask: new_ask,
                    keyring: next_keyring(),
                    sealed: BTreeMap::new(),
                    recovery_blob: None,
                },
                Signer::Device(FIRST),
                &[&device.first],
            )
            .unwrap();
        let epoch_head = registry.head();
        assert_eq!(epoch_head.0, 1);
        assert_eq!(
            registry.account_key_at(epoch_head).unwrap(),
            Some((new_uek.clone(), new_ask))
        );
        assert_eq!(
            registry.account_key_at(genesis_head).unwrap(),
            Some((old_uek.clone(), old_ask))
        );
        assert_eq!(registry.account_keys(), Some((new_uek.clone(), new_ask)));
        assert_eq!(
            registry.account_key_at((0, epoch_head.1)).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            registry.account_key_at((1, genesis_head.1)).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            registry.account_key_at((2, genesis_head.1)).err(),
            Some(VaultError::Tampered)
        );
        let prefix = Registry::from_entries(std::iter::once(genesis_bytes.as_slice())).unwrap();
        assert_eq!(
            prefix.account_key_at(epoch_head).err(),
            Some(VaultError::Tampered)
        );
        assert!(
            Registry::from_entries([epoch_bytes.as_slice(), genesis_bytes.as_slice()].into_iter())
                .is_err()
        );
        let (plain, _) = genesis(&device, LOCAL_SERVER);
        assert_eq!(plain.account_key_at(plain.head()).unwrap(), None);

        let old_id = verified_identity(&old_keys);
        let new_id = verified_identity(&new_keys);
        let owner = OwnerId(ACCOUNT.0);
        let member = OwnerId([0x0b; ID_LEN]);
        let (mut log, genesis_entry) = MembershipLog::genesis_at(
            PERSONAL,
            1,
            (&old_keys, &old_id),
            IssuerHead {
                seq: genesis_head.0,
                hash: genesis_head.1,
            },
        )
        .unwrap();
        let added = log
            .issue_at(
                MembershipChange::Add {
                    member,
                    role: Role::View,
                },
                (&new_keys, &new_id),
                IssuerHead {
                    seq: epoch_head.0,
                    hash: epoch_head.1,
                },
            )
            .unwrap();
        let key_at = |account: OwnerId, head: IssuerHead| {
            if account != owner {
                return None;
            }
            let (uek, ask) = registry
                .account_key_at((head.seq, head.hash))
                .ok()
                .flatten()?;
            if uek == old_uek && ask == old_ask {
                Some(old_id.clone())
            } else if uek == new_uek && ask == new_ask {
                Some(new_id.clone())
            } else {
                None
            }
        };
        let entries = [genesis_entry, added];
        let verified = MembershipLog::verify_with_heads(&entries, None, key_at).unwrap();
        assert_eq!(verified.role(member), Some(Role::View));
        let replaced = MembershipEntry::forge_at(
            PERSONAL,
            (verified.head().seq + 1, verified.head().hash),
            MembershipChange::Add {
                member: OwnerId([0x0c; ID_LEN]),
                role: Role::View,
            },
            (&old_keys, &old_id),
            IssuerHead {
                seq: epoch_head.0,
                hash: epoch_head.1,
            },
        )
        .unwrap();
        let mut offered = entries.to_vec();
        offered.push(replaced);
        assert_eq!(
            MembershipLog::verify_with_heads(&offered, None, key_at).err(),
            Some(KeyError::WrongSender)
        );
    }

    struct PublishedRotation {
        registry: Registry,
        prefix: Registry,
        genesis_head: (u64, Hash),
        epoch_head: (u64, Hash),
        old_keys: IdentityKeys,
        new_keys: IdentityKeys,
        old_id: VerifiedIdentity,
        new_id: VerifiedIdentity,
        old_uek: SealingPublicKey,
        old_ask: VerifyingKey,
        new_uek: SealingPublicKey,
        new_ask: VerifyingKey,
    }

    impl PublishedRotation {
        fn build() -> Self {
            let device = keys();
            let (old_keys, old_uek, old_ask) = published(0x61);
            let (new_keys, new_uek, new_ask) = published(0x71);
            let (mut registry, genesis_bytes) = Registry::genesis(
                ACCOUNT,
                EntryKind::Genesis {
                    device: FIRST,
                    key: device.first.verifying_key(),
                    encryption: Some(dek(0x41)),
                    personal: PERSONAL,
                    server: LOCAL_SERVER.to_owned(),
                    recovery: None,
                    account_keys: Some(Box::new((old_uek.clone(), old_ask))),
                },
                &[&device.first],
            )
            .unwrap();
            let genesis_head = registry.head();
            registry
                .append(
                    EntryKind::Epoch {
                        user_key: [0x66; KEY_LEN],
                        uek: new_uek.clone(),
                        ask: new_ask,
                        keyring: next_keyring(),
                        sealed: BTreeMap::new(),
                        recovery_blob: None,
                    },
                    Signer::Device(FIRST),
                    &[&device.first],
                )
                .unwrap();
            let epoch_head = registry.head();
            let prefix = Registry::from_entries(std::iter::once(genesis_bytes.as_slice())).unwrap();
            Self {
                registry,
                prefix,
                genesis_head,
                epoch_head,
                old_id: verified_identity(&old_keys),
                new_id: verified_identity(&new_keys),
                old_keys,
                new_keys,
                old_uek,
                old_ask,
                new_uek,
                new_ask,
            }
        }

        fn key_at<'a>(
            &'a self,
            registry: &'a Registry,
        ) -> impl Fn(OwnerId, IssuerHead) -> Option<VerifiedIdentity> + 'a {
            let owner = OwnerId(ACCOUNT.0);
            move |account, head| {
                if account != owner {
                    return None;
                }
                let (uek, ask) = registry
                    .account_key_at((head.seq, head.hash))
                    .ok()
                    .flatten()?;
                if uek == self.old_uek && ask == self.old_ask {
                    Some(self.old_id.clone())
                } else if uek == self.new_uek && ask == self.new_ask {
                    Some(self.new_id.clone())
                } else {
                    None
                }
            }
        }
    }

    #[test]
    fn a_truncated_prefix_refuses_a_known_sequence_with_a_different_hash() {
        let published = PublishedRotation::build();
        let named = IssuerHead {
            seq: published.genesis_head.0,
            hash: published.epoch_head.1,
        };
        let (_, entry) =
            MembershipLog::genesis_at(PERSONAL, 1, (&published.old_keys, &published.old_id), named)
                .unwrap();
        assert_eq!(
            MembershipLog::verify_with_heads(
                std::slice::from_ref(&entry),
                None,
                published.key_at(&published.prefix),
            )
            .err(),
            Some(KeyError::WrongSender)
        );
        assert_eq!(
            published
                .prefix
                .account_key_at((named.seq, named.hash))
                .err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn a_later_sequence_with_the_wrong_hash_is_refused() {
        let published = PublishedRotation::build();
        let named = IssuerHead {
            seq: published.epoch_head.0,
            hash: published.genesis_head.1,
        };
        let (_, entry) =
            MembershipLog::genesis_at(PERSONAL, 1, (&published.new_keys, &published.new_id), named)
                .unwrap();
        assert_eq!(
            MembershipLog::verify_with_heads(
                std::slice::from_ref(&entry),
                None,
                published.key_at(&published.registry),
            )
            .err(),
            Some(KeyError::WrongSender)
        );
    }

    #[test]
    fn a_decoded_genesis_keeps_the_server_it_names() {
        let keys = keys();
        for server in [LOCAL_SERVER, "https://sync.example.com"] {
            let (_, bytes) = genesis(&keys, server);
            let decoded = Entry::from_cbor(&bytes).unwrap();
            assert!(matches!(
                &decoded.kind,
                EntryKind::Genesis { server: named, .. } if named == server
            ));
            assert_eq!(decoded.to_cbor(), bytes);
            let registry = Registry::from_entries([bytes.as_slice()].into_iter()).unwrap();
            assert_eq!(registry.server, server);
            assert_eq!(registry.is_local(), server == LOCAL_SERVER);
        }
    }

    #[test]
    fn no_registry_accepts_a_self_signed_enrolment() {
        let keys = keys();
        for server in [LOCAL_SERVER, "https://sync.example.com"] {
            let (registry, _) = genesis(&keys, server);
            for via in [
                Via::Pairing,
                Via::Recovery,
                Via::PasswordCredential,
                Via::DeviceCredential,
            ] {
                let kind = EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via,
                    browser: false,
                };
                let refused = if via == Via::Recovery {
                    VaultError::InvalidField
                } else {
                    VaultError::UnknownSigner
                };
                assert_eq!(
                    registry
                        .clone()
                        .append(kind.clone(), Signer::Device(SECOND), &[&keys.second])
                        .err(),
                    Some(refused)
                );
                assert_eq!(
                    registry
                        .clone()
                        .append(kind, Signer::Device(FIRST), &[&keys.first])
                        .is_ok(),
                    via != Via::Recovery
                );
            }
        }
    }

    #[test]
    fn a_registry_that_names_a_server_refuses_a_recovery_enrolment() {
        let keys = keys();
        for server in [LOCAL_SERVER, "https://sync.example.com"] {
            let enrolled = genesis_with_recovery(&keys, server).append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via: Via::Recovery,
                    browser: false,
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
            );
            assert_eq!(
                enrolled.err(),
                (server != LOCAL_SERVER).then_some(VaultError::InvalidField)
            );
        }
    }

    #[test]
    fn an_epoch_entry_without_a_recovery_key_carries_no_recovery_blob() {
        let keys = keys();
        let (registry, _) = genesis(&keys, LOCAL_SERVER);
        assert_eq!(
            registry
                .clone()
                .append(
                    epoch_kind(&[], Some([0xbc; KEY_LEN])),
                    Signer::Device(FIRST),
                    &[&keys.first]
                )
                .err(),
            Some(VaultError::InvalidField)
        );
        let mut registry = registry;
        registry
            .append(epoch_kind(&[], None), Signer::Device(FIRST), &[&keys.first])
            .unwrap();
        assert_eq!(registry.account_keys(), Some((uek(), ask())));
    }

    #[test]
    fn a_browser_device_syncs_but_signs_no_registry_entry() {
        let keys = keys();
        let (mut registry, genesis_bytes) = genesis(&keys, LOCAL_SERVER);
        let added = registry
            .append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via: Via::Pairing,
                    browser: true,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        assert!(matches!(
            Entry::from_cbor(&added).unwrap().kind,
            EntryKind::AddDevice { browser: true, .. }
        ));
        assert_eq!(registry.active(SECOND), Some(keys.second.verifying_key()));
        let by_browser = [
            EntryKind::VaultAdd {
                vault: WORK,
                kind: VaultKind::Personal,
            },
            EntryKind::AddDevice {
                device: THIRD,
                key: keys.third.verifying_key(),
                encryption: Some(dek(0x43)),
                via: Via::Pairing,
                browser: false,
            },
            EntryKind::RevokeDevice {
                device: FIRST,
                last: BTreeMap::new(),
            },
            epoch_kind(&[FIRST], None),
        ];
        let stored = vec![genesis_bytes, added];
        for kind in by_browser {
            let signed = registry.signed_unchecked(kind, Signer::Device(SECOND), &[&keys.second]);
            let mut chain = stored.clone();
            chain.push(signed.clone());
            assert_eq!(rebuilt(&chain).err(), Some(VaultError::UnknownSigner));
            let mut receiver = rebuilt(&stored).unwrap();
            assert_eq!(
                receiver
                    .receive(&[Entry::from_cbor(&signed).unwrap()], &BTreeMap::new())
                    .err(),
                Some(VaultError::UnknownSigner)
            );
            assert_eq!(receiver, registry);
        }
        let mut relay = crate::relay::RelayRegistry::from_stored(&stored).unwrap();
        assert_eq!(
            relay
                .devices()
                .map(|device| (device.id, device.browser))
                .collect::<BTreeMap<_, _>>(),
            BTreeMap::from([(FIRST, false), (SECOND, true)])
        );
        let vault_add = |signer: DeviceId, key: &SigningKey| {
            registry.signed_unchecked(
                EntryKind::VaultAdd {
                    vault: WORK,
                    kind: VaultKind::Personal,
                },
                Signer::Device(signer),
                &[key],
            )
        };
        assert_eq!(
            relay.append(&[vault_add(SECOND, &keys.second)], &[]).err(),
            Some(crate::relay::RelayError::Invalid(VaultError::UnknownSigner))
        );
        relay.append(&[vault_add(FIRST, &keys.first)], &[]).unwrap();
    }

    #[test]
    fn only_a_paired_device_names_the_device_that_let_it_in() {
        let keys = keys();
        let (mut registry, genesis_bytes) = genesis(&keys, LOCAL_SERVER);
        let mut add = |device, key: &SigningKey, via| {
            registry
                .append(
                    EntryKind::AddDevice {
                        device,
                        key: key.verifying_key(),
                        encryption: Some(dek(0x42)),
                        via,
                        browser: false,
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap()
        };
        let stored = [
            genesis_bytes,
            add(SECOND, &keys.second, Via::Pairing),
            add(THIRD, &keys.third, Via::PasswordCredential),
        ];
        let paired_by = |device| crate::relay::RelayRegistry::paired_by(&stored, device).unwrap();
        assert_eq!(paired_by(SECOND), Some(FIRST));
        assert_eq!(paired_by(FIRST), None);
        assert_eq!(paired_by(THIRD), None);
    }

    fn paired(registry: &mut Registry, keys: &Keys) -> Entry {
        let bytes = registry
            .append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        Entry::from_cbor(&bytes).unwrap()
    }

    #[test]
    fn only_a_verified_deletion_before_the_retirement_lifts_the_pins_of_a_vault() {
        let keys = keys();
        let (mut base, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut base, &keys);
        let append = |registry: &mut Registry, kind, signing: &[&SigningKey]| {
            let bytes = registry
                .append(kind, Signer::Device(FIRST), signing)
                .unwrap();
            Entry::from_cbor(&bytes).unwrap()
        };
        let add = EntryKind::VaultAdd {
            vault: WORK,
            kind: VaultKind::Personal,
        };
        append(&mut base, add, &[&keys.first]);
        let pinned = BTreeMap::from([
            (PERSONAL, BTreeMap::from([(FIRST, 4), (SECOND, 2)])),
            (WORK, BTreeMap::from([(SECOND, 7)])),
        ]);
        let delete = || EntryKind::VaultDelete { vault: WORK };
        for replace in [false, true] {
            let batch = |last: BTreeMap<VaultId, u64>, deleted_first: Option<bool>| {
                let mut writer = base.clone();
                let mut entries = Vec::new();
                if deleted_first == Some(true) {
                    entries.push(append(&mut writer, delete(), &[&keys.first]));
                }
                if replace {
                    let kind = EntryKind::ReplaceDevice {
                        old: SECOND,
                        new: FIRST,
                        last,
                    };
                    entries.push(append(&mut writer, kind, &[&keys.first, &keys.second]));
                } else {
                    let kind = EntryKind::RevokeDevice {
                        device: SECOND,
                        last,
                    };
                    entries.push(append(&mut writer, kind, &[&keys.first]));
                }
                entries.push(append(&mut writer, epoch_kind(&[], None), &[&keys.first]));
                if deleted_first == Some(false) {
                    entries.push(append(&mut writer, delete(), &[&keys.first]));
                }
                entries
            };
            let kept = BTreeMap::from([(PERSONAL, 2)]);
            let refused = [
                batch(kept.clone(), None),
                batch(kept.clone(), Some(false)),
                batch(BTreeMap::from([(PERSONAL, 2), (WORK, 6)]), Some(false)),
                batch(BTreeMap::from([(PERSONAL, 1)]), Some(true)),
                batch(BTreeMap::new(), Some(true)),
            ];
            for entries in refused {
                let mut receiver = base.clone();
                assert_eq!(
                    receiver.receive(&entries, &pinned).err(),
                    Some(VaultError::RetirementBelowPin)
                );
                assert_eq!(receiver, base);
            }
            let honest = batch(kept.clone(), Some(true));
            let mut whole = base.clone();
            whole.receive(&honest, &pinned).unwrap();
            assert!(whole.active(SECOND).is_none());
            for cut in 1..honest.len() {
                let mut receiver = base.clone();
                let (page, rest) = honest.split_at(cut);
                receiver.receive_page(page, &pinned, false).unwrap();
                receiver.receive_page(rest, &pinned, true).unwrap();
                assert_eq!(receiver, whole);
            }
            let mut forged = honest;
            let bytes = base.signed_unchecked(delete(), Signer::Device(FIRST), &[&keys.second]);
            forged[0] = Entry::from_cbor(&bytes).unwrap();
            let mut receiver = base.clone();
            assert_eq!(
                receiver.receive(&forged, &pinned).err(),
                Some(VaultError::Tampered)
            );
            assert_eq!(receiver, base);
        }
    }

    #[test]
    fn a_receiver_refuses_a_retirement_below_the_counters_it_pinned() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let pinned = BTreeMap::from([
            (PERSONAL, BTreeMap::from([(FIRST, 4), (SECOND, 2)])),
            (WORK, BTreeMap::from([(FIRST, 1)])),
        ]);
        let retire = |last: BTreeMap<VaultId, u64>, replace: bool| {
            let kind = if replace {
                EntryKind::ReplaceDevice {
                    old: SECOND,
                    new: FIRST,
                    last,
                }
            } else {
                EntryKind::RevokeDevice {
                    device: SECOND,
                    last,
                }
            };
            let signing: &[&SigningKey] = if replace {
                &[&keys.first, &keys.second]
            } else {
                &[&keys.first]
            };
            let bytes = registry
                .clone()
                .append(kind, Signer::Device(FIRST), signing)
                .unwrap();
            Entry::from_cbor(&bytes).unwrap()
        };
        for replace in [false, true] {
            let low = retire(BTreeMap::from([(PERSONAL, 1)]), replace);
            let empty = retire(BTreeMap::new(), replace);
            let exact = retire(BTreeMap::from([(PERSONAL, 2)]), replace);
            for refused in [low, empty] {
                let mut receiver = registry.clone();
                assert_eq!(
                    receiver.receive(&[refused], &pinned).err(),
                    Some(VaultError::RetirementBelowPin)
                );
                assert_eq!(receiver, registry);
            }
            let mut receiver = registry.clone();
            if replace {
                receiver.receive(&[exact], &pinned).unwrap();
                assert!(receiver.active(SECOND).is_none());
            } else {
                assert_eq!(
                    receiver
                        .receive(std::slice::from_ref(&exact), &pinned)
                        .err(),
                    Some(VaultError::InvalidField)
                );
                assert_eq!(receiver, registry);
                let mut staged = registry.clone();
                staged.accept(&exact).unwrap();
                let epoch = Entry::from_cbor(
                    &staged
                        .append(epoch_kind(&[], None), Signer::Device(FIRST), &[&keys.first])
                        .unwrap(),
                )
                .unwrap();
                receiver.receive(&[exact, epoch], &pinned).unwrap();
                assert!(receiver.active(SECOND).is_none());
                assert_eq!(receiver.epoch(), 1);
            }
        }
    }

    #[test]
    fn a_revocation_or_recovery_replacement_without_a_following_epoch_is_refused() {
        let keys = keys();
        let mut registry = genesis_with_recovery(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let revoke = |signer, signing: &[&SigningKey]| {
            Entry::from_cbor(
                &registry
                    .clone()
                    .append(
                        EntryKind::RevokeDevice {
                            device: SECOND,
                            last: BTreeMap::new(),
                        },
                        signer,
                        signing,
                    )
                    .unwrap(),
            )
            .unwrap()
        };
        let bare = revoke(Signer::Device(FIRST), &[&keys.first]);
        let mut receiver = registry.clone();
        assert_eq!(
            receiver
                .receive(std::slice::from_ref(&bare), &BTreeMap::new())
                .err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(receiver, registry);
        let by_recovery = revoke(Signer::Recovery(keys.recovery_id), &[&keys.recovery]);
        assert_eq!(
            registry
                .clone()
                .receive(std::slice::from_ref(&by_recovery), &BTreeMap::new())
                .err(),
            Some(VaultError::InvalidField)
        );
        let mut staged = registry.clone();
        staged.accept(&by_recovery).unwrap();
        let epoch = Entry::from_cbor(
            &staged
                .append(
                    epoch_kind(&[], Some([0xbc; KEY_LEN])),
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap(),
        )
        .unwrap();
        let mut receiver = registry.clone();
        receiver
            .receive(&[by_recovery, epoch], &BTreeMap::new())
            .unwrap();
        assert!(receiver.active(SECOND).is_none());
        assert_eq!(receiver.epoch(), 1);
        let replaced = Entry::from_cbor(
            &registry
                .clone()
                .append(
                    EntryKind::SetRecovery {
                        recovery: Some(Box::new(next_recovery_info(&keys))),
                    },
                    Signer::Device(FIRST),
                    &[&keys.first, &keys.next_recovery],
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            registry
                .clone()
                .receive(std::slice::from_ref(&replaced), &BTreeMap::new())
                .err(),
            Some(VaultError::InvalidField)
        );
        let mut staged = registry.clone();
        staged.accept(&replaced).unwrap();
        let covered = Entry::from_cbor(
            &staged
                .append(
                    epoch_kind(&[SECOND], Some([0xbc; KEY_LEN])),
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap(),
        )
        .unwrap();
        registry
            .receive(&[replaced, covered], &BTreeMap::new())
            .unwrap();
        assert_eq!(
            registry.recovery().map(|recovery| recovery.id),
            Some(keys.next_recovery_id)
        );
        let (fresh, _) = genesis(&keys, LOCAL_SERVER);
        let first = Entry::from_cbor(
            &fresh
                .clone()
                .append(
                    EntryKind::SetRecovery {
                        recovery: Some(Box::new(recovery_info(&keys))),
                    },
                    Signer::Device(FIRST),
                    &[&keys.first, &keys.recovery],
                )
                .unwrap(),
        )
        .unwrap();
        fresh.clone().receive(&[first], &BTreeMap::new()).unwrap();
    }

    #[test]
    fn a_revocation_and_its_epoch_on_either_side_of_a_page_boundary_verify_together() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let base = registry.clone();
        let mut append = |kind| {
            Entry::from_cbor(
                &registry
                    .append(kind, Signer::Device(FIRST), &[&keys.first])
                    .unwrap(),
            )
            .unwrap()
        };
        let mut entries: Vec<Entry> = (0..255)
            .map(|_| append(epoch_kind(&[SECOND], None)))
            .collect();
        entries.push(append(EntryKind::RevokeDevice {
            device: SECOND,
            last: BTreeMap::new(),
        }));
        entries.push(append(epoch_kind(&[], None)));
        let (page, rest) = entries.split_at(256);
        let pinned = BTreeMap::new();
        let mut receiver = base.clone();
        assert_eq!(
            receiver.receive_page(page, &pinned, true).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(receiver, base);
        receiver.receive_page(page, &pinned, false).unwrap();
        let carried = receiver.clone();
        assert_eq!(
            receiver.receive_page(&[], &pinned, true).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(receiver, carried);
        receiver.receive_page(rest, &pinned, true).unwrap();
        assert!(receiver.active(SECOND).is_none());
        assert_eq!(receiver.epoch(), 256);
        assert_eq!(receiver, registry);
    }

    fn identity_rotation(registry: &mut Registry, keys: &Keys) -> [Entry; 2] {
        [
            registry
                .append(
                    EntryKind::AddDevice {
                        device: THIRD,
                        key: keys.third.verifying_key(),
                        encryption: Some(dek(0x43)),
                        via: Via::PasswordCredential,
                        browser: false,
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap(),
            registry
                .append(
                    EntryKind::ReplaceDevice {
                        old: FIRST,
                        new: THIRD,
                        last: BTreeMap::new(),
                    },
                    Signer::Device(THIRD),
                    &[&keys.third, &keys.first],
                )
                .unwrap(),
        ]
        .map(|bytes| Entry::from_cbor(&bytes).unwrap())
    }

    #[test]
    fn an_epoch_then_its_signers_identity_rotation_verify_in_one_batch() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let base = registry.clone();
        let epoch = Entry::from_cbor(
            &registry
                .append(
                    epoch_kind(&[SECOND], None),
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap(),
        )
        .unwrap();
        let [added, replaced] = identity_rotation(&mut registry, &keys);
        let pinned = BTreeMap::new();
        let mut split = base.clone();
        split
            .receive(std::slice::from_ref(&epoch), &pinned)
            .unwrap();
        split
            .receive(&[added.clone(), replaced.clone()], &pinned)
            .unwrap();
        assert_eq!(split, registry);
        let mut batch = base.clone();
        batch.receive(&[epoch, added, replaced], &pinned).unwrap();
        assert_eq!(batch, registry);
        assert!(batch.active(FIRST).is_none());
        assert!(batch.active(THIRD).is_some());
        assert_eq!(batch.epoch(), 1);
    }

    #[test]
    fn a_replaced_identity_cannot_sign_an_epoch_before_or_within_the_batch() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let base = registry.clone();
        let pinned = BTreeMap::new();
        let rotation = identity_rotation(&mut registry, &keys);
        let late = Entry::from_cbor(&registry.signed_unchecked(
            epoch_kind(&[SECOND, THIRD], None),
            Signer::Device(FIRST),
            &[&keys.first],
        ))
        .unwrap();
        let mut receiver = base.clone();
        assert_eq!(
            receiver
                .receive(
                    &[rotation[0].clone(), rotation[1].clone(), late.clone()],
                    &pinned
                )
                .err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(receiver, base);
        receiver.receive(&rotation, &pinned).unwrap();
        let replaced = receiver.clone();
        assert_eq!(
            receiver.receive(&[late], &pinned).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(receiver, replaced);
    }

    #[test]
    fn an_epoch_whose_signer_is_replaced_and_then_revoked_still_needs_a_new_epoch() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let base = registry.clone();
        let mut entries = vec![
            Entry::from_cbor(
                &registry
                    .append(
                        epoch_kind(&[SECOND], None),
                        Signer::Device(FIRST),
                        &[&keys.first],
                    )
                    .unwrap(),
            )
            .unwrap(),
        ];
        entries.extend(identity_rotation(&mut registry, &keys));
        entries.push(
            Entry::from_cbor(
                &registry
                    .append(
                        EntryKind::RevokeDevice {
                            device: THIRD,
                            last: BTreeMap::new(),
                        },
                        Signer::Device(SECOND),
                        &[&keys.second],
                    )
                    .unwrap(),
            )
            .unwrap(),
        );
        let pinned = BTreeMap::new();
        let mut receiver = base.clone();
        assert_eq!(
            receiver.receive(&entries, &pinned).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(receiver, base);
        let by_revoked = Entry::from_cbor(&registry.signed_unchecked(
            epoch_kind(&[SECOND], None),
            Signer::Device(THIRD),
            &[&keys.third],
        ))
        .unwrap();
        let mut refused = entries.clone();
        refused.push(by_revoked);
        assert_eq!(
            receiver.receive(&refused, &pinned).err(),
            Some(VaultError::UnknownSigner)
        );
        assert_eq!(receiver, base);
        entries.push(
            Entry::from_cbor(
                &registry
                    .append(
                        epoch_kind(&[], None),
                        Signer::Device(SECOND),
                        &[&keys.second],
                    )
                    .unwrap(),
            )
            .unwrap(),
        );
        receiver.receive(&entries, &pinned).unwrap();
        assert_eq!(receiver, registry);
        assert_eq!(receiver.epoch(), 2);
    }

    #[test]
    fn an_identity_replacement_must_carry_the_old_identitys_signature() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        registry
            .append(
                epoch_kind(&[SECOND], None),
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        let base = registry.clone();
        let added = Entry::from_cbor(
            &registry
                .append(
                    EntryKind::AddDevice {
                        device: THIRD,
                        key: keys.third.verifying_key(),
                        encryption: Some(dek(0x43)),
                        via: Via::PasswordCredential,
                        browser: false,
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .unwrap(),
        )
        .unwrap();
        let replace = EntryKind::ReplaceDevice {
            old: FIRST,
            new: THIRD,
            last: BTreeMap::new(),
        };
        let pinned = BTreeMap::new();
        for signing in [
            &[&keys.third, &keys.second][..],
            &[&keys.third][..],
            &[&keys.second, &keys.first][..],
        ] {
            let forged = Entry::from_cbor(&registry.signed_unchecked(
                replace.clone(),
                Signer::Device(THIRD),
                signing,
            ))
            .unwrap();
            let mut receiver = base.clone();
            assert!(receiver.receive(&[added.clone(), forged], &pinned).is_err());
            assert_eq!(receiver, base);
        }
    }

    #[test]
    fn commits_a_retired_device_wrote_beyond_its_final_counter_are_flagged() {
        let keys = keys();
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        registry
            .append(
                EntryKind::RevokeDevice {
                    device: SECOND,
                    last: BTreeMap::from([(PERSONAL, 3)]),
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        assert!(!registry.beyond_final(SECOND, PERSONAL, 3));
        assert!(registry.beyond_final(SECOND, PERSONAL, 4));
        assert!(registry.beyond_final(SECOND, WORK, 1));
        assert!(!registry.beyond_final(FIRST, PERSONAL, 99));
    }

    #[test]
    fn appending_uses_the_same_rules_as_verifying() {
        let keys = keys();
        let (mut registry, genesis) = genesis(&keys, LOCAL_SERVER);
        let mut stored = vec![genesis];
        let add = |registry: &mut Registry, byte: u8| {
            let mut id = [0xd0; ID_LEN];
            id[0] = byte;
            let key = SigningKey::from_seed(SymmetricKey::from_bytes([byte; KEY_LEN]));
            registry.append(
                EntryKind::AddDevice {
                    device: DeviceId(id),
                    key: key.verifying_key(),
                    encryption: Some(dek(byte)),
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
        };
        for index in 0..MAX_ACTIVE_DEVICES - 1 {
            stored.push(add(&mut registry, index as u8).unwrap());
        }
        let full = registry.clone();
        assert_eq!(
            Registry::from_entries(stored.iter().map(Vec::as_slice)).unwrap(),
            full
        );
        let over = add(&mut registry, 0xee).unwrap();
        assert!(!registry.within_cap());
        assert_eq!(
            add(&mut registry.clone(), 0xef).err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(
            registry
                .clone()
                .append(
                    EntryKind::VaultAdd {
                        vault: WORK,
                        kind: VaultKind::Personal,
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .err(),
            Some(VaultError::TooLarge)
        );
        let mut ended_over = stored.clone();
        ended_over.push(over.clone());
        assert_eq!(
            Registry::from_entries(ended_over.iter().map(Vec::as_slice)).err(),
            Some(VaultError::Tampered)
        );
        let over_entry = Entry::from_cbor(&over).unwrap();
        let mut receiver = full.clone();
        assert_eq!(
            receiver
                .receive(std::slice::from_ref(&over_entry), &BTreeMap::new())
                .err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(receiver, full);
        let mut id = [0xd0; ID_LEN];
        id[0] = 0xee;
        let replaced = registry
            .append(
                EntryKind::ReplaceDevice {
                    old: FIRST,
                    new: DeviceId(id),
                    last: BTreeMap::new(),
                },
                Signer::Device(DeviceId(id)),
                &[
                    &SigningKey::from_seed(SymmetricKey::from_bytes([0xee; KEY_LEN])),
                    &keys.first,
                ],
            )
            .unwrap();
        assert!(registry.within_cap());
        assert_eq!(registry.active_devices().count(), MAX_ACTIVE_DEVICES);
        receiver
            .receive(
                &[over_entry, Entry::from_cbor(&replaced).unwrap()],
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(receiver, registry);
        stored.extend([over, replaced]);
        assert_eq!(
            Registry::from_entries(stored.iter().map(Vec::as_slice)).unwrap(),
            registry
        );
    }

    #[test]
    fn a_server_pin_keeps_the_account_and_refuses_a_second_one() {
        let keys = keys();
        let (mut registry, genesis_bytes) = genesis(&keys, LOCAL_SERVER);
        let account = registry.account();
        let pinned = registry
            .append(
                EntryKind::Server {
                    url: SERVER_URL.to_owned(),
                    receipt_key: receipt_signing_key(),
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        assert_eq!(registry.account(), account);
        assert_eq!(registry.server(), SERVER_URL);
        assert_eq!(registry.receipt_key(), Some(receipt_signing_key()));
        assert!(!registry.is_local());
        let decoded = Entry::from_cbor(&genesis_bytes).unwrap();
        assert!(matches!(
            decoded.kind,
            EntryKind::Genesis { server, .. } if server == LOCAL_SERVER
        ));
        assert_eq!(
            registry
                .append(
                    EntryKind::Server {
                        url: "https://other.example/obsidian".to_owned(),
                        receipt_key: receipt_signing_key(),
                    },
                    Signer::Device(FIRST),
                    &[&keys.first],
                )
                .err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            Registry::from_entries([genesis_bytes.as_slice(), pinned.as_slice()].into_iter())
                .unwrap()
                .server(),
            SERVER_URL
        );
        let mut forged = Entry::from_cbor(&pinned).unwrap();
        forged.signatures[0] = Signature::from_bytes([7; SIGNATURE_LEN]);
        let mut fresh = genesis(&keys, LOCAL_SERVER).0;
        assert_eq!(fresh.accept(&forged).err(), Some(VaultError::Tampered));
        let wrong = fresh.signed_unchecked(
            EntryKind::Server {
                url: SERVER_URL.to_owned(),
                receipt_key: receipt_signing_key(),
            },
            Signer::Device(FIRST),
            &[&keys.second],
        );
        assert_eq!(
            fresh.accept(&Entry::from_cbor(&wrong).unwrap()).err(),
            Some(VaultError::Tampered)
        );
        for url in [
            "local",
            "http://sync.example.com/obsidian",
            "http://127.0.0.1.example.com",
            "https://",
            "https://user@sync.example.com/obsidian",
            "https://sync.example.com/obsidian?x",
            "https://sync.example.com/obsidian#x",
        ] {
            assert_eq!(
                fresh
                    .append(
                        EntryKind::Server {
                            url: url.to_owned(),
                            receipt_key: receipt_signing_key(),
                        },
                        Signer::Device(FIRST),
                        &[&keys.first],
                    )
                    .err(),
                Some(VaultError::InvalidField),
                "{url}"
            );
        }
        fresh
            .append(
                EntryKind::Server {
                    url: "https://[2001:db8::1]:8443/obsidian".to_owned(),
                    receipt_key: receipt_signing_key(),
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        genesis(&keys, LOCAL_SERVER)
            .0
            .append(
                EntryKind::Server {
                    url: "http://127.0.0.1:8080".to_owned(),
                    receipt_key: receipt_signing_key(),
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
    }

    #[test]
    fn a_pinned_registry_allows_signed_pairing_but_refuses_recovery() {
        let keys = keys();
        let mut registry = genesis_with_recovery(&keys, LOCAL_SERVER);
        registry
            .append(
                EntryKind::Server {
                    url: SERVER_URL.to_owned(),
                    receipt_key: receipt_signing_key(),
                },
                Signer::Device(FIRST),
                &[&keys.first],
            )
            .unwrap();
        let enrol = |registry: &Registry, via, by_recovery: bool| {
            registry.clone().append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via,
                    browser: false,
                },
                if by_recovery {
                    Signer::Recovery(keys.recovery_id)
                } else {
                    Signer::Device(FIRST)
                },
                if by_recovery {
                    vec![&keys.recovery]
                } else {
                    vec![&keys.first]
                }
                .as_slice(),
            )
        };
        assert_eq!(
            enrol(&registry, Via::Recovery, true).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            enrol(&registry, Via::Recovery, false).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            enrol(&registry, Via::Pairing, true).err(),
            Some(VaultError::UnknownSigner)
        );
        assert!(enrol(&registry, Via::Pairing, false).is_ok());
        assert!(enrol(&registry, Via::PasswordCredential, false).is_ok());
        let named = genesis_with_recovery(&keys, "https://sync.example.com");
        assert!(enrol(&named, Via::Pairing, false).is_ok());
        assert_eq!(
            enrol(&named, Via::Recovery, true).err(),
            Some(VaultError::InvalidField)
        );
        let mut recovered = genesis_with_recovery(&keys, LOCAL_SERVER);
        recovered
            .append(
                EntryKind::AddDevice {
                    device: SECOND,
                    key: keys.second.verifying_key(),
                    encryption: Some(dek(0x42)),
                    via: Via::Recovery,
                    browser: false,
                },
                Signer::Recovery(keys.recovery_id),
                &[&keys.recovery],
            )
            .unwrap();
        let listed: Vec<_> = recovered
            .listed_devices()
            .into_iter()
            .map(|listed| (listed.device, listed.joined, listed.revoked))
            .collect();
        assert_eq!(
            listed,
            vec![(FIRST, None, None), (SECOND, Some(Via::Recovery), None)]
        );
    }

    #[test]
    fn an_entry_reports_the_devices_it_continues_and_no_renewal() {
        let keys = keys();
        let id = |byte| DeviceId([byte; ID_LEN]);
        let key = |byte| SigningKey::from_seed(SymmetricKey::from_bytes([byte; KEY_LEN]));
        let (mut registry, genesis) = genesis(&keys, LOCAL_SERVER);
        let mut entries = vec![genesis];
        let mut append = |kind, signer, signers: &[&SigningKey]| {
            entries.push(
                registry
                    .append(kind, Signer::Device(signer), signers)
                    .unwrap(),
            );
            let opened = Registry::from_entries(entries.iter().map(Vec::as_slice)).unwrap();
            assert_eq!(opened.listed_devices(), registry.listed_devices());
            opened
        };
        let added = |device: u8, via| EntryKind::AddDevice {
            device: id(device),
            key: key(device).verifying_key(),
            encryption: Some(dek(device)),
            via,
            browser: false,
        };
        let replaced = |old, new| EntryKind::ReplaceDevice {
            old,
            new,
            last: BTreeMap::new(),
        };
        let continues = |registry: &Registry| -> Vec<_> {
            let listed = registry.listed_devices().into_iter();
            listed
                .filter(|listed| !listed.continues.is_empty())
                .map(|listed| (listed.device, listed.continues))
                .collect()
        };
        append(added(0x50, Via::PasswordCredential), FIRST, &[&keys.first]);
        append(added(0x60, Via::Pairing), FIRST, &[&keys.first]);
        append(added(0x61, Via::DeviceCredential), id(0x60), &[&key(0x60)]);
        append(
            replaced(id(0x60), id(0x61)),
            id(0x61),
            &[&key(0x61), &key(0x60)],
        );
        append(
            added(0x51, Via::PasswordCredential),
            id(0x50),
            &[&key(0x50)],
        );
        let renewed = append(
            replaced(id(0x50), id(0x51)),
            id(0x51),
            &[&key(0x51), &key(0x50)],
        );
        assert_eq!(continues(&renewed), []);
        let listed = renewed.listed_devices();
        let shown = listed.iter().find(|it| it.device == id(0x51)).unwrap();
        assert_eq!(
            (shown.joined, shown.added),
            (Some(Via::PasswordCredential), 1)
        );

        let old = |device, joined, via, added, revoked| ListedDevice {
            device,
            joined,
            via,
            added,
            revoked: Some(revoked),
            continues: Vec::new(),
        };
        let paired = old(
            id(0x61),
            Some(Via::Pairing),
            Some(Via::DeviceCredential),
            2,
            7,
        );
        let taken = append(
            replaced(id(0x61), id(0x51)),
            id(0x51),
            &[&key(0x51), &key(0x61)],
        );
        assert_eq!(continues(&taken), [(id(0x51), vec![paired.clone()])]);
        let first = old(FIRST, None, None, 0, 8);
        let taken = append(
            replaced(FIRST, id(0x51)),
            id(0x51),
            &[&key(0x51), &keys.first],
        );
        assert_eq!(continues(&taken), [(id(0x51), vec![first, paired])]);
    }

    #[test]
    fn only_unused_password_joins_of_a_real_device_are_sign_in_identities() {
        let keys = keys();
        let id = |byte| DeviceId([byte; ID_LEN]);
        let key = |byte| SigningKey::from_seed(SymmetricKey::from_bytes([byte; KEY_LEN]));
        let (mut registry, _) = genesis(&keys, LOCAL_SERVER);
        paired(&mut registry, &keys);
        let join = |registry: &mut Registry, device: u8, adder: DeviceId, signer: &SigningKey| {
            registry
                .append(
                    EntryKind::AddDevice {
                        device: id(device),
                        key: key(device).verifying_key(),
                        encryption: Some(dek(device)),
                        via: Via::PasswordCredential,
                        browser: false,
                    },
                    Signer::Device(adder),
                    &[signer],
                )
                .unwrap();
        };
        let replace = |registry: &mut Registry, (old, new): (DeviceId, u8), signer: &SigningKey| {
            registry
                .append(
                    EntryKind::ReplaceDevice {
                        old,
                        new: id(new),
                        last: BTreeMap::new(),
                    },
                    Signer::Device(id(new)),
                    &[&key(new), signer],
                )
                .unwrap();
        };
        let found = |registry: &Registry| -> Vec<DeviceId> {
            registry
                .active_devices()
                .filter(|device| registry.joined_as_sign_in_identity(*device))
                .collect()
        };
        assert_eq!(found(&registry), []);
        let mut rotated = registry.clone();
        join(&mut rotated, 0x50, FIRST, &keys.first);
        replace(&mut rotated, (FIRST, 0x50), &keys.first);
        join(&mut rotated, 0x51, id(0x50), &key(0x50));
        assert_eq!(found(&rotated), [id(0x51)]);
        assert!(!rotated.signed_in_with_an_identity());
        join(&mut registry, 0x51, FIRST, &keys.first);
        assert_eq!(found(&registry), [id(0x51)]);
        assert!(!registry.signed_in_with_an_identity());
        join(&mut registry, 0x52, id(0x51), &key(0x51));
        assert_eq!(found(&registry), [id(0x51)]);
        assert!(registry.signed_in_with_an_identity());
        join(&mut registry, 0x53, id(0x52), &key(0x52));
        assert_eq!(found(&registry), [id(0x51)]);
        join(&mut registry, 0x54, id(0x52), &key(0x52));
        replace(&mut registry, (id(0x52), 0x54), &key(0x52));
        assert_eq!(found(&registry), [id(0x51)]);
        join(&mut registry, 0x55, id(0x54), &key(0x54));
        assert_eq!(found(&registry), [id(0x51), id(0x55)]);

        join(&mut registry, 0x56, id(0x51), &key(0x51));
        replace(&mut registry, (id(0x56), 0x51), &key(0x56));
        assert_eq!(found(&registry), [id(0x51), id(0x55)]);
        replace(&mut registry, (FIRST, 0x51), &keys.first);
        assert_eq!(found(&registry), [id(0x51), id(0x55)]);
        registry
            .append(
                EntryKind::RevokeDevice {
                    device: id(0x51),
                    last: BTreeMap::new(),
                },
                Signer::Device(SECOND),
                &[&keys.second],
            )
            .unwrap();
        assert!(registry.signed_in_with_an_identity());
        assert_eq!(found(&registry), [id(0x55)]);
    }

    #[test]
    fn the_recovery_setter_follows_the_key_and_sign_up_settles_the_first_one() {
        let keys = keys();
        let server = || EntryKind::Server {
            url: "https://vault.example".to_owned(),
            receipt_key: keys.third.verifying_key(),
        };
        let link = |registry: &mut Registry, device, key: &SigningKey| {
            registry
                .append(server(), Signer::Device(device), &[key])
                .unwrap();
        };
        assert_eq!(genesis(&keys, LOCAL_SERVER).0.recovery_setter(), None);
        let mut registry = genesis_with_recovery(&keys, LOCAL_SERVER);
        assert_eq!(registry.recovery_setter(), Some(FIRST));
        let mut signed_up = registry.clone();
        link(&mut signed_up, FIRST, &keys.first);
        assert_eq!(signed_up.recovery_setter(), None);

        registry
            .append(
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(next_recovery_info(&keys))),
                },
                Signer::Device(FIRST),
                &[&keys.first, &keys.next_recovery],
            )
            .unwrap();
        paired(&mut registry, &keys);
        registry
            .append(
                EntryKind::ReplaceDevice {
                    old: FIRST,
                    new: SECOND,
                    last: BTreeMap::new(),
                },
                Signer::Device(SECOND),
                &[&keys.second, &keys.first],
            )
            .unwrap();
        assert_eq!(registry.recovery_setter(), Some(SECOND));
        registry
            .append(
                epoch_kind(&[], Some([0xbc; KEY_LEN])),
                Signer::Device(SECOND),
                &[&keys.second],
            )
            .unwrap();
        link(&mut registry, SECOND, &keys.second);
        assert_eq!(registry.recovery_setter(), Some(SECOND));
    }
}
