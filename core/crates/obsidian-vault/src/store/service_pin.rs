use std::collections::BTreeMap;

use obsidian_account::AccountId;
use obsidian_keys::{KeyError, MAX_SCOPE_VAULTS, ServiceAccountGrant, ServiceAccountPin};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::commit::Commit;
use crate::registry::{Hash, Registry};
use crate::{ID_LEN, VaultError, VaultId};

const SERVICE_PIN_VERSION: u64 = 1;
pub const MAX_SERVICE_PIN_LEN: usize = 24 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePin {
    issuer: AccountId,
    pub(super) grants: ServiceAccountPin,
    registry: (u64, Hash),
    vaults: BTreeMap<VaultId, (u64, u64, Hash)>,
}

impl ServicePin {
    pub(super) fn new(
        grant: &ServiceAccountGrant,
        registry: &Registry,
        now: u64,
    ) -> Result<Self, VaultError> {
        Ok(Self {
            issuer: grant.issuer(),
            grants: ServiceAccountPin::new(grant, now)?,
            registry: registry.head(),
            vaults: BTreeMap::new(),
        })
    }

    pub fn belongs_to(&self, grant: &ServiceAccountGrant) -> bool {
        self.issuer == grant.issuer() && self.grants.account() == grant.account()
    }

    pub(super) fn receive_registry(&mut self, registry: &Registry) -> Result<(), VaultError> {
        let (seq, hash) = self.registry;
        if registry.head().0 < seq {
            return Err(VaultError::Rollback);
        }
        if registry.hash_at(seq) != Some(hash) {
            return Err(VaultError::Fork);
        }
        self.registry = registry.head();
        Ok(())
    }

    pub(super) fn check_commit(&self, commit: &Commit) -> Result<(), VaultError> {
        let header = commit.header();
        match self.vaults.get(&header.vault) {
            Some(&(epoch, seq, _)) if header.epoch < epoch || header.seq < seq => {
                Err(VaultError::Rollback)
            }
            Some(&(_, seq, hash)) if header.seq == seq && commit.hash() != hash => {
                Err(VaultError::Fork)
            }
            None if self.vaults.len() >= MAX_SCOPE_VAULTS => Err(VaultError::TooLarge),
            _ => Ok(()),
        }
    }

    pub(super) fn accept_commit(&mut self, commit: &Commit) {
        let header = commit.header();
        self.vaults
            .insert(header.vault, (header.epoch, header.seq, commit.hash()));
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireServicePin {
            v: SERVICE_PIN_VERSION,
            grants: ByteBuf::from(self.grants.to_cbor()),
            issuer: ByteArray::new(self.issuer.0),
            vaults: self
                .vaults
                .iter()
                .map(|(vault, &(epoch, seq, hash))| WireCommitHead {
                    seq,
                    hash: ByteArray::new(hash),
                    epoch,
                    vault: ByteArray::new(vault.0),
                })
                .collect(),
            registry: WireRegistryHead {
                seq: self.registry.0,
                hash: ByteArray::new(self.registry.1),
            },
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireServicePin = decode_canonical(bytes, MAX_SERVICE_PIN_LEN)?;
        if wire.v != SERVICE_PIN_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        if wire.vaults.len() > MAX_SCOPE_VAULTS
            || wire
                .vaults
                .windows(2)
                .any(|pair| pair[0].vault.as_slice() >= pair[1].vault.as_slice())
        {
            return Err(VaultError::InvalidField);
        }
        Ok(Self {
            issuer: AccountId(wire.issuer.into_array()),
            grants: ServiceAccountPin::from_cbor(&wire.grants)?,
            registry: (wire.registry.seq, wire.registry.hash.into_array()),
            vaults: wire
                .vaults
                .into_iter()
                .map(|head| {
                    (
                        VaultId(head.vault.into_array()),
                        (head.epoch, head.seq, head.hash.into_array()),
                    )
                })
                .collect(),
        })
    }
}

pub(super) fn pin_refusal(error: KeyError) -> VaultError {
    match error {
        KeyError::StaleMembership | KeyError::EpochRollback | KeyError::ClockRollback => {
            VaultError::Rollback
        }
        KeyError::ForkedMembership => VaultError::Fork,
        error => error.into(),
    }
}

#[derive(Serialize, Deserialize)]
struct WireServicePin {
    v: u64,
    grants: ByteBuf,
    issuer: ByteArray<ID_LEN>,
    vaults: Vec<WireCommitHead>,
    registry: WireRegistryHead,
}

#[derive(Serialize, Deserialize)]
struct WireCommitHead {
    seq: u64,
    hash: ByteArray<32>,
    epoch: u64,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireRegistryHead {
    seq: u64,
    hash: ByteArray<32>,
}
