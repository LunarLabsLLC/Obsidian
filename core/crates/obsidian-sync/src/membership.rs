use data_encoding::HEXLOWER;
use obsidian_keys::{MembershipEntry, ShareGrant};
use obsidian_vault::{VaultId, VaultStore};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::api::WIRE_VERSION;
use crate::cbor::{decode_canonical, encode};
use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub const MAX_MEMBERSHIP_BATCH_ENTRIES: usize = 256;
pub const MAX_MEMBERSHIP_BATCH_LEN: usize = 160 * 1024;
pub const MAX_GRANT_BATCH_GRANTS: usize = 256;
pub const MAX_GRANT_BATCH_LEN: usize = 400 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipBatch {
    pub entries: Vec<MembershipEntry>,
}

impl MembershipBatch {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        if self.entries.len() > MAX_MEMBERSHIP_BATCH_ENTRIES {
            return Err(SyncError::TooLarge);
        }
        let bytes = encode(&WireMembershipBatch {
            v: WIRE_VERSION,
            entries: self
                .entries
                .iter()
                .map(|entry| ByteBuf::from(entry.to_cbor()))
                .collect(),
        });
        if bytes.len() > MAX_MEMBERSHIP_BATCH_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireMembershipBatch = decode_canonical(bytes, MAX_MEMBERSHIP_BATCH_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.entries.len() > MAX_MEMBERSHIP_BATCH_ENTRIES {
            return Err(SyncError::TooLarge);
        }
        let entries = wire
            .entries
            .iter()
            .map(|entry| MembershipEntry::from_cbor(entry).map_err(|_| SyncError::InvalidField))
            .collect::<Result<_, _>>()?;
        Ok(Self { entries })
    }
}

#[derive(Serialize, Deserialize)]
struct WireMembershipBatch {
    v: u64,
    entries: Vec<ByteBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantBatch {
    pub grants: Vec<ShareGrant>,
}

impl GrantBatch {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        if self.grants.len() > MAX_GRANT_BATCH_GRANTS {
            return Err(SyncError::TooLarge);
        }
        let bytes = encode(&WireGrantBatch {
            v: WIRE_VERSION,
            grants: self
                .grants
                .iter()
                .map(|grant| ByteBuf::from(grant.to_cbor()))
                .collect(),
        });
        if bytes.len() > MAX_GRANT_BATCH_LEN {
            return Err(SyncError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireGrantBatch = decode_canonical(bytes, MAX_GRANT_BATCH_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.grants.len() > MAX_GRANT_BATCH_GRANTS {
            return Err(SyncError::TooLarge);
        }
        let grants = wire
            .grants
            .iter()
            .map(|grant| ShareGrant::from_cbor(grant).map_err(|_| SyncError::InvalidField))
            .collect::<Result<_, _>>()?;
        Ok(Self { grants })
    }
}

#[derive(Serialize, Deserialize)]
struct WireGrantBatch {
    v: u64,
    grants: Vec<ByteBuf>,
}

pub fn append_request(
    client: &Client,
    store: &VaultStore,
    vault: VaultId,
    batch: &MembershipBatch,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::AppendMembership,
        &format!("/vaults/{}/membership", HEXLOWER.encode(&vault.0)),
        stamp,
        batch.to_cbor()?,
    )
}

pub fn read_request(
    client: &Client,
    store: &VaultStore,
    vault: VaultId,
    after: Option<u64>,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let path = match after {
        Some(seq) => format!(
            "/vaults/{}/membership?after={seq}",
            HEXLOWER.encode(&vault.0)
        ),
        None => format!("/vaults/{}/membership", HEXLOWER.encode(&vault.0)),
    };
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadMembership,
        &path,
        stamp,
        Vec::new(),
    )
}

pub fn store_grants_request(
    client: &Client,
    store: &VaultStore,
    vault: VaultId,
    batch: &GrantBatch,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::StoreVaultGrants,
        &format!("/vaults/{}/grants", HEXLOWER.encode(&vault.0)),
        stamp,
        batch.to_cbor()?,
    )
}

pub fn read_grant_request(
    client: &Client,
    store: &VaultStore,
    vault: VaultId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadVaultGrant,
        &format!("/vaults/{}/grant", HEXLOWER.encode(&vault.0)),
        stamp,
        Vec::new(),
    )
}
