use data_encoding::HEXLOWER;
use obsidian_crypto::{PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SignatureAlgorithm, Suite};
use obsidian_keys::{
    IdentityPublic, MAX_SERVICE_WRITE_LEN, ServiceAccountGrant, ServiceTokenId, ServiceWrite,
    ServiceWriteId, VerifiedIdentity,
};
use obsidian_vault::{ID_LEN, VaultId, VaultStore};
use percent_encoding::utf8_percent_encode;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::api::WIRE_VERSION;
use crate::cbor::{decode_canonical, encode};
use crate::client::{Operation, vault_path};
use crate::pairing_session::QUERY_VALUE;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub const MAX_SERVICE_GRANT_LIFETIME_SECS: u64 = 366 * 24 * 60 * 60;
pub const SERVICE_GRANT_REVOKED_CODE: &str = "service-grant-revoked";
pub const SERVICE_GRANT_EXPIRED_CODE: &str = "service-grant-expired";

pub const MAX_ACTIVE_SERVICE_GRANTS: usize = 64;
pub const MAX_PENDING_SERVICE_WRITES: usize = 16;
const MAX_REVOKED_GRANT_LEN: usize = 300 * 1024;
const MAX_PENDING_WRITES_LEN: usize = MAX_PENDING_SERVICE_WRITES * (MAX_SERVICE_WRITE_LEN + 8192);
const MAX_SETTLED_WRITES_LEN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveServiceGrant {
    pub grant: ServiceAccountGrant,
    pub service: Option<VerifiedIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedServiceGrant {
    pub grant: ServiceAccountGrant,
    pub live: Vec<LiveServiceGrant>,
}

impl RevokedServiceGrant {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireRevokedServiceGrant {
            v: WIRE_VERSION,
            live: self.live.iter().map(LiveServiceGrant::wire).collect(),
            grant: ByteBuf::from(self.grant.to_cbor()),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireRevokedServiceGrant = decode_canonical(bytes, MAX_REVOKED_GRANT_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.live.len() > MAX_ACTIVE_SERVICE_GRANTS {
            return Err(SyncError::TooLarge);
        }
        Ok(Self {
            grant: ServiceAccountGrant::from_cbor(&wire.grant)
                .map_err(|_| SyncError::InvalidField)?,
            live: wire
                .live
                .iter()
                .map(LiveServiceGrant::from_wire)
                .collect::<Result<_, _>>()?,
        })
    }
}

impl LiveServiceGrant {
    fn wire(&self) -> WireLiveServiceGrant {
        WireLiveServiceGrant {
            keys: self.service.as_ref().map(|service| WireServiceKeys {
                ask: ByteArray::new(service.keys().ask().to_bytes()),
                uek: ByteArray::new(service.keys().uek().to_bytes()),
            }),
            grant: ByteBuf::from(self.grant.to_cbor()),
        }
    }

    fn from_wire(wire: &WireLiveServiceGrant) -> Result<Self, SyncError> {
        let grant =
            ServiceAccountGrant::from_cbor(&wire.grant).map_err(|_| SyncError::InvalidField)?;
        let service = wire
            .keys
            .as_ref()
            .map(|keys| {
                IdentityPublic::from_bytes(
                    keys.uek.into_array(),
                    &keys.ask,
                    (Suite::Two.id(), SignatureAlgorithm::Ed25519.id()),
                )
                .map(|keys| VerifiedIdentity::registered(grant.account(), keys))
                .map_err(|_| SyncError::InvalidField)
            })
            .transpose()?;
        Ok(Self { grant, service })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingServiceWrite {
    pub live: LiveServiceGrant,
    pub write: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingServiceWrites(pub Vec<PendingServiceWrite>);

impl PendingServiceWrites {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WirePendingWrites {
            v: WIRE_VERSION,
            writes: self
                .0
                .iter()
                .map(|pending| WirePendingWrite {
                    live: pending.live.wire(),
                    write: ByteBuf::from(pending.write.clone()),
                })
                .collect(),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WirePendingWrites = decode_canonical(bytes, MAX_PENDING_WRITES_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        wire.writes
            .into_iter()
            .map(|pending| {
                Ok(PendingServiceWrite {
                    live: LiveServiceGrant::from_wire(&pending.live)?,
                    write: pending.write.into_vec(),
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettledServiceWrites {
    pub applied: Vec<ServiceWriteId>,
    pub refused: Vec<ServiceWriteId>,
}

impl SettledServiceWrites {
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty() && self.refused.is_empty()
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        let wire = |ids: &[ServiceWriteId]| ids.iter().map(|id| ByteArray::new(id.0)).collect();
        encode(&WireSettledWrites {
            v: WIRE_VERSION,
            applied: wire(&self.applied),
            refused: wire(&self.refused),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireSettledWrites = decode_canonical(bytes, MAX_SETTLED_WRITES_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.applied.len() + wire.refused.len() > MAX_PENDING_SERVICE_WRITES {
            return Err(SyncError::TooLarge);
        }
        let ids = |ids: Vec<ByteArray<ID_LEN>>| {
            ids.into_iter()
                .map(|id| ServiceWriteId(id.into_array()))
                .collect()
        };
        Ok(Self {
            applied: ids(wire.applied),
            refused: ids(wire.refused),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WirePendingWrite {
    live: WireLiveServiceGrant,
    write: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WirePendingWrites {
    v: u64,
    writes: Vec<WirePendingWrite>,
}

#[derive(Serialize, Deserialize)]
struct WireSettledWrites {
    v: u64,
    applied: Vec<ByteArray<ID_LEN>>,
    refused: Vec<ByteArray<ID_LEN>>,
}

#[derive(Serialize, Deserialize)]
struct WireRevokedServiceGrant {
    v: u64,
    live: Vec<WireLiveServiceGrant>,
    grant: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireLiveServiceGrant {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keys: Option<WireServiceKeys>,
    grant: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireServiceKeys {
    ask: ByteArray<PUBLIC_KEY_LEN>,
    uek: ByteArray<SEALING_PUBLIC_KEY_LEN>,
}

pub fn create_grant(
    client: &Client,
    store: &VaultStore,
    grant: &ServiceAccountGrant,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CreateServiceGrant,
        "/service-accounts/grants",
        stamp,
        grant.to_cbor(),
    )
}

pub fn read_grant(
    client: &Client,
    store: &VaultStore,
    token: ServiceTokenId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadServiceGrant,
        &format!("/service-accounts/grants/{}", HEXLOWER.encode(&token.0)),
        stamp,
        Vec::new(),
    )
}

pub fn revoke_grant(
    client: &Client,
    store: &VaultStore,
    token: ServiceTokenId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RevokeServiceGrant,
        &format!(
            "/service-accounts/grants/{}/revoke",
            HEXLOWER.encode(&token.0)
        ),
        stamp,
        Vec::new(),
    )
}

pub fn store_write(
    client: &Client,
    store: &VaultStore,
    write: &ServiceWrite,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::StoreServiceWrite,
        &format!(
            "/service-accounts/grants/{}/writes",
            HEXLOWER.encode(&write.token_id().0)
        ),
        stamp,
        write.to_cbor(),
    )
}

pub fn list_writes(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListServiceWrites,
        "/service-accounts/writes",
        stamp,
        Vec::new(),
    )
}

pub fn settle_writes(
    client: &Client,
    store: &VaultStore,
    settled: &SettledServiceWrites,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::SettleServiceWrites,
        "/service-accounts/writes/settled",
        stamp,
        settled.to_cbor(),
    )
}

pub fn read_registry(
    client: &Client,
    store: &VaultStore,
    token: ServiceTokenId,
    after: Option<u64>,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let mut path = format!(
        "/service-accounts/grants/{}/registry",
        HEXLOWER.encode(&token.0)
    );
    if let Some(after) = after {
        path.push_str(&format!("?after={after}"));
    }
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadServiceRegistry,
        &path,
        stamp,
        Vec::new(),
    )
}

pub fn read_snapshot(
    client: &Client,
    store: &VaultStore,
    token: ServiceTokenId,
    vault: VaultId,
    page: Option<&str>,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let mut path = format!(
        "/service-accounts/grants/{}/vaults/{}/snapshot",
        HEXLOWER.encode(&token.0),
        vault_path(vault)
    );
    if let Some(page) = page {
        path.push_str("?page=");
        path.push_str(&utf8_percent_encode(page, QUERY_VALUE).to_string());
    }
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadServiceSnapshot,
        &path,
        stamp,
        Vec::new(),
    )
}
