use data_encoding::HEXLOWER;
use obsidian_crypto::{PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SignatureAlgorithm, Suite};
use obsidian_keys::{IdentityPublic, ServiceAccountGrant, ServiceTokenId, VerifiedIdentity};
use obsidian_vault::{VaultId, VaultStore};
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
const MAX_REVOKED_GRANT_LEN: usize = 300 * 1024;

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
            live: self
                .live
                .iter()
                .map(|live| WireLiveServiceGrant {
                    keys: live.service.as_ref().map(|service| WireServiceKeys {
                        ask: ByteArray::new(service.keys().ask().to_bytes()),
                        uek: ByteArray::new(service.keys().uek().to_bytes()),
                    }),
                    grant: ByteBuf::from(live.grant.to_cbor()),
                })
                .collect(),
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
        let grant = |bytes: &ByteBuf| {
            ServiceAccountGrant::from_cbor(bytes).map_err(|_| SyncError::InvalidField)
        };
        Ok(Self {
            grant: grant(&wire.grant)?,
            live: wire
                .live
                .iter()
                .map(|live| {
                    let grant = grant(&live.grant)?;
                    let service = live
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
                    Ok(LiveServiceGrant { grant, service })
                })
                .collect::<Result<_, SyncError>>()?,
        })
    }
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
