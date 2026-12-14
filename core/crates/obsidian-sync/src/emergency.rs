use data_encoding::HEXLOWER;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId};
use obsidian_vault::VaultStore;

use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub fn create_grant(
    client: &Client,
    store: &VaultStore,
    grant: &EmergencyGrant,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CreateEmergencyGrant,
        "/emergency/grants",
        stamp,
        grant.to_cbor(),
    )
}

pub fn request_access(
    client: &Client,
    store: &VaultStore,
    grant: EmergencyGrantId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RequestEmergencyAccess,
        &format!("/emergency/grants/{}/request", HEXLOWER.encode(&grant.0)),
        stamp,
        Vec::new(),
    )
}

pub fn deny_access(
    client: &Client,
    store: &VaultStore,
    grant: EmergencyGrantId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::DenyEmergencyAccess,
        &format!("/emergency/grants/{}/deny", HEXLOWER.encode(&grant.0)),
        stamp,
        Vec::new(),
    )
}

pub fn release_grant(
    client: &Client,
    store: &VaultStore,
    grant: EmergencyGrantId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReleaseEmergencyGrant,
        &format!("/emergency/grants/{}/release", HEXLOWER.encode(&grant.0)),
        stamp,
        Vec::new(),
    )
}

pub fn revoke_grant(
    client: &Client,
    store: &VaultStore,
    grant: EmergencyGrantId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RevokeEmergencyGrant,
        &format!("/emergency/grants/{}/revoke", HEXLOWER.encode(&grant.0)),
        stamp,
        Vec::new(),
    )
}
