use data_encoding::HEXLOWER;
use obsidian_keys::{ServiceAccountGrant, ServiceTokenId};
use obsidian_vault::VaultStore;

use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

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
