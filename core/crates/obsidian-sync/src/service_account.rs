use data_encoding::HEXLOWER;
use obsidian_keys::{ServiceAccountGrant, ServiceTokenId};
use obsidian_vault::{VaultId, VaultStore};
use percent_encoding::utf8_percent_encode;

use crate::client::{Operation, vault_path};
use crate::pairing_session::QUERY_VALUE;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub const MAX_SERVICE_GRANT_LIFETIME_SECS: u64 = 366 * 24 * 60 * 60;
pub const SERVICE_GRANT_REVOKED_CODE: &str = "service-grant-revoked";
pub const SERVICE_GRANT_EXPIRED_CODE: &str = "service-grant-expired";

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
