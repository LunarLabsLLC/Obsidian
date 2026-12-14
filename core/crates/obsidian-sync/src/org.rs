use data_encoding::HEXLOWER;
use obsidian_keys::{OrgCreation, OrgId, OrgPolicy};
use obsidian_vault::VaultStore;

use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

pub fn create_request(
    client: &Client,
    store: &VaultStore,
    creation: &OrgCreation,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CreateOrg,
        "/orgs",
        stamp,
        creation.to_cbor(),
    )
}

pub fn roster_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadOrgRoster,
        &format!("/orgs/{}/members", HEXLOWER.encode(&org.0)),
        stamp,
        Vec::new(),
    )
}

pub fn policy_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadOrgPolicy,
        &format!("/orgs/{}/policy/server", HEXLOWER.encode(&org.0)),
        stamp,
        Vec::new(),
    )
}

pub fn put_policy(
    client: &Client,
    store: &VaultStore,
    policy: &OrgPolicy,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::WriteOrgPolicy,
        &format!("/orgs/{}/policy/server", HEXLOWER.encode(&policy.org().0)),
        stamp,
        policy.to_cbor(),
    )
}
