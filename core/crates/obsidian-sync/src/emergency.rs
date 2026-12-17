use data_encoding::HEXLOWER;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId};
use obsidian_vault::{VaultId, VaultStore};
use percent_encoding::utf8_percent_encode;

use crate::client::{Operation, vault_path};
use crate::pairing_session::QUERY_VALUE;
use crate::{
    Client, ClientRequest, Hash, RequestStamp, ServerReceipt, SnapshotPageResponse, SyncError,
};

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

pub fn read_registry(
    client: &Client,
    store: &VaultStore,
    grant: EmergencyGrantId,
    after: Option<u64>,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let mut path = format!("/emergency/grants/{}/registry", HEXLOWER.encode(&grant.0));
    if let Some(after) = after {
        path.push_str(&format!("?after={after}"));
    }
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadEmergencyRegistry,
        &path,
        stamp,
        Vec::new(),
    )
}

pub fn read_snapshot(
    client: &Client,
    store: &VaultStore,
    grant: EmergencyGrantId,
    vault: VaultId,
    page: Option<&str>,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    let mut path = format!(
        "/emergency/grants/{}/vaults/{}/snapshot",
        HEXLOWER.encode(&grant.0),
        vault_path(vault)
    );
    if let Some(page) = page {
        path.push_str("?page=");
        path.push_str(&utf8_percent_encode(page, QUERY_VALUE).to_string());
    }
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadEmergencySnapshot,
        &path,
        stamp,
        Vec::new(),
    )
}

pub fn verify_snapshot_page(
    client: &Client,
    request: &ClientRequest,
    vault: VaultId,
    bytes: &[u8],
) -> Result<(SnapshotPageResponse, (u64, Hash)), SyncError> {
    let response = SnapshotPageResponse::from_cbor(bytes)?;
    let receipt = ServerReceipt::from_cbor(&response.receipt)?;
    client.verify_receipt(request, &receipt)?;
    let [head] = receipt.vaults.as_slice() else {
        return Err(SyncError::Tampered);
    };
    if head.vault != vault || (response.next_page.is_some() && response.records.is_empty()) {
        return Err(SyncError::Tampered);
    }
    let head = (head.seq, head.hash);
    Ok((response, head))
}
