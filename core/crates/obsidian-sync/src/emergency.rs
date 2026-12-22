use data_encoding::HEXLOWER;
use obsidian_keys::EmergencyGrant;
pub use obsidian_keys::EmergencyGrantId;
use obsidian_vault::{VaultId, VaultStore};
use percent_encoding::utf8_percent_encode;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::api::WIRE_VERSION;
use crate::cbor::{decode_canonical, encode};
use crate::client::{Operation, vault_path};
use crate::pairing_session::QUERY_VALUE;
use crate::session::{HttpRequest, Session, SessionError, Transport, refused, stamp};
use crate::{
    Client, ClientRequest, Hash, RequestStamp, ServerReceipt, SnapshotPageResponse, SyncError,
};

pub const MAX_EMERGENCY_REQUESTS: usize = 16;
const MAX_EMERGENCY_REQUESTS_LEN: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmergencyRequest {
    pub grant: EmergencyGrantId,
    pub requested_at: u64,
    pub release_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyRequests {
    pub requests: Vec<EmergencyRequest>,
}

#[derive(Serialize, Deserialize)]
struct WireRequest {
    grant: ByteArray<16>,
    release_at: u64,
    requested_at: u64,
}

#[derive(Serialize, Deserialize)]
struct WireRequests {
    v: u64,
    requests: Vec<WireRequest>,
}

impl EmergencyRequests {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireRequests {
            v: WIRE_VERSION,
            requests: self
                .requests
                .iter()
                .map(|request| WireRequest {
                    grant: ByteArray::new(request.grant.0),
                    release_at: request.release_at,
                    requested_at: request.requested_at,
                })
                .collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireRequests = decode_canonical(bytes, MAX_EMERGENCY_REQUESTS_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let requests = Self {
            requests: wire
                .requests
                .into_iter()
                .map(|request| EmergencyRequest {
                    grant: EmergencyGrantId(request.grant.into_array()),
                    requested_at: request.requested_at,
                    release_at: request.release_at,
                })
                .collect(),
        };
        requests.validate()?;
        Ok(requests)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.requests.len() > MAX_EMERGENCY_REQUESTS {
            return Err(SyncError::TooLarge);
        }
        if self
            .requests
            .iter()
            .any(|request| request.release_at < request.requested_at)
        {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

pub fn list_requests(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListEmergencyRequests,
        "/emergency/requests",
        stamp,
        Vec::new(),
    )
}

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

impl<T: Transport> Session<T> {
    pub fn emergency_requests(
        &mut self,
        client: &Client,
        store: &VaultStore,
    ) -> Result<Vec<EmergencyRequest>, SessionError> {
        let request = list_requests(client, store, stamp()?)?;
        let body = self.expect_ok(HttpRequest::from_client(&request))?;
        Ok(EmergencyRequests::from_cbor(&body)?.requests)
    }

    pub fn deny_emergency_request(
        &mut self,
        client: &Client,
        store: &VaultStore,
        grant: EmergencyGrantId,
    ) -> Result<(), SessionError> {
        let request = deny_access(client, store, grant, stamp()?)?;
        let response = self.send(HttpRequest::from_client(&request))?;
        if response.status == 204 {
            Ok(())
        } else {
            Err(refused(&response))
        }
    }
}
