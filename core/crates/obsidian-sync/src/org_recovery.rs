use data_encoding::HEXLOWER;
pub use obsidian_keys::OrgRecoveryEnrolmentId;
use obsidian_keys::{OrgId, OrgRecoveryRevocation};
use obsidian_vault::{ID_LEN, VaultStore};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{decode_canonical, encode};
use crate::client::Operation;
use crate::{Client, ClientRequest, RequestStamp, SyncError};

const MAX_ENROLMENT_LIST_LEN: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRecoveryEnrolmentList {
    pub enrolments: Vec<OrgRecoveryEnrolmentRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRecoveryEnrolmentRecord {
    pub id: ByteArray<ID_LEN>,
    pub member: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolment: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub superseded: bool,
}

impl OrgRecoveryEnrolmentList {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        decode_canonical(bytes, MAX_ENROLMENT_LIST_LEN)
    }
}

pub fn key_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadOrgRecoveryKey,
        &format!("/orgs/{}/recovery/key", HEXLOWER.encode(&org.0)),
        stamp,
        Vec::new(),
    )
}

pub fn list_enrolments_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListOrgRecoveryEnrolments,
        &format!("/orgs/{}/recovery/enrolments", HEXLOWER.encode(&org.0)),
        stamp,
        Vec::new(),
    )
}

pub fn revoke_request(
    client: &Client,
    store: &VaultStore,
    revocation: &OrgRecoveryRevocation,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RevokeOrgRecoveryEnrolment,
        &format!(
            "/orgs/{}/recovery/enrolments/{}/revoke",
            HEXLOWER.encode(&revocation.org().0),
            HEXLOWER.encode(&revocation.enrolment_id().0)
        ),
        stamp,
        revocation.to_cbor(),
    )
}
