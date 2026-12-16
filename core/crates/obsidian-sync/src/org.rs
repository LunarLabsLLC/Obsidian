use data_encoding::HEXLOWER;
use obsidian_keys::{OrgCreation, OrgPolicy};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

pub use obsidian_keys::OrgId;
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

pub const MAX_ORG_AUDIT_PAGE: usize = 100;
const MAX_ORG_AUDIT_PAGE_LEN: usize = 1 << 20;

pub fn audit_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    after: i64,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadOrgAudit,
        &format!("/orgs/{}/audit?after={after}", HEXLOWER.encode(&org.0)),
        stamp,
        Vec::new(),
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgAuditPage {
    pub entries: Vec<OrgAuditEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgAuditEntry {
    pub at: i64,
    pub seq: i64,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ByteBuf>,
}

impl OrgAuditPage {
    pub fn from_cbor(bytes: &[u8], after: i64) -> Result<Self, SyncError> {
        let page: Self = crate::cbor::decode_canonical(bytes, MAX_ORG_AUDIT_PAGE_LEN)?;
        if page.entries.len() > MAX_ORG_AUDIT_PAGE {
            return Err(SyncError::TooLarge);
        }
        let mut cursor = after;
        for entry in &page.entries {
            if entry.seq <= cursor {
                return Err(SyncError::InvalidField);
            }
            cursor = entry.seq;
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(sequences: impl IntoIterator<Item = i64>) -> Vec<u8> {
        crate::cbor::encode(&OrgAuditPage {
            entries: sequences
                .into_iter()
                .map(|seq| OrgAuditEntry {
                    at: 1,
                    seq,
                    event: "org.created".to_owned(),
                    account: None,
                    device: None,
                    subject: None,
                })
                .collect(),
        })
    }

    #[test]
    fn audit_pages_allow_gaps_but_reject_nonadvancing_sequences_and_oversized_pages() {
        assert!(OrgAuditPage::from_cbor(&page([7, 10]), 5).is_ok());
        assert!(OrgAuditPage::from_cbor(&page([]), 5).is_ok());
        for sequences in [[5, 7], [7, 7], [10, 7]] {
            assert!(matches!(
                OrgAuditPage::from_cbor(&page(sequences), 5),
                Err(SyncError::InvalidField)
            ));
        }
        assert!(matches!(
            OrgAuditPage::from_cbor(&page(1..=MAX_ORG_AUDIT_PAGE as i64 + 1), 0),
            Err(SyncError::TooLarge)
        ));
    }
}
