use data_encoding::HEXLOWER;
pub use obsidian_account::AccountId;
use obsidian_crypto::random_bytes;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

pub use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgOwnerHandover, OrgOwnerRestart, OrgPolicy,
    OrgRoster, PolicyRules,
};
use obsidian_vault::{ID_LEN, VaultId, VaultStore};

use crate::api::WIRE_VERSION;
use crate::cbor::{decode_canonical, encode};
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

const MAX_ORG_LIST_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgList {
    pub owned: Vec<OrgId>,
}

impl OrgList {
    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireOrgList {
            v: WIRE_VERSION,
            owned: self.owned.iter().map(|org| ByteArray::new(org.0)).collect(),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireOrgList = decode_canonical(bytes, MAX_ORG_LIST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        Ok(Self {
            owned: wire
                .owned
                .into_iter()
                .map(|org| OrgId(org.into_array()))
                .collect(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireOrgList {
    v: u64,
    owned: Vec<ByteArray<ID_LEN>>,
}

pub fn list_owned_request(
    client: &Client,
    store: &VaultStore,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListOwnedOrgs,
        "/orgs",
        stamp,
        Vec::new(),
    )
}

pub fn hand_over_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    handover: &OrgOwnerHandover,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::HandOverOrg,
        &format!("/orgs/{}/owner-key", HEXLOWER.encode(&org.0)),
        stamp,
        handover.to_cbor(),
    )
}

pub fn restart_owner_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    restart: &OrgOwnerRestart,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RestartOrgOwner,
        &format!("/orgs/{}/owner-restart", HEXLOWER.encode(&org.0)),
        stamp,
        restart.to_cbor(),
    )
}

pub const MAX_ORG_AUDIT_PAGE: usize = 100;
const MAX_ORG_AUDIT_PAGE_LEN: usize = 1 << 20;
pub const MAX_ORG_GROUP_NAME_LEN: usize = 128;
pub const MAX_ORG_GROUPS: usize = 256;
pub const MAX_ORG_GROUP_MEMBERS: usize = 1024;
pub const MAX_ORG_GROUP_VAULTS: usize = 256;
const MAX_ORG_GROUP_VAULTS_LIST_LEN: usize = 16 * 1024;
const MAX_ORG_GROUP_PENDING_LEN: usize = 32 * 1024;
const MAX_ORG_GROUP_CREATE_LEN: usize = 512;
const MAX_ORG_GROUP_LEN: usize = 32 * 1024;
const MAX_ORG_GROUPS_LIST_LEN: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OrgGroupId(pub [u8; ID_LEN]);

impl OrgGroupId {
    pub fn generate() -> Result<Self, SyncError> {
        Ok(Self(random_bytes()?))
    }
}

pub fn normalize_group_name(name: &str) -> Result<String, SyncError> {
    if name.chars().any(char::is_control) {
        return Err(SyncError::InvalidField);
    }
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ORG_GROUP_NAME_LEN {
        return Err(SyncError::InvalidField);
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgGroupCreateRequest {
    pub id: OrgGroupId,
    pub name: String,
}

impl OrgGroupCreateRequest {
    pub fn new(id: OrgGroupId, name: &str) -> Result<Self, SyncError> {
        Ok(Self {
            id,
            name: normalize_group_name(name)?,
        })
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        let name = normalize_group_name(&self.name)?;
        Ok(encode(&WireOrgGroupCreate {
            v: WIRE_VERSION,
            id: ByteArray::new(self.id.0),
            name,
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireOrgGroupCreate = decode_canonical(bytes, MAX_ORG_GROUP_CREATE_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let name = normalize_group_name(&wire.name)?;
        Ok(Self {
            id: OrgGroupId(wire.id.into_array()),
            name,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgGroup {
    pub id: OrgGroupId,
    pub name: String,
    pub created_at: u64,
    pub members: Vec<AccountId>,
}

impl OrgGroup {
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&self.wire()))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireOrgGroup = decode_canonical(bytes, MAX_ORG_GROUP_LEN)?;
        wire.try_into()
    }

    fn validate(&self) -> Result<(), SyncError> {
        let normalized = normalize_group_name(&self.name)?;
        if normalized != self.name {
            return Err(SyncError::InvalidField);
        }
        if self.members.len() > MAX_ORG_GROUP_MEMBERS {
            return Err(SyncError::TooLarge);
        }
        if !self.members.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }

    fn wire(&self) -> WireOrgGroup {
        WireOrgGroup {
            v: WIRE_VERSION,
            id: ByteArray::new(self.id.0),
            name: self.name.clone(),
            created: self.created_at,
            members: self
                .members
                .iter()
                .map(|member| ByteArray::new(member.0))
                .collect(),
        }
    }
}

impl TryFrom<WireOrgGroup> for OrgGroup {
    type Error = SyncError;

    fn try_from(wire: WireOrgGroup) -> Result<Self, SyncError> {
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let group = Self {
            id: OrgGroupId(wire.id.into_array()),
            name: wire.name,
            created_at: wire.created,
            members: wire
                .members
                .into_iter()
                .map(|member| AccountId(member.into_array()))
                .collect(),
        };
        group.validate()?;
        Ok(group)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgGroupList {
    pub groups: Vec<OrgGroup>,
}

impl OrgGroupList {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        if self.groups.len() > MAX_ORG_GROUPS {
            return Err(SyncError::TooLarge);
        }
        if !self.groups.windows(2).all(|pair| pair[0].id < pair[1].id) {
            return Err(SyncError::InvalidField);
        }
        for group in &self.groups {
            group.validate()?;
        }
        Ok(encode(&WireOrgGroupList {
            v: WIRE_VERSION,
            groups: self.groups.iter().map(OrgGroup::wire).collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireOrgGroupList = decode_canonical(bytes, MAX_ORG_GROUPS_LIST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        if wire.groups.len() > MAX_ORG_GROUPS {
            return Err(SyncError::TooLarge);
        }
        let groups: Vec<OrgGroup> = wire
            .groups
            .into_iter()
            .map(OrgGroup::try_from)
            .collect::<Result<_, _>>()?;
        if !groups.windows(2).all(|pair| pair[0].id < pair[1].id) {
            return Err(SyncError::InvalidField);
        }
        Ok(Self { groups })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOrgGroupCreate {
    v: u64,
    id: ByteArray<16>,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOrgGroup {
    v: u64,
    id: ByteArray<16>,
    name: String,
    created: u64,
    members: Vec<ByteArray<16>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOrgGroupList {
    v: u64,
    groups: Vec<WireOrgGroup>,
}

pub fn create_group_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    request: &OrgGroupCreateRequest,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::CreateOrgGroup,
        &format!("/orgs/{}/groups", HEXLOWER.encode(&org.0)),
        stamp,
        request.to_cbor()?,
    )
}

pub fn list_groups_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListOrgGroups,
        &format!("/orgs/{}/groups", HEXLOWER.encode(&org.0)),
        stamp,
        Vec::new(),
    )
}

pub fn delete_group_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::DeleteOrgGroup,
        &format!(
            "/orgs/{}/groups/{}",
            HEXLOWER.encode(&org.0),
            HEXLOWER.encode(&group.0)
        ),
        stamp,
        Vec::new(),
    )
}

pub fn add_group_member_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    account: AccountId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::AddOrgGroupMember,
        &format!(
            "/orgs/{}/groups/{}/members/{}",
            HEXLOWER.encode(&org.0),
            HEXLOWER.encode(&group.0),
            HEXLOWER.encode(&account.0)
        ),
        stamp,
        Vec::new(),
    )
}

pub fn remove_group_member_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    account: AccountId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::RemoveOrgGroupMember,
        &format!(
            "/orgs/{}/groups/{}/members/{}",
            HEXLOWER.encode(&org.0),
            HEXLOWER.encode(&group.0),
            HEXLOWER.encode(&account.0)
        ),
        stamp,
        Vec::new(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgGroupVaultList {
    pub vaults: Vec<VaultId>,
}

impl OrgGroupVaultList {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireOrgGroupVaultList {
            v: WIRE_VERSION,
            vaults: self
                .vaults
                .iter()
                .map(|vault| ByteArray::new(vault.0))
                .collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireOrgGroupVaultList = decode_canonical(bytes, MAX_ORG_GROUP_VAULTS_LIST_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let list = Self {
            vaults: wire
                .vaults
                .into_iter()
                .map(|vault| VaultId(vault.into_array()))
                .collect(),
        };
        list.validate()?;
        Ok(list)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.vaults.len() > MAX_ORG_GROUP_VAULTS {
            return Err(SyncError::TooLarge);
        }
        if !self.vaults.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOrgGroupVaultList {
    v: u64,
    vaults: Vec<ByteArray<16>>,
}

pub fn bind_group_vault_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    vault: VaultId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::BindOrgGroupVault,
        &group_vault_path(org, group, vault),
        stamp,
        Vec::new(),
    )
}

pub fn unbind_group_vault_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    vault: VaultId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::UnbindOrgGroupVault,
        &group_vault_path(org, group, vault),
        stamp,
        Vec::new(),
    )
}

pub fn list_group_vaults_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListOrgGroupVaults,
        &format!(
            "/orgs/{}/groups/{}/vaults",
            HEXLOWER.encode(&org.0),
            HEXLOWER.encode(&group.0)
        ),
        stamp,
        Vec::new(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgGroupPendingMembers {
    pub members: Vec<AccountId>,
}

impl OrgGroupPendingMembers {
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        Ok(encode(&WireOrgGroupPendingMembers {
            v: WIRE_VERSION,
            members: self
                .members
                .iter()
                .map(|member| ByteArray::new(member.0))
                .collect(),
        }))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SyncError> {
        let wire: WireOrgGroupPendingMembers = decode_canonical(bytes, MAX_ORG_GROUP_PENDING_LEN)?;
        if wire.v != WIRE_VERSION {
            return Err(SyncError::UnsupportedVersion);
        }
        let pending = Self {
            members: wire
                .members
                .into_iter()
                .map(|member| AccountId(member.into_array()))
                .collect(),
        };
        pending.validate()?;
        Ok(pending)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.members.len() > MAX_ORG_GROUP_MEMBERS {
            return Err(SyncError::TooLarge);
        }
        if !self.members.windows(2).all(|pair| pair[0].0 < pair[1].0) {
            return Err(SyncError::InvalidField);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOrgGroupPendingMembers {
    v: u64,
    members: Vec<ByteArray<16>>,
}

pub fn group_vault_pending_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    group: OrgGroupId,
    vault: VaultId,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ListOrgGroupVaultPending,
        &format!("{}/pending", group_vault_path(org, group, vault)),
        stamp,
        Vec::new(),
    )
}

fn group_vault_path(org: OrgId, group: OrgGroupId, vault: VaultId) -> String {
    format!(
        "/orgs/{}/groups/{}/vaults/{}",
        HEXLOWER.encode(&org.0),
        HEXLOWER.encode(&group.0),
        HEXLOWER.encode(&vault.0)
    )
}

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

pub fn audit_report_request(
    client: &Client,
    store: &VaultStore,
    org: OrgId,
    after: i64,
    stamp: RequestStamp,
) -> Result<ClientRequest, SyncError> {
    client.request(
        Some(&store.sync_signer()?),
        Operation::ReadOrgAuditReport,
        &format!(
            "/orgs/{}/audit/report?after={after}",
            HEXLOWER.encode(&org.0)
        ),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgAuditReportPage {
    pub entries: usize,
    pub last_seq: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgAuditReportLine {
    seq: i64,
    at: i64,
    event: String,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    prev_hash: String,
    hash: String,
    #[serde(rename = "format")]
    format_id: Option<i64>,
    #[serde(default)]
    org_id: Option<String>,
    #[serde(default)]
    subject_account_id: Option<String>,
}

impl OrgAuditReportPage {
    pub fn from_json_lines(bytes: &[u8], org: OrgId, after: i64) -> Result<Self, SyncError> {
        if bytes.len() > MAX_ORG_AUDIT_PAGE_LEN {
            return Err(SyncError::TooLarge);
        }
        if bytes.is_empty() {
            return Ok(Self {
                entries: 0,
                last_seq: after,
            });
        }
        if !bytes.ends_with(b"\n") || bytes.contains(&b'\r') {
            return Err(SyncError::InvalidField);
        }
        let org_hex = HEXLOWER.encode(&org.0);
        let mut last_seq = after;
        let mut entries = 0;
        for line in bytes.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            if entries == MAX_ORG_AUDIT_PAGE {
                return Err(SyncError::TooLarge);
            }
            let parsed: OrgAuditReportLine =
                serde_json::from_slice(line).map_err(|_| SyncError::Malformed)?;
            if parsed.seq <= last_seq {
                return Err(SyncError::InvalidField);
            }
            report_line(&parsed, &org_hex)?;
            last_seq = parsed.seq;
            entries += 1;
        }
        if entries == 0 {
            return Err(SyncError::InvalidField);
        }
        Ok(Self { entries, last_seq })
    }
}

fn report_line(line: &OrgAuditReportLine, org_hex: &str) -> Result<(), SyncError> {
    if line.format_id != Some(2) || line.org_id.as_deref() != Some(org_hex) {
        return Err(SyncError::InvalidField);
    }
    hex_id(&line.prev_hash, 32)?;
    hex_id(&line.hash, 32)?;
    if let Some(id) = &line.account_id {
        hex_id(id, 16)?;
    }
    if let Some(id) = &line.device_id {
        hex_id(id, 16)?;
    }
    if let Some(id) = &line.subject_account_id {
        hex_id(id, 16)?;
    }
    if line.at < 0
        || line.event.is_empty()
        || line.event.len() > 128
        || !line
            .event
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
    {
        return Err(SyncError::InvalidField);
    }
    Ok(())
}

fn hex_id(value: &str, bytes: usize) -> Result<(), SyncError> {
    if value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(SyncError::InvalidField)
    }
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

    fn report_line(seq: i64, org: &str, extra: &str) -> String {
        let hash = "ab".repeat(32);
        format!(
            r#"{{"seq":{seq},"at":10,"event":"org.created"{extra},"prev_hash":"{hash}","hash":"{hash}","format":2,"org_id":"{org}"}}"#
        )
    }

    #[test]
    fn audit_report_pages_keep_bound_metadata_and_reject_secrets_and_bad_cursors() {
        let org = OrgId([0x11; 16]);
        let org_hex = "11".repeat(16);
        let body = format!(
            "{}\n{}\n",
            report_line(3, &org_hex, ""),
            report_line(8, &org_hex, "")
        );
        let page = OrgAuditReportPage::from_json_lines(body.as_bytes(), org, 1).unwrap();
        assert_eq!(
            page,
            OrgAuditReportPage {
                entries: 2,
                last_seq: 8
            }
        );
        assert_eq!(
            OrgAuditReportPage::from_json_lines(b"", org, 4).unwrap(),
            OrgAuditReportPage {
                entries: 0,
                last_seq: 4
            }
        );
        let poisoned = report_line(3, &org_hex, r#","password":"hunter2""#);
        assert!(matches!(
            OrgAuditReportPage::from_json_lines(format!("{poisoned}\n").as_bytes(), org, 0),
            Err(SyncError::Malformed)
        ));
        let other = OrgId([0x22; 16]);
        assert!(matches!(
            OrgAuditReportPage::from_json_lines(body.as_bytes(), other, 0),
            Err(SyncError::InvalidField)
        ));
        assert!(matches!(
            OrgAuditReportPage::from_json_lines(body.as_bytes(), org, 8),
            Err(SyncError::InvalidField)
        ));
        let mut oversized = String::new();
        for seq in 1..=MAX_ORG_AUDIT_PAGE as i64 + 1 {
            oversized.push_str(&report_line(seq, &org_hex, ""));
            oversized.push('\n');
        }
        assert!(matches!(
            OrgAuditReportPage::from_json_lines(oversized.as_bytes(), org, 0),
            Err(SyncError::TooLarge)
        ));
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

    #[test]
    fn group_vault_lists_round_trip_canonically_and_reject_unordered_or_oversized_lists() {
        let list = OrgGroupVaultList {
            vaults: vec![VaultId([1; 16]), VaultId([2; 16])],
        };
        let bytes = list.to_cbor().unwrap();
        assert_eq!(OrgGroupVaultList::from_cbor(&bytes).unwrap(), list);
        assert_eq!(
            OrgGroupVaultList::from_cbor(
                &OrgGroupVaultList { vaults: Vec::new() }.to_cbor().unwrap()
            )
            .unwrap()
            .vaults
            .len(),
            0
        );
        for vaults in [
            vec![VaultId([2; 16]), VaultId([1; 16])],
            vec![VaultId([1; 16]), VaultId([1; 16])],
        ] {
            assert!(matches!(
                OrgGroupVaultList { vaults }.to_cbor(),
                Err(SyncError::InvalidField)
            ));
        }
        let oversized = OrgGroupVaultList {
            vaults: (0..=MAX_ORG_GROUP_VAULTS as u32)
                .map(|n| {
                    let mut id = [0u8; 16];
                    id[..4].copy_from_slice(&n.to_be_bytes());
                    VaultId(id)
                })
                .collect(),
        };
        assert!(matches!(oversized.to_cbor(), Err(SyncError::TooLarge)));
    }

    #[test]
    fn pending_member_lists_round_trip_canonically_and_reject_unordered_or_oversized_lists() {
        let pending = OrgGroupPendingMembers {
            members: vec![AccountId([1; 16]), AccountId([2; 16])],
        };
        let bytes = pending.to_cbor().unwrap();
        assert_eq!(OrgGroupPendingMembers::from_cbor(&bytes).unwrap(), pending);
        for members in [
            vec![AccountId([2; 16]), AccountId([1; 16])],
            vec![AccountId([1; 16]), AccountId([1; 16])],
        ] {
            assert!(matches!(
                OrgGroupPendingMembers { members }.to_cbor(),
                Err(SyncError::InvalidField)
            ));
        }
        let oversized = OrgGroupPendingMembers {
            members: (0..=MAX_ORG_GROUP_MEMBERS as u32)
                .map(|n| {
                    let mut id = [0u8; 16];
                    id[..4].copy_from_slice(&n.to_be_bytes());
                    AccountId(id)
                })
                .collect(),
        };
        assert!(matches!(oversized.to_cbor(), Err(SyncError::TooLarge)));
    }

    #[test]
    fn org_group_wire_messages_round_trip_canonically() {
        let create = OrgGroupCreateRequest::new(OrgGroupId([1; 16]), "  Engineering  ").unwrap();
        assert_eq!(create.name, "Engineering");
        let bytes = create.to_cbor().unwrap();
        assert!(crate::cbor::validate_canonical(&bytes, MAX_ORG_GROUP_CREATE_LEN).is_ok());
        assert_eq!(OrgGroupCreateRequest::from_cbor(&bytes).unwrap(), create);

        let group = OrgGroup {
            id: OrgGroupId([2; 16]),
            name: "Security".to_owned(),
            created_at: 42,
            members: vec![AccountId([1; 16]), AccountId([2; 16])],
        };
        assert_eq!(group.member_count(), 2);
        let group_bytes = group.to_cbor().unwrap();
        assert!(crate::cbor::validate_canonical(&group_bytes, MAX_ORG_GROUP_LEN).is_ok());
        assert_eq!(OrgGroup::from_cbor(&group_bytes).unwrap(), group);

        let list = OrgGroupList {
            groups: vec![
                OrgGroup {
                    id: OrgGroupId([1; 16]),
                    name: "Alpha".to_owned(),
                    created_at: 10,
                    members: Vec::new(),
                },
                group,
            ],
        };
        let list_bytes = list.to_cbor().unwrap();
        assert!(crate::cbor::validate_canonical(&list_bytes, MAX_ORG_GROUPS_LIST_LEN).is_ok());
        assert_eq!(OrgGroupList::from_cbor(&list_bytes).unwrap(), list);
    }

    #[test]
    fn org_group_wire_validation_rejects_bad_names_order_and_limits() {
        let overlong = "a".repeat(MAX_ORG_GROUP_NAME_LEN + 1);
        for bad in ["", "   ", "foo\nbar", "foo\0bar", "\tfoo", &overlong] {
            assert_eq!(
                normalize_group_name(bad),
                Err(SyncError::InvalidField),
                "{bad:?}"
            );
        }
        assert_eq!(
            normalize_group_name(&"a".repeat(MAX_ORG_GROUP_NAME_LEN))
                .unwrap()
                .len(),
            MAX_ORG_GROUP_NAME_LEN
        );

        let unsorted_members = OrgGroup {
            id: OrgGroupId([1; 16]),
            name: "Ops".to_owned(),
            created_at: 1,
            members: vec![AccountId([2; 16]), AccountId([1; 16])],
        };
        assert_eq!(unsorted_members.to_cbor(), Err(SyncError::InvalidField));

        let duplicate_members = OrgGroup {
            id: OrgGroupId([1; 16]),
            name: "Ops".to_owned(),
            created_at: 1,
            members: vec![AccountId([1; 16]), AccountId([1; 16])],
        };
        assert_eq!(duplicate_members.to_cbor(), Err(SyncError::InvalidField));

        let too_many_members = OrgGroup {
            id: OrgGroupId([1; 16]),
            name: "Ops".to_owned(),
            created_at: 1,
            members: (0..=MAX_ORG_GROUP_MEMBERS as u16)
                .map(|n| {
                    let mut id = [0u8; 16];
                    id[14..].copy_from_slice(&n.to_be_bytes());
                    AccountId(id)
                })
                .collect(),
        };
        assert_eq!(too_many_members.to_cbor(), Err(SyncError::TooLarge));

        let unsorted_groups = OrgGroupList {
            groups: vec![
                OrgGroup {
                    id: OrgGroupId([2; 16]),
                    name: "B".to_owned(),
                    created_at: 1,
                    members: Vec::new(),
                },
                OrgGroup {
                    id: OrgGroupId([1; 16]),
                    name: "A".to_owned(),
                    created_at: 1,
                    members: Vec::new(),
                },
            ],
        };
        assert_eq!(unsorted_groups.to_cbor(), Err(SyncError::InvalidField));

        let too_many_groups = OrgGroupList {
            groups: (0..=MAX_ORG_GROUPS as u16)
                .map(|n| {
                    let mut id = [0u8; 16];
                    id[14..].copy_from_slice(&n.to_be_bytes());
                    OrgGroup {
                        id: OrgGroupId(id),
                        name: "G".to_owned(),
                        created_at: 1,
                        members: Vec::new(),
                    }
                })
                .collect(),
        };
        assert_eq!(too_many_groups.to_cbor(), Err(SyncError::TooLarge));
    }
}
