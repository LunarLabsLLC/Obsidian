use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, sha256};
use obsidian_keys::OrgId;
use obsidian_sync::cbor::encode;
use serde::{Deserialize, Serialize};
use serde_bytes::Bytes;
use sqlx::{Any, AnyConnection, AnyPool, Transaction};
use tokio::sync::MutexGuard;

use crate::AppState;
use crate::state::{now_secs, timestamp};
use crate::store::devices::DeviceId;
use crate::store::sync::int;
use crate::store::{Dialect, begin_read, begin_write};

pub mod checkpoint;
pub mod retention;

pub use checkpoint::{
    AUDIT_CHECKPOINT_LABEL, AUDIT_CHECKPOINT_VERSION, AuditCheckpoint, CheckpointError,
    ExportStart, MAX_CHECKPOINT_LEN, create_checkpoint, create_checkpoint_at, export_start,
    record_checkpoint_at,
};
pub use retention::{AuditRetention, StartCheck};

pub const AUDIT_HASH_LABEL: &str = "obsidian/v1/audit-log";
pub const AUDIT_BOUND_HASH_LABEL: &str = "obsidian/v2/audit-log";
pub const GENESIS_HASH: [u8; KEY_LEN] = [0; KEY_LEN];
const CHAIN_LOCK: i64 = i64::from_be_bytes(*b"obsidian");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HashFormat {
    Legacy,
    Bound,
}

impl HashFormat {
    pub const CURRENT: Self = Self::Bound;

    pub const fn id(self) -> i64 {
        match self {
            Self::Legacy => 1,
            Self::Bound => 2,
        }
    }

    pub const fn from_id(id: i64) -> Option<Self> {
        match id {
            1 => Some(Self::Legacy),
            2 => Some(Self::Bound),
            _ => None,
        }
    }
}

pub struct ChainEntry<'a> {
    pub seq: i64,
    pub at: i64,
    pub event: &'a str,
    pub account: Option<&'a [u8]>,
    pub device: Option<&'a [u8]>,
    pub org: Option<&'a [u8]>,
    pub subject: Option<&'a [u8]>,
    pub prev_hash: &'a [u8],
}

impl ChainEntry<'_> {
    pub fn hash(&self, format: HashFormat) -> [u8; KEY_LEN] {
        match format {
            HashFormat::Legacy => entry_hash(
                self.seq,
                self.at,
                self.event,
                self.account,
                self.device,
                self.prev_hash,
            ),
            HashFormat::Bound => bound_entry_hash(self),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    AccountRegistered,
    AccountSignUpReplaced,
    AccountSignUpRefused,
    LoginSucceeded,
    LoginFailed,
    LoginAbandoned,
    PairingPasswordChecked,
    PairingPasswordRefused,
    CredentialChanged,
    SignInIdentityStored,
    ContactEmailChanged,
    RecoveryKeyConfirmed,
    DeviceRegistered,
    SyncAccountCreated,
    SyncRegistryAppended,
    SyncCommitAccepted,
    RecoveryStarted,
    RecoveryCancelled,
    RecoveryReleased,
    AttachmentStored,
    AttachmentDeleted,
    AliasCreated,
    AliasDeleted,
    ShareLinkCreated,
    ShareLinkViewed,
    ShareLinkRevoked,
    OrgCreated,
    OrgPolicyUpdated,
    OrgOwnerKeyChanged,
    OrgOwnerKeyRestarted,
    OrgAdminGranted,
    OrgAdminRemoved,
    OrgGroupCreated,
    OrgGroupDeleted,
    OrgGroupMemberAdded,
    OrgGroupMemberRemoved,
    OrgGroupVaultBound,
    OrgGroupVaultUnbound,
    OrgRecoveryEnrolled,
    OrgRecoveryRevoked,
    OrgRecoveryKeySet,
    OrgRecoveryKeyRotated,
    OrgRecoveryKeyRemoved,
    OrgRecoverySuperseded,
    EmergencyGrantCreated,
    EmergencyAccessRequested,
    EmergencyAccessDenied,
    EmergencyGrantRevoked,
    EmergencyAccessReleased,
    EmergencyRegistryRead,
    EmergencyVaultRead,
    ServiceGrantCreated,
    ServiceGrantRenewed,
    ServiceGrantRevoked,
    ServiceRegistryRead,
    ServiceSnapshotRead,
    ServiceWriteStored,
    ServiceWriteApplied,
    ServiceWriteRefused,
    MaintenanceEnabled,
    MaintenanceDisabled,
    InstanceAdminGranted,
    InstanceAdminRevoked,
    InstanceAdminRecovered,
    InstanceAdminSessionStarted,
    InstanceAdminSessionRefused,
    InstanceAdminSessionEnded,
    InstanceAdminRecoveryCodeUsed,
    VaultMembershipAppended,
    VaultGrantsStored,
    AccountDeletionScheduled,
    AccountDeletionCancelled,
    AccountDeleted,
    AccountDeletionNoticeSent,
    AccountUnblocked,
    PlanDefined,
    PlanRetired,
    PlanDefaultChanged,
    PlanGrantCreated,
    PlanGrantChanged,
    PlanGrantRevoked,
    AuditEntriesRemoved,
    OperatorCredentialAdded,
    OperatorCredentialRevoked,
    OperatorRequestRefused,
}

impl Event {
    pub const fn name(self) -> &'static str {
        match self {
            Self::AccountRegistered => "account.registered",
            Self::AccountSignUpReplaced => "account.sign-up.replaced",
            Self::AccountSignUpRefused => "account.sign-up.refused",
            Self::LoginSucceeded => "login.succeeded",
            Self::LoginFailed => "login.failed",
            Self::LoginAbandoned => "login.abandoned",
            Self::PairingPasswordChecked => "login.pairing.checked",
            Self::PairingPasswordRefused => "login.pairing.refused",
            Self::CredentialChanged => "account.credential.changed",
            Self::SignInIdentityStored => "account.sign-in-identity.stored",
            Self::ContactEmailChanged => "account.contact-email.changed",
            Self::RecoveryKeyConfirmed => "account.recovery-key.confirmed",
            Self::DeviceRegistered => "device.registered",
            Self::SyncAccountCreated => "sync.account.created",
            Self::SyncRegistryAppended => "sync.registry.appended",
            Self::SyncCommitAccepted => "sync.commit.accepted",
            Self::RecoveryStarted => "recovery.started",
            Self::RecoveryCancelled => "recovery.cancelled",
            Self::RecoveryReleased => "recovery.released",
            Self::AttachmentStored => "attachment.stored",
            Self::AttachmentDeleted => "attachment.deleted",
            Self::AliasCreated => "alias.created",
            Self::AliasDeleted => "alias.deleted",
            Self::ShareLinkCreated => "share-link.created",
            Self::ShareLinkViewed => "share-link.viewed",
            Self::ShareLinkRevoked => "share-link.revoked",
            Self::OrgCreated => "org.created",
            Self::OrgPolicyUpdated => "org.policy.updated",
            Self::OrgOwnerKeyChanged => "org.owner-key.changed",
            Self::OrgOwnerKeyRestarted => "org.owner-key.restarted",
            Self::OrgAdminGranted => "org.admin.granted",
            Self::OrgAdminRemoved => "org.admin.removed",
            Self::OrgGroupCreated => "org.group.created",
            Self::OrgGroupDeleted => "org.group.deleted",
            Self::OrgGroupMemberAdded => "org.group.member.added",
            Self::OrgGroupMemberRemoved => "org.group.member.removed",
            Self::OrgGroupVaultBound => "org.group.vault.bound",
            Self::OrgGroupVaultUnbound => "org.group.vault.unbound",
            Self::OrgRecoveryEnrolled => "org.recovery.enrolled",
            Self::OrgRecoveryRevoked => "org.recovery.revoked",
            Self::OrgRecoveryKeySet => "org.recovery.key.set",
            Self::OrgRecoveryKeyRotated => "org.recovery.key.rotated",
            Self::OrgRecoveryKeyRemoved => "org.recovery.key.removed",
            Self::OrgRecoverySuperseded => "org.recovery.superseded",
            Self::EmergencyGrantCreated => "emergency.grant.created",
            Self::EmergencyAccessRequested => "emergency.access.requested",
            Self::EmergencyAccessDenied => "emergency.access.denied",
            Self::EmergencyGrantRevoked => "emergency.grant.revoked",
            Self::EmergencyAccessReleased => "emergency.access.released",
            Self::EmergencyRegistryRead => "emergency.registry.read",
            Self::EmergencyVaultRead => "emergency.vault.read",
            Self::ServiceGrantCreated => "service-account.grant.created",
            Self::ServiceGrantRenewed => "service-account.grant.renewed",
            Self::ServiceGrantRevoked => "service-account.grant.revoked",
            Self::ServiceRegistryRead => "service-account.registry.read",
            Self::ServiceSnapshotRead => "service-account.snapshot.read",
            Self::ServiceWriteStored => "service-account.write.stored",
            Self::ServiceWriteApplied => "service-account.write.applied",
            Self::ServiceWriteRefused => "service-account.write.refused",
            Self::MaintenanceEnabled => "instance.maintenance.enabled",
            Self::MaintenanceDisabled => "instance.maintenance.disabled",
            Self::InstanceAdminGranted => "instance.admin.granted",
            Self::InstanceAdminRevoked => "instance.admin.revoked",
            Self::InstanceAdminRecovered => "instance.admin.recovered",
            Self::InstanceAdminSessionStarted => "instance.admin.session.started",
            Self::InstanceAdminSessionRefused => "instance.admin.session.refused",
            Self::InstanceAdminSessionEnded => "instance.admin.session.ended",
            Self::InstanceAdminRecoveryCodeUsed => "instance.admin.recovery-code.used",
            Self::VaultMembershipAppended => "vault.membership.appended",
            Self::VaultGrantsStored => "vault.grants.stored",
            Self::AccountDeletionScheduled => "account.deletion.scheduled",
            Self::AccountDeletionCancelled => "account.deletion.cancelled",
            Self::AccountDeleted => "account.deleted",
            Self::AccountDeletionNoticeSent => "account.deletion.notice.sent",
            Self::AccountUnblocked => "account.unblocked",
            Self::PlanDefined => "plan.defined",
            Self::PlanRetired => "plan.retired",
            Self::PlanDefaultChanged => "plan.default.changed",
            Self::PlanGrantCreated => "plan.grant.created",
            Self::PlanGrantChanged => "plan.grant.changed",
            Self::PlanGrantRevoked => "plan.grant.revoked",
            Self::AuditEntriesRemoved => "audit.entries.removed",
            Self::OperatorCredentialAdded => "operator.credential.added",
            Self::OperatorCredentialRevoked => "operator.credential.revoked",
            Self::OperatorRequestRefused => "operator.request.refused",
        }
    }
}

pub struct Ledger<'a> {
    _guard: Option<MutexGuard<'a, ()>>,
    pub tx: Transaction<'static, Any>,
}

async fn begin_chain(db: &AnyPool) -> Result<Transaction<'static, Any>, sqlx::Error> {
    let mut tx = begin_write(db).await?;
    if Dialect::of(db) == Some(Dialect::Postgres) {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(CHAIN_LOCK)
            .execute(&mut *tx)
            .await?;
    }
    Ok(tx)
}

impl AppState {
    pub async fn ledger(&self) -> Result<Ledger<'_>, sqlx::Error> {
        let guard = self.ledger.lock().await;
        Ok(Ledger {
            _guard: Some(guard),
            tx: begin_chain(&self.db).await?,
        })
    }
}

impl Ledger<'static> {
    pub async fn operator(db: &AnyPool) -> Result<Self, sqlx::Error> {
        Ok(Ledger {
            _guard: None,
            tx: begin_chain(db).await?,
        })
    }
}

impl Ledger<'_> {
    pub async fn append(
        &mut self,
        event: Event,
        account: Option<AccountId>,
        device: Option<DeviceId>,
    ) -> Result<i64, sqlx::Error> {
        self.append_named_entry(event.name(), account, device, None, None)
            .await
    }

    pub async fn append_account_blocked(
        &mut self,
        account: AccountId,
        reason: &crate::store::blocks::BlockReason,
    ) -> Result<i64, sqlx::Error> {
        let event = format!("account.blocked.{}", reason.as_str());
        self.append_named_entry(&event, Some(account), None, None, None)
            .await
    }

    pub async fn append_for_org(
        &mut self,
        event: Event,
        org: OrgId,
        account: Option<AccountId>,
        device: Option<DeviceId>,
        subject: Option<AccountId>,
    ) -> Result<(), sqlx::Error> {
        self.append_named_entry(event.name(), account, device, Some(org), subject)
            .await
            .map(drop)
    }

    async fn append_named_entry(
        &mut self,
        event: &str,
        account: Option<AccountId>,
        device: Option<DeviceId>,
        org: Option<OrgId>,
        subject: Option<AccountId>,
    ) -> Result<i64, sqlx::Error> {
        let last: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut *self.tx)
                .await?;
        let (seq, prev_hash) =
            last.map_or((1, GENESIS_HASH.to_vec()), |(seq, hash)| (seq + 1, hash));
        let at = timestamp();
        let account = account.map(|id| id.0.to_vec());
        let device = device.map(|id| id.to_vec());
        let org = org.map(|id| id.0.to_vec());
        let subject = subject.map(|id| id.0.to_vec());
        let hash = bound_entry_hash(&ChainEntry {
            seq,
            at,
            event,
            account: account.as_deref(),
            device: device.as_deref(),
            org: org.as_deref(),
            subject: subject.as_deref(),
            prev_hash: &prev_hash,
        });
        sqlx::query(
            "INSERT INTO audit_log \
             (seq, at, event, account_id, device_id, prev_hash, hash, hash_format) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(seq)
        .bind(at)
        .bind(event.to_owned())
        .bind(account)
        .bind(device)
        .bind(prev_hash)
        .bind(hash.to_vec())
        .bind(HashFormat::CURRENT.id())
        .execute(&mut *self.tx)
        .await?;
        if let Some(org) = org {
            sqlx::query(
                "INSERT INTO org_audit_entries (seq, org_id, subject_account_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(seq)
            .bind(org)
            .bind(subject)
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(seq)
    }

    pub async fn commit(self) -> Result<(), sqlx::Error> {
        self.tx.commit().await
    }
}

pub fn entry_hash(
    seq: i64,
    at: i64,
    event: &str,
    account: Option<&[u8]>,
    device: Option<&[u8]>,
    prev_hash: &[u8],
) -> [u8; KEY_LEN] {
    let mut message = AUDIT_HASH_LABEL.as_bytes().to_vec();
    message.extend_from_slice(&encode(&WireEntry {
        at,
        seq,
        prev: Bytes::new(prev_hash),
        event,
        device: device.map(Bytes::new),
        account: account.map(Bytes::new),
    }));
    sha256(&message)
}

pub fn bound_entry_hash(entry: &ChainEntry<'_>) -> [u8; KEY_LEN] {
    let mut message = AUDIT_BOUND_HASH_LABEL.as_bytes().to_vec();
    message.extend_from_slice(&encode(&BoundWireEntry {
        at: entry.at,
        org: entry.org.map(Bytes::new),
        seq: entry.seq,
        prev: Bytes::new(entry.prev_hash),
        event: entry.event,
        device: entry.device.map(Bytes::new),
        account: entry.account.map(Bytes::new),
        subject: entry.subject.map(Bytes::new),
    }));
    sha256(&message)
}

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("audit log entry {0} does not continue the chain")]
    Broken(i64),
    #[error(
        "older audit log entries were removed; the checkpoint key and the retention days are \
         needed to check the rest"
    )]
    StartUnchecked,
    #[error("audit log entries up to {0} are gone without a valid signed checkpoint")]
    StartUnproven(i64),
    #[error("audit log entries up to {0} were removed before the retention limit")]
    StartTooRecent(i64),
}

type RawRow = (
    i64,
    i64,
    String,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Vec<u8>,
    Vec<u8>,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

pub(crate) struct Row {
    pub seq: i64,
    pub at: i64,
    pub event: String,
    pub account: Option<Vec<u8>>,
    pub device: Option<Vec<u8>>,
    pub prev_hash: Vec<u8>,
    pub hash: Vec<u8>,
    pub format: HashFormat,
    pub org: Option<Vec<u8>>,
    pub subject: Option<Vec<u8>>,
}

pub(crate) struct FormatGuard {
    seen: HashFormat,
}

impl FormatGuard {
    pub(crate) const fn new() -> Self {
        Self {
            seen: HashFormat::Legacy,
        }
    }

    pub(crate) fn admit(&mut self, format: HashFormat) -> bool {
        if format < self.seen {
            return false;
        }
        self.seen = format;
        true
    }
}

pub async fn verify_chain(db: &AnyPool) -> Result<u64, ChainError> {
    Ok(verified_log(db, None, now_secs()).await?.rows.len() as u64)
}

pub(crate) struct VerifiedLog {
    pub start: Option<AuditCheckpoint>,
    pub rows: Vec<Row>,
}

pub(crate) async fn verified_log(
    db: &AnyPool,
    check: Option<&StartCheck>,
    now: u64,
) -> Result<VerifiedLog, ChainError> {
    let mut transaction = begin_read(db).await?;
    let start = retention::log_start(&mut transaction, check, now).await?;
    let raw = raw_rows(&mut transaction, i64::MAX).await?;
    transaction.commit().await?;
    let rows = chained(raw, start.as_ref())?;
    if let Some(start) = start.as_ref().filter(|_| rows.is_empty()) {
        return Err(ChainError::Broken(int(start.seq.saturating_add(1))));
    }
    Ok(VerifiedLog { start, rows })
}

async fn raw_rows(db: &mut AnyConnection, through: i64) -> Result<Vec<RawRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.seq, a.at, a.event, a.account_id, a.device_id, a.prev_hash, a.hash, \
         a.hash_format, o.org_id, o.subject_account_id \
         FROM audit_log a LEFT JOIN org_audit_entries o ON o.seq = a.seq \
         WHERE a.seq <= $1 ORDER BY a.seq",
    )
    .bind(through)
    .fetch_all(db)
    .await
}

fn chained(raw: Vec<RawRow>, start: Option<&AuditCheckpoint>) -> Result<Vec<Row>, ChainError> {
    let mut rows = Vec::with_capacity(raw.len());
    let mut expected_prev = start.map_or(GENESIS_HASH, |start| start.hash).to_vec();
    let first_seq = start.map_or(1, |start| int(start.seq.saturating_add(1)));
    let mut formats = FormatGuard::new();
    for (expected_seq, (seq, at, event, account, device, prev_hash, hash, format, org, subject)) in
        (first_seq..).zip(raw)
    {
        let format = HashFormat::from_id(format)
            .filter(|format| formats.admit(*format))
            .ok_or(ChainError::Broken(seq))?;
        let computed = ChainEntry {
            seq,
            at,
            event: &event,
            account: account.as_deref(),
            device: device.as_deref(),
            org: org.as_deref(),
            subject: subject.as_deref(),
            prev_hash: &prev_hash,
        }
        .hash(format);
        if seq != expected_seq || prev_hash != expected_prev || computed.as_slice() != hash {
            return Err(ChainError::Broken(seq));
        }
        expected_prev.clone_from(&hash);
        rows.push(Row {
            seq,
            at,
            event,
            account,
            device,
            prev_hash,
            hash,
            format,
            org,
            subject,
        });
    }
    Ok(rows)
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("audit log JSON serialization: {0}")]
    Json(#[from] serde_json::Error),
}

pub async fn export_json_lines(
    db: &AnyPool,
    check: Option<&StartCheck>,
) -> Result<Vec<u8>, ExportError> {
    encode_json_lines(verified_log(db, check, now_secs()).await?.rows)
}

pub async fn export_org_json_lines(
    db: &AnyPool,
    org: OrgId,
    check: Option<&StartCheck>,
) -> Result<Vec<u8>, ExportError> {
    let mut rows = verified_log(db, check, now_secs()).await?.rows;
    rows.retain(|row| row.format == HashFormat::Bound && row.org.as_deref() == Some(&org.0[..]));
    encode_json_lines(rows)
}

pub fn page_json_lines(report: &[u8], after: i64, limit: usize) -> Result<Vec<u8>, ExportError> {
    let mut page = Vec::new();
    let mut kept = 0;
    for line in report.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let seq = serde_json::from_slice::<ReportSeq>(line)?.seq;
        if seq <= after {
            continue;
        }
        if kept == limit {
            break;
        }
        page.extend_from_slice(line);
        page.push(b'\n');
        kept += 1;
    }
    Ok(page)
}

#[derive(Deserialize)]
struct ReportSeq {
    seq: i64,
}

fn encode_json_lines(rows: Vec<Row>) -> Result<Vec<u8>, ExportError> {
    let mut output = Vec::new();
    for row in rows {
        let bound = row.format == HashFormat::Bound;
        serde_json::to_writer(
            &mut output,
            &ExportEntry {
                seq: row.seq,
                at: row.at,
                event: row.event,
                account_id: row.account.as_deref().map(|id| HEXLOWER.encode(id)),
                device_id: row.device.as_deref().map(|id| HEXLOWER.encode(id)),
                prev_hash: HEXLOWER.encode(&row.prev_hash),
                hash: HEXLOWER.encode(&row.hash),
                format: bound.then_some(row.format.id()),
                org_id: row
                    .org
                    .as_deref()
                    .filter(|_| bound)
                    .map(|id| HEXLOWER.encode(id)),
                subject_account_id: row
                    .subject
                    .as_deref()
                    .filter(|_| bound)
                    .map(|id| HEXLOWER.encode(id)),
            },
        )?;
        output.push(b'\n');
    }
    Ok(output)
}

#[derive(Serialize)]
struct ExportEntry {
    seq: i64,
    at: i64,
    event: String,
    account_id: Option<String>,
    device_id: Option<String>,
    prev_hash: String,
    hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_account_id: Option<String>,
}

pub use obsidian_sync::org::{MAX_ORG_AUDIT_PAGE, OrgAuditEntry, OrgAuditPage};

type OrgRow = (
    i64,
    i64,
    String,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

pub async fn org_entries(
    db: &AnyPool,
    org: OrgId,
    after: i64,
) -> Result<OrgAuditPage, sqlx::Error> {
    let rows: Vec<OrgRow> = sqlx::query_as(
        "SELECT a.seq, a.at, a.event, a.account_id, a.device_id, o.subject_account_id \
         FROM org_audit_entries o \
         JOIN audit_log a ON a.seq = o.seq WHERE o.org_id = $1 AND o.seq > $2 \
         ORDER BY o.seq LIMIT $3",
    )
    .bind(org.0.to_vec())
    .bind(after)
    .bind(MAX_ORG_AUDIT_PAGE as i64)
    .fetch_all(db)
    .await?;
    Ok(OrgAuditPage {
        entries: rows
            .into_iter()
            .map(|(seq, at, event, account, device, subject)| OrgAuditEntry {
                at,
                seq,
                event,
                device: device.map(serde_bytes::ByteBuf::from),
                account: account.map(serde_bytes::ByteBuf::from),
                subject: subject.map(serde_bytes::ByteBuf::from),
            })
            .collect(),
    })
}

#[derive(Serialize)]
struct WireEntry<'a> {
    at: i64,
    seq: i64,
    prev: &'a Bytes,
    event: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<&'a Bytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<&'a Bytes>,
}

#[derive(Serialize)]
struct BoundWireEntry<'a> {
    at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    org: Option<&'a Bytes>,
    seq: i64,
    prev: &'a Bytes,
    event: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<&'a Bytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<&'a Bytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a Bytes>,
}

#[cfg(test)]
mod tests {
    use obsidian_sync::cbor::validate_canonical;

    use super::*;

    fn full_entry() -> BoundWireEntry<'static> {
        BoundWireEntry {
            at: 10,
            org: Some(Bytes::new(&[3; 16])),
            seq: 1,
            prev: Bytes::new(&GENESIS_HASH),
            event: "org.admin.granted",
            device: Some(Bytes::new(&[2; 16])),
            account: Some(Bytes::new(&[1; 16])),
            subject: Some(Bytes::new(&[4; 16])),
        }
    }

    #[test]
    fn the_bound_entry_encoding_is_canonical() {
        assert!(validate_canonical(&encode(&full_entry()), 1024).is_ok());
    }

    #[test]
    fn the_bound_hash_covers_org_and_subject_and_differs_from_legacy() {
        let entry = ChainEntry {
            seq: 1,
            at: 10,
            event: "org.admin.granted",
            account: Some(&[1; 16]),
            device: Some(&[2; 16]),
            org: Some(&[3; 16]),
            subject: Some(&[4; 16]),
            prev_hash: &GENESIS_HASH,
        };
        let bound = bound_entry_hash(&entry);
        let moved = bound_entry_hash(&ChainEntry {
            org: Some(&[5; 16]),
            ..entry
        });
        let unlinked = bound_entry_hash(&ChainEntry { org: None, ..entry });
        let reattributed = bound_entry_hash(&ChainEntry {
            subject: Some(&[6; 16]),
            ..entry
        });
        let unattributed = bound_entry_hash(&ChainEntry {
            subject: None,
            ..entry
        });
        for other in [moved, unlinked, reattributed, unattributed] {
            assert_ne!(bound, other);
        }
        let plain = ChainEntry {
            org: None,
            subject: None,
            ..entry
        };
        assert_ne!(
            plain.hash(HashFormat::Bound),
            plain.hash(HashFormat::Legacy)
        );
    }

    #[test]
    fn report_pages_keep_whole_lines_and_a_broken_line_returns_no_page() {
        let report = b"{\"seq\":1,\"event\":\"a\"}\n{\"seq\":2,\"event\":\"b\"}\n{\"seq\":4,\"event\":\"c\"}\n";
        assert_eq!(
            page_json_lines(report, 0, 2).unwrap(),
            b"{\"seq\":1,\"event\":\"a\"}\n{\"seq\":2,\"event\":\"b\"}\n"
        );
        assert_eq!(
            page_json_lines(report, 2, 2).unwrap(),
            b"{\"seq\":4,\"event\":\"c\"}\n"
        );
        assert!(page_json_lines(report, 4, 2).unwrap().is_empty());
        assert!(page_json_lines(b"{\"seq\":1}\nnot-json\n", 0, 10).is_err());
    }

    #[test]
    fn the_format_guard_never_goes_back_to_legacy() {
        let mut guard = FormatGuard::new();
        assert!(guard.admit(HashFormat::Legacy));
        assert!(guard.admit(HashFormat::Bound));
        assert!(guard.admit(HashFormat::Bound));
        assert!(!guard.admit(HashFormat::Legacy));
        assert_eq!(HashFormat::from_id(0), None);
        assert_eq!(HashFormat::from_id(3), None);
        assert_eq!(
            HashFormat::from_id(HashFormat::CURRENT.id()),
            Some(HashFormat::Bound)
        );
    }
}
