use obsidian_account::AccountId;
use sqlx::{Any, AnyConnection, AnyPool, Executor};

use super::devices::DeviceId;
use super::sync::{array, int, uint};

pub const NOTICE_KEPT_SECS: u64 = 30 * 24 * 3600;

pub type OwnerRef = [u8; 16];
pub type TicketHash = [u8; 32];
pub type Registration = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketKind {
    Create,
    SignIn,
    Confirm,
}

impl TicketKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::SignIn => "sign-in",
            Self::Confirm => "confirm",
        }
    }

    fn from_name(name: &str) -> Result<Self, sqlx::Error> {
        [Self::Create, Self::SignIn, Self::Confirm]
            .into_iter()
            .find(|kind| kind.name() == name)
            .ok_or(sqlx::Error::RowNotFound)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    pub kind: TicketKind,
    pub owner_ref: OwnerRef,
    pub account: Option<AccountId>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    RecoveryStarted,
    RecoveryCancelled,
    RecoveryReleased,
    EmergencyRequested,
    EmergencyReleased,
    DeletionScheduled,
    AccountDeleted,
}

impl NoticeKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecoveryStarted => "recovery-started",
            Self::RecoveryCancelled => "recovery-cancelled",
            Self::RecoveryReleased => "recovery-released",
            Self::EmergencyRequested => "emergency-requested",
            Self::EmergencyReleased => "emergency-released",
            Self::DeletionScheduled => "deletion-scheduled",
            Self::AccountDeleted => "account-deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub seq: u64,
    pub owner_ref: OwnerRef,
    pub kind: String,
    pub at: u64,
}

type TicketRow = (String, Vec<u8>, Option<Vec<u8>>, i64);

fn ticket_from((kind, owner_ref, account, expires_at): TicketRow) -> Result<Ticket, sqlx::Error> {
    Ok(Ticket {
        kind: TicketKind::from_name(&kind)?,
        owner_ref: array(&owner_ref)?,
        account: account
            .map(|account| array(&account).map(AccountId))
            .transpose()?,
        expires_at: uint(expires_at),
    })
}

pub async fn insert_ticket<'e>(
    db: impl Executor<'e, Database = Any>,
    hash: &TicketHash,
    ticket: &Ticket,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hosted_tickets (ticket_hash, kind, owner_ref, account_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(hash.to_vec())
    .bind(ticket.kind.name().to_owned())
    .bind(ticket.owner_ref.to_vec())
    .bind(ticket.account.map(|account| account.0.to_vec()))
    .bind(int(ticket.expires_at))
    .execute(db)
    .await
    .map(drop)
}

pub async fn ticket<'e>(
    db: impl Executor<'e, Database = Any>,
    hash: &TicketHash,
    now: u64,
) -> Result<Option<Ticket>, sqlx::Error> {
    sqlx::query_as(
        "SELECT kind, owner_ref, account_id, expires_at FROM hosted_tickets \
         WHERE ticket_hash = $1 AND expires_at > $2",
    )
    .bind(hash.to_vec())
    .bind(int(now))
    .fetch_optional(db)
    .await?
    .map(ticket_from)
    .transpose()
}

pub async fn spend_ticket<'e>(
    db: impl Executor<'e, Database = Any>,
    hash: &TicketHash,
    now: u64,
) -> Result<Option<Ticket>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM hosted_tickets WHERE ticket_hash = $1 AND expires_at > $2 \
         RETURNING kind, owner_ref, account_id, expires_at",
    )
    .bind(hash.to_vec())
    .bind(int(now))
    .fetch_optional(db)
    .await?
    .map(ticket_from)
    .transpose()
}

pub async fn delete_expired_tickets(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM hosted_tickets WHERE expires_at <= $1")
        .bind(int(now))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}

pub async fn link<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    owner_ref: OwnerRef,
    registration: Registration,
    linked_at: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO hosted_links (account_id, owner_ref, registration, linked_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(account.0.to_vec())
    .bind(owner_ref.to_vec())
    .bind(registration.to_vec())
    .bind(linked_at)
    .execute(db)
    .await
    .map(|done| done.rows_affected() == 1)
}

pub async fn linked_account<'e>(
    db: impl Executor<'e, Database = Any>,
    owner_ref: OwnerRef,
) -> Result<Option<AccountId>, sqlx::Error> {
    let account: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT account_id FROM hosted_links WHERE owner_ref = $1")
            .bind(owner_ref.to_vec())
            .fetch_optional(db)
            .await?;
    account
        .map(|account| array(&account).map(AccountId))
        .transpose()
}

pub async fn owner_ref<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<OwnerRef>, sqlx::Error> {
    let owner: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT owner_ref FROM hosted_links WHERE account_id = $1")
            .bind(account.0.to_vec())
            .fetch_optional(db)
            .await?;
    owner.map(|owner| array(&owner)).transpose()
}

pub async fn delete_tickets_for_owner<'e>(
    db: impl Executor<'e, Database = Any>,
    owner_ref: OwnerRef,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM hosted_tickets WHERE owner_ref = $1")
        .bind(owner_ref.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn record_deletion<'e>(
    db: impl Executor<'e, Database = Any>,
    owner_ref: OwnerRef,
    deleted_at: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hosted_deletions (seq, owner_ref, deleted_at) \
         VALUES ((SELECT COALESCE(MAX(seq), 0) + 1 FROM hosted_deletions), $1, $2)",
    )
    .bind(owner_ref.to_vec())
    .bind(int(deleted_at))
    .execute(db)
    .await
    .map(drop)
}

pub async fn record_notice<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    kind: NoticeKind,
    at: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hosted_notices (owner_ref, kind, at) \
         SELECT owner_ref, $1, $2 FROM hosted_links WHERE account_id = $3",
    )
    .bind(kind.name().to_owned())
    .bind(int(at))
    .bind(account.0.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub async fn notices<'e>(
    db: impl Executor<'e, Database = Any>,
    after: u64,
    limit: usize,
) -> Result<Vec<Notice>, sqlx::Error> {
    let rows: Vec<(i64, Vec<u8>, String, i64)> = sqlx::query_as(
        "SELECT seq, owner_ref, kind, at FROM hosted_notices \
         WHERE seq > $1 ORDER BY seq LIMIT $2",
    )
    .bind(int(after))
    .bind(int(limit as u64))
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(seq, owner_ref, kind, at)| {
            Ok(Notice {
                seq: uint(seq),
                owner_ref: array(&owner_ref)?,
                kind,
                at: uint(at),
            })
        })
        .collect()
}

pub async fn delete_notices_for_owner<'e>(
    db: impl Executor<'e, Database = Any>,
    owner_ref: OwnerRef,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM hosted_notices WHERE owner_ref = $1")
        .bind(owner_ref.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn delete_old_notices(db: &AnyPool, now: u64) -> Result<u64, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM hosted_notices WHERE at <= $1")
        .bind(int(now.saturating_sub(NOTICE_KEPT_SECS)))
        .execute(db)
        .await?;
    Ok(removed.rows_affected())
}

pub async fn registration<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<Registration>, sqlx::Error> {
    let registration: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT registration FROM hosted_links WHERE account_id = $1")
            .bind(account.0.to_vec())
            .fetch_optional(db)
            .await?;
    registration
        .map(|registration| array(&registration))
        .transpose()
}

pub async fn linked_device<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
    device: DeviceId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM hosted_links l JOIN devices d ON d.account_id = l.account_id \
         WHERE l.account_id = $1 AND d.id = $2 AND d.status = 'active'",
    )
    .bind(account.0.to_vec())
    .bind(device.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

pub async fn set_up<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM accounts a WHERE a.id = $1 AND (\
         EXISTS (SELECT 1 FROM sync_accounts WHERE owner_id = $1 OR id = $1) \
         OR EXISTS (SELECT 1 FROM vault_membership WHERE issuer_account = $1) \
         OR EXISTS (SELECT 1 FROM vault_grants WHERE recipient_account = $1 OR sender_account = $1) \
         OR EXISTS (SELECT 1 FROM attachments WHERE owner_id = $1) \
         OR EXISTS (SELECT 1 FROM organizations WHERE owner_account_id = $1) \
         OR EXISTS (SELECT 1 FROM org_admin_permissions WHERE account_id = $1) \
         OR EXISTS (SELECT 1 FROM org_group_members WHERE account_id = $1) \
         OR EXISTS (SELECT 1 FROM org_recovery_enrolments WHERE member_account = $1) \
         OR EXISTS (SELECT 1 FROM emergency_grants WHERE owner_account = $1 OR contact_account = $1) \
         OR EXISTS (SELECT 1 FROM service_account_grants WHERE issuer_account = $1 OR service_account = $1) \
         OR EXISTS (SELECT 1 FROM instance_admins WHERE account_id = $1) \
         OR EXISTS (SELECT 1 FROM plan_grants WHERE account_id = $1) \
         OR EXISTS (SELECT 1 FROM email_aliases WHERE account_id = $1) \
         OR EXISTS (SELECT 1 FROM account_deletions WHERE account_id = $1) \
         OR EXISTS (SELECT 1 FROM account_blocks WHERE account_id = $1))",
    )
    .bind(account.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

const UNFINISHED_ACCOUNT_ROWS: &[&str] = &[
    "DELETE FROM pending_auth WHERE account_id = $1",
    "DELETE FROM hosted_tickets WHERE account_id = $1",
    "DELETE FROM hosted_links WHERE account_id = $1",
    "DELETE FROM proof_replays WHERE account_id = $1",
    "DELETE FROM devices WHERE account_id = $1",
    "DELETE FROM accounts WHERE id = $1",
];

pub async fn remove_unfinished(
    db: &mut AnyConnection,
    account: AccountId,
) -> Result<(), sqlx::Error> {
    for statement in UNFINISHED_ACCOUNT_ROWS {
        sqlx::query(*statement)
            .bind(account.0.to_vec())
            .execute(&mut *db)
            .await?;
    }
    Ok(())
}
