pub mod operations;

use obsidian_account::AccountId;
use obsidian_keys::OrgId;
use obsidian_vault::AttachmentId;
use sqlx::{Any, AnyConnection, AnyPool, Executor, Row};

use super::aliases;
use super::blobs::BlobId;
use super::hosted::{self, NoticeKind};
use super::sync::{SyncAccountId, array, int, uint};
use super::{Dialect, begin_write};

pub const DELETION_GRACE_SECS: u64 = 7 * 24 * 3600;

pub struct PendingFile {
    pub owner: BlobId,
    pub id: AttachmentId,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancelled {
    Stopped,
    NothingScheduled,
    AlreadyDeleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Erased {
    Deleted,
    NotDue,
    Blocked { first: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmediateErased {
    Deleted,
    Blocked,
}

pub async fn due_at<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<Option<u64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT due_at FROM account_deletions WHERE account_id = $1 AND deleted_at IS NULL",
    )
    .bind(account.0.to_vec())
    .fetch_optional(db)
    .await
    .map(|due| due.map(uint))
}

pub async fn schedule(
    db: &mut AnyConnection,
    account: AccountId,
    now: u64,
) -> Result<(u64, bool), sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO account_deletions (account_id, requested_at, due_at) VALUES ($1, $2, $3) \
         ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account.0.to_vec())
    .bind(int(now))
    .bind(int(now.saturating_add(DELETION_GRACE_SECS)))
    .execute(&mut *db)
    .await?
    .rows_affected()
        == 1;
    if inserted {
        hosted::record_notice(&mut *db, account, NoticeKind::DeletionScheduled, now).await?;
    }
    let due = due_at(&mut *db, account)
        .await?
        .ok_or(sqlx::Error::RowNotFound)?;
    Ok((due, inserted))
}

pub async fn cancel(db: &mut AnyConnection, account: AccountId) -> Result<Cancelled, sqlx::Error> {
    operations::supersede_schedules(&mut *db, account).await?;
    let stopped =
        sqlx::query("DELETE FROM account_deletions WHERE account_id = $1 AND deleted_at IS NULL")
            .bind(account.0.to_vec())
            .execute(&mut *db)
            .await?
            .rows_affected()
            == 1;
    if stopped {
        return Ok(Cancelled::Stopped);
    }
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT deleted_at FROM account_deletions WHERE account_id = $1")
            .bind(account.0.to_vec())
            .fetch_optional(&mut *db)
            .await?;
    Ok(if deleted.is_some() {
        Cancelled::AlreadyDeleted
    } else {
        Cancelled::NothingScheduled
    })
}

pub async fn deleted_device_key<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    device: [u8; 16],
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT signing_key FROM account_deletion_devices WHERE account_id = $1 AND device_id = $2",
    )
    .bind(account.to_vec())
    .bind(device.to_vec())
    .fetch_optional(db)
    .await
}

pub async fn due<'e>(
    db: impl Executor<'e, Database = Any>,
    now: u64,
) -> Result<Vec<AccountId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT account_id FROM account_deletions \
         WHERE deleted_at IS NULL AND due_at <= $1 ORDER BY due_at",
    )
    .bind(int(now))
    .fetch_all(db)
    .await?;
    rows.iter().map(|id| Ok(AccountId(array(id)?))).collect()
}

async fn lock_sync_account<'e>(
    db: impl Executor<'e, Database = Any>,
    dialect: Dialect,
    owner: AccountId,
) -> Result<Option<SyncAccountId>, sqlx::Error> {
    let query = match dialect {
        Dialect::Sqlite => "SELECT id FROM sync_accounts WHERE owner_id = $1",
        Dialect::Postgres => "SELECT id FROM sync_accounts WHERE owner_id = $1 FOR UPDATE",
    };
    let id: Option<Vec<u8>> = sqlx::query_scalar(query)
        .bind(owner.0.to_vec())
        .fetch_optional(db)
        .await?;
    id.map(|id| array(&id)).transpose()
}

pub async fn blocking_orgs<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: AccountId,
    sync: SyncAccountId,
) -> Result<Vec<OrgId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT o.id FROM organizations o WHERE o.owner_account_id = $1 AND (\
         EXISTS (SELECT 1 FROM org_admin_permissions p \
                 WHERE p.org_id = o.id AND p.account_id <> $2) \
         OR EXISTS (SELECT 1 FROM org_group_members m \
                    WHERE m.org_id = o.id AND m.account_id <> $2)) \
         ORDER BY o.id",
    )
    .bind(sync.to_vec())
    .bind(owner.0.to_vec())
    .fetch_all(db)
    .await?;
    rows.iter().map(|id| Ok(OrgId(array(id)?))).collect()
}

pub async fn pending_files<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<Vec<PendingFile>, sqlx::Error> {
    sqlx::query("SELECT owner_id, attachment_id, size FROM account_deletion_files")
        .fetch_all(db)
        .await?
        .iter()
        .map(|row| {
            Ok(PendingFile {
                owner: array(&row.try_get::<Vec<u8>, _>(0)?)?,
                id: AttachmentId(array(&row.try_get::<Vec<u8>, _>(1)?)?),
                size: uint(row.try_get(2)?),
            })
        })
        .collect()
}

pub async fn forget_file<'e>(
    db: impl Executor<'e, Database = Any>,
    file: &PendingFile,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM account_deletion_files WHERE owner_id = $1 AND attachment_id = $2")
        .bind(file.owner.to_vec())
        .bind(file.id.0.to_vec())
        .execute(db)
        .await
        .map(drop)
}

const SYNC_ACCOUNT_ROWS: &[&str] = &[
    "INSERT INTO account_deletion_files (owner_id, attachment_id, size) \
     SELECT owner_id, id, size FROM attachments WHERE owner_id = $1 \
     ON CONFLICT (owner_id, attachment_id) DO NOTHING",
    "INSERT INTO account_deletion_devices (account_id, device_id, signing_key) \
     SELECT account_id, device_id, signing_key FROM sync_devices WHERE account_id = $1 AND active = 1 \
     ON CONFLICT (account_id, device_id) DO NOTHING",
    "DELETE FROM org_group_members WHERE org_id IN \
     (SELECT id FROM organizations WHERE owner_account_id = $1)",
    "DELETE FROM org_group_vaults WHERE org_id IN \
     (SELECT id FROM organizations WHERE owner_account_id = $1)",
    "DELETE FROM org_groups WHERE org_id IN \
     (SELECT id FROM organizations WHERE owner_account_id = $1)",
    "DELETE FROM org_admin_permissions WHERE org_id IN \
     (SELECT id FROM organizations WHERE owner_account_id = $1)",
    "DELETE FROM org_recovery_enrolments WHERE org_id IN \
     (SELECT id FROM organizations WHERE owner_account_id = $1)",
    "DELETE FROM organizations WHERE owner_account_id = $1",
    "DELETE FROM share_link_views WHERE link_id IN \
     (SELECT id FROM share_links WHERE account_id = $1)",
    "DELETE FROM share_link_files WHERE link_id IN \
     (SELECT id FROM share_links WHERE account_id = $1)",
    "DELETE FROM share_link_files WHERE attachment_id IN \
     (SELECT id FROM attachments WHERE owner_id = $1)",
    "DELETE FROM share_links WHERE account_id = $1",
    "DELETE FROM attachment_parts WHERE attachment_id IN \
     (SELECT id FROM attachments WHERE owner_id = $1)",
    "DELETE FROM attachments WHERE owner_id = $1",
    "DELETE FROM sync_records WHERE account_id = $1",
    "DELETE FROM sync_commits WHERE account_id = $1",
    "DELETE FROM sync_vaults WHERE account_id = $1",
    "DELETE FROM sync_epoch_blobs WHERE account_id = $1",
    "DELETE FROM sync_epochs WHERE account_id = $1",
    "DELETE FROM recovery_claims WHERE account_id = $1",
    "DELETE FROM sync_mailboxes WHERE account_id = $1",
    "DELETE FROM sync_devices WHERE account_id = $1",
    "DELETE FROM sync_registry_entries WHERE account_id = $1",
    "DELETE FROM proof_replays WHERE account_id = $1",
    "DELETE FROM sync_accounts WHERE id = $1",
];

const ACCOUNT_ROWS: &[&str] = &[
    "DELETE FROM vault_grants WHERE vault_id IN \
     (SELECT vault_id FROM vault_membership WHERE seq = 0 AND issuer_account = $1) \
     AND vault_id NOT IN (SELECT vault_id FROM sync_vaults)",
    "DELETE FROM vault_membership WHERE vault_id IN \
     (SELECT vault_id FROM vault_membership WHERE seq = 0 AND issuer_account = $1) \
     AND vault_id NOT IN (SELECT vault_id FROM sync_vaults)",
    "DELETE FROM vault_grants WHERE recipient_account = $1",
    "DELETE FROM org_admin_permissions WHERE account_id = $1",
    "DELETE FROM org_group_members WHERE account_id = $1",
    "DELETE FROM org_recovery_enrolments WHERE member_account = $1",
    "DELETE FROM emergency_grants WHERE owner_account = $1 OR contact_account = $1",
    "DELETE FROM service_account_writes WHERE token_id IN \
     (SELECT token_id FROM service_account_grants WHERE issuer_account = $1 OR service_account = $1)",
    "DELETE FROM service_account_grants WHERE issuer_account = $1 OR service_account = $1",
    "DELETE FROM instance_admin_sessions WHERE account_id = $1 OR device_id IN \
     (SELECT id FROM devices WHERE account_id = $1)",
    "DELETE FROM instance_admin_recovery_codes WHERE account_id = $1",
    "DELETE FROM instance_admins WHERE account_id = $1",
    "DELETE FROM proof_replays WHERE account_id = $1",
    "DELETE FROM pending_auth WHERE account_id = $1",
    "DELETE FROM hosted_tickets WHERE account_id = $1",
    "DELETE FROM hosted_links WHERE account_id = $1",
    "DELETE FROM account_blocks WHERE account_id = $1",
    "DELETE FROM plan_grants WHERE account_id = $1",
    "DELETE FROM email_alias_over_limit WHERE account_id = $1",
    "DELETE FROM email_aliases WHERE account_id = $1",
    "DELETE FROM devices WHERE account_id = $1",
    "DELETE FROM accounts WHERE id = $1",
];

async fn erase_account_rows(
    db: &mut AnyConnection,
    dialect: Dialect,
    owner: AccountId,
    sync: Option<SyncAccountId>,
    now: u64,
) -> Result<(), sqlx::Error> {
    let hosted_owner = hosted::owner_ref(&mut *db, owner).await?;
    aliases::release_account(&mut *db, owner, now).await?;
    if let Some(sync) = sync {
        for statement in SYNC_ACCOUNT_ROWS {
            sqlx::query(*statement)
                .bind(sync.to_vec())
                .execute(&mut *db)
                .await?;
        }
    }
    if let Some(owner_ref) = hosted_owner {
        hosted::delete_tickets_for_owner(&mut *db, owner_ref).await?;
        hosted::record_deletion(&mut *db, owner_ref, now).await?;
        hosted::delete_notices_for_owner(&mut *db, owner_ref).await?;
        hosted::record_notice(&mut *db, owner, NoticeKind::AccountDeleted, now).await?;
    }
    for statement in ACCOUNT_ROWS {
        sqlx::query(*statement)
            .bind(owner.0.to_vec())
            .execute(&mut *db)
            .await?;
    }
    let windows = match dialect {
        Dialect::Sqlite => "DELETE FROM rate_windows WHERE instr(limit_key, $1) > 0",
        Dialect::Postgres => "DELETE FROM rate_windows WHERE position($1 in limit_key) > 0",
    };
    for id in [Some(owner.0), sync].into_iter().flatten() {
        sqlx::query(windows)
            .bind(id.to_vec())
            .execute(&mut *db)
            .await?;
    }
    Ok(())
}

pub async fn erase(
    db: &mut AnyConnection,
    dialect: Dialect,
    owner: AccountId,
    now: u64,
) -> Result<Erased, sqlx::Error> {
    let row = sqlx::query(
        "SELECT blocked_at FROM account_deletions \
         WHERE account_id = $1 AND deleted_at IS NULL AND due_at <= $2",
    )
    .bind(owner.0.to_vec())
    .bind(int(now))
    .fetch_optional(&mut *db)
    .await?;
    let Some(row) = row else {
        return Ok(Erased::NotDue);
    };
    let was_blocked = row.try_get::<Option<i64>, _>(0)?.is_some();
    let sync = lock_sync_account(&mut *db, dialect, owner).await?;
    if let Some(sync) = sync
        && !blocking_orgs(&mut *db, owner, sync).await?.is_empty()
    {
        if !was_blocked {
            sqlx::query("UPDATE account_deletions SET blocked_at = $1 WHERE account_id = $2")
                .bind(int(now))
                .bind(owner.0.to_vec())
                .execute(&mut *db)
                .await?;
        }
        return Ok(Erased::Blocked {
            first: !was_blocked,
        });
    }
    erase_account_rows(&mut *db, dialect, owner, sync, now).await?;
    sqlx::query(
        "UPDATE account_deletions SET deleted_at = $1, blocked_at = NULL, sync_account_id = $2 \
         WHERE account_id = $3 AND deleted_at IS NULL",
    )
    .bind(int(now))
    .bind(sync.map(|id| id.to_vec()))
    .bind(owner.0.to_vec())
    .execute(&mut *db)
    .await?;
    Ok(Erased::Deleted)
}

pub async fn erase_now(
    db: &mut AnyConnection,
    dialect: Dialect,
    owner: AccountId,
    now: u64,
) -> Result<ImmediateErased, sqlx::Error> {
    let sync = lock_sync_account(&mut *db, dialect, owner).await?;
    if let Some(sync) = sync
        && !blocking_orgs(&mut *db, owner, sync).await?.is_empty()
    {
        return Ok(ImmediateErased::Blocked);
    }
    erase_account_rows(&mut *db, dialect, owner, sync, now).await?;
    sqlx::query(
        "INSERT INTO account_deletions \
         (account_id, requested_at, due_at, blocked_at, deleted_at, sync_account_id) \
         VALUES ($1, $2, $2, NULL, $2, $3) \
         ON CONFLICT (account_id) DO UPDATE SET \
         requested_at = CASE WHEN account_deletions.requested_at > excluded.requested_at \
         THEN excluded.requested_at ELSE account_deletions.requested_at END, \
         due_at = excluded.due_at, blocked_at = NULL, deleted_at = excluded.deleted_at, \
         sync_account_id = excluded.sync_account_id",
    )
    .bind(owner.0.to_vec())
    .bind(int(now))
    .bind(sync.map(|id| id.to_vec()))
    .execute(&mut *db)
    .await?;
    Ok(ImmediateErased::Deleted)
}

pub async fn retire_records(db: &AnyPool, deleted_before: u64) -> Result<u64, sqlx::Error> {
    let mut tx = begin_write(db).await?;
    sqlx::query(
        "INSERT INTO retired_account_ids (account_id) \
         SELECT account_id FROM account_deletions WHERE deleted_at <= $1 \
         ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(int(deleted_before))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM account_deletion_devices \
         WHERE account_id IN ( \
             SELECT account_id FROM account_deletions WHERE deleted_at <= $1 \
             UNION \
             SELECT sync_account_id FROM account_deletions \
             WHERE deleted_at <= $1 AND sync_account_id IS NOT NULL \
         )",
    )
    .bind(int(deleted_before))
    .execute(&mut *tx)
    .await?;
    let retired = sqlx::query("DELETE FROM account_deletions WHERE deleted_at <= $1")
        .bind(int(deleted_before))
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(retired)
}
