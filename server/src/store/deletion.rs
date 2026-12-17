use obsidian_account::AccountId;
use obsidian_keys::OrgId;
use obsidian_vault::AttachmentId;
use sqlx::{Any, AnyConnection, Executor, Row};

use super::blobs::BlobId;
use super::sync::{SyncAccountId, array, int, uint};

pub const DELETION_GRACE_SECS: u64 = 7 * 24 * 3600;

pub struct StoredAttachment {
    pub owner: BlobId,
    pub id: AttachmentId,
    pub size: u64,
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
    let due = due_at(&mut *db, account)
        .await?
        .ok_or(sqlx::Error::RowNotFound)?;
    Ok((due, inserted))
}

pub async fn cancel<'e>(
    db: impl Executor<'e, Database = Any>,
    account: AccountId,
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM account_deletions WHERE account_id = $1 AND deleted_at IS NULL")
        .bind(account.0.to_vec())
        .execute(db)
        .await
        .map(|done| done.rows_affected() == 1)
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

pub async fn sync_account<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: AccountId,
) -> Result<Option<SyncAccountId>, sqlx::Error> {
    let id: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM sync_accounts WHERE owner_id = $1")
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
                    WHERE m.org_id = o.id AND m.account_id <> $2) \
         OR EXISTS (SELECT 1 FROM org_recovery_enrolments e \
                    WHERE e.org_id = o.id AND e.member_account <> $2 AND e.revoked_at IS NULL)) \
         ORDER BY o.id",
    )
    .bind(sync.to_vec())
    .bind(owner.0.to_vec())
    .fetch_all(db)
    .await?;
    rows.iter().map(|id| Ok(OrgId(array(id)?))).collect()
}

pub async fn attachments<'e>(
    db: impl Executor<'e, Database = Any>,
    sync: SyncAccountId,
) -> Result<Vec<StoredAttachment>, sqlx::Error> {
    sqlx::query("SELECT id, size FROM attachments WHERE owner_id = $1")
        .bind(sync.to_vec())
        .fetch_all(db)
        .await?
        .iter()
        .map(|row| {
            Ok(StoredAttachment {
                owner: sync,
                id: AttachmentId(array(&row.try_get::<Vec<u8>, _>(0)?)?),
                size: uint(row.try_get(1)?),
            })
        })
        .collect()
}

const SYNC_ACCOUNT_ROWS: &[&str] = &[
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
    "DELETE FROM org_group_vaults WHERE vault_id IN \
     (SELECT vault_id FROM sync_vaults WHERE account_id = $1)",
    "DELETE FROM vault_membership WHERE vault_id IN \
     (SELECT vault_id FROM sync_vaults WHERE account_id = $1)",
    "DELETE FROM vault_grants WHERE vault_id IN \
     (SELECT vault_id FROM sync_vaults WHERE account_id = $1)",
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
    "DELETE FROM org_admin_permissions WHERE account_id = $1",
    "DELETE FROM org_group_members WHERE account_id = $1",
    "DELETE FROM org_recovery_enrolments WHERE member_account = $1",
    "DELETE FROM vault_grants WHERE recipient_account = $1",
    "DELETE FROM emergency_grants WHERE owner_account = $1 OR contact_account = $1",
    "DELETE FROM service_account_grants WHERE issuer_account = $1 OR service_account = $1",
    "DELETE FROM instance_admin_sessions WHERE account_id = $1 OR device_id IN \
     (SELECT id FROM devices WHERE account_id = $1)",
    "DELETE FROM instance_admin_recovery_codes WHERE account_id = $1",
    "DELETE FROM instance_admins WHERE account_id = $1",
    "DELETE FROM proof_replays WHERE account_id = $1",
    "DELETE FROM devices WHERE account_id = $1",
    "DELETE FROM accounts WHERE id = $1",
];

pub async fn erase(
    db: &mut AnyConnection,
    owner: AccountId,
    sync: Option<SyncAccountId>,
    now: u64,
) -> Result<Vec<StoredAttachment>, sqlx::Error> {
    let mut remaining = Vec::new();
    if let Some(sync) = sync {
        remaining = attachments(&mut *db, sync).await?;
        for statement in SYNC_ACCOUNT_ROWS {
            sqlx::query(*statement)
                .bind(sync.to_vec())
                .execute(&mut *db)
                .await?;
        }
    }
    for statement in ACCOUNT_ROWS {
        sqlx::query(*statement)
            .bind(owner.0.to_vec())
            .execute(&mut *db)
            .await?;
    }
    sqlx::query(
        "UPDATE account_deletions SET deleted_at = $1 WHERE account_id = $2 AND deleted_at IS NULL",
    )
    .bind(int(now))
    .bind(owner.0.to_vec())
    .execute(&mut *db)
    .await?;
    Ok(remaining)
}
