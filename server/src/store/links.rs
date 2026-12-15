use obsidian_crypto::sha256;
use obsidian_sync::attachment::part_count;
use obsidian_sync::link::{LinkCreateRequest, LinkEnd, LinkStatus, LinkSummary};
use obsidian_vault::{AttachmentId, Hash, MAX_SHARE_FILES_LEN, ShareId};
use sqlx::any::AnyRow;
use sqlx::{Any, AnyPool, Executor, Row, Transaction};

use super::begin_write;
use super::blobs::{self, AttachmentError, BlobStore};
use super::sync::{SyncAccountId, array, charge, int, uint};

pub const VIEW_WINDOW_SECS: u64 = 15 * 60;
pub const ENDED_LINK_KEPT_SECS: u64 = 30 * 24 * 3600;

macro_rules! select_links {
    ($rest:literal) => {
        concat!(
            "SELECT id, account_id, request_hash, status_hash, open_hash, passcode, size, \
             created_at, expires_at, view_limit, views, viewed_at, revoked_at FROM share_links ",
            $rest
        )
    };
}

pub struct StoredLink {
    pub id: ShareId,
    pub account: SyncAccountId,
    pub request_hash: Hash,
    pub status_hash: Hash,
    pub open_hash: Hash,
    passcode: bool,
    size: u64,
    created: u64,
    expires: u64,
    view_limit: Option<u64>,
    views: u64,
    viewed: Option<u64>,
    revoked: Option<u64>,
}

impl StoredLink {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let bytes = |index| row.try_get::<Vec<u8>, _>(index);
        let number = |index| row.try_get::<i64, _>(index).map(uint);
        let optional =
            |index| Ok::<_, sqlx::Error>(row.try_get::<Option<i64>, _>(index)?.map(uint));
        Ok(Self {
            id: ShareId(array(&bytes(0)?)?),
            account: array(&bytes(1)?)?,
            request_hash: array(&bytes(2)?)?,
            status_hash: array(&bytes(3)?)?,
            open_hash: array(&bytes(4)?)?,
            passcode: number(5)? == 1,
            size: number(6)?,
            created: number(7)?,
            expires: number(8)?,
            view_limit: optional(9)?,
            views: number(10)?,
            viewed: optional(11)?,
            revoked: optional(12)?,
        })
    }

    pub fn closed(&self, now: u64) -> bool {
        self.revoked.is_some() || self.expires <= now
    }

    pub fn ended(&self, now: u64) -> Option<(LinkEnd, u64)> {
        if let Some(at) = self.revoked {
            Some((LinkEnd::Revoked, at))
        } else if self.view_limit.is_some_and(|limit| self.views >= limit) {
            Some((LinkEnd::UsedUp, self.viewed.unwrap_or(self.created)))
        } else {
            (self.expires <= now).then_some((LinkEnd::Expired, self.expires))
        }
    }

    pub fn summary(&self, now: u64) -> LinkSummary {
        LinkSummary {
            id: self.id,
            size: self.size,
            passcode: self.passcode,
            created: self.created,
            expires: self.expires,
            views: self.views,
            view_limit: self.view_limit,
            last_view: self.viewed,
            ended: self.ended(now),
        }
    }

    pub fn status(&self, now: u64) -> LinkStatus {
        LinkStatus {
            passcode: self.passcode,
            expires: self.expires,
            views: self.views,
            view_limit: self.view_limit,
            ended: self.ended(now).map(|(end, _)| end),
        }
    }
}

pub async fn find<'e>(
    db: impl Executor<'e, Database = Any>,
    id: ShareId,
) -> Result<Option<StoredLink>, sqlx::Error> {
    sqlx::query(select_links!("WHERE id = $1"))
        .bind(id.0.to_vec())
        .fetch_optional(db)
        .await?
        .as_ref()
        .map(StoredLink::from_row)
        .transpose()
}

pub async fn list(db: &AnyPool, account: SyncAccountId) -> Result<Vec<StoredLink>, sqlx::Error> {
    sqlx::query(select_links!(
        "WHERE account_id = $1 ORDER BY created_at DESC, id"
    ))
    .bind(account.to_vec())
    .fetch_all(db)
    .await?
    .iter()
    .map(StoredLink::from_row)
    .collect()
}

pub async fn count(
    tx: &mut Transaction<'static, Any>,
    account: SyncAccountId,
) -> Result<usize, sqlx::Error> {
    let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM share_links WHERE account_id = $1")
        .bind(account.to_vec())
        .fetch_one(&mut **tx)
        .await?;
    Ok(usize::try_from(held).unwrap_or(usize::MAX))
}

pub async fn insert(
    tx: &mut Transaction<'static, Any>,
    account: SyncAccountId,
    request: &LinkCreateRequest,
    request_hash: Hash,
    now: u64,
) -> Result<(), AttachmentError> {
    if !charge(&mut **tx, account, int(request.sealed.len() as u64)).await? {
        return Err(AttachmentError::Quota);
    }
    sqlx::query(
        "INSERT INTO share_links (id, account_id, request_hash, status_hash, open_hash, passcode, \
         size, created_at, expires_at, view_limit, sealed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(request.id.0.to_vec())
    .bind(account.to_vec())
    .bind(request_hash.to_vec())
    .bind(request.status_hash.to_vec())
    .bind(request.open_hash.to_vec())
    .bind(i64::from(request.passcode))
    .bind(int(request.sealed.len() as u64))
    .bind(int(now))
    .bind(int(now.saturating_add(request.lifetime_secs)))
    .bind(request.view_limit.map(int))
    .bind(request.sealed.clone())
    .execute(&mut **tx)
    .await?;
    let mut total = 0u64;
    for file in &request.files {
        let row = sqlx::query(
            "SELECT a.size, \
             (SELECT COUNT(*) FROM attachment_parts p WHERE p.attachment_id = a.id), \
             (SELECT COUNT(*) FROM share_link_files f WHERE f.attachment_id = a.id) \
             FROM attachments a WHERE a.id = $1 AND a.owner_id = $2",
        )
        .bind(file.0.to_vec())
        .bind(account.to_vec())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AttachmentError::NotFound)?;
        let size = uint(row.try_get(0)?);
        if uint(row.try_get(1)?) != part_count(size) || row.try_get::<i64, _>(2)? != 0 {
            return Err(AttachmentError::Conflict);
        }
        total = total.saturating_add(size);
        if total > MAX_SHARE_FILES_LEN {
            return Err(AttachmentError::Invalid);
        }
        sqlx::query("INSERT INTO share_link_files (attachment_id, link_id) VALUES ($1, $2)")
            .bind(file.0.to_vec())
            .bind(request.id.0.to_vec())
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

pub async fn view_running<'e>(
    db: impl Executor<'e, Database = Any>,
    id: ShareId,
    view: &[u8],
    now: u64,
) -> Result<bool, sqlx::Error> {
    let running: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM share_link_views \
         WHERE link_id = $1 AND view_hash = $2 AND opened_at > $3",
    )
    .bind(id.0.to_vec())
    .bind(sha256(view).to_vec())
    .bind(int(now.saturating_sub(VIEW_WINDOW_SECS)))
    .fetch_one(db)
    .await?;
    Ok(running == 1)
}

pub async fn use_view(
    tx: &mut Transaction<'static, Any>,
    id: ShareId,
    view: &[u8],
    now: u64,
) -> Result<bool, sqlx::Error> {
    let counted = sqlx::query(
        "UPDATE share_links SET views = views + 1, viewed_at = $1 \
         WHERE id = $2 AND revoked_at IS NULL AND expires_at > $1 \
         AND (view_limit IS NULL OR views < view_limit)",
    )
    .bind(int(now))
    .bind(id.0.to_vec())
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if counted == 0 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO share_link_views (link_id, view_hash, opened_at) VALUES ($1, $2, $3) \
         ON CONFLICT (link_id, view_hash) DO UPDATE SET opened_at = excluded.opened_at",
    )
    .bind(id.0.to_vec())
    .bind(sha256(view).to_vec())
    .bind(int(now))
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

pub async fn sealed<'e>(
    db: impl Executor<'e, Database = Any>,
    id: ShareId,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let row: Option<Option<Vec<u8>>> =
        sqlx::query_scalar("SELECT sealed FROM share_links WHERE id = $1")
            .bind(id.0.to_vec())
            .fetch_optional(db)
            .await?;
    Ok(row.flatten())
}

pub async fn holds_file<'e>(
    db: impl Executor<'e, Database = Any>,
    id: ShareId,
    file: AttachmentId,
) -> Result<bool, sqlx::Error> {
    let held: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM share_link_files WHERE attachment_id = $1 AND link_id = $2",
    )
    .bind(file.0.to_vec())
    .bind(id.0.to_vec())
    .fetch_one(db)
    .await?;
    Ok(held == 1)
}

pub async fn revoke(
    tx: &mut Transaction<'static, Any>,
    link: &StoredLink,
    now: u64,
) -> Result<bool, sqlx::Error> {
    let revoked = sqlx::query(
        "UPDATE share_links SET revoked_at = $1 \
         WHERE id = $2 AND revoked_at IS NULL AND expires_at > $1",
    )
    .bind(int(now))
    .bind(link.id.0.to_vec())
    .execute(&mut **tx)
    .await?
    .rows_affected();
    drop_copy(tx, link).await?;
    Ok(revoked == 1)
}

async fn drop_copy(
    tx: &mut Transaction<'static, Any>,
    link: &StoredLink,
) -> Result<(), sqlx::Error> {
    let dropped =
        sqlx::query("UPDATE share_links SET sealed = NULL WHERE id = $1 AND sealed IS NOT NULL")
            .bind(link.id.0.to_vec())
            .execute(&mut **tx)
            .await?
            .rows_affected();
    if dropped == 1 && !charge(&mut **tx, link.account, -int(link.size)).await? {
        return Err(sqlx::Error::RowNotFound);
    }
    Ok(())
}

pub async fn remove_files(
    db: &AnyPool,
    blobs: &impl BlobStore,
    link: &StoredLink,
) -> Result<(), AttachmentError> {
    let files: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT attachment_id FROM share_link_files WHERE link_id = $1")
            .bind(link.id.0.to_vec())
            .fetch_all(db)
            .await?;
    for file in files {
        match blobs::sweep_attachment(db, blobs, link.account, AttachmentId(array(&file)?)).await {
            Ok(()) | Err(AttachmentError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn clear(
    db: &AnyPool,
    blobs: &impl BlobStore,
    link: &StoredLink,
) -> Result<(), AttachmentError> {
    let mut tx = begin_write(db).await?;
    drop_copy(&mut tx, link).await?;
    tx.commit().await?;
    remove_files(db, blobs, link).await
}

pub async fn sweep(
    db: &AnyPool,
    blobs: &impl BlobStore,
    now: u64,
) -> Result<usize, AttachmentError> {
    let window = int(now.saturating_sub(VIEW_WINDOW_SECS));
    sqlx::query("DELETE FROM share_link_views WHERE opened_at <= $1")
        .bind(window)
        .execute(db)
        .await?;
    let ended: Vec<StoredLink> = sqlx::query(select_links!(
        "WHERE (revoked_at IS NOT NULL OR expires_at <= $1 \
                OR (views >= view_limit AND viewed_at <= $2)) \
         AND (sealed IS NOT NULL \
              OR EXISTS (SELECT 1 FROM share_link_files f WHERE f.link_id = share_links.id))"
    ))
    .bind(int(now))
    .bind(window)
    .fetch_all(db)
    .await?
    .iter()
    .map(StoredLink::from_row)
    .collect::<Result<_, _>>()?;
    let mut cleared = 0;
    for link in &ended {
        match clear(db, blobs, link).await {
            Ok(()) => cleared += 1,
            Err(error) => tracing::warn!(%error, "an ended share link was not cleared"),
        }
    }
    sqlx::query(
        "DELETE FROM share_links WHERE sealed IS NULL \
         AND NOT EXISTS (SELECT 1 FROM share_link_files f WHERE f.link_id = share_links.id) \
         AND COALESCE(revoked_at, CASE WHEN views >= view_limit THEN viewed_at ELSE expires_at END) <= $1",
    )
    .bind(int(now.saturating_sub(ENDED_LINK_KEPT_SECS)))
    .execute(db)
    .await?;
    Ok(cleared)
}
