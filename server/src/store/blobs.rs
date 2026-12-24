use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use obsidian_sync::attachment::{
    AttachmentSummary, MAX_ATTACHMENTS_PER_ACCOUNT, part_count, part_len,
};
use obsidian_vault::{AttachmentId, sealed_len};
use sqlx::{Any, AnyPool, Executor, Row, Transaction};

use crate::entitlement::{self, ResolveError};
use crate::state::{now_secs, timestamp};
use crate::store::begin_write;
use crate::store::plans;
use crate::store::sync::{SyncAccountId, charge, int, uint};

#[cfg(feature = "s3")]
mod s3;
#[cfg(feature = "s3")]
pub use s3::S3Blobs;

#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

pub type BlobId = [u8; 16];

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("blob already exists")]
    Exists,
    #[error("blob file: {0}")]
    Io(#[from] std::io::Error),
    #[error("blob s3: {0}")]
    S3(String),
}

#[derive(Debug, thiserror::Error)]
pub enum AttachmentError {
    #[error("attachment record: {0}")]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error("no attachment or part has this id")]
    NotFound,
    #[error("the part does not fit the attachment")]
    Invalid,
    #[error("the part differs from the one already stored")]
    Conflict,
    #[error("the account storage quota is used up")]
    Quota,
    #[error("the account holds the most attachments allowed")]
    TooMany,
    #[error("the instance is in maintenance mode")]
    Maintenance,
    #[error("the attachment is larger than the plan allows")]
    PlanFile,
    #[error("the plan attachment total is used up")]
    PlanTotal,
    #[error("plan limits could not be resolved")]
    PlanUnavailable,
}

pub trait BlobStore: Send + Sync {
    fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<(), BlobError>> + Send;

    fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, BlobError>> + Send;

    fn delete(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> impl Future<Output = Result<(), BlobError>> + Send;
}

pub enum Blobs {
    Fs(FsBlobs),
    #[cfg(feature = "s3")]
    S3(S3Blobs),
}

impl BlobStore for Blobs {
    async fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        match self {
            Self::Fs(store) => store.put(owner, blob, part, bytes).await,
            #[cfg(feature = "s3")]
            Self::S3(store) => store.put(owner, blob, part, bytes).await,
        }
    }

    async fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        match self {
            Self::Fs(store) => store.get(owner, blob, part).await,
            #[cfg(feature = "s3")]
            Self::S3(store) => store.get(owner, blob, part).await,
        }
    }

    async fn delete(&self, owner: BlobId, blob: BlobId, part: u64) -> Result<(), BlobError> {
        match self {
            Self::Fs(store) => store.delete(owner, blob, part).await,
            #[cfg(feature = "s3")]
            Self::S3(store) => store.delete(owner, blob, part).await,
        }
    }
}

pub struct FsBlobs {
    root: PathBuf,
}

impl FsBlobs {
    pub fn new(root: &Path) -> Result<Self, BlobError> {
        std::fs::create_dir_all(root.join("tmp"))?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    fn dir(&self, owner: BlobId, blob: BlobId) -> PathBuf {
        self.root
            .join(HEXLOWER.encode(&owner))
            .join(HEXLOWER.encode(&blob))
    }

    fn path(&self, owner: BlobId, blob: BlobId, part: u64) -> PathBuf {
        self.dir(owner, blob).join(format!("{part:08}"))
    }
}

fn write_once(tmp: &Path, dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), BlobError> {
    std::fs::create_dir_all(dir)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    let linked = std::fs::hard_link(tmp, target);
    std::fs::remove_file(tmp)?;
    match linked {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => return Err(BlobError::Exists),
        linked => linked?,
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, BlobError> + Send + 'static,
) -> Result<T, BlobError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| BlobError::Io(std::io::Error::other(error)))?
}

impl BlobStore for FsBlobs {
    async fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        let name: [u8; 16] =
            obsidian_crypto::random_bytes().map_err(|_| BlobError::Io(ErrorKind::Other.into()))?;
        let tmp = self.root.join("tmp").join(HEXLOWER.encode(&name));
        let dir = self.dir(owner, blob);
        let target = self.path(owner, blob, part);
        blocking(move || write_once(&tmp, &dir, &target, &bytes)).await
    }

    async fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        let path = self.path(owner, blob, part);
        blocking(move || match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        })
        .await
    }

    async fn delete(&self, owner: BlobId, blob: BlobId, part: u64) -> Result<(), BlobError> {
        let path = self.path(owner, blob, part);
        let dir = self.dir(owner, blob);
        blocking(move || {
            match std::fs::remove_file(path) {
                Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
            let _ = std::fs::remove_dir(&dir);
            if let Some(owner_dir) = dir.parent() {
                let _ = std::fs::remove_dir(owner_dir);
            }
            Ok(())
        })
        .await
    }
}

pub struct StoredAttachment {
    pub owner: BlobId,
    pub size: u64,
    pub created: u64,
    pub received: Vec<u64>,
}

impl StoredAttachment {
    pub fn complete(&self) -> bool {
        self.received.len() as u64 == part_count(self.size)
    }
}

async fn begin_attachment_write(
    db: &AnyPool,
) -> Result<Transaction<'static, Any>, AttachmentError> {
    let mut tx = begin_write(db).await?;
    if !super::instance::writable_in_transaction(db, &mut tx).await? {
        return Err(AttachmentError::Maintenance);
    }
    Ok(tx)
}

pub async fn reserve(
    db: &AnyPool,
    account: SyncAccountId,
    size: u64,
) -> Result<AttachmentId, AttachmentError> {
    let id: BlobId =
        obsidian_crypto::random_bytes().map_err(|_| BlobError::Io(ErrorKind::Other.into()))?;
    let mut tx = begin_attachment_write(db).await?;
    let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attachments WHERE owner_id = $1")
        .bind(account.to_vec())
        .fetch_one(&mut *tx)
        .await?;
    if uint(held) >= MAX_ATTACHMENTS_PER_ACCOUNT as u64 {
        return Err(AttachmentError::TooMany);
    }
    if !charge(&mut *tx, account, int(size)).await? {
        return Err(AttachmentError::Quota);
    }
    let (_, entitlements, _) = entitlement::resolve_sync_account(&mut tx, account, now_secs())
        .await
        .map_err(|error| match error {
            ResolveError::Database(error) => AttachmentError::Database(error),
            ResolveError::Unavailable => AttachmentError::PlanUnavailable,
        })?;
    if entitlements
        .attachment_file_bytes
        .is_some_and(|limit| size > sealed_len(limit))
    {
        return Err(AttachmentError::PlanFile);
    }
    if !plans::charge_attachments(&mut tx, account, int(size), entitlements.attachment_bytes)
        .await?
    {
        return Err(AttachmentError::PlanTotal);
    }
    sqlx::query("INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, $3, $4)")
        .bind(id.to_vec())
        .bind(account.to_vec())
        .bind(timestamp())
        .bind(int(size))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(AttachmentId(id))
}

pub async fn lookup<'e>(
    db: impl Executor<'e, Database = Any> + Copy,
    account: SyncAccountId,
    id: AttachmentId,
) -> Result<Option<StoredAttachment>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT owner_id, size, created_at FROM attachments WHERE id = $1 AND owner_id = $2",
    )
    .bind(id.0.to_vec())
    .bind(account.to_vec())
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    let received: Vec<i64> = sqlx::query_scalar(
        "SELECT part FROM attachment_parts WHERE attachment_id = $1 ORDER BY part",
    )
    .bind(id.0.to_vec())
    .fetch_all(db)
    .await?;
    let owner: Vec<u8> = row.try_get(0)?;
    Ok(Some(StoredAttachment {
        owner: owner.try_into().map_err(|_| sqlx::Error::RowNotFound)?,
        size: uint(row.try_get(1)?),
        created: uint(row.try_get(2)?),
        received: received.into_iter().map(uint).collect(),
    }))
}

pub async fn list(
    db: &AnyPool,
    account: SyncAccountId,
) -> Result<Vec<AttachmentSummary>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT a.id, a.size, a.created_at, \
         (SELECT COUNT(*) FROM attachment_parts p WHERE p.attachment_id = a.id) \
         FROM attachments a WHERE a.owner_id = $1 \
         AND NOT EXISTS (SELECT 1 FROM share_link_files f WHERE f.attachment_id = a.id) \
         ORDER BY a.id",
    )
    .bind(account.to_vec())
    .fetch_all(db)
    .await?;
    rows.iter()
        .map(|row| {
            let id: Vec<u8> = row.try_get(0)?;
            let size = uint(row.try_get(1)?);
            Ok(AttachmentSummary {
                id: AttachmentId(id.try_into().map_err(|_| sqlx::Error::RowNotFound)?),
                size,
                created: uint(row.try_get(2)?),
                complete: uint(row.try_get(3)?) == part_count(size),
            })
        })
        .collect()
}

async fn same_as_stored(
    blobs: &impl BlobStore,
    owner: BlobId,
    id: AttachmentId,
    part: u64,
    bytes: &[u8],
) -> Result<(), AttachmentError> {
    match blobs.get(owner, id.0, part).await? {
        Some(stored) if stored == bytes => Ok(()),
        _ => Err(AttachmentError::Conflict),
    }
}

pub async fn store_part(
    db: &AnyPool,
    blobs: &impl BlobStore,
    account: SyncAccountId,
    id: AttachmentId,
    part: u64,
    bytes: Vec<u8>,
) -> Result<bool, AttachmentError> {
    let stored = lookup(db, account, id)
        .await?
        .ok_or(AttachmentError::NotFound)?;
    if part_len(stored.size, part) != Some(bytes.len() as u64) {
        return Err(AttachmentError::Invalid);
    }
    if stored.received.contains(&part) {
        same_as_stored(blobs, stored.owner, id, part, &bytes).await?;
        return Ok(false);
    }
    let mut tx = begin_attachment_write(db).await?;
    match blobs.put(stored.owner, id.0, part, bytes.clone()).await {
        Ok(()) => {}
        Err(BlobError::Exists) => same_as_stored(blobs, stored.owner, id, part, &bytes).await?,
        Err(error) => return Err(error.into()),
    }
    let still_there = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM attachments WHERE id = $1 AND owner_id = $2",
    )
    .bind(id.0.to_vec())
    .bind(account.to_vec())
    .fetch_one(&mut *tx)
    .await?;
    if still_there == 0 {
        drop(tx);
        blobs.delete(stored.owner, id.0, part).await?;
        return Err(AttachmentError::NotFound);
    }
    let inserted = sqlx::query(
        "INSERT INTO attachment_parts (attachment_id, part) VALUES ($1, $2) \
         ON CONFLICT DO NOTHING",
    )
    .bind(id.0.to_vec())
    .bind(int(part))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let received: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM attachment_parts WHERE attachment_id = $1")
            .bind(id.0.to_vec())
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(inserted == 1 && uint(received) == part_count(stored.size))
}

pub async fn read_part(
    db: &AnyPool,
    blobs: &impl BlobStore,
    account: SyncAccountId,
    id: AttachmentId,
    part: u64,
) -> Result<Vec<u8>, AttachmentError> {
    let stored = lookup(db, account, id)
        .await?
        .ok_or(AttachmentError::NotFound)?;
    if !stored.received.contains(&part) {
        return Err(AttachmentError::NotFound);
    }
    blobs
        .get(stored.owner, id.0, part)
        .await?
        .ok_or(AttachmentError::NotFound)
}

pub async fn remove(
    db: &AnyPool,
    blobs: &impl BlobStore,
    account: SyncAccountId,
    id: AttachmentId,
) -> Result<(), AttachmentError> {
    remove_attachment(db, blobs, account, id, true).await
}

pub(super) async fn sweep_attachment(
    db: &AnyPool,
    blobs: &impl BlobStore,
    account: SyncAccountId,
    id: AttachmentId,
) -> Result<(), AttachmentError> {
    remove_attachment(db, blobs, account, id, false).await
}

async fn remove_attachment(
    db: &AnyPool,
    blobs: &impl BlobStore,
    account: SyncAccountId,
    id: AttachmentId,
    writable: bool,
) -> Result<(), AttachmentError> {
    let stored = lookup(db, account, id)
        .await?
        .ok_or(AttachmentError::NotFound)?;
    let guarded = if writable {
        Some(begin_attachment_write(db).await?)
    } else {
        None
    };
    for part in 0..part_count(stored.size) {
        blobs.delete(stored.owner, id.0, part).await?;
    }
    let mut tx = match guarded {
        Some(tx) => tx,
        None => begin_write(db).await?,
    };
    sqlx::query("DELETE FROM attachment_parts WHERE attachment_id = $1")
        .bind(id.0.to_vec())
        .execute(&mut *tx)
        .await?;
    let deleted = sqlx::query("DELETE FROM attachments WHERE id = $1 AND owner_id = $2")
        .bind(id.0.to_vec())
        .bind(account.to_vec())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 1 && !charge(&mut *tx, account, -int(stored.size)).await? {
        return Err(AttachmentError::Invalid);
    }
    if deleted == 1 && !plans::charge_attachments(&mut tx, account, -int(stored.size), None).await?
    {
        return Err(AttachmentError::Invalid);
    }
    tx.commit().await?;
    if deleted == 1 {
        Ok(())
    } else {
        Err(AttachmentError::NotFound)
    }
}

pub async fn collect_unfinished(
    db: &AnyPool,
    blobs: &impl BlobStore,
    started_before: i64,
) -> Result<usize, AttachmentError> {
    let rows = sqlx::query(
        "SELECT a.id, a.owner_id, a.size, \
         (SELECT COUNT(*) FROM attachment_parts p WHERE p.attachment_id = a.id) \
         FROM attachments a WHERE a.created_at < $1",
    )
    .bind(started_before)
    .fetch_all(db)
    .await?;
    let mut removed = 0;
    for row in rows {
        let size = uint(row.try_get(2)?);
        if uint(row.try_get(3)?) == part_count(size) {
            continue;
        }
        let id: Vec<u8> = row.try_get(0)?;
        let owner: Vec<u8> = row.try_get(1)?;
        let (Ok(id), Ok(owner)) = (<BlobId>::try_from(id), <BlobId>::try_from(owner)) else {
            continue;
        };
        match sweep_attachment(db, blobs, owner, AttachmentId(id)).await {
            Ok(()) => removed += 1,
            Err(AttachmentError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(removed)
}
