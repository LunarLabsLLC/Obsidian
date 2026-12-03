use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use sqlx::AnyPool;

use crate::state::timestamp;

#[cfg(feature = "s3")]
mod s3;
#[cfg(feature = "s3")]
pub use s3::{S3Blobs, S3Config};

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
}

pub async fn store_attachment(
    db: &AnyPool,
    blobs: &impl BlobStore,
    owner: BlobId,
    bytes: Vec<u8>,
) -> Result<BlobId, AttachmentError> {
    let id: BlobId =
        obsidian_crypto::random_bytes().map_err(|_| BlobError::Io(ErrorKind::Other.into()))?;
    sqlx::query("INSERT INTO attachments (id, owner_id, created_at) VALUES ($1, $2, $3)")
        .bind(id.to_vec())
        .bind(owner.to_vec())
        .bind(timestamp())
        .execute(db)
        .await?;
    blobs.put(owner, id, bytes).await?;
    Ok(id)
}

pub trait BlobStore: Send + Sync {
    fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<(), BlobError>> + Send;

    fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, BlobError>> + Send;

    fn delete(
        &self,
        owner: BlobId,
        blob: BlobId,
    ) -> impl Future<Output = Result<(), BlobError>> + Send;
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

    fn dir(&self, owner: BlobId) -> PathBuf {
        self.root.join(HEXLOWER.encode(&owner))
    }

    fn path(&self, owner: BlobId, blob: BlobId) -> PathBuf {
        self.dir(owner).join(HEXLOWER.encode(&blob))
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
    async fn put(&self, owner: BlobId, blob: BlobId, bytes: Vec<u8>) -> Result<(), BlobError> {
        let name: [u8; 16] =
            obsidian_crypto::random_bytes().map_err(|_| BlobError::Io(ErrorKind::Other.into()))?;
        let tmp = self.root.join("tmp").join(HEXLOWER.encode(&name));
        let dir = self.dir(owner);
        let target = self.path(owner, blob);
        blocking(move || write_once(&tmp, &dir, &target, &bytes)).await
    }

    async fn get(&self, owner: BlobId, blob: BlobId) -> Result<Option<Vec<u8>>, BlobError> {
        let path = self.path(owner, blob);
        blocking(move || match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        })
        .await
    }

    async fn delete(&self, owner: BlobId, blob: BlobId) -> Result<(), BlobError> {
        let path = self.path(owner, blob);
        blocking(move || match std::fs::remove_file(path) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        })
        .await
    }
}
