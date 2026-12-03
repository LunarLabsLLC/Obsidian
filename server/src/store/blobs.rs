use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use aws_sdk_s3::config::{
    BehaviorVersion, Credentials, Region, RequestChecksumCalculation, ResponseChecksumValidation,
};
use aws_sdk_s3::error::{DisplayErrorContext, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use data_encoding::HEXLOWER;
use sqlx::AnyPool;

use crate::state::timestamp;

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

pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

pub struct S3Blobs {
    client: aws_sdk_s3::Client,
    bucket: String,
}

impl S3Blobs {
    pub fn new(config: &S3Config) -> Self {
        let sdk = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url(&config.endpoint)
            .region(Region::new(config.region.clone()))
            .credentials_provider(Credentials::new(
                &config.access_key_id,
                &config.secret_access_key,
                None,
                None,
                "obsidian",
            ))
            .force_path_style(true)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
            .build();
        Self {
            client: aws_sdk_s3::Client::from_conf(sdk),
            bucket: config.bucket.clone(),
        }
    }
}

fn key(owner: BlobId, blob: BlobId) -> String {
    format!(
        "attachments/{}/{}",
        HEXLOWER.encode(&owner),
        HEXLOWER.encode(&blob)
    )
}

fn s3<E: std::error::Error + 'static, R: std::fmt::Debug>(error: SdkError<E, R>) -> BlobError {
    BlobError::S3(DisplayErrorContext(&error).to_string())
}

impl BlobStore for S3Blobs {
    async fn put(&self, owner: BlobId, blob: BlobId, bytes: Vec<u8>) -> Result<(), BlobError> {
        let sent = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key(owner, blob))
            .if_none_match("*")
            .body(ByteStream::from(bytes))
            .send()
            .await;
        match sent {
            Ok(_) => Ok(()),
            Err(error) if error.raw_response().map(|raw| raw.status().as_u16()) == Some(412) => {
                Err(BlobError::Exists)
            }
            Err(error) => Err(s3(error)),
        }
    }

    async fn get(&self, owner: BlobId, blob: BlobId) -> Result<Option<Vec<u8>>, BlobError> {
        let found = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key(owner, blob))
            .send()
            .await;
        match found {
            Ok(object) => object
                .body
                .collect()
                .await
                .map(|body| Some(body.into_bytes().to_vec()))
                .map_err(|error| BlobError::S3(error.to_string())),
            Err(error)
                if error.as_service_error().is_some_and(
                    aws_sdk_s3::operation::get_object::GetObjectError::is_no_such_key,
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(s3(error)),
        }
    }

    async fn delete(&self, owner: BlobId, blob: BlobId) -> Result<(), BlobError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(key(owner, blob))
            .send()
            .await
            .map(drop)
            .map_err(s3)
    }
}
