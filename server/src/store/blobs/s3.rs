use aws_sdk_s3::config::{
    BehaviorVersion, Credentials, Region, RequestChecksumCalculation, ResponseChecksumValidation,
};
use aws_sdk_s3::error::{DisplayErrorContext, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use data_encoding::HEXLOWER;

use super::{BlobError, BlobId, BlobStore, S3Config};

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

fn key(owner: BlobId, blob: BlobId, part: u64) -> String {
    format!(
        "attachments/{}/{}/{part:08}",
        HEXLOWER.encode(&owner),
        HEXLOWER.encode(&blob)
    )
}

fn s3<E: std::error::Error + 'static, R: std::fmt::Debug>(error: SdkError<E, R>) -> BlobError {
    BlobError::S3(DisplayErrorContext(&error).to_string())
}

impl BlobStore for S3Blobs {
    async fn put(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        let sent = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key(owner, blob, part))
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

    async fn get(
        &self,
        owner: BlobId,
        blob: BlobId,
        part: u64,
    ) -> Result<Option<Vec<u8>>, BlobError> {
        let found = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key(owner, blob, part))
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

    async fn delete(&self, owner: BlobId, blob: BlobId, part: u64) -> Result<(), BlobError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(key(owner, blob, part))
            .send()
            .await
            .map(drop)
            .map_err(s3)
    }
}
