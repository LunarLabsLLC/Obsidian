use std::sync::Arc;

use data_encoding::HEXLOWER;
use obsidian_crypto::KEY_LEN;
use obsidian_vault::{AnchorStamp, FreshnessAnchor as VaultAnchor, StoreId, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AnchorWarning {
    Recreated,
}

impl From<obsidian_vault::AnchorWarning> for AnchorWarning {
    fn from(warning: obsidian_vault::AnchorWarning) -> Self {
        match warning {
            obsidian_vault::AnchorWarning::Recreated => Self::Recreated,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum AnchorError {
    #[error("the freshness anchor is unavailable")]
    Unavailable,
    #[error("the freshness anchor operation failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for AnchorError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AnchorPoint {
    pub generation: u64,
    pub digest: Vec<u8>,
}

#[uniffi::export(with_foreign)]
pub trait FreshnessAnchor: Send + Sync {
    fn anchor_read(&self, store: String) -> Result<Option<AnchorPoint>, AnchorError>;

    fn anchor_write(
        &self,
        store: String,
        generation: u64,
        digest: Vec<u8>,
    ) -> Result<(), AnchorError>;
}

pub(crate) struct PlatformAnchor {
    inner: Arc<dyn FreshnessAnchor>,
}

impl PlatformAnchor {
    pub(crate) fn new(inner: Arc<dyn FreshnessAnchor>) -> Arc<Self> {
        Arc::new(Self { inner })
    }
}

impl VaultAnchor for PlatformAnchor {
    fn read(&self, store: StoreId) -> Result<Option<AnchorStamp>, VaultError> {
        match self.inner.anchor_read(hex(&store.0)).map_err(storage)? {
            None => Ok(None),
            Some(point) => Ok(Some(AnchorStamp {
                generation: point.generation,
                digest: digest(&point.digest)?,
            })),
        }
    }

    fn write(
        &self,
        store: StoreId,
        generation: u64,
        digest: [u8; KEY_LEN],
    ) -> Result<(), VaultError> {
        self.inner
            .anchor_write(hex(&store.0), generation, digest.to_vec())
            .map_err(storage)
    }
}

fn digest(bytes: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
    bytes.try_into().map_err(|_| VaultError::Storage)
}

fn storage(_: AnchorError) -> VaultError {
    VaultError::Storage
}

fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}
