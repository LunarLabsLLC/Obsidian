use std::sync::Arc;

use obsidian_crypto::KEY_LEN;

use crate::{StoreId, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorStamp {
    pub generation: u64,
    pub digest: [u8; KEY_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorWarning {
    Recreated,
}

pub trait FreshnessAnchor: Send + Sync {
    fn read(&self, store: StoreId) -> Result<Option<AnchorStamp>, VaultError>;

    fn write(
        &self,
        store: StoreId,
        generation: u64,
        digest: [u8; KEY_LEN],
    ) -> Result<(), VaultError>;
}

pub(crate) type AnchorHandle = Arc<dyn FreshnessAnchor>;

const HALF: usize = KEY_LEN / 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    Missing,
    Current,
    Announced,
    Withdrawn,
    Rollback,
}

pub(crate) fn announcement(previous: Option<[u8; KEY_LEN]>, next: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut digest = [0; KEY_LEN];
    if let Some(previous) = previous {
        digest[..HALF].copy_from_slice(&previous[..HALF]);
    }
    digest[HALF..].copy_from_slice(&next[..HALF]);
    digest
}

pub(crate) fn standing(
    stamp: Option<AnchorStamp>,
    generation: u64,
    digest: &[u8; KEY_LEN],
) -> Standing {
    let Some(stamp) = stamp else {
        return Standing::Missing;
    };
    let (previous, next) = stamp.digest.split_at(HALF);
    if stamp.generation == generation && stamp.digest == *digest {
        Standing::Current
    } else if stamp.generation == generation && next == &digest[..HALF] {
        Standing::Announced
    } else if generation.checked_add(1) == Some(stamp.generation) && previous == &digest[..HALF] {
        Standing::Withdrawn
    } else {
        Standing::Rollback
    }
}
