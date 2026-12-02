use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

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

struct OwedAnchor {
    generation: u64,
    digest: [u8; KEY_LEN],
}

fn owed_anchors() -> &'static Mutex<BTreeMap<StoreId, Vec<OwedAnchor>>> {
    static OWED: OnceLock<Mutex<BTreeMap<StoreId, Vec<OwedAnchor>>>> = OnceLock::new();
    OWED.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn lock_owed() -> std::sync::MutexGuard<'static, BTreeMap<StoreId, Vec<OwedAnchor>>> {
    owed_anchors()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn note_owed_anchor(store: StoreId, generation: u64, digest: [u8; KEY_LEN]) {
    let mut owed = lock_owed();
    let entries = owed.entry(store).or_default();
    if entries
        .iter()
        .any(|entry| entry.generation == generation && entry.digest == digest)
    {
        return;
    }
    entries.push(OwedAnchor { generation, digest });
}

pub(crate) fn owed_anchor(store: StoreId, generation: u64, digest: [u8; KEY_LEN]) -> bool {
    lock_owed().get(&store).is_some_and(|entries| {
        entries
            .iter()
            .any(|entry| entry.generation == generation && entry.digest == digest)
    })
}

pub(crate) fn clear_owed_anchor(store: StoreId, generation: u64) {
    let mut owed = lock_owed();
    let Some(entries) = owed.get_mut(&store) else {
        return;
    };
    entries.retain(|entry| entry.generation > generation);
    if entries.is_empty() {
        owed.remove(&store);
    }
}
