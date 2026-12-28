use obsidian_vault::{MAX_REGISTRY_BYTES, MAX_REGISTRY_ENTRIES};

use crate::{MAX_REGISTRY_BATCH_ENTRIES, RegistryResponse, SyncError};

pub fn whole_registry<E: From<SyncError>>(
    mut fetch: impl FnMut(Option<u64>) -> Result<Vec<u8>, E>,
) -> Result<Vec<Vec<u8>>, E> {
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut bytes = 0;
    loop {
        let after = entries.len().checked_sub(1).map(|last| last as u64);
        let page = RegistryResponse::from_cbor(&fetch(after)?)?.entries;
        let full = page.len() == MAX_REGISTRY_BATCH_ENTRIES;
        bytes += page.iter().map(|entry| entry.len() as u64).sum::<u64>();
        entries.extend(page);
        if entries.len() > 2 * MAX_REGISTRY_ENTRIES || bytes > 2 * MAX_REGISTRY_BYTES {
            return Err(SyncError::TooLarge.into());
        }
        if !full {
            return Ok(entries);
        }
    }
}
