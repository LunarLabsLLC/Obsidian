use obsidian_crypto::CryptoError;

pub const FORMAT_VERSION: u64 = 1;
pub use obsidian_model::{ID_LEN, ItemId, VaultId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub [u8; ID_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StoreId(pub [u8; ID_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(pub [u8; ID_LEN]);

pub(crate) fn random_id() -> Result<[u8; ID_LEN], CryptoError> {
    obsidian_crypto::random_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordContext {
    pub vault_id: VaultId,
    pub item_id: ItemId,
    pub item_version: u64,
}
