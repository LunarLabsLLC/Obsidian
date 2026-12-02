pub(crate) mod duplicates;
pub(crate) mod entry;
pub(crate) mod folder;
pub(crate) mod vault;

pub use duplicates::{Match, classify};
pub use entry::{Entry, EntryEdit, MAX_LIST_LEN, MAX_RECORD_LEN, MAX_VAULT_ENTRIES};
pub use folder::Folder;
pub use vault::{Vault, VaultKind};
