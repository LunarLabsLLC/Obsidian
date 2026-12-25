#![cfg(target_arch = "wasm32")]

#[cfg(feature = "vault")]
mod generate;
#[cfg(feature = "vault")]
mod platform;
#[cfg(feature = "setup")]
mod setup;
#[cfg(feature = "share")]
mod share;
#[cfg(feature = "strength")]
mod strength;
#[cfg(feature = "vault")]
mod vault;

#[cfg(feature = "vault")]
pub use generate::{generate_passphrase, generate_password, passphrase_entropy, password_entropy};
#[cfg(feature = "vault")]
pub use platform::Storage;
#[cfg(feature = "setup")]
pub use setup::{create_account_vault, create_vault, password_strength};
#[cfg(feature = "share")]
pub use share::{ShareKey, ShareLink, SharedCopy};
#[cfg(feature = "strength")]
pub use strength::score;
#[cfg(feature = "vault")]
pub use vault::{
    Vault, check_secret_key, classify_deletion_execute, classify_deletion_issue,
    classify_deletion_lookup, classify_legacy_deletion_cancel, classify_legacy_deletion_schedule,
    decode_deletion_status, random_deletion_id,
};
