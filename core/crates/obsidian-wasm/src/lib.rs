#![cfg(target_arch = "wasm32")]

#[cfg(feature = "vault")]
mod generate;
#[cfg(feature = "vault")]
mod platform;
mod strength;
#[cfg(feature = "vault")]
mod vault;

#[cfg(feature = "vault")]
pub use generate::{generate_passphrase, generate_password};
#[cfg(feature = "vault")]
pub use platform::Storage;
pub use strength::score;
#[cfg(feature = "vault")]
pub use vault::{Vault, create_vault, password_strength};
