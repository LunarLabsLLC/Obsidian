use obsidian_crypto::Argon2Profile;
use obsidian_vault::{PasswordStrength, Protection, VaultStore};
use wasm_bindgen::prelude::*;

use crate::platform::{Storage, clock, js_error};

#[wasm_bindgen(js_name = createVault)]
pub fn create_vault(storage: &Storage, password: &str, profile: &str) -> Result<(), JsError> {
    let profile =
        Argon2Profile::from_name(profile).ok_or_else(|| JsError::new("unknown Argon2 profile"))?;
    VaultStore::create_in(
        storage,
        clock(),
        Protection::Password(password.as_bytes(), profile),
    )
    .map(drop)
    .map_err(js_error)
}

#[wasm_bindgen(js_name = passwordStrength)]
pub fn password_strength(password: &str) -> String {
    match obsidian_vault::password_strength(password.as_bytes()) {
        PasswordStrength::Weak => "weak",
        PasswordStrength::Fair => "fair",
        PasswordStrength::Strong => "strong",
        PasswordStrength::VeryStrong => "very-strong",
    }
    .to_owned()
}
