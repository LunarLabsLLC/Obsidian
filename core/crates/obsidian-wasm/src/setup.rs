use obsidian_account::SecretKey;
use obsidian_crypto::Argon2Profile;
use obsidian_vault::{AccountCredential, PasswordStrength, Protection, VaultStore};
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

#[wasm_bindgen(js_name = createAccountVault)]
pub fn create_account_vault(
    storage: &Storage,
    password: &str,
    profile: &str,
) -> Result<String, JsError> {
    let profile =
        Argon2Profile::from_name(profile).ok_or_else(|| JsError::new("unknown Argon2 profile"))?;
    let secret_key = SecretKey::generate().map_err(js_error)?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    VaultStore::create_in(storage, clock(), Protection::Account(credential, profile))
        .map_err(js_error)?;
    let account = VaultStore::account_id_in(storage)
        .map_err(js_error)?
        .ok_or_else(|| JsError::new("the new vault has no account"))?;
    Ok(secret_key.encode(account).to_string())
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
