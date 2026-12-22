use obsidian_account::{AccountId, SecretKey, SecretKeyError};
use obsidian_crypto::CryptoError;
use obsidian_vault::{VaultError, VaultStore};
use serde_json::json;
use wasm_bindgen::prelude::*;

use super::item;
use crate::platform::{Storage, js_error};

const REFUSED: &str = "refused";
const UNSUPPORTED: &str = "unsupported";
const UNREADABLE: &str = "unreadable";

pub(crate) fn unlock_error(error: VaultError) -> JsError {
    JsError::new(match error {
        VaultError::Crypto(CryptoError::Decrypt) => REFUSED,
        VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => UNSUPPORTED,
        _ => UNREADABLE,
    })
}

pub(crate) fn backup_error(error: VaultError) -> JsError {
    match error {
        VaultError::Crypto(CryptoError::Decrypt) => JsError::new(REFUSED),
        VaultError::NoRecoveryKey => JsError::new("no-recovery-key"),
        VaultError::RecoveryKeyUnconfirmed
        | VaultError::RecoveryKeyPending
        | VaultError::RecoveryKeyUnconfirmedElsewhere => JsError::new("recovery-key-unconfirmed"),
        other => js_error(other),
    }
}

pub(crate) fn describe(storage: &Storage) -> Result<String, JsError> {
    let account = VaultStore::account_id_in(storage).map_err(unlock_error)?;
    let needed = VaultStore::requires_secret_key_in(storage).map_err(unlock_error)?;
    Ok(json!({
        "needsSecretKey": needed,
        "account": account.map(|account| item::hex(&account.0)),
    })
    .to_string())
}

pub(crate) fn account_key(storage: &Storage, typed: &str) -> Result<SecretKey, JsError> {
    let account = VaultStore::account_id_in(storage)
        .map_err(unlock_error)?
        .ok_or_else(|| JsError::new(UNREADABLE))?;
    SecretKey::parse(typed, account).map_err(|_| JsError::new(REFUSED))
}

#[wasm_bindgen(js_name = checkSecretKey)]
pub fn check_secret_key(typed: &str, account: &str) -> Result<String, JsError> {
    let account = AccountId::parse(account)
        .ok_or_else(|| JsError::new(obsidian_account::ACCOUNT_ID_REFUSED))?;
    Ok(match SecretKey::parse(typed, account) {
        Ok(_) => "ok",
        Err(SecretKeyError::InvalidCharacter | SecretKeyError::InvalidLength) => "malformed",
        Err(SecretKeyError::UnsupportedVersion) => "unsupported-version",
        Err(SecretKeyError::ChecksumMismatch) => "failed-check",
    }
    .to_owned())
}
