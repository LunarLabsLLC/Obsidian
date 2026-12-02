use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use obsidian_crypto::{Argon2Profile, KEY_LEN, SALT_LEN, derive_password_key};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::{AccountError, SecretKey};

pub const MAX_PASSWORD_LEN: usize = 1024;
pub const OPAQUE_PASSWORD_LABEL: &str = "obsidian/v1/opaque-password";
pub const LOCAL_PASSWORD_WRAP_LABEL: &str = "obsidian/v1/local-password-wrap";

pub(crate) fn normalize_password(password: &str) -> Result<Zeroizing<Vec<u8>>, AccountError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(AccountError::InvalidPassword);
    }
    let length = password.nfkc().map(char::len_utf8).sum();
    let mut normalized = Zeroizing::new(Vec::with_capacity(length));
    let mut encoded = [0u8; 4];
    for symbol in password.nfkc() {
        normalized.extend_from_slice(symbol.encode_utf8(&mut encoded).as_bytes());
    }
    encoded.zeroize();
    Ok(normalized)
}

pub(crate) fn opaque_password(
    secret_key: &SecretKey,
    password: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AccountError> {
    let normalized = normalize_password(password)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret_key.expose())
        .expect("HMAC-SHA-256 accepts a key of any length");
    mac.update(OPAQUE_PASSWORD_LABEL.as_bytes());
    mac.update(&normalized);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

pub(crate) fn local_password_key(
    secret_key: &SecretKey,
    password: &str,
    salt: &[u8; SALT_LEN],
    profile: Argon2Profile,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AccountError> {
    let normalized = normalize_password(password)?;
    let stretched = derive_password_key(&normalized, salt, profile)?.into_zeroizing();
    Ok(expand_local_password_key(secret_key, &stretched))
}

pub(crate) fn expand_local_password_key(
    secret_key: &SecretKey,
    stretched: &[u8; KEY_LEN],
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(secret_key.expose()), stretched)
        .expand(LOCAL_PASSWORD_WRAP_LABEL.as_bytes(), key.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA-256 output length");
    key
}
