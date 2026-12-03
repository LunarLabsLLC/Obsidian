use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use serde::Deserialize;
use zeroize::Zeroizing;

use obsidian_model::{FieldKind, ItemKind};

use super::{bounded, json_error};
use crate::builder::{Builder, Collector};
use crate::otp::Names;
use crate::{Format, Import, ImportError};

const VERSION: u8 = 1;
const STEAM: &str = "Steam";
const EXPORT_AAD: &[u8] = b"proton.authenticator.export.v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;

#[derive(Deserialize)]
struct Export {
    version: u8,
    #[serde(deserialize_with = "bounded::list")]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    content: Content,
}

#[derive(Deserialize)]
struct Content {
    uri: Zeroizing<String>,
    entry_type: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct Encrypted {
    version: u8,
    salt: String,
    content: String,
}

pub(super) fn parse_json(text: &str) -> Result<Import, ImportError> {
    collect(text, Format::ProtonAuthenticatorJson)
}

pub(super) fn parse_encrypted(text: &str, password: Option<&[u8]>) -> Result<Import, ImportError> {
    let file: Encrypted = serde_json::from_str(text).map_err(json_error)?;
    if file.version != VERSION {
        return Err(ImportError::UnknownFormat);
    }
    let password = password.ok_or(ImportError::PasswordRequired)?;
    let salt: [u8; SALT_LEN] = decode(&file.salt)?
        .try_into()
        .map_err(|_| ImportError::Malformed)?;
    let content = decode(&file.content)?;
    if content.len() < NONCE_LEN + TAG_LEN {
        return Err(ImportError::Malformed);
    }
    let (nonce, ciphertext) = content.split_at(NONCE_LEN);
    let key = derive(password, &salt)?;
    let plaintext = Zeroizing::new(
        Aes256Gcm::new_from_slice(key.as_slice())
            .map_err(|_| ImportError::Malformed)?
            .decrypt(
                &Nonce::try_from(nonce).map_err(|_| ImportError::Malformed)?,
                Payload {
                    msg: ciphertext,
                    aad: EXPORT_AAD,
                },
            )
            .map_err(|_| ImportError::WrongPassword)?,
    );
    let inner = std::str::from_utf8(&plaintext).map_err(|_| ImportError::Malformed)?;
    collect(inner, Format::ProtonAuthenticatorEncryptedJson)
}

fn collect(text: &str, format: Format) -> Result<Import, ImportError> {
    let export: Export = serde_json::from_str(text).map_err(json_error)?;
    if export.version != VERSION {
        return Err(ImportError::UnknownFormat);
    }
    let mut collector = Collector::default();
    for entry in export.entries {
        let content = entry.content;
        let uri = if content.entry_type == STEAM && !content.uri.trim().starts_with("steam://") {
            Zeroizing::new(format!("steam://{}", content.uri.trim()))
        } else {
            content.uri
        };
        let issuer = obsidian_otp::OtpUri::parse(&uri)
            .ok()
            .and_then(|otp| otp.issuer().map(str::to_owned));
        let mut builder = Builder::new(
            ItemKind::Login,
            issuer.as_deref().or(content.name.as_deref()),
        );
        builder.text("username", FieldKind::Text, content.name.as_deref());
        builder.otp(
            "totp",
            Some(&uri),
            Names {
                account: content.name.as_deref(),
                ..Names::default()
            },
        );
        collector.add(builder)?;
    }
    Ok(collector.finish(format))
}

fn derive(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, ImportError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|_| ImportError::UnsupportedKdf)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut_slice())
        .map_err(|_| ImportError::UnsupportedKdf)?;
    Ok(key)
}

fn decode(text: &str) -> Result<Vec<u8>, ImportError> {
    BASE64
        .decode(text.as_bytes())
        .map_err(|_| ImportError::Malformed)
}
