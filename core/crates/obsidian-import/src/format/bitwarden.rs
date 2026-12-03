use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{bounded, json_error};
use crate::candidate::{Collector, Names};
use crate::{Format, Import, ImportError};

const LOGIN: u8 = 1;
const PBKDF2_SHA256: u8 = 0;
const ARGON2ID: u8 = 1;
const PBKDF2_ITERATIONS: std::ops::RangeInclusive<u32> = 5_000..=2_000_000;
const ARGON2_ITERATIONS: std::ops::RangeInclusive<u32> = 2..=10;
const ARGON2_MEMORY_MIB: std::ops::RangeInclusive<u32> = 16..=1024;
const ARGON2_PARALLELISM: std::ops::RangeInclusive<u32> = 1..=16;
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const BLOCK_LEN: usize = 16;

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(rename = "passwordProtected", default)]
    password_protected: bool,
    #[serde(default, deserialize_with = "bounded::list")]
    items: Vec<Item>,
    folders: Option<serde::de::IgnoredAny>,
    collections: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    login: Option<Login>,
}

#[derive(Deserialize)]
struct Login {
    username: Option<String>,
    totp: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct PasswordProtected {
    salt: String,
    #[serde(rename = "kdfType")]
    kdf_type: u8,
    #[serde(rename = "kdfIterations")]
    kdf_iterations: u32,
    #[serde(rename = "kdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "kdfParallelism")]
    kdf_parallelism: Option<u32>,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    validation: String,
    data: String,
}

pub(super) fn parse_json(text: &str, password: Option<&[u8]>) -> Result<Import, ImportError> {
    let export: Export = serde_json::from_str(text).map_err(json_error)?;
    if export.password_protected {
        let password = password.ok_or(ImportError::PasswordRequired)?;
        let plaintext = decrypt_export(text, password)?;
        let inner = std::str::from_utf8(&plaintext).map_err(|_| ImportError::Malformed)?;
        let export: Export = serde_json::from_str(inner).map_err(json_error)?;
        if export.encrypted {
            return Err(ImportError::Malformed);
        }
        return collect(export, Format::BitwardenPasswordProtectedJson);
    }
    if export.encrypted {
        return Err(ImportError::AccountEncrypted);
    }
    let format = if export.folders.is_some() || export.collections.is_some() {
        Format::BitwardenJson
    } else {
        Format::BitwardenAuthenticatorJson
    };
    collect(export, format)
}

fn collect(export: Export, format: Format) -> Result<Import, ImportError> {
    let mut collector = Collector::default();
    for item in export.items {
        if item.kind != LOGIN {
            collector.note_without_otp();
            continue;
        }
        let Some(login) = item.login else {
            collector.note_without_otp();
            continue;
        };
        let Some(totp) = login.totp.filter(|value| !value.trim().is_empty()) else {
            collector.note_without_otp();
            continue;
        };
        collector.add(
            &totp,
            Names {
                issuer: item.name.as_deref(),
                account: login.username.as_deref(),
                placeholder_account: None,
            },
        )?;
    }
    Ok(collector.finish(format))
}

fn decrypt_export(text: &str, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let file: PasswordProtected = serde_json::from_str(text).map_err(json_error)?;
    let material = derive(&file, password)?;
    let (enc_key, mac_key) = stretch(&material)?;
    decrypt(&file.validation, &enc_key, &mac_key)?;
    decrypt(&file.data, &enc_key, &mac_key)
}

fn derive(
    file: &PasswordProtected,
    password: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ImportError> {
    let mut material = Zeroizing::new([0u8; KEY_LEN]);
    match file.kdf_type {
        PBKDF2_SHA256 if PBKDF2_ITERATIONS.contains(&file.kdf_iterations) => {
            pbkdf2::pbkdf2_hmac::<Sha256>(
                password,
                file.salt.as_bytes(),
                file.kdf_iterations,
                material.as_mut_slice(),
            );
        }
        ARGON2ID => {
            let memory = file
                .kdf_memory
                .filter(|value| ARGON2_MEMORY_MIB.contains(value));
            let parallelism = file
                .kdf_parallelism
                .filter(|value| ARGON2_PARALLELISM.contains(value));
            let (Some(memory), Some(parallelism)) = (memory, parallelism) else {
                return Err(ImportError::UnsupportedKdf);
            };
            if !ARGON2_ITERATIONS.contains(&file.kdf_iterations) {
                return Err(ImportError::UnsupportedKdf);
            }
            let params = Params::new(
                memory * 1024,
                file.kdf_iterations,
                parallelism,
                Some(KEY_LEN),
            )
            .map_err(|_| ImportError::UnsupportedKdf)?;
            let mut blocks = Zeroizing::new(Vec::new());
            blocks
                .try_reserve_exact(params.block_count())
                .map_err(|_| ImportError::UnsupportedKdf)?;
            blocks.resize(params.block_count(), argon2::Block::new());
            let salt = Sha256::digest(file.salt.as_bytes());
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into_with_memory(
                    password,
                    &salt,
                    material.as_mut_slice(),
                    blocks.as_mut_slice(),
                )
                .map_err(|_| ImportError::UnsupportedKdf)?;
        }
        _ => return Err(ImportError::UnsupportedKdf),
    }
    Ok(material)
}

type KeyPair = (Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>);

fn stretch(material: &[u8; KEY_LEN]) -> Result<KeyPair, ImportError> {
    let hkdf = Hkdf::<Sha256>::from_prk(material).map_err(|_| ImportError::Malformed)?;
    let mut enc_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut mac_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"enc", enc_key.as_mut_slice())
        .and_then(|()| hkdf.expand(b"mac", mac_key.as_mut_slice()))
        .map_err(|_| ImportError::Malformed)?;
    Ok((enc_key, mac_key))
}

fn decrypt(
    enc_string: &str,
    enc_key: &[u8; KEY_LEN],
    mac_key: &[u8; KEY_LEN],
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let body = enc_string
        .strip_prefix("2.")
        .ok_or(ImportError::Malformed)?;
    let mut parts = body.split('|');
    let (Some(iv), Some(ciphertext), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ImportError::Malformed);
    };
    let decode = |part: &str| {
        BASE64
            .decode(part.as_bytes())
            .map_err(|_| ImportError::Malformed)
    };
    let (iv, ciphertext, tag) = (decode(iv)?, decode(ciphertext)?, decode(tag)?);
    if iv.len() != IV_LEN || ciphertext.is_empty() || ciphertext.len() % BLOCK_LEN != 0 {
        return Err(ImportError::Malformed);
    }
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key).map_err(|_| ImportError::Malformed)?;
    mac.update(&iv);
    mac.update(&ciphertext);
    mac.verify_slice(&tag)
        .map_err(|_| ImportError::WrongPassword)?;
    let mut buffer = Zeroizing::new(ciphertext);
    let length = cbc::Decryptor::<Aes256>::new_from_slices(enc_key, &iv)
        .map_err(|_| ImportError::Malformed)?
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map_err(|_| ImportError::Malformed)?
        .len();
    buffer.truncate(length);
    Ok(buffer)
}
