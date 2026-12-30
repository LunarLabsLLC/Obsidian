use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use data_encoding::BASE64;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use std::collections::HashMap;

use obsidian_model::{FieldKind, ItemKind};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{bounded, json_error};
use crate::builder::{Builder, Collector};
use crate::duplicate::NEVER_OFFERED;
use crate::otp::Names;
use crate::text::non_empty;
use crate::{Format, Import, ImportError, Lost, SkipReason};

const LOGIN: u8 = 1;
const NOTE: u8 = 2;
const CARD: u8 = 3;
const IDENTITY: u8 = 4;
const SSH_KEY: u8 = 5;
const TEXT_FIELD: u8 = 0;
const HIDDEN_FIELD: u8 = 1;
const BOOLEAN_FIELD: u8 = 2;
const BASE_DOMAIN: u8 = 0;
const REGULAR_EXPRESSION: u8 = 4;
const NEVER: u8 = 5;
const UNKNOWN_RULE: u8 = u8::MAX;
const PBKDF2_SHA256: u8 = 0;
const ARGON2ID: u8 = 1;
const PBKDF2_ITERATIONS: std::ops::RangeInclusive<u32> = 5_000..=2_000_000;
const ARGON2_ITERATIONS: std::ops::RangeInclusive<u32> = 2..=10;
const ARGON2_MEMORY_MIB: std::ops::RangeInclusive<u32> = 16..=1024;
const ARGON2_MEMORY_LIMIT_MIB: u32 = 256;
const ARGON2_PARALLELISM: std::ops::RangeInclusive<u32> = 1..=16;
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const BLOCK_LEN: usize = 16;

type Secret = Option<Zeroizing<String>>;

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(rename = "passwordProtected", default)]
    password_protected: bool,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    items: Vec<Item>,
    #[serde(default, deserialize_with = "bounded::present_list")]
    folders: Option<Vec<Group>>,
    #[serde(default, deserialize_with = "bounded::present_list")]
    collections: Option<Vec<Group>>,
}

#[derive(Deserialize)]
struct Group {
    id: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    notes: Secret,
    #[serde(default)]
    favorite: bool,
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    #[serde(
        rename = "collectionIds",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    collection_ids: Vec<String>,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    fields: Vec<CustomField>,
    #[serde(
        rename = "passwordHistory",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    password_history: Vec<IgnoredAny>,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    attachments: Vec<IgnoredAny>,
    login: Option<Login>,
    card: Option<Card>,
    identity: Option<Identity>,
    #[serde(rename = "sshKey")]
    ssh_key: Option<SshKey>,
}

#[derive(Deserialize)]
struct CustomField {
    name: Option<String>,
    value: Secret,
    #[serde(rename = "type", default)]
    kind: u8,
}

#[derive(Deserialize)]
struct Login {
    username: Option<String>,
    password: Secret,
    totp: Secret,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    uris: Vec<Uri>,
    #[serde(
        rename = "fido2Credentials",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    passkeys: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
    #[serde(rename = "match", default, deserialize_with = "match_rule")]
    rule: Option<u8>,
}

impl Uri {
    fn address(&self) -> Option<&str> {
        non_empty(self.uri.as_deref())
    }

    fn is_offered(&self) -> bool {
        self.address().is_some_and(|address| match self.rule {
            Some(NEVER) => false,
            Some(REGULAR_EXPRESSION) => is_plain_address(address),
            _ => true,
        })
    }
}

fn match_rule<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u8>, D::Error> {
    let raw = <&RawValue>::deserialize(deserializer)?.get();
    Ok((raw != "null").then(|| raw.parse().unwrap_or(UNKNOWN_RULE)))
}

#[derive(Deserialize)]
struct Card {
    #[serde(rename = "cardholderName")]
    cardholder: Option<String>,
    brand: Option<String>,
    number: Secret,
    #[serde(rename = "expMonth")]
    exp_month: Option<String>,
    #[serde(rename = "expYear")]
    exp_year: Option<String>,
    code: Secret,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    ssn: Secret,
    username: Option<String>,
    passport_number: Secret,
    license_number: Secret,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    private_key: Secret,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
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
        if export.encrypted || export.password_protected {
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
    let groups: HashMap<&str, &str> = export
        .folders
        .iter()
        .chain(&export.collections)
        .flatten()
        .filter_map(|group| Some((group.id.as_str(), group.name.as_deref()?)))
        .collect();
    let mut collector = Collector::default();
    for item in &export.items {
        let kind = match item.kind {
            LOGIN => ItemKind::Login,
            NOTE => ItemKind::Note,
            CARD => ItemKind::Card,
            IDENTITY => ItemKind::Identity,
            SSH_KEY => ItemKind::SshKey,
            other => {
                collector.skip(
                    item.name.as_deref(),
                    SkipReason::UnsupportedType(other.to_string()),
                )?;
                continue;
            }
        };
        let mut builder = Builder::new(kind, item.name.as_deref());
        let group = item
            .folder_id
            .iter()
            .chain(&item.collection_ids)
            .find_map(|id| groups.get(id.as_str()).copied());
        builder.place(None, group);
        if let Some(login) = &item.login {
            builder.text("username", FieldKind::Text, login.username.as_deref());
            builder.text("password", FieldKind::Hidden, secret(&login.password));
            add_websites(&mut builder, &login.uris);
            builder.otp(
                "totp",
                secret(&login.totp),
                Names {
                    account: login.username.as_deref(),
                    ..Names::default()
                },
            );
            if !login.passkeys.is_empty() {
                builder.lost(Lost::Passkeys);
            }
        }
        if let Some(card) = &item.card {
            builder.text("cardholder", FieldKind::Text, card.cardholder.as_deref());
            builder.text("number", FieldKind::Hidden, secret(&card.number));
            let expiry = match (
                non_empty(card.exp_month.as_deref()),
                non_empty(card.exp_year.as_deref()),
            ) {
                (Some(month), Some(year)) => Some(format!("{:0>2}/{}", month.trim(), year.trim())),
                (Some(only), None) | (None, Some(only)) => Some(only.trim().to_owned()),
                (None, None) => None,
            };
            builder.text("expiry", FieldKind::Text, expiry.as_deref());
            builder.text("security-code", FieldKind::Hidden, secret(&card.code));
            builder.text("brand", FieldKind::Text, card.brand.as_deref());
        }
        if let Some(identity) = &item.identity {
            add_identity(&mut builder, identity);
        }
        if let Some(key) = &item.ssh_key {
            builder.text("private-key", FieldKind::Hidden, secret(&key.private_key));
            builder.text(
                "public-key",
                FieldKind::Multiline,
                key.public_key.as_deref(),
            );
            builder.text(
                "fingerprint",
                FieldKind::Text,
                key.key_fingerprint.as_deref(),
            );
        }
        builder.text("note", FieldKind::Multiline, secret(&item.notes));
        for field in &item.fields {
            let name = field.name.as_deref().unwrap_or("field");
            match field.kind {
                TEXT_FIELD => builder.text(name, FieldKind::Text, secret(&field.value)),
                HIDDEN_FIELD => builder.text(name, FieldKind::Hidden, secret(&field.value)),
                BOOLEAN_FIELD => builder.flag(
                    name,
                    secret(&field.value).is_some_and(|value| value.trim() == "true"),
                ),
                _ => builder.lost(Lost::LinkedFields),
            }
        }
        if !item.password_history.is_empty() {
            builder.lost(Lost::PasswordHistory);
        }
        if !item.attachments.is_empty() {
            builder.lost(Lost::Attachments);
        }
        if item.favorite {
            builder.lost(Lost::Favourite);
        }
        collector.add(builder)?;
    }
    Ok(collector.finish(format))
}

fn add_websites(builder: &mut Builder, uris: &[Uri]) {
    let narrow = |uri: &Uri| !matches!(uri.rule, None | Some(BASE_DOMAIN));
    if uris.iter().any(|uri| uri.is_offered() && narrow(uri)) {
        builder.flag("url-exact", true);
    }
    let mut never = 0;
    for uri in uris.iter().filter(|uri| uri.address().is_some()) {
        if uri.is_offered() {
            builder.text("url", FieldKind::Url, uri.address());
            continue;
        }
        never += 1;
        let name = match never {
            1 => NEVER_OFFERED.to_owned(),
            number => format!("{NEVER_OFFERED}-{number}"),
        };
        builder.text(&name, FieldKind::Text, uri.address());
    }
}

fn is_plain_address(pattern: &str) -> bool {
    let pattern = pattern.trim();
    let rest = match pattern.split_once("://") {
        Some(("http" | "https", rest)) => rest,
        Some(_) => return false,
        None => pattern,
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
    let label = |label: &str| {
        !label.is_empty()
            && label
                .chars()
                .all(|letter| letter.is_alphanumeric() || letter == '-')
    };
    host.split('.').all(label) && port.parse::<u16>().is_ok()
}

fn add_identity(builder: &mut Builder, identity: &Identity) {
    let join = |parts: &[&Option<String>], separator: &str| {
        let joined = parts
            .iter()
            .filter_map(|part| non_empty(part.as_deref()))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(separator);
        (!joined.is_empty()).then_some(joined)
    };
    let name = join(
        &[
            &identity.title,
            &identity.first_name,
            &identity.middle_name,
            &identity.last_name,
        ],
        " ",
    );
    builder.text("full-name", FieldKind::Text, name.as_deref());
    builder.text("email", FieldKind::Email, identity.email.as_deref());
    builder.text("phone", FieldKind::Phone, identity.phone.as_deref());
    let locality = join(&[&identity.postal_code, &identity.city], " ");
    let address = [
        identity.address1.clone(),
        identity.address2.clone(),
        identity.address3.clone(),
        locality,
        identity.state.clone(),
        identity.country.clone(),
    ];
    let address = join(&address.iter().collect::<Vec<_>>(), "\n");
    builder.text("address", FieldKind::Multiline, address.as_deref());
    builder.text("company", FieldKind::Text, identity.company.as_deref());
    builder.text("username", FieldKind::Text, identity.username.as_deref());
    builder.text("ssn", FieldKind::Hidden, secret(&identity.ssn));
    builder.text(
        "passport-number",
        FieldKind::Hidden,
        secret(&identity.passport_number),
    );
    builder.text(
        "license-number",
        FieldKind::Hidden,
        secret(&identity.license_number),
    );
}

fn secret(value: &Secret) -> Option<&str> {
    value.as_deref().map(String::as_str)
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
            if memory > ARGON2_MEMORY_LIMIT_MIB {
                return Err(ImportError::KdfMemoryTooHigh);
            }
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
