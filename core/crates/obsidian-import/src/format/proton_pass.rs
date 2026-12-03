use std::io::{Cursor, Read};

use serde::Deserialize;
use zeroize::Zeroizing;
use zip::ZipArchive;
use zip::result::ZipError;

use super::{bounded, json_error, text};
use crate::candidate::{Collector, Names, clean};
use crate::{Format, Import, ImportError, MAX_DATA_LEN, SkipReason};

const DATA_JSON: &str = "Proton Pass/data.json";
const DATA_PGP: &str = "Proton Pass/data.pgp";
pub(super) const PLACEHOLDER_ACCOUNT: &str = "Proton Pass";
const LOGIN: &str = "login";
const TOTP_FIELD: &str = "totp";
const TRASHED: u8 = 2;

#[derive(Deserialize)]
struct Export {
    #[serde(deserialize_with = "bounded::map_values")]
    vaults: Vec<Vault>,
}

#[derive(Deserialize)]
struct Vault {
    #[serde(deserialize_with = "bounded::list")]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    data: Data,
    state: Option<u8>,
}

#[derive(Deserialize)]
struct Data {
    #[serde(rename = "type")]
    kind: String,
    metadata: Metadata,
    content: Option<Content>,
    #[serde(rename = "extraFields", default, deserialize_with = "bounded::list")]
    extra_fields: Vec<ExtraField>,
}

#[derive(Deserialize)]
struct Metadata {
    name: Option<String>,
}

#[derive(Deserialize)]
struct Content {
    #[serde(rename = "totpUri")]
    totp_uri: Option<Zeroizing<String>>,
    #[serde(rename = "itemUsername")]
    username: Option<String>,
    #[serde(rename = "itemEmail")]
    email: Option<String>,
}

#[derive(Deserialize)]
struct ExtraField {
    #[serde(rename = "fieldName")]
    name: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    data: Option<ExtraData>,
}

#[derive(Deserialize)]
struct ExtraData {
    #[serde(rename = "totpUri")]
    totp_uri: Option<Zeroizing<String>>,
}

pub(super) fn parse_zip(file: &[u8]) -> Result<Import, ImportError> {
    let mut archive = ZipArchive::new(Cursor::new(file)).map_err(|_| ImportError::Malformed)?;
    if archive.index_for_name(DATA_PGP).is_some() {
        return Err(ImportError::EncryptedUnsupported);
    }
    let entry = match archive.by_name(DATA_JSON) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Err(ImportError::UnknownFormat),
        Err(_) => return Err(ImportError::Malformed),
    };
    let mut data = Zeroizing::new(Vec::new());
    entry
        .take(MAX_DATA_LEN as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| ImportError::Malformed)?;
    collect(text(&data)?, Format::ProtonPassZip)
}

pub(super) fn parse_json(text: &str) -> Result<Import, ImportError> {
    collect(text, Format::ProtonPassJson)
}

fn collect(text: &str, format: Format) -> Result<Import, ImportError> {
    let export: Export = serde_json::from_str(text).map_err(json_error)?;
    let mut collector = Collector::default();
    for item in export.vaults.into_iter().flat_map(|vault| vault.items) {
        let data = item.data;
        if data.kind != LOGIN && data.extra_fields.is_empty() {
            collector.note_without_otp();
            continue;
        }
        let name = data.metadata.name.as_deref();
        let content = data.content;
        let account = content.as_ref().and_then(|content| {
            [&content.username, &content.email]
                .into_iter()
                .flatten()
                .find_map(|text| clean(text))
        });
        let main = content
            .as_ref()
            .filter(|_| data.kind == LOGIN)
            .and_then(|content| content.totp_uri.as_ref());
        let extra = data
            .extra_fields
            .iter()
            .filter(|field| field.kind == TOTP_FIELD)
            .filter_map(|field| {
                let uri = field.data.as_ref()?.totp_uri.as_ref()?;
                Some((field.name.as_deref(), uri))
            });
        let totps = main.map(|uri| (None, uri)).into_iter().chain(extra);
        let mut saw_otp = false;
        for (field_name, uri) in totps {
            if uri.trim().is_empty() {
                continue;
            }
            saw_otp = true;
            if item.state == Some(TRASHED) {
                collector.skip(name.map(str::to_owned), SkipReason::InTrash)?;
                continue;
            }
            collector.add(
                uri,
                Names {
                    issuer: name,
                    account: account.as_deref().or(field_name),
                    placeholder_account: Some(PLACEHOLDER_ACCOUNT),
                },
            )?;
        }
        if !saw_otp {
            collector.note_without_otp();
        }
    }
    Ok(collector.finish(format))
}
