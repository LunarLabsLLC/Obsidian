use obsidian_model::{Field, FieldKind, Item, ItemKind, MAX_ITEM_LEN, is_valid_display_text};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, decode_canonical, encode_secret};
use crate::model::attachment::{Attachment, MAX_ATTACHMENTS, WireAttachment, valid_set};
use crate::{CHUNK_LEN, FORMAT_VERSION, SEALED_CHUNK_LEN, VaultError};

pub const MAX_SHARE_CONTENT_LEN: usize = 2 * MAX_ITEM_LEN;
pub const MAX_SHARE_FILES_LEN: u64 =
    (50 * 1024 * 1024 / CHUNK_LEN as u64 + 1) * SEALED_CHUNK_LEN as u64;
const CARD_PIN: &str = "pin";
const TEXT_FIELD: &str = "text";

pub enum ShareContent {
    Item {
        item: Item,
        files: Vec<Attachment>,
    },
    Text {
        title: Option<String>,
        text: Zeroizing<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOut {
    OneTimeCode,
    CardPin,
    Other,
}

pub fn is_shareable(kind: &ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Login
            | ItemKind::Note
            | ItemKind::Document
            | ItemKind::Wifi
            | ItemKind::Card
            | ItemKind::ApiCredential
    )
}

pub fn shared_copy(
    item: &Item,
    with_one_time_code: bool,
) -> Result<(Item, Vec<LeftOut>), VaultError> {
    let invalid = |_| VaultError::InvalidField;
    if !is_shareable(item.kind()) {
        return Err(VaultError::InvalidField);
    }
    let mut copy = Item::new(item.kind().clone(), item.title()).map_err(invalid)?;
    let mut left_out = Vec::new();
    for field in item.fields() {
        let reason = match field.kind() {
            FieldKind::Totp if !with_one_time_code => Some(LeftOut::OneTimeCode),
            _ if *item.kind() == ItemKind::Card && field.name() == CARD_PIN => {
                Some(LeftOut::CardPin)
            }
            _ if field.as_text().is_none() && field.as_bool().is_none() => Some(LeftOut::Other),
            _ => None,
        };
        if let Some(reason) = reason {
            left_out.push(reason);
            continue;
        }
        let shown = match (field.as_text(), field.as_bool()) {
            (Some(text), _) => Field::text(field.name(), field.kind().clone(), text),
            (None, flag) => Field::boolean(field.name(), flag.unwrap_or_default()),
        }
        .map_err(invalid)?;
        let shown = match field.section() {
            Some(section) => shown.with_section(section).map_err(invalid)?,
            None => shown,
        };
        copy.push(shown).map_err(invalid)?;
    }
    Ok((copy, left_out))
}

impl ShareContent {
    pub fn item(item: Item, mut files: Vec<Attachment>) -> Result<Self, VaultError> {
        files.sort_by_key(Attachment::id);
        let content = Self::Item { item, files };
        content.validate()?;
        Ok(content)
    }

    pub fn text(title: Option<&str>, text: &str) -> Result<Self, VaultError> {
        let content = Self::Text {
            title: title.map(str::to_owned),
            text: Zeroizing::new(text.to_owned()),
        };
        content.validate()?;
        Ok(content)
    }

    fn validate(&self) -> Result<(), VaultError> {
        match self {
            Self::Item { item, files } => {
                if !is_shareable(item.kind()) || files.len() > MAX_ATTACHMENTS || !valid_set(files)
                {
                    return Err(VaultError::InvalidField);
                }
                let total = files
                    .iter()
                    .fold(0u64, |total, file| total.saturating_add(file.sealed_len()));
                if total > MAX_SHARE_FILES_LEN {
                    return Err(VaultError::TooLarge);
                }
                Ok(())
            }
            Self::Text { title, text } => {
                if title
                    .as_deref()
                    .is_some_and(|title| !is_valid_display_text(title))
                {
                    return Err(VaultError::InvalidField);
                }
                Field::text(TEXT_FIELD, FieldKind::Multiline, text)
                    .map(drop)
                    .map_err(|_| VaultError::InvalidField)
            }
        }
    }

    pub(crate) fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.validate()?;
        let wire = match self {
            Self::Item { item, files } => WireContent {
                v: FORMAT_VERSION,
                item: Some(SecretBytes(
                    item.to_cbor().map_err(|_| VaultError::TooLarge)?,
                )),
                text: None,
                files: Some(files.iter().map(Attachment::to_wire).collect()),
                title: None,
            },
            Self::Text { title, text } => WireContent {
                v: FORMAT_VERSION,
                item: None,
                text: Some(SecretBytes(Zeroizing::new(text.as_bytes().to_vec()))),
                files: None,
                title: title.clone(),
            },
        };
        let encoded = encode_secret(&wire, MAX_SHARE_CONTENT_LEN);
        if encoded.len() > MAX_SHARE_CONTENT_LEN {
            return Err(VaultError::TooLarge);
        }
        Ok(encoded)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireContent = decode_canonical(bytes, MAX_SHARE_CONTENT_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let content = match wire {
            WireContent {
                item: Some(item),
                files: Some(files),
                text: None,
                title: None,
                ..
            } => Self::Item {
                item: Item::from_cbor(&item.0).map_err(|_| VaultError::InvalidField)?,
                files: files
                    .into_iter()
                    .map(Attachment::from_wire)
                    .collect::<Result<_, _>>()?,
            },
            WireContent {
                item: None,
                files: None,
                text: Some(text),
                title,
                ..
            } => Self::Text {
                title,
                text: Zeroizing::new(
                    std::str::from_utf8(&text.0)
                        .map_err(|_| VaultError::Malformed)?
                        .to_owned(),
                ),
            },
            _ => return Err(VaultError::Malformed),
        };
        content.validate()?;
        Ok(content)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireContent {
    v: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    item: Option<SecretBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<SecretBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<Vec<WireAttachment>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
}
