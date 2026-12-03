use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{decode_canonical, encode};
use crate::model::record::{ITEM_TYPE, MAX_RECORD_LEN};
use crate::{ID_LEN, ItemId, VaultError};
use obsidian_model::is_valid_display_text;

const FOLDER_TYPE: &str = "folder";

#[derive(Clone, PartialEq, Eq)]
pub struct Folder {
    name: String,
    parent: Option<ItemId>,
    order: u64,
}

impl Folder {
    pub fn new(name: String, parent: Option<ItemId>, order: u64) -> Result<Self, VaultError> {
        if is_valid_display_text(&name) {
            Ok(Self {
                name,
                parent,
                order,
            })
        } else {
            Err(VaultError::InvalidField)
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn parent(&self) -> Option<ItemId> {
        self.parent
    }

    pub fn order(&self) -> u64 {
        self.order
    }

    pub(crate) fn set_name(&mut self, name: String) -> Result<(), VaultError> {
        *self = Self::new(name, self.parent, self.order)?;
        Ok(())
    }

    pub(crate) fn set_parent(&mut self, parent: Option<ItemId>) {
        self.parent = parent;
    }

    pub(crate) fn set_order(&mut self, order: u64) {
        self.order = order;
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireFolder {
            name: self.name.clone(),
            kind: FOLDER_TYPE.to_owned(),
            order: self.order,
            parent: self.parent.map(|parent| ByteArray::new(parent.0)),
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireFolder = decode_canonical(bytes, MAX_RECORD_LEN)?;
        if wire.kind != FOLDER_TYPE {
            return Err(VaultError::InvalidField);
        }
        Self::new(
            wire.name,
            wire.parent.map(|parent| ItemId(parent.into_array())),
            wire.order,
        )
    }
}

#[derive(Serialize, Deserialize)]
struct WireFolder {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    order: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<ByteArray<ID_LEN>>,
}

#[derive(Deserialize)]
struct RecordType {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordKind {
    Item,
    Folder,
}

pub(crate) fn record_kind(bytes: &[u8]) -> Result<RecordKind, VaultError> {
    let record: RecordType = crate::cbor::decode_prefix(bytes, MAX_RECORD_LEN)?;
    match record.kind.as_str() {
        FOLDER_TYPE => Ok(RecordKind::Folder),
        ITEM_TYPE => Ok(RecordKind::Item),
        _ => Err(VaultError::InvalidField),
    }
}
