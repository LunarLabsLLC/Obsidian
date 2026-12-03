use serde::{Deserialize, Serialize};

use crate::VaultError;
use crate::cbor::{decode_canonical, encode_secret};
use crate::model::record::MAX_RECORD_LEN;
use obsidian_model::is_valid_display_text;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultKind {
    Personal,
    Organisation,
}

impl VaultKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Organisation => "organisation",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "personal" => Some(Self::Personal),
            "organisation" => Some(Self::Organisation),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Vault {
    kind: VaultKind,
    name: String,
    order: u64,
}

impl Vault {
    pub(crate) fn new(kind: VaultKind, name: String, order: u64) -> Result<Self, VaultError> {
        if is_valid_display_text(&name) {
            Ok(Self { kind, name, order })
        } else {
            Err(VaultError::InvalidField)
        }
    }

    pub fn kind(&self) -> VaultKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn order(&self) -> u64 {
        self.order
    }

    pub(crate) fn set_name(&mut self, name: String) -> Result<(), VaultError> {
        *self = Self::new(self.kind, name, self.order)?;
        Ok(())
    }

    pub(crate) fn set_order(&mut self, order: u64) {
        self.order = order;
    }

    pub(crate) fn meta_to_cbor(&self) -> zeroize::Zeroizing<Vec<u8>> {
        encode_secret(
            &WireMeta {
                name: self.name.clone(),
                order: self.order,
            },
            MAX_RECORD_LEN,
        )
    }

    pub(crate) fn from_meta_cbor(kind: VaultKind, bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireMeta = decode_canonical(bytes, MAX_RECORD_LEN)?;
        Self::new(kind, wire.name, wire.order)
    }
}

#[derive(Serialize, Deserialize)]
struct WireMeta {
    name: String,
    order: u64,
}
