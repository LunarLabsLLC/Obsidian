use crate::VaultError;
use crate::model::record::MAX_RECORD_LEN;
use obsidian_model::{UnknownFields, VaultMetadata, is_valid_display_text};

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
    unknown: UnknownFields,
}

impl Vault {
    pub(crate) fn new(kind: VaultKind, name: String, order: u64) -> Result<Self, VaultError> {
        if is_valid_display_text(&name) {
            Ok(Self {
                kind,
                name,
                order,
                unknown: UnknownFields::default(),
            })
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
        self.name = Self::new(self.kind, name, self.order)?.name;
        Ok(())
    }

    pub(crate) fn set_order(&mut self, order: u64) {
        self.order = order;
    }

    pub(crate) fn unknown(&self) -> &UnknownFields {
        &self.unknown
    }

    pub(crate) fn with_unknown(self, unknown: UnknownFields) -> Self {
        Self { unknown, ..self }
    }

    pub(crate) fn meta_to_cbor(&self) -> zeroize::Zeroizing<Vec<u8>> {
        VaultMetadata {
            name: self.name.clone(),
            order: self.order,
            unknown: self.unknown.clone(),
        }
        .to_cbor()
    }

    pub(crate) fn from_meta_cbor(kind: VaultKind, bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(VaultError::TooLarge);
        }
        let meta = VaultMetadata::from_cbor(bytes)?;
        Ok(Self::new(kind, meta.name, meta.order)?.with_unknown(meta.unknown))
    }
}
