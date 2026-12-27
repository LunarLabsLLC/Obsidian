use crate::VaultError;
use crate::model::record::MAX_RECORD_LEN;
use obsidian_model::{UnknownFields, VaultMetadata, is_valid_display_text};

const ICON: &str = "icon";
const ACCOUNT_NAME: &str = "account_name";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultIcon {
    Home,
    Briefcase,
    People,
    Server,
    Plane,
    Vault,
}

impl VaultIcon {
    pub const ALL: [Self; 6] = [
        Self::Home,
        Self::Briefcase,
        Self::People,
        Self::Server,
        Self::Plane,
        Self::Vault,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::Briefcase => "briefcase",
            Self::People => "people",
            Self::Server => "server",
            Self::Plane => "plane",
            Self::Vault => "vault",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|icon| icon.name() == name)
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

    pub(crate) fn icon(&self) -> Option<VaultIcon> {
        self.unknown.text(ICON).and_then(VaultIcon::from_name)
    }

    pub(crate) fn account_name(&self) -> Option<&str> {
        self.unknown
            .text(ACCOUNT_NAME)
            .filter(|name| is_valid_display_text(name))
    }

    pub(crate) fn set_icon(&mut self, icon: Option<VaultIcon>) -> Result<(), VaultError> {
        self.unknown = self.unknown.with_text(ICON, icon.map(VaultIcon::name))?;
        Ok(())
    }

    pub(crate) fn set_account_name(&mut self, name: Option<&str>) -> Result<(), VaultError> {
        if name.is_some_and(|name| !is_valid_display_text(name)) {
            return Err(VaultError::InvalidField);
        }
        self.unknown = self.unknown.with_text(ACCOUNT_NAME, name)?;
        Ok(())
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

    pub(crate) fn filled_from(self, backup: &Self) -> Self {
        let empty = UnknownFields::default();
        match UnknownFields::merged(&empty, &self.unknown, &backup.unknown, false) {
            Ok(unknown) => self.with_unknown(unknown),
            Err(_) => self,
        }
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
