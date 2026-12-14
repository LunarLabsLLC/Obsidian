mod builder;
mod duplicate;
mod export;
mod format;
mod otp;
mod text;

use obsidian_model::Item;
use obsidian_otp::UriError;
use obsidian_vault::chunked::{MAX_CHUNKED_LEN, MAX_CONTENTS_ITEMS, MAX_CONTENTS_LEN};

pub use duplicate::{DuplicateKey, duplicate_key};
pub use export::{EXPORT_LABEL, ExportItem, ExportVault, export};
pub use format::{needs_password, parse};

pub const MAX_FILE_LEN: usize = MAX_CHUNKED_LEN;
const MAX_FOREIGN_LEN: usize = 32 * 1024 * 1024;
pub const MAX_DATA_LEN: usize = 16 * 1024 * 1024;
pub const MAX_ITEMS: usize = 10_000;
pub const MAX_EXPORT_LEN: usize = MAX_CONTENTS_LEN;
pub const MAX_EXPORT_ITEMS: usize = MAX_CONTENTS_ITEMS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    BitwardenJson,
    BitwardenPasswordProtectedJson,
    BitwardenCsv,
    BitwardenAuthenticatorJson,
    BitwardenAuthenticatorCsv,
    ProtonAuthenticatorJson,
    ProtonAuthenticatorEncryptedJson,
    ProtonPassZip,
    ProtonPassJson,
    ProtonPassCsv,
    OnePuxZip,
    Kdbx,
    LastPassCsv,
    DashlaneZip,
    DashlaneCsv,
    ChromiumCsv,
    FirefoxCsv,
    ApplePasswordsCsv,
    GenericCsv,
    ObsidianExport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Bitwarden,
    Proton,
    OnePassword,
    KeePass,
    LastPass,
    Dashlane,
    Browser,
    Apple,
    Csv,
    Obsidian,
}

impl Format {
    pub const fn is_encrypted(self) -> bool {
        matches!(
            self,
            Self::BitwardenPasswordProtectedJson
                | Self::ProtonAuthenticatorEncryptedJson
                | Self::Kdbx
                | Self::ObsidianExport
        )
    }

    pub const fn source(self) -> Source {
        match self {
            Self::BitwardenJson
            | Self::BitwardenPasswordProtectedJson
            | Self::BitwardenAuthenticatorJson => Source::Bitwarden,
            Self::ProtonAuthenticatorJson
            | Self::ProtonAuthenticatorEncryptedJson
            | Self::ProtonPassZip
            | Self::ProtonPassJson => Source::Proton,
            Self::OnePuxZip => Source::OnePassword,
            Self::Kdbx => Source::KeePass,
            Self::LastPassCsv => Source::LastPass,
            Self::DashlaneZip | Self::DashlaneCsv => Source::Dashlane,
            Self::ChromiumCsv | Self::FirefoxCsv => Source::Browser,
            Self::ApplePasswordsCsv => Source::Apple,
            Self::BitwardenCsv
            | Self::BitwardenAuthenticatorCsv
            | Self::ProtonPassCsv
            | Self::GenericCsv => Source::Csv,
            Self::ObsidianExport => Source::Obsidian,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::BitwardenJson => "Bitwarden JSON",
            Self::BitwardenPasswordProtectedJson => "Bitwarden password-protected JSON",
            Self::BitwardenCsv => "Bitwarden CSV",
            Self::BitwardenAuthenticatorJson => "Bitwarden Authenticator JSON",
            Self::BitwardenAuthenticatorCsv => "Bitwarden Authenticator CSV",
            Self::ProtonAuthenticatorJson => "Proton Authenticator JSON",
            Self::ProtonAuthenticatorEncryptedJson => "Proton Authenticator encrypted JSON",
            Self::ProtonPassZip => "Proton Pass ZIP",
            Self::ProtonPassJson => "Proton Pass JSON",
            Self::ProtonPassCsv => "Proton Pass CSV",
            Self::OnePuxZip => "1Password 1PUX",
            Self::Kdbx => "KeePass KDBX 4",
            Self::LastPassCsv => "LastPass CSV",
            Self::DashlaneZip => "Dashlane ZIP",
            Self::DashlaneCsv => "Dashlane CSV",
            Self::ChromiumCsv => "Chrome or Edge CSV",
            Self::FirefoxCsv => "Firefox CSV",
            Self::ApplePasswordsCsv => "Apple Passwords CSV",
            Self::GenericCsv => "CSV",
            Self::ObsidianExport => "Obsidian encrypted export",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    Passkeys,
    Attachments,
    PasswordHistory,
    LinkedFields,
    Favourite,
    ExtraFields,
}

impl Lost {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Passkeys => "passkeys",
            Self::Attachments => "attachments",
            Self::PasswordHistory => "password history",
            Self::LinkedFields => "linked custom fields",
            Self::Favourite => "favourite mark",
            Self::ExtraFields => "fields beyond the per-item limit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    HotpCounterMayBeBehind,
    SteamOtpKeptHidden,
    InvalidOtpKeptHidden(UriError),
    NotCarried(Lost),
    FieldDropped(String),
}

impl std::fmt::Display for Warning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HotpCounterMayBeBehind => {
                write!(formatter, "the counter-based code may be behind")
            }
            Self::SteamOtpKeptHidden => write!(
                formatter,
                "Steam Guard codes are not supported; the secret is kept in a hidden field"
            ),
            Self::InvalidOtpKeptHidden(_) => write!(
                formatter,
                "the one-time password is not valid; the value is kept in a hidden field"
            ),
            Self::NotCarried(lost) => write!(formatter, "{} not imported", lost.name()),
            Self::FieldDropped(name) => {
                write!(formatter, "field {name} dropped: too long or not text")
            }
        }
    }
}

pub struct ImportedItem {
    pub item: Item,
    pub vault: Option<String>,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    InTrash,
    UnsupportedType(String),
    TooLarge,
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InTrash => write!(formatter, "in the trash"),
            Self::UnsupportedType(kind) => write!(formatter, "item type {kind} is not supported"),
            Self::TooLarge => write!(formatter, "larger than an item can be"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub source_name: Option<String>,
    pub reason: SkipReason,
}

pub struct Import {
    pub format: Format,
    pub items: Vec<ImportedItem>,
    pub skipped: Vec<Skipped>,
    pub ignored_columns: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("the file is larger than an import accepts")]
    TooLarge,
    #[error("the file has more items than an import accepts")]
    TooManyItems,
    #[error("the file is not a supported export")]
    UnknownFormat,
    #[error("the export is damaged or incomplete")]
    Malformed,
    #[error("the export is encrypted; enter its password")]
    PasswordRequired,
    #[error("the password does not open this export")]
    WrongPassword,
    #[error("the export uses key derivation settings outside the accepted range")]
    UnsupportedKdf,
    #[error(
        "opening this export needs more than 256 MiB of memory; lower the KDF memory in Bitwarden and export it again"
    )]
    KdfMemoryTooHigh,
    #[error("this encrypted export is not supported; export it again without encryption")]
    EncryptedUnsupported,
    #[error("this export is encrypted with the account key; export it with a password instead")]
    AccountEncrypted,
}

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub fn open_export_envelope(bytes: &[u8]) -> bool {
        crate::export::decode_envelope(bytes).is_ok()
    }

    pub fn read_export_payload(bytes: &[u8]) -> Option<usize> {
        crate::export::read_payload(bytes).ok().map(|import| {
            assert!(import.items.len() <= crate::MAX_EXPORT_ITEMS);
            import.items.len()
        })
    }
}
