mod candidate;
mod format;

use obsidian_otp::{OtpUri, UriError};

pub use format::parse;

pub const MAX_FILE_LEN: usize = 32 * 1024 * 1024;
pub const MAX_DATA_LEN: usize = 16 * 1024 * 1024;
pub const MAX_ITEMS: usize = 10_000;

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
}

impl Format {
    pub const fn is_encrypted(self) -> bool {
        matches!(
            self,
            Self::BitwardenPasswordProtectedJson | Self::ProtonAuthenticatorEncryptedJson
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    HotpCounterMayBeBehind,
}

pub struct Candidate {
    pub otp: OtpUri,
    pub source_name: Option<String>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    SteamUnsupported,
    InvalidOtp(UriError),
    MissingName,
    InTrash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub source_name: Option<String>,
    pub reason: SkipReason,
}

pub struct Import {
    pub format: Format,
    pub candidates: Vec<Candidate>,
    pub skipped: Vec<Skipped>,
    pub without_otp: u32,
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
    #[error("this encrypted export is not supported; export it again without encryption")]
    EncryptedUnsupported,
    #[error("this export is encrypted with the account key; export it with a password instead")]
    AccountEncrypted,
}
