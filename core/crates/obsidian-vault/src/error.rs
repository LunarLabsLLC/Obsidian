use obsidian_crypto::CryptoError;

use crate::EnvelopeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("the data exceeds the size limit")]
    TooLarge,
    #[error("the data is not valid CBOR or misses a field")]
    Malformed,
    #[error("the data is not in deterministic CBOR encoding")]
    NonCanonical,
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error("unsupported cryptographic suite, made by a newer version of Obsidian")]
    UnsupportedSuite,
    #[error("a field holds a value outside the accepted range")]
    InvalidField,
    #[error("the signed vault state lowers the minimum suite or the Argon2id profile")]
    Downgrade,
    #[error("a registry or vault head or a device counter went backwards")]
    Rollback,
    #[error("a signed head conflicts with the pairing pin")]
    Fork,
    #[error("a retirement ends a device below a counter this store already accepted")]
    RetirementBelowPin,
    #[error("the data was signed by a device that was not active")]
    UnknownSigner,
    #[error("no vault, folder or entry has this id")]
    NotFound,
    #[error("the Personal vault cannot be deleted")]
    PersonalVault,
    #[error("organisation vaults are not supported here")]
    OrganisationVault,
    #[error("a folder inside a folder cannot hold another folder")]
    FolderDepth,
    #[error("the entry is in Trash")]
    Trashed,
    #[error("the entry is not in Trash")]
    NotTrashed,
    #[error("no Recovery Key was created for this vault store")]
    NoRecoveryKey,
    #[error("the Recovery Key was not confirmed as saved")]
    RecoveryKeyUnconfirmed,
    #[error("the master password may have leaked; set a new one to finish the key rotation")]
    PasswordChangeRequired,
    #[error("this store has to rotate keys before it can be uploaded")]
    RotationRequired,
    #[error("a vault store already exists at this path")]
    AlreadyExists,
    #[error("the vault storage failed")]
    Storage,
    #[error("another session changed the vault store; unlock it again")]
    Stale,
    #[error("the password is too weak to protect a vault or a backup")]
    WeakPassword,
    #[error("the credential was accepted but the stored data it opens is damaged")]
    Damaged,
    #[error("the vault store changed after the restore preview")]
    PreviewOutdated,
    #[error("this action needs a verified credential")]
    CredentialRequired,
    #[error(
        "this device is not enrolled; unlock with the Recovery Key or pair it from an enrolled device"
    )]
    NotEnrolled,
    #[error("the vault store file holds objects Obsidian did not create")]
    Tampered,
    #[error("other users can write the vault store file or its folder")]
    InsecurePermissions,
    #[error("this action is not available for an account-protected store yet")]
    AccountUnsupported,
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl From<rusqlite::Error> for VaultError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
