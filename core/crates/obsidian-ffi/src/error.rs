use obsidian_account::{RecoveryKitError, SecretKeyError};
use obsidian_crypto::{CryptoError, RecoveryKeyError};
use obsidian_import::ImportError;
use obsidian_model::ModelError;
use obsidian_otp::{SecretError, UriError};
use obsidian_sync::hosted::HandoffError;
use obsidian_sync::session::SessionError;
use obsidian_sync::{CounterDrift, SyncError, SyncErrorCode};
use obsidian_vault::{BackupOpenError, VaultError};

use crate::DeviceKeyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum ObsidianError {
    #[error("the vault store is locked")]
    Locked,
    #[error("the vault store is already unlocked")]
    AlreadyUnlocked,
    #[error("the vault store is busy with another operation; try again")]
    Busy,
    #[error("a vault store already exists at this path")]
    AlreadyExists,
    #[error("no vault, folder or entry has this id")]
    NotFound,
    #[error("the input is invalid")]
    InvalidInput,
    #[error("the name is longer than 256 bytes")]
    NameTooLong,
    #[error("the name has hidden or control characters")]
    NameNotAllowed,
    #[error("enter a valid website hostname")]
    InvalidWebsite,
    #[error("this website is already saved for the entry")]
    DuplicateWebsite,
    #[error("the entry has reached its website limit")]
    TooManyWebsites,
    #[error("the otpauth URI or secret is invalid")]
    InvalidOtp,
    #[error("the Recovery Key is mistyped")]
    RecoveryKeyMistyped,
    #[error("the credential does not open this vault store")]
    WrongCredential,
    #[error("this action needs the Recovery Key or the master password")]
    CredentialTooWeak,
    #[error(
        "this device is not enrolled; unlock with the Recovery Key or pair it from an enrolled device"
    )]
    NotEnrolled,
    #[error("the keystore refused the operation")]
    DeviceKey { reason: DeviceKeyError },
    #[error("the operation is not allowed on this item")]
    NotAllowed,
    #[error("no Recovery Key was created for this vault store")]
    NoRecoveryKey,
    #[error("no replacement Recovery Key is waiting for confirmation")]
    NoPendingRecoveryKey,
    #[error("this vault store has no master password this action can rely on; set one first")]
    NoMasterPassword,
    #[error("the master password may have leaked; set a new one to finish the key rotation")]
    NewPasswordRequired,
    #[error("the data is damaged or not an Obsidian file")]
    InvalidData,
    #[error("the data was made by a newer version of Obsidian")]
    Unsupported,
    #[error("the vault data failed an integrity check")]
    Tampered,
    #[error("the credential was accepted but the data it opens is damaged")]
    Damaged,
    #[error("the password is too weak")]
    PasswordTooWeak,
    #[error("this Recovery Key does not open the backup, or the file was changed")]
    BackupUnopened,
    #[error("this backup was saved by a newer version of Obsidian; update Obsidian to restore it")]
    BackupNewer,
    #[error("this backup opens only with its password, not with a Recovery Key")]
    BackupPasswordOnly,
    #[error("no restore preview with this ticket is waiting")]
    NoPendingRestore,
    #[error("the vault store changed after the restore preview; preview again")]
    RestoreOutdated,
    #[error("another session changed the vault store; unlock it again")]
    Stale,
    #[error("the vault storage failed")]
    Storage,
    #[error("this store has to rotate keys before it can be uploaded")]
    RotationRequired,
    #[error("this store syncs with a server; make this change over sync")]
    SyncRequired,
    #[error("the sync transport failed")]
    SyncTransport,
    #[error("the vault upload exceeds the inline sync limit")]
    SyncUploadTooLarge,
    #[error("the sync server returned HTTP {status}")]
    SyncHttp { status: u16 },
    #[error("the account was deleted on the server")]
    AccountGone,
    #[error("the account is blocked on the server")]
    AccountBlocked,
    #[error("the sync response failed an integrity check")]
    SyncIntegrity,
    #[error("the sync server presented a conflicting history")]
    SyncFork,
    #[error("the sync server or local store presented an older history")]
    SyncRollback,
    #[error("the server counter disagrees with the local device counter")]
    SyncCounterDispute,
    #[error("the sync head moved or the response is stale")]
    SyncHeadMoved,
    #[error("the pairing session expired")]
    PairingExpired,
    #[error("the pairing session was already used")]
    PairingUsed,
    #[error("the device enrolment may have been appended without publishing the pairing mailbox")]
    PairingIncomplete,
    #[error("the new device may already have finished pairing; check the device list")]
    PairingUnconfirmed,
    #[error("this device got new keys after the code was shown; start again on the new device")]
    PairingKeysChanged,
    #[error("the typed code is not the one the new device shows")]
    PairingCodeMismatch,
    #[error("the new device is connecting to another server")]
    PairingOtherServer,
    #[error("the import file could not be read")]
    Import { reason: ImportFailure },
    #[error("no import preview with this ticket is waiting")]
    NoPendingImport,
    #[error("an internal error occurred")]
    Internal,
    #[error("the breach source resolves to an address on this device")]
    BreachSourceRefused,
    #[error("the breach lookup failed")]
    BreachTransport,
    #[error("this restore would take the account over its vault limit")]
    VaultLimit,
    #[error("the account deletion request outcome is unknown; check account deletion status")]
    AccountDeletionOutcomeUnknown,
    #[error("the server holds an unfinished sign-up made before this account's keys changed")]
    SignupKeyMismatch,
    #[error("the Recovery Key must be confirmed on the device that replaced it")]
    RecoveryKeyUnconfirmedElsewhere,
    #[error("this address starts with http:// and would not be encrypted")]
    InsecureAddress,
    #[error("no Obsidian server answers at this address")]
    NotObsidianServer,
    #[error("this server says it is the hosted one, but it is not at the built-in address")]
    HostedServerRefused,
    #[error("the return address does not belong to this sign-in")]
    SignInReturnInvalid,
    #[error("the sign-in was cancelled")]
    SignInCancelled,
    #[error("the account service refused the sign-in; start it again")]
    SignInRefused,
    #[error("the account service did not answer")]
    SignInUnavailable,
    #[error("this sign-in is not at this step or is over; start a new one")]
    SignInOver,
    #[error("the sign-in ran out; sign in again in the browser and repeat this step")]
    SignInExpired,
    #[error("the account service must confirm a second factor for this server")]
    SecondFactorRequired,
    #[error("an Obsidian account already exists for this sign-in; sign in instead")]
    HostedAccountExists,
    #[error("this sign-in does not belong to the vault on this device")]
    HostedAccountMismatch,
    #[error("the Secret Key is mistyped or belongs to another account")]
    SecretKeyMismatch,
    #[error("this recovery kit belongs to another account")]
    KitForAnotherAccount,
    #[error("this action needs the master password and the Secret Key")]
    MasterPasswordRequired,
    #[error("the device was already removed from the account")]
    DeviceAlreadyRemoved,
    #[error(
        "another device replaced the Recovery Key; if you do not have the new one, replace it again"
    )]
    RecoveryKeyReplacedElsewhere,
    #[error(
        "the account has new keys, but its password was changed on another device; repeat this on the device with the new password"
    )]
    PasswordChangedElsewhere,
    #[error(
        "the password of this account was changed on another device, so this was not done; repeat it on the device with the new password"
    )]
    PasswordOutdated,
    #[error(
        "the sign-in data the server keeps for this account does not fit its keys, so someone may have replaced it; on a device you already use, replace the account keys and remove every device you do not know"
    )]
    SignInReplaced,
    #[error("this is not the Recovery Key that waits to be confirmed")]
    RecoveryKeyMismatch,
    #[error("this vault has too much history to connect to a server")]
    TooMuchHistory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportFailure {
    TooLarge,
    TooManyItems,
    UnknownFormat,
    Malformed,
    PasswordRequired,
    WrongPassword,
    UnsupportedKdf,
    KdfMemoryTooHigh,
    EncryptedUnsupported,
    AccountEncrypted,
}

impl From<ImportError> for ObsidianError {
    fn from(error: ImportError) -> Self {
        Self::Import {
            reason: match error {
                ImportError::TooLarge => ImportFailure::TooLarge,
                ImportError::TooManyItems => ImportFailure::TooManyItems,
                ImportError::UnknownFormat => ImportFailure::UnknownFormat,
                ImportError::Malformed => ImportFailure::Malformed,
                ImportError::PasswordRequired => ImportFailure::PasswordRequired,
                ImportError::WrongPassword => ImportFailure::WrongPassword,
                ImportError::UnsupportedKdf => ImportFailure::UnsupportedKdf,
                ImportError::KdfMemoryTooHigh => ImportFailure::KdfMemoryTooHigh,
                ImportError::EncryptedUnsupported => ImportFailure::EncryptedUnsupported,
                ImportError::AccountEncrypted => ImportFailure::AccountEncrypted,
            },
        }
    }
}

impl From<BackupOpenError> for ObsidianError {
    fn from(error: BackupOpenError) -> Self {
        match error {
            BackupOpenError::Unopened => Self::BackupUnopened,
            BackupOpenError::PasswordOnly => Self::BackupPasswordOnly,
            BackupOpenError::Newer => Self::BackupNewer,
        }
    }
}

impl From<ModelError> for ObsidianError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::TooLarge | ModelError::InvalidField | ModelError::TemplateMismatch => {
                Self::InvalidInput
            }
            ModelError::Malformed | ModelError::NonCanonical => Self::InvalidData,
            ModelError::UnsupportedVersion => Self::Unsupported,
        }
    }
}

impl From<VaultError> for ObsidianError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::TooLarge | VaultError::InvalidField => Self::InvalidInput,
            VaultError::TooMuchHistory => Self::TooMuchHistory,
            VaultError::VaultLimit => Self::VaultLimit,
            VaultError::SignupKeyMismatch => Self::SignupKeyMismatch,
            VaultError::Malformed | VaultError::NonCanonical => Self::InvalidData,
            VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => Self::Unsupported,
            VaultError::Downgrade
            | VaultError::Fork
            | VaultError::Rollback
            | VaultError::RetirementBelowPin
            | VaultError::UnknownSigner
            | VaultError::Tampered => Self::Tampered,
            VaultError::CredentialRequired => Self::CredentialTooWeak,
            VaultError::RotationRequired
            | VaultError::LinkedRotation
            | VaultError::RevocationUnfinished => Self::RotationRequired,
            VaultError::LinkedChange => Self::SyncRequired,
            VaultError::NotEnrolled => Self::NotEnrolled,
            VaultError::NotFound => Self::NotFound,
            VaultError::PersonalVault
            | VaultError::OrganisationVault
            | VaultError::FolderDepth
            | VaultError::Trashed
            | VaultError::NotTrashed
            | VaultError::RecoveryKeyUnconfirmed
            | VaultError::RecoveryKeyPending
            | VaultError::StaleGrant => Self::NotAllowed,
            VaultError::RecoveryKeyUnconfirmedElsewhere => Self::RecoveryKeyUnconfirmedElsewhere,
            VaultError::RecoveryKeyMismatch => Self::RecoveryKeyMismatch,
            VaultError::WeakPassword => Self::PasswordTooWeak,
            VaultError::PasswordChangeRequired => Self::NewPasswordRequired,
            VaultError::Damaged => Self::Damaged,
            VaultError::PreviewOutdated => Self::RestoreOutdated,
            VaultError::NoMasterPassword => Self::NoMasterPassword,
            VaultError::NoRecoveryKey => Self::NoRecoveryKey,
            VaultError::AlreadyExists => Self::AlreadyExists,
            VaultError::Storage | VaultError::InsecurePermissions => Self::Storage,
            VaultError::Stale => Self::Stale,
            VaultError::Security => Self::Internal,
            VaultError::Passkey(_) => Self::NotAllowed,
            VaultError::Crypto(error) => error.into(),
        }
    }
}

impl From<CryptoError> for ObsidianError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Decrypt | CryptoError::Signature => Self::WrongCredential,
            CryptoError::DeviceKey => Self::DeviceKey {
                reason: DeviceKeyError::Failed,
            },
            CryptoError::InvalidPublicKey => Self::InvalidData,
            CryptoError::Random
            | CryptoError::WrongPurpose
            | CryptoError::Encrypt
            | CryptoError::PasswordKdf => Self::Internal,
        }
    }
}

impl From<UriError> for ObsidianError {
    fn from(_: UriError) -> Self {
        Self::InvalidOtp
    }
}

impl From<SecretError> for ObsidianError {
    fn from(_: SecretError) -> Self {
        Self::InvalidOtp
    }
}

impl From<RecoveryKeyError> for ObsidianError {
    fn from(error: RecoveryKeyError) -> Self {
        match error {
            RecoveryKeyError::Mistyped => Self::RecoveryKeyMistyped,
            RecoveryKeyError::InvalidCharacter | RecoveryKeyError::InvalidLength => {
                Self::InvalidInput
            }
        }
    }
}

impl From<SecretKeyError> for ObsidianError {
    fn from(error: SecretKeyError) -> Self {
        match error {
            SecretKeyError::UnsupportedVersion => Self::Unsupported,
            SecretKeyError::InvalidCharacter
            | SecretKeyError::InvalidLength
            | SecretKeyError::ChecksumMismatch => Self::InvalidInput,
        }
    }
}

impl From<RecoveryKitError> for ObsidianError {
    fn from(error: RecoveryKitError) -> Self {
        match error {
            RecoveryKitError::UnsupportedVersion => Self::Unsupported,
            RecoveryKitError::SecretKey(error) => error.into(),
            RecoveryKitError::RecoveryKey(error) => error.into(),
            RecoveryKitError::Malformed | RecoveryKitError::InvalidServer => Self::InvalidInput,
        }
    }
}

impl From<SessionError> for ObsidianError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Sync(error) => error.into(),
            SessionError::Refused {
                code: Some(SyncErrorCode::HeadMoved | SyncErrorCode::EpochRequired),
                ..
            }
            | SessionError::Contended => Self::SyncHeadMoved,
            SessionError::Refused {
                status: 410,
                code: Some(SyncErrorCode::AccountGone),
            } => Self::AccountGone,
            SessionError::Refused {
                status: 403,
                code: Some(SyncErrorCode::AccountBlocked),
            } => Self::AccountBlocked,
            SessionError::Refused {
                status: 401,
                code: Some(SyncErrorCode::Other(code)),
            } if code == "ticket-invalid" => Self::SignInExpired,
            SessionError::Refused { status, .. } => Self::SyncHttp { status },
            SessionError::Unreachable => Self::SyncTransport,
        }
    }
}

impl From<HandoffError> for ObsidianError {
    fn from(error: HandoffError) -> Self {
        match error {
            HandoffError::ForeignReturn => Self::SignInReturnInvalid,
            HandoffError::Cancelled => Self::SignInCancelled,
            HandoffError::Refused => Self::SignInRefused,
            HandoffError::Unavailable => Self::SignInUnavailable,
        }
    }
}

impl From<SyncError> for ObsidianError {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::UploadTooLarge => Self::SyncUploadTooLarge,
            SyncError::TooLarge | SyncError::Malformed | SyncError::NonCanonical => {
                Self::InvalidData
            }
            SyncError::UnsupportedVersion | SyncError::UnsupportedSuite => Self::Unsupported,
            SyncError::InvalidField => Self::InvalidInput,
            SyncError::WrongCredential => Self::WrongCredential,
            SyncError::WrongCode => Self::PairingCodeMismatch,
            SyncError::PairingOver => Self::PairingUsed,
            SyncError::PairingUnconfirmed => Self::PairingUnconfirmed,
            SyncError::PairingKeysChanged => Self::PairingKeysChanged,
            SyncError::OtherServer => Self::PairingOtherServer,
            SyncError::NoSecretKey => Self::InvalidData,
            SyncError::NotRemovable => Self::NotAllowed,
            SyncError::AlreadyRemoved => Self::DeviceAlreadyRemoved,
            SyncError::PasswordChangedElsewhere => Self::PasswordChangedElsewhere,
            SyncError::PasswordOutdated => Self::PasswordOutdated,
            SyncError::SignInReplaced => Self::SignInReplaced,
            SyncError::Tampered
            | SyncError::MissingVault
            | SyncError::Vault(
                VaultError::Tampered
                | VaultError::UnknownSigner
                | VaultError::Downgrade
                | VaultError::RetirementBelowPin
                | VaultError::InvalidField
                | VaultError::Crypto(CryptoError::Decrypt | CryptoError::Signature),
            )
            | SyncError::Crypto(CryptoError::Decrypt | CryptoError::Signature) => {
                Self::SyncIntegrity
            }
            SyncError::Fork | SyncError::Vault(VaultError::Fork) => Self::SyncFork,
            SyncError::Counter(CounterDrift::RolledBack)
            | SyncError::Vault(VaultError::Rollback) => Self::SyncRollback,
            SyncError::Counter(_) => Self::SyncCounterDispute,
            SyncError::Expired => Self::PairingExpired,
            SyncError::StaleResponse | SyncError::HeadAdvanced => Self::SyncHeadMoved,
            SyncError::Vault(error) => error.into(),
            SyncError::Crypto(error) => error.into(),
        }
    }
}
