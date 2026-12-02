uniffi::setup_scaffolding!();

mod anchor;
mod device;
mod error;
mod model;
mod store;

pub use anchor::{AnchorError, AnchorPoint, AnchorWarning, FreshnessAnchor};
pub use device::{AgreementKey, DeviceKey, DeviceKeyError, ProtectionLevel, WrappingKey};
pub use error::{ImportFailure, ObsidianError};
pub use model::{
    AddResult, BackupCredential, BackupInfo, BackupProtection, Credential, CurrentCode,
    EntryChange, EntryKind, EntryRef, EntryView, ExistingEntry, FolderView, ManualEntry,
    NewProtection, OtpAlgorithm, PasswordProfile, PasswordStrength, RecoveryKeyDisplay,
    RestoreItemView, RestoreOutcome, RestorePreview, RestoreSummary, SecretBytes, UnlockMethods,
    VaultView,
};
pub use store::{
    ImportCandidate, ImportFormat, ImportMatch, ImportPreview, ImportProgress, ImportSkipReason,
    ImportSkipped, ImportSummary, ImportWarning, ObsidianStore, PairingOffer, PairingScan,
    SyncMethod, SyncRequest, SyncResponse, SyncServerInfo, SyncSignupMode, SyncStatus,
    SyncTransport, SyncTransportError, VaultSyncStatus, inspect_backup, pairing_accept,
    pairing_offer, password_strength, sync_server_info,
};
