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
    BackupCredential, BackupInfo, BackupProtection, Credential, FolderView, NewProtection,
    PasswordProfile, PasswordStrength, RecoveryKeyDisplay, RestoreItemView, RestoreOutcome,
    RestorePreview, RestoreSummary, SecretBytes, UnlockMethods, VaultView,
};
pub use store::{
    BreachFindingView, BreachHeader, BreachRequestView, ItemDetailView, ItemFieldView,
    ItemSummaryView, LoginInput, ObsidianStore, PairingOffer, PairingScan, SecurityCheck,
    SecurityEntryView, SecurityFindingView, SecurityReportView, SyncBreachSource, SyncMethod,
    SyncRequest, SyncResponse, SyncServerInfo, SyncSignupMode, SyncStatus, SyncTransport,
    SyncTransportError, VaultSyncStatus, inspect_backup, pairing_accept, pairing_offer,
    password_strength, sync_server_info,
};
