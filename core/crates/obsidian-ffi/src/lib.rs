uniffi::setup_scaffolding!();

mod anchor;
mod device;
mod error;
mod kit;
mod model;
mod store;

pub use anchor::{AnchorError, AnchorPoint, AnchorWarning, FreshnessAnchor};
pub use device::{AgreementKey, DeviceKey, DeviceKeyError, ProtectionLevel, WrappingKey};
pub use error::{ImportFailure, ObsidianError};
pub use kit::{RecoveryKitView, format_recovery_kit_qr, parse_recovery_kit_qr, verify_secret_key};
pub use model::{
    AccountCreated, AccountDeletionStatusView, AccountSignUpResult, BackupInfo, Credential,
    EmergencyRequestView, FolderView, NewProtection, PasswordProfile, PasswordStrength,
    RecoveryClaimView, RecoveryKeyDisplay, RestoreItemView, RestoreOutcome, RestorePreview,
    RestoreSummary, SecretBytes, SignInBehind, SignInReplaced, UnlockMethods, VaultIcon, VaultView,
};
pub use store::{
    BreachConsentState, BreachCoverageView, BreachFindingView, BreachOutcome, BreachPlanView,
    BreachRunView, CheckedServer, DeviceJoin, DeviceView, FlaggedItemView, HandoverState,
    HostedAccount, HostedSignIn, ItemFieldView, ItemSummary, ItemView, LoginInput, ObsidianStore,
    OpenedLogin, OrganizationHandover, PairedAccount, PairingOffer, PairingScan, SecurityCheck,
    SecurityEntryView, SecurityFindingView, SecurityReportView, SecurityReportWithBreachView,
    SyncBreachSource, SyncMethod, SyncNowOutcome, SyncRequest, SyncResponse, SyncServerInfo,
    SyncSignupMode, SyncStatus, SyncTransport, SyncTransportError, VaultSyncStatus,
    built_in_server_url, check_server, inspect_backup, pairing_accept, pairing_offer,
    password_strength, sync_server_info,
};
