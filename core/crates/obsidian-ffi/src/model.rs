use std::sync::Arc;

use obsidian_crypto::RecoveryKey;
use zeroize::Zeroizing;

use crate::{DeviceKey, ObsidianError};

pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    pub(crate) fn text(&self) -> Result<&str, ObsidianError> {
        std::str::from_utf8(&self.0).map_err(|_| ObsidianError::InvalidInput)
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

uniffi::custom_type!(SecretBytes, Vec<u8>, {
    lower: |secret| secret.0.to_vec(),
});

#[derive(uniffi::Enum)]
pub enum Credential {
    Device { key: DeviceKey },
    RecoveryKey { recovery_key: SecretBytes },
    Password { password: SecretBytes },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasswordProfile {
    Standard,
    Constrained,
}

#[derive(uniffi::Enum)]
pub enum NewProtection {
    Device {
        key: DeviceKey,
    },
    Password {
        password: SecretBytes,
        profile: PasswordProfile,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct UnlockMethods {
    pub device_key: bool,
    pub recovery_key: bool,
    pub password: bool,
}

#[derive(uniffi::Object)]
pub struct RecoveryKeyDisplay {
    grouped: Zeroizing<String>,
}

impl RecoveryKeyDisplay {
    pub(crate) fn of(recovery_key: &RecoveryKey) -> Arc<Self> {
        Arc::new(Self {
            grouped: recovery_key.encode(),
        })
    }
}

#[uniffi::export]
impl RecoveryKeyDisplay {
    pub fn grouped(&self) -> String {
        self.grouped.as_str().to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultView {
    pub id: String,
    pub name: String,
    pub personal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderView {
    pub id: String,
    pub vault_id: String,
    pub name: String,
    pub parent_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EntryKind {
    Totp { period_seconds: u32 },
    Hotp { counter: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EntryView {
    pub id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub issuer: Option<String>,
    pub label: String,
    pub custom_name: Option<String>,
    pub domains: Vec<String>,
    pub folder_id: Option<String>,
    pub favourite: bool,
    pub kind: EntryKind,
    pub digits: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CurrentCode {
    pub code: String,
    pub seconds_remaining: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ManualEntry {
    pub issuer: Option<String>,
    pub label: String,
    pub kind: EntryKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExistingEntry {
    pub entry_id: String,
    pub in_trash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AddResult {
    Added { entry_id: String },
    Duplicate { existing: ExistingEntry },
    PossibleSeedSwap { existing: Vec<ExistingEntry> },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EntryRef {
    pub vault_id: String,
    pub entry_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum EntryChange {
    Issuer {
        issuer: Option<String>,
    },
    Label {
        label: String,
    },
    CustomName {
        name: Option<String>,
    },
    Website {
        previous: Option<String>,
        hostname: Option<String>,
    },
}

#[derive(uniffi::Enum)]
pub enum BackupProtection {
    RecoveryKey,
    Password { password: SecretBytes },
    RecoveryKeyAndPassword { password: SecretBytes },
}

#[derive(uniffi::Enum)]
pub enum BackupCredential {
    RecoveryKey { recovery_key: SecretBytes },
    Password { password: SecretBytes },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct BackupInfo {
    pub created_unix_seconds: u64,
    pub recovery_key: bool,
    pub password: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RestoreOutcome {
    Added,
    AlreadyHere,
    DifferentKey,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreItemView {
    pub vault_id: String,
    pub vault_name: String,
    pub folder_name: Option<String>,
    pub issuer: Option<String>,
    pub label: String,
    pub custom_name: Option<String>,
    pub outcome: RestoreOutcome,
    pub matches: Vec<ExistingEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreSummary {
    pub vaults_created: u32,
    pub folders_created: u32,
    pub added: u32,
    pub duplicates: u32,
    pub seed_swaps: u32,
    pub items: Vec<RestoreItemView>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestorePreview {
    pub ticket: String,
    pub created_unix_seconds: u64,
    pub summary: RestoreSummary,
}
