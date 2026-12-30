use std::sync::Arc;

use obsidian_crypto::RecoveryKey;
use zeroize::Zeroizing;

use crate::{DeviceKey, ObsidianError};

pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn bytes(&self) -> &[u8] {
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
    Device {
        key: DeviceKey,
    },
    RecoveryKey {
        recovery_key: SecretBytes,
    },
    Password {
        password: SecretBytes,
    },
    Account {
        secret_key: SecretBytes,
        password: SecretBytes,
    },
}

#[derive(uniffi::Record)]
pub struct AccountCreated {
    pub account_id: String,
    pub secret_key: SecretBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignInBehind {
    pub removed_device: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignInReplaced {
    pub devices: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountSignUpResult {
    pub server_url: String,
    pub account_id: String,
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountDeletionStatusView {
    pub due_at_unix_seconds: Option<u64>,
    pub blocking_orgs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryClaimView {
    pub id: String,
    pub started_at_unix_seconds: u64,
    pub ready_at_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EmergencyRequestView {
    pub grant_id: String,
    pub requested_at_unix_seconds: u64,
    pub release_at_unix_seconds: u64,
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
    #[uniffi(default = None)]
    pub icon: Option<VaultIcon>,
    #[uniffi(default = false)]
    pub organisation: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VaultIcon {
    Home,
    Briefcase,
    People,
    Server,
    Plane,
    Vault,
}

impl From<obsidian_vault::VaultIcon> for VaultIcon {
    fn from(icon: obsidian_vault::VaultIcon) -> Self {
        match icon {
            obsidian_vault::VaultIcon::Home => Self::Home,
            obsidian_vault::VaultIcon::Briefcase => Self::Briefcase,
            obsidian_vault::VaultIcon::People => Self::People,
            obsidian_vault::VaultIcon::Server => Self::Server,
            obsidian_vault::VaultIcon::Plane => Self::Plane,
            obsidian_vault::VaultIcon::Vault => Self::Vault,
        }
    }
}

impl From<VaultIcon> for obsidian_vault::VaultIcon {
    fn from(icon: VaultIcon) -> Self {
        match icon {
            VaultIcon::Home => Self::Home,
            VaultIcon::Briefcase => Self::Briefcase,
            VaultIcon::People => Self::People,
            VaultIcon::Server => Self::Server,
            VaultIcon::Plane => Self::Plane,
            VaultIcon::Vault => Self::Vault,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderView {
    pub id: String,
    pub vault_id: String,
    pub name: String,
    pub parent_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct BackupInfo {
    pub recovery_key: bool,
    pub password: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RestoreOutcome {
    Added,
    AlreadyHere,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreItemView {
    pub vault_id: String,
    pub vault_name: String,
    pub folder_name: Option<String>,
    pub title: String,
    pub outcome: RestoreOutcome,
    pub matches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreSummary {
    pub vaults_created: u32,
    pub folders_created: u32,
    pub added: u32,
    pub added_in_trash: u32,
    pub duplicates: u32,
    pub items: Vec<RestoreItemView>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestorePreview {
    pub ticket: String,
    pub created_unix_seconds: u64,
    pub adds_vaults_to_server: bool,
    pub summary: RestoreSummary,
}
