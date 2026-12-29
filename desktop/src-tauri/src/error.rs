use obsidian_cli::error::CliError;
use obsidian_vault::VaultError;
use serde::Serialize;

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "code", content = "message", rename_all = "kebab-case")]
pub enum AppError {
    Locked,
    NoVault,
    WrongPassword,
    NeedsSecretKey,
    BadSecretKey,
    Refused,
    SignOutUnfinished,
    #[cfg(target_os = "linux")]
    DeviceUnlockUnavailable,
    #[cfg(target_os = "linux")]
    DeviceUnlockUnsupported,
    FileNotWritten,
    RecoveryKeyUnconfirmed,
    RecoveryKeyUnconfirmedElsewhere,
    NoRecoveryKey,
    Unreachable(String),
    SyncUnavailable,
    AccountGone,
    AccountBlocked,
    Invalid(String),
    RecoveryKeyMistyped,
    BackupUnopened,
    BackupNewer,
    VaultLimit,
    RestoreOutdated,
    RestoreEnded,
    LinkedRestoreUnavailable,
    RestoredVaultsNeedUpdates,
    Failed(String),
}

impl std::fmt::Display for AppError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl From<VaultError> for AppError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Crypto(_) => Self::WrongPassword,
            VaultError::VaultLimit => Self::VaultLimit,
            VaultError::PreviewOutdated => Self::RestoreOutdated,
            VaultError::NotFound => {
                Self::Failed("Obsidian could not finish that. Try again.".to_owned())
            }
            other => Self::Failed(other.to_string()),
        }
    }
}

impl From<CliError> for AppError {
    fn from(error: CliError) -> Self {
        match error {
            CliError::WrongCredentials => Self::Refused,
            CliError::AccountBlocked => Self::AccountBlocked,
            CliError::Unreachable(why) => Self::Unreachable(why),
            CliError::Vault(error) => error.into(),
            other => Self::Invalid(other.to_string()),
        }
    }
}

impl From<obsidian_sync::SyncError> for AppError {
    fn from(error: obsidian_sync::SyncError) -> Self {
        Self::Failed(error.to_string())
    }
}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        Self::Failed(error.to_string())
    }
}

impl From<obsidian_model::ModelError> for AppError {
    fn from(error: obsidian_model::ModelError) -> Self {
        Self::Invalid(error.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;
