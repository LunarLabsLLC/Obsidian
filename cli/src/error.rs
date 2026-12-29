use std::path::PathBuf;

use obsidian_vault::VaultError;

#[derive(Debug)]
pub enum CliError {
    NoHome,
    NotInitialised,
    AlreadyInitialised,
    InsecureDirectory(PathBuf),
    WrongCredentials,
    AccountBlocked,
    NoPassword,
    PasswordMismatch,
    NoTerminal,
    NotFound(String),
    Ambiguous(String),
    Invalid(String),
    AddressHere(String),
    ProxyRefused(String),
    Agent(String),
    Server(String),
    Unreachable(String),
    Damaged(String),
    Undelivered(String, serde_json::Value),
    UnknownOutcome(String, serde_json::Value),
    ServerOutdated,
    NotLinked,
    KeysWaiting(String),
    Vault(VaultError),
    Io(std::io::Error),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoHome => write!(formatter, "HOME is not set"),
            Self::NotInitialised => write!(formatter, "no vault here yet; run `obsidian init`"),
            Self::AlreadyInitialised => write!(formatter, "a vault already exists here"),
            Self::InsecureDirectory(path) => {
                write!(formatter, "{} belongs to another user", path.display())
            }
            Self::WrongCredentials => write!(formatter, "wrong password or Secret Key"),
            Self::AccountBlocked => write!(
                formatter,
                "this account is blocked on the server; what is already on this device stays available to view and export"
            ),
            Self::NoPassword => write!(formatter, "no password given"),
            Self::PasswordMismatch => write!(formatter, "the passwords do not match"),
            Self::NoTerminal => write!(
                formatter,
                "no terminal to ask for a secret; use --password-stdin or pipe the value"
            ),
            Self::NotFound(what) => write!(formatter, "{what} not found"),
            Self::Ambiguous(what) => write!(formatter, "{what} matches more than one item"),
            Self::Invalid(why) => write!(formatter, "{why}"),
            Self::AddressHere(server) => write!(
                formatter,
                "{server} resolves to an address on this computer; no request was sent to it"
            ),
            Self::ProxyRefused(server) => write!(
                formatter,
                "server: cannot reach {server}: other: the configured proxy would look up its address, so it cannot be checked that it is not on this computer; no request was sent"
            ),
            Self::Agent(why) => write!(formatter, "agent: {why}"),
            Self::Server(why) | Self::Unreachable(why) => write!(formatter, "server: {why}"),
            Self::Damaged(why) => write!(formatter, "{why}"),
            Self::Undelivered(why, _) | Self::UnknownOutcome(why, _) => write!(formatter, "{why}"),
            Self::ServerOutdated => write!(
                formatter,
                "the server runs an older version of Obsidian; update the server, then try again"
            ),
            Self::NotLinked => write!(
                formatter,
                "this vault is not linked to a server; run `obsidian server signup <url>`"
            ),
            Self::KeysWaiting(command) => write!(
                formatter,
                "the server already has the new keys of this account, but its answer did not reach this device; run `{command}` here to finish"
            ),
            Self::Vault(error) => write!(formatter, "{error}"),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl From<VaultError> for CliError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Crypto(_) => Self::WrongCredentials,
            VaultError::RecoveryKeyUnconfirmed => Self::Invalid(
                "confirm the recovery kit first: run `obsidian account recovery-kit --confirm`"
                    .to_owned(),
            ),
            VaultError::RecoveryKeyPending => Self::Invalid(
                "save the new recovery kit first: run `obsidian account recovery-kit` to see it, then `obsidian account recovery-kit --confirm`; no backup was written"
                    .to_owned(),
            ),
            VaultError::RecoveryKeyUnconfirmedElsewhere => Self::Invalid(
                "the Recovery Key was replaced on another device and is not confirmed as saved: confirm it there, sync both devices and try again, or run `obsidian account replace-recovery-key` for a new one; no backup was written"
                    .to_owned(),
            ),
            VaultError::RecoveryKeyMismatch => Self::Invalid(
                "that is not the Recovery Key in your kit; run `obsidian account recovery-kit` to see it again"
                    .to_owned(),
            ),
            other => Self::Vault(other),
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<obsidian_generator::GeneratorError> for CliError {
    fn from(error: obsidian_generator::GeneratorError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<obsidian_model::ModelError> for CliError {
    fn from(error: obsidian_model::ModelError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<obsidian_import::ImportError> for CliError {
    fn from(error: obsidian_import::ImportError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<obsidian_crypto::CryptoError> for CliError {
    fn from(error: obsidian_crypto::CryptoError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<obsidian_keys::KeyError> for CliError {
    fn from(error: obsidian_keys::KeyError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<obsidian_sync::SyncError> for CliError {
    fn from(error: obsidian_sync::SyncError) -> Self {
        match error {
            obsidian_sync::SyncError::WrongCredential => Self::WrongCredentials,
            error => Self::Server(error.to_string()),
        }
    }
}

impl From<obsidian_sync::session::SessionError> for CliError {
    fn from(error: obsidian_sync::session::SessionError) -> Self {
        use obsidian_sync::session::SessionError;
        match error {
            SessionError::Sync(error) => error.into(),
            SessionError::Unreachable => {
                Self::Unreachable("the server cannot be reached".to_owned())
            }
            SessionError::Refused { status: 401, .. } => Self::Server(
                "the server does not accept this device; it was revoked or is not enrolled"
                    .to_owned(),
            ),
            SessionError::Refused {
                code: Some(obsidian_sync::SyncErrorCode::Maintenance),
                ..
            } => Self::Server(
                "the server refused: it is in maintenance and accepts changes again when it ends"
                    .to_owned(),
            ),
            SessionError::Refused {
                code: Some(obsidian_sync::SyncErrorCode::AccountGone),
                ..
            } => Self::account_gone(),
            SessionError::Refused {
                status: 403,
                code: Some(obsidian_sync::SyncErrorCode::AccountBlocked),
            } => Self::AccountBlocked,
            SessionError::Refused {
                code: Some(obsidian_sync::SyncErrorCode::Other(code)),
                ..
            } if code == "busy" => {
                Self::Server("the server refused: it is busy; try again in a moment".to_owned())
            }
            error => Self::Server(error.to_string()),
        }
    }
}

impl CliError {
    pub fn account_gone() -> Self {
        Self::Server(
            "this account was deleted on the server; your local copy is still here — save a backup with `obsidian backup create --out <file>` before signing out"
                .to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use obsidian_sync::SyncErrorCode;
    use obsidian_sync::session::SessionError;

    use super::CliError;

    #[test]
    fn account_gone_error_guides_backup_before_sign_out() {
        let error = CliError::from(SessionError::Refused {
            status: 410,
            code: Some(SyncErrorCode::AccountGone),
        });
        let text = error.to_string();
        assert!(text.contains("deleted on the server"));
        assert!(text.contains("obsidian backup create"));
    }

    #[test]
    fn account_blocked_error_states_the_block_plainly() {
        let error = CliError::from(SessionError::Refused {
            status: 403,
            code: Some(SyncErrorCode::AccountBlocked),
        });
        assert!(matches!(error, CliError::AccountBlocked));
        let text = error.to_string();
        assert!(text.contains("blocked on the server"));
        assert!(text.contains("view and export"));
    }

    #[test]
    fn busy_error_says_to_try_again() {
        let error = CliError::from(SessionError::Refused {
            status: 503,
            code: Some(SyncErrorCode::Other("busy".to_owned())),
        });
        assert_eq!(
            error.to_string(),
            "server: the server refused: it is busy; try again in a moment"
        );
    }
}
