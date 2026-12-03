use std::net::SocketAddr;
use std::path::PathBuf;

use obsidian_sync::validate_server_url;

use crate::api::client_ip::TrustedProxies;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupMode {
    Open,
    Closed,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub public_url: String,
    pub listen: SocketAddr,
    pub database_url: String,
    pub opaque_setup_file: PathBuf,
    pub receipt_key_file: PathBuf,
    pub trusted_proxies: TrustedProxies,
    pub signup: SignupMode,
    pub log_level: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} is invalid")]
    Invalid(&'static str),
    #[error("OBSIDIAN_SIGNUP_MODE=invite is not implemented yet; use open or closed")]
    InviteSignup,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
    }

    pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let public_url =
            var("OBSIDIAN_PUBLIC_URL").ok_or(ConfigError::Missing("OBSIDIAN_PUBLIC_URL"))?;
        validate_server_url(&public_url)
            .map_err(|_| ConfigError::Invalid("OBSIDIAN_PUBLIC_URL"))?;
        let data_dir =
            PathBuf::from(var("OBSIDIAN_DATA_DIR").unwrap_or_else(|| "/data".to_owned()));
        let listen = var("OBSIDIAN_LISTEN")
            .unwrap_or_else(|| "0.0.0.0:8080".to_owned())
            .parse()
            .map_err(|_| ConfigError::Invalid("OBSIDIAN_LISTEN"))?;
        let database_url = var("OBSIDIAN_DATABASE_URL").unwrap_or_else(|| {
            format!(
                "sqlite://{}?mode=rwc",
                data_dir.join("obsidian.db").display()
            )
        });
        let opaque_setup_file = var("OBSIDIAN_OPAQUE_SETUP_FILE").map_or_else(
            || data_dir.join("keys").join("opaque-server-setup"),
            PathBuf::from,
        );
        let receipt_key_file = var("OBSIDIAN_RECEIPT_KEY_FILE").map_or_else(
            || data_dir.join("keys").join("receipt-signing-key"),
            PathBuf::from,
        );
        let trusted_proxies = TrustedProxies::parse(
            &var("OBSIDIAN_TRUSTED_PROXIES").unwrap_or_else(|| "none".to_owned()),
        )
        .ok_or(ConfigError::Invalid("OBSIDIAN_TRUSTED_PROXIES"))?;
        let signup = match var("OBSIDIAN_SIGNUP_MODE").as_deref() {
            None | Some("closed") => SignupMode::Closed,
            Some("open") => SignupMode::Open,
            Some("invite") => return Err(ConfigError::InviteSignup),
            Some(_) => return Err(ConfigError::Invalid("OBSIDIAN_SIGNUP_MODE")),
        };
        let log_level = var("OBSIDIAN_LOG_LEVEL").unwrap_or_else(|| "info".to_owned());
        if !matches!(
            log_level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            return Err(ConfigError::Invalid("OBSIDIAN_LOG_LEVEL"));
        }
        Ok(Self {
            public_url: public_url.trim_end_matches('/').to_owned(),
            listen,
            database_url,
            opaque_setup_file,
            receipt_key_file,
            trusted_proxies,
            signup,
            log_level,
        })
    }
}
