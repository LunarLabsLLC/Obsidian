use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

pub use obsidian_sync::BreachSource;
use obsidian_sync::{breach_source_matches_server, validate_server_url};

use crate::api::client_ip::TrustedProxies;
use crate::state::{ENROLMENT_TTL_SECS, PENDING_CAPACITY};
use crate::store::blobs::S3Config;

const MIB: u64 = 1024 * 1024;

pub const BREACH_SOURCE_VAR: &str = "OBSIDIAN_BREACH_SOURCE";
pub const TWO_STEP_MINIMUM_VAR: &str = "OBSIDIAN_TWO_STEP_MINIMUM";
pub const IDENTITY_VAR: &str = "OBSIDIAN_IDENTITY";
pub const HOSTED_KEYS_FILE_VAR: &str = "OBSIDIAN_HOSTED_KEYS_FILE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupMode {
    Open,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoStepMinimum {
    NotRequired,
    Required,
}

#[derive(Debug, Clone)]
pub enum BlobBackend {
    Fs(PathBuf),
    S3(S3Config),
}

#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub credentials: Option<(String, String)>,
    pub from: String,
    pub require_tls: bool,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("require_tls", &self.require_tls)
            .finish_non_exhaustive()
    }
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
    pub blobs: BlobBackend,
    pub max_attachment_bytes: u64,
    pub default_quota_bytes: u64,
    pub pending_capacity: usize,
    pub enrolment_ttl: Duration,
    pub smtp: Option<SmtpConfig>,
    pub pinned_breach_source: Option<BreachSource>,
    pub pinned_two_step_minimum: Option<TwoStepMinimum>,
    pub hosted_keys_file: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} is invalid")]
    Invalid(&'static str),
    #[error("OBSIDIAN_SIGNUP_MODE=invite is not implemented yet; use open or closed")]
    InviteSignup,
    #[error("OBSIDIAN_SIGNUP_MODE=open cannot be used with OBSIDIAN_IDENTITY=hosted")]
    OpenHostedSignup,
    #[error("OBSIDIAN_BLOB_BACKEND=s3 needs a server built with the s3 feature")]
    S3Unavailable,
}

fn megabytes(
    var: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    var(name)
        .map_or(Ok(default), |value| value.parse::<u64>())
        .ok()
        .filter(|value| *value > 0)
        .and_then(|value| value.checked_mul(MIB))
        .ok_or(ConfigError::Invalid(name))
}

fn blob_backend(
    var: &impl Fn(&str) -> Option<String>,
    data_dir: &std::path::Path,
) -> Result<BlobBackend, ConfigError> {
    match var("OBSIDIAN_BLOB_BACKEND").as_deref() {
        None | Some("fs") => Ok(BlobBackend::Fs(
            var("OBSIDIAN_BLOB_PATH").map_or_else(|| data_dir.join("attachments"), PathBuf::from),
        )),
        Some("s3") if cfg!(feature = "s3") => {
            let required = |name: &'static str| var(name).ok_or(ConfigError::Missing(name));
            Ok(BlobBackend::S3(S3Config {
                endpoint: required("OBSIDIAN_S3_ENDPOINT")?,
                region: required("OBSIDIAN_S3_REGION")?,
                bucket: required("OBSIDIAN_S3_BUCKET")?,
                access_key_id: required("OBSIDIAN_S3_ACCESS_KEY_ID")?,
                secret_access_key: required("OBSIDIAN_S3_SECRET_ACCESS_KEY")?,
            }))
        }
        Some("s3") => Err(ConfigError::S3Unavailable),
        Some(_) => Err(ConfigError::Invalid("OBSIDIAN_BLOB_BACKEND")),
    }
}

fn breach_source(
    var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<BreachSource>, ConfigError> {
    let Some(value) = var(BREACH_SOURCE_VAR) else {
        return Ok(None);
    };
    BreachSource::parse(&value)
        .map(Some)
        .map_err(|_| ConfigError::Invalid(BREACH_SOURCE_VAR))
}

fn hosted_keys_file(
    var: &impl Fn(&str) -> Option<String>,
    signup: SignupMode,
) -> Result<Option<PathBuf>, ConfigError> {
    match var(IDENTITY_VAR).as_deref() {
        None | Some("local") => Ok(None),
        Some("hosted") if signup == SignupMode::Open => Err(ConfigError::OpenHostedSignup),
        Some("hosted") => var(HOSTED_KEYS_FILE_VAR)
            .map(|path| Some(PathBuf::from(path)))
            .ok_or(ConfigError::Missing(HOSTED_KEYS_FILE_VAR)),
        Some(_) => Err(ConfigError::Invalid(IDENTITY_VAR)),
    }
}

fn smtp(var: &impl Fn(&str) -> Option<String>) -> Result<Option<SmtpConfig>, ConfigError> {
    let Some(host) = var("OBSIDIAN_SMTP_HOST") else {
        return Ok(None);
    };
    let port = var("OBSIDIAN_SMTP_PORT")
        .map_or(Ok(587), |port| port.parse())
        .map_err(|_| ConfigError::Invalid("OBSIDIAN_SMTP_PORT"))?;
    let from = var("OBSIDIAN_SMTP_FROM").ok_or(ConfigError::Missing("OBSIDIAN_SMTP_FROM"))?;
    if from.parse::<lettre::message::Mailbox>().is_err() {
        return Err(ConfigError::Invalid("OBSIDIAN_SMTP_FROM"));
    }
    let credentials = match (var("OBSIDIAN_SMTP_USERNAME"), var("OBSIDIAN_SMTP_PASSWORD")) {
        (Some(username), Some(password)) => Some((username, password)),
        (None, None) => None,
        _ => return Err(ConfigError::Invalid("OBSIDIAN_SMTP_USERNAME")),
    };
    let require_tls = match var("OBSIDIAN_SMTP_REQUIRE_TLS").as_deref() {
        None | Some("true") => true,
        Some("false") => false,
        Some(_) => return Err(ConfigError::Invalid("OBSIDIAN_SMTP_REQUIRE_TLS")),
    };
    Ok(Some(SmtpConfig {
        host,
        port,
        credentials,
        from,
        require_tls,
    }))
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
        let blobs = blob_backend(&var, &data_dir)?;
        let pending_capacity = PENDING_CAPACITY;
        let max_attachment_bytes = megabytes(&var, "OBSIDIAN_MAX_ATTACHMENT_MB", 100)?;
        let default_quota_bytes = megabytes(&var, "OBSIDIAN_DEFAULT_QUOTA_MB", 1024)?;
        let smtp = smtp(&var)?;
        let pinned_breach_source = breach_source(&var)?;
        if let Some(BreachSource::Mirror(mirror)) = &pinned_breach_source
            && !breach_source_matches_server(mirror, Some(&public_url))
        {
            return Err(ConfigError::Invalid(BREACH_SOURCE_VAR));
        }
        let pinned_two_step_minimum = match var(TWO_STEP_MINIMUM_VAR).as_deref() {
            None => None,
            Some("none") => Some(TwoStepMinimum::NotRequired),
            Some("required") => Some(TwoStepMinimum::Required),
            Some(_) => return Err(ConfigError::Invalid(TWO_STEP_MINIMUM_VAR)),
        };
        let hosted_keys_file = hosted_keys_file(&var, signup)?;
        Ok(Self {
            public_url: public_url.trim_end_matches('/').to_owned(),
            listen,
            database_url,
            opaque_setup_file,
            receipt_key_file,
            trusted_proxies,
            signup,
            log_level,
            blobs,
            max_attachment_bytes,
            default_quota_bytes,
            pending_capacity,
            enrolment_ttl: Duration::from_secs(ENROLMENT_TTL_SECS),
            smtp,
            pinned_breach_source,
            pinned_two_step_minimum,
            hosted_keys_file,
        })
    }
}
