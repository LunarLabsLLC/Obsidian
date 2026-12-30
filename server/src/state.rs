use std::ops::Deref;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use obsidian_account::{AccountId, LOGIN_ID_LEN, OpaqueServer, SessionKey};
use obsidian_crypto::SigningKey;
use obsidian_sync::{JTI_LEN, PROOF_CLOCK_WINDOW_SECS};
use sqlx::AnyPool;
use tokio::sync::{Mutex, MutexGuard};

use crate::api::cbor::MAX_BODY_LEN;
use crate::api::client_ip::TrustedProxies;
use crate::api::wire::DEVICE_ID_LEN;
use crate::audit::{AuditRetention, StartCheck};
use crate::auth::hosted::token::TrustedKeys;
use crate::auth::pending::Expiring;
use crate::auth::sealed::Sealer;
use crate::auth::setup_key;
use crate::config::{BlobBackend, BreachSource, Config, SignupMode, TwoStepMinimum};
use crate::mail::{MailError, Mailer};
use crate::serve::uploads::{
    OPEN_UPLOAD_BYTES, OPEN_UPLOAD_BYTES_PER_SOURCE, SHARED_UPLOAD_BYTES, SMALL_UPLOAD_BYTES,
    UPLOAD_BYTES, UPLOAD_BYTES_PER_DEVICE, Uploads,
};
use crate::store;
use crate::store::blobs::{BlobError, Blobs, FsBlobs};
use crate::store::hosted::{Registration, TicketKind};
use crate::store::pending::RateLimit;
use crate::sync::cache::RegistryCache;

pub const PENDING_CAPACITY: usize = 10_000;
const REPLAY_CAPACITY: usize = 100_000;
pub const REGISTRATION_TTL_SECS: u64 = 300;
pub const LOGIN_TTL_SECS: u64 = 60;
pub const ENROLMENT_TTL_SECS: u64 = 120;
pub const HOSTED_TICKET_TTL_SECS: u64 = 600;
pub const REPLAY_TTL_SECS: u64 = 2 * PROOF_CLOCK_WINDOW_SECS + 1;
pub const LOGIN_ATTEMPTS_PER_MINUTE: u32 = 10;
pub const LOGIN_STARTS_PER_SOURCE_PER_MINUTE: u32 = 60;
pub const PENDING_LOGINS_PER_ADDRESS: usize = 64;
pub const PENDING_LOGINS_PER_NETWORK: usize = 512;
pub const PENDING_SIGNUPS_PER_ADDRESS: usize = 8;
pub const PENDING_SIGNUPS_PER_NETWORK: usize = 64;
pub const PENDING_ENROLMENTS_PER_ACCOUNT: usize = 4;
pub const PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT: usize = 4;
pub const REPLAYS_PER_DEVICE: usize = 1_024;
pub const REPLAYS_PER_ADDRESS: usize = 4_096;
pub const REPLAYS_PER_NETWORK: usize = 8_192;
pub const REPLAYS_PER_SOURCE_WHEN_CROWDED: usize = 256;
pub const SIGNUPS_PER_MINUTE: u32 = 5;
pub const COMMITS_PER_MINUTE: u32 = 60;
pub const PAIRINGS_PER_TEN_MINUTES: u32 = 5;
pub const RECOVERY_CLAIMS_PER_SOURCE_PER_MINUTE: u32 = 30;
pub const MAILBOX_READS_PER_MINUTE: u32 = 60;
pub const ATTACHMENT_REQUESTS_PER_MINUTE: u32 = 600;
pub const LINKS_PER_HOUR: u32 = 60;
pub const NEW_DEVICES_PER_HOUR: u32 = 10;
pub const DELETION_OPERATIONS_PER_HOUR: u32 = 60;
pub const OPERATOR_REQUESTS_PER_MINUTE: u32 = 300;
pub const LINK_REQUESTS_PER_SOURCE_PER_MINUTE: u32 = 240;
pub const WRONG_PASSCODES_PER_LINK: u32 = 10;
pub const SNAPSHOT_PULLS_PER_MINUTE: u32 = 2;
pub const SNAPSHOT_PAGE_MIN_BYTES: u64 = 1024 * 1024;

pub fn snapshot_reads_per_minute(quota_bytes: u64) -> u32 {
    let pages_per_pull = quota_bytes
        .div_ceil(SNAPSHOT_PAGE_MIN_BYTES)
        .saturating_add(1);
    u32::try_from(pages_per_pull.saturating_mul(u64::from(SNAPSHOT_PULLS_PER_MINUTE)))
        .unwrap_or(u32::MAX)
}

pub struct PendingLogin {
    pub login: [u8; LOGIN_ID_LEN],
    pub account: AccountId,
    pub known: bool,
}

pub type CredentialHash = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionGrant {
    Password {
        credential: CredentialHash,
    },
    Recovery([u8; 16]),
    Hosted {
        ticket: TicketKind,
        registration: Registration,
        credential: CredentialHash,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionUse {
    EnrolDevice,
    OpenConsole,
    ChangeCredential,
    DeleteAccount,
}

impl SessionGrant {
    pub const fn allows(self, action: SessionUse, hosted: bool) -> bool {
        match (self, hosted) {
            (Self::Password { .. } | Self::Recovery(_), false) => true,
            (Self::Recovery(_), true) => matches!(action, SessionUse::ChangeCredential),
            (Self::Hosted { ticket, .. }, true) => matches!(
                (ticket, action),
                (
                    TicketKind::SignIn,
                    SessionUse::EnrolDevice | SessionUse::OpenConsole
                ) | (
                    TicketKind::Confirm,
                    SessionUse::ChangeCredential | SessionUse::DeleteAccount
                )
            ),
            _ => false,
        }
    }
}

pub struct PendingEnrolment {
    pub session: SessionKey,
    pub account: AccountId,
    pub grant: SessionGrant,
}

pub type ReplayKey = ([u8; 16], [u8; DEVICE_ID_LEN], [u8; JTI_LEN]);

pub struct Inner {
    pub db: AnyPool,
    pub opaque: OpaqueServer,
    pub public_url: String,
    pub signup: SignupMode,
    pub proxies: TrustedProxies,
    pub registrations: Expiring<AccountId, ()>,
    pub logins: Expiring<[u8; LOGIN_ID_LEN], PendingLogin>,
    pub enrolments: Expiring<[u8; LOGIN_ID_LEN], ()>,
    pub credential_changes: Expiring<[u8; LOGIN_ID_LEN], ()>,
    pub replays: Expiring<ReplayKey, ()>,
    pub uploads: Uploads,
    pub small_uploads: Uploads,
    pub open_uploads: Uploads,
    pub sealer: Sealer,
    pub login_limiter: RateLimit,
    pub login_source_limiter: RateLimit,
    pub signup_limiter: RateLimit,
    pub commit_limiter: RateLimit,
    pub pairing_limiter: RateLimit,
    pub recovery_source_limiter: RateLimit,
    pub mailbox_limiter: RateLimit,
    pub attachment_limiter: RateLimit,
    pub link_limiter: RateLimit,
    pub device_limiter: RateLimit,
    pub deletion_operation_limiter: RateLimit,
    pub link_source_limiter: RateLimit,
    pub link_passcode_limiter: RateLimit,
    pub snapshot_limiter: RateLimit,
    pub operator_limiter: RateLimit,
    pub receipt_key: SigningKey,
    pub ledger: Mutex<()>,
    pub writes: Option<Mutex<()>>,
    pub registry_cache: RegistryCache,
    pub blobs: Blobs,
    pub max_attachment_bytes: u64,
    pub default_quota_bytes: u64,
    pub mailer: Option<Mailer>,
    pub pinned_breach_source: Option<BreachSource>,
    pub pinned_two_step_minimum: Option<TwoStepMinimum>,
    pub audit_retention: Option<AuditRetention>,
    pub hosted: Option<TrustedKeys>,
    pub operator_url: Option<String>,
    pub alias_domain: Option<String>,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migrations: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("OBSIDIAN_DATABASE_URL must start with sqlite:// or postgres://")]
    UnsupportedDatabase,
    #[error("key file {0}: {1}")]
    KeyFile(String, String),
    #[error("attachment storage: {0}")]
    Blobs(#[from] BlobError),
    #[error("mail: {0}")]
    Mail(#[from] MailError),
}

impl AppState {
    pub async fn open(config: &Config) -> Result<Self, StartError> {
        let hosted = config
            .hosted_keys_file
            .as_deref()
            .map(TrustedKeys::load)
            .transpose()?;
        let db = store::connect(&config.database_url).await?;
        crate::sync::cache::backfill_recovery(&db).await?;
        let opaque = setup_key::load_or_create(&config.opaque_setup_file)?;
        let sealer = Sealer::from_setup(&opaque);
        let receipt_key = setup_key::load_or_create_receipt_key(&config.receipt_key_file)?;
        let minute = Duration::from_secs(60);
        let blobs = match &config.blobs {
            BlobBackend::Fs(root) => Blobs::Fs(FsBlobs::new(root)?),
            #[cfg(feature = "s3")]
            BlobBackend::S3(s3) => Blobs::S3(crate::store::blobs::S3Blobs::new(s3)),
            #[cfg(not(feature = "s3"))]
            BlobBackend::S3(_) => return Err(BlobError::S3("not built in".to_owned()).into()),
        };
        let mailer = config.smtp.as_ref().map(Mailer::new).transpose()?;
        let pending = config.pending_capacity;
        Ok(Self(Arc::new(Inner {
            db,
            opaque,
            public_url: config.public_url.clone(),
            signup: config.signup,
            proxies: config.trusted_proxies.clone(),
            registrations: Expiring::evicting_heaviest(
                Duration::from_secs(REGISTRATION_TTL_SECS),
                pending,
            ),
            logins: Expiring::reporting_expired(Duration::from_secs(LOGIN_TTL_SECS), pending),
            enrolments: Expiring::evicting_heaviest(config.enrolment_ttl, pending),
            credential_changes: Expiring::evicting_heaviest(config.enrolment_ttl, pending),
            replays: Expiring::admitting_light_sources(
                Duration::from_secs(REPLAY_TTL_SECS),
                REPLAY_CAPACITY,
                REPLAYS_PER_SOURCE_WHEN_CROWDED,
            ),
            uploads: Uploads::new(UPLOAD_BYTES, UPLOAD_BYTES_PER_DEVICE, SHARED_UPLOAD_BYTES),
            small_uploads: Uploads::new(SMALL_UPLOAD_BYTES, MAX_BODY_LEN, 0),
            open_uploads: Uploads::new(OPEN_UPLOAD_BYTES, OPEN_UPLOAD_BYTES_PER_SOURCE, 0),
            sealer,
            login_limiter: RateLimit::new("login", LOGIN_ATTEMPTS_PER_MINUTE, minute),
            login_source_limiter: RateLimit::new(
                "login-source",
                LOGIN_STARTS_PER_SOURCE_PER_MINUTE,
                minute,
            ),
            signup_limiter: RateLimit::new("signup", SIGNUPS_PER_MINUTE, minute),
            commit_limiter: RateLimit::new("commit", COMMITS_PER_MINUTE, minute),
            pairing_limiter: RateLimit::new(
                "pairing",
                PAIRINGS_PER_TEN_MINUTES,
                Duration::from_secs(600),
            ),
            recovery_source_limiter: RateLimit::new(
                "recovery-source",
                RECOVERY_CLAIMS_PER_SOURCE_PER_MINUTE,
                minute,
            ),
            mailbox_limiter: RateLimit::new("mailbox", MAILBOX_READS_PER_MINUTE, minute),
            attachment_limiter: RateLimit::new(
                "attachment",
                ATTACHMENT_REQUESTS_PER_MINUTE,
                minute,
            ),
            link_limiter: RateLimit::new("link", LINKS_PER_HOUR, Duration::from_secs(3600)),
            device_limiter: RateLimit::new(
                "device",
                NEW_DEVICES_PER_HOUR,
                Duration::from_secs(3600),
            ),
            deletion_operation_limiter: RateLimit::new(
                "deletion-operation",
                DELETION_OPERATIONS_PER_HOUR,
                Duration::from_secs(3600),
            ),
            link_source_limiter: RateLimit::new(
                "link-source",
                LINK_REQUESTS_PER_SOURCE_PER_MINUTE,
                minute,
            ),
            link_passcode_limiter: RateLimit::new(
                "link-passcode",
                WRONG_PASSCODES_PER_LINK,
                Duration::from_secs(15 * 60),
            ),
            snapshot_limiter: RateLimit::new(
                "snapshot",
                snapshot_reads_per_minute(config.default_quota_bytes),
                minute,
            ),
            operator_limiter: RateLimit::new("operator", OPERATOR_REQUESTS_PER_MINUTE, minute),
            receipt_key,
            ledger: Mutex::new(()),
            writes: (store::Dialect::from_url(&config.database_url)
                == Some(store::Dialect::Sqlite))
            .then(|| Mutex::new(())),
            registry_cache: RegistryCache::new(),
            blobs,
            max_attachment_bytes: config.max_attachment_bytes,
            default_quota_bytes: config.default_quota_bytes,
            mailer,
            pinned_breach_source: config.pinned_breach_source.clone(),
            pinned_two_step_minimum: config.pinned_two_step_minimum,
            audit_retention: config.audit_retention,
            hosted,
            operator_url: config
                .operator_api
                .as_ref()
                .map(|operator| operator.url.clone()),
            alias_domain: config.alias_domain.clone(),
        })))
    }
}

impl Inner {
    pub fn audit_check(&self) -> Option<&StartCheck> {
        self.audit_retention
            .as_ref()
            .map(|retention| &retention.check)
    }

    pub async fn writing(&self) -> Option<MutexGuard<'_, ()>> {
        match &self.writes {
            Some(writes) => Some(writes.lock().await),
            None => None,
        }
    }
}

impl RateLimit {
    pub async fn allow_for(&self, state: &AppState, key: Vec<u8>) -> Result<bool, sqlx::Error> {
        let _writing = state.writing().await;
        self.allow(&state.db, key).await
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

pub fn timestamp() -> i64 {
    i64::try_from(now_secs()).unwrap_or(i64::MAX)
}
