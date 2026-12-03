use std::ops::Deref;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use obsidian_account::{AccountId, LOGIN_ID_LEN, LoginServer, OpaqueServer, SessionKey};
use obsidian_crypto::SigningKey;
use obsidian_sync::{JTI_LEN, PROOF_CLOCK_WINDOW_SECS};
use sqlx::AnyPool;
use tokio::sync::Mutex;

use crate::api::client_ip::TrustedProxies;
use crate::api::wire::DEVICE_ID_LEN;
use crate::auth::pending::{Expiring, RateLimiter};
use crate::auth::setup_key;
use crate::config::{Config, SignupMode};
use crate::store;

const PENDING_CAPACITY: usize = 10_000;
const REPLAY_CAPACITY: usize = 100_000;
const LIMITER_CAPACITY: usize = 100_000;
pub const LOGIN_ATTEMPTS_PER_MINUTE: u32 = 10;
pub const LOGIN_STARTS_PER_SOURCE_PER_MINUTE: u32 = 60;
pub const PENDING_LOGINS_PER_ADDRESS: usize = 64;
pub const PENDING_LOGINS_PER_NETWORK: usize = 512;
pub const REPLAYS_PER_DEVICE: usize = 1_024;
pub const REPLAYS_PER_ADDRESS: usize = 4_096;
pub const REPLAYS_PER_NETWORK: usize = 8_192;
pub const SIGNUPS_PER_MINUTE: u32 = 5;
pub const COMMITS_PER_MINUTE: u32 = 60;
pub const PAIRINGS_PER_TEN_MINUTES: u32 = 5;
pub const MAILBOX_READS_PER_MINUTE: u32 = 60;

pub struct PendingLogin {
    pub server: LoginServer,
    pub account: AccountId,
    pub known: bool,
}

pub struct PendingEnrolment {
    pub session: SessionKey,
    pub account: AccountId,
}

pub type ReplayKey = ([u8; 16], [u8; DEVICE_ID_LEN], [u8; JTI_LEN]);

pub struct Inner {
    pub db: AnyPool,
    pub opaque: OpaqueServer,
    pub public_url: String,
    pub signup: SignupMode,
    pub proxies: TrustedProxies,
    pub registrations: Expiring<AccountId, Option<String>>,
    pub logins: Expiring<[u8; LOGIN_ID_LEN], PendingLogin>,
    pub enrolments: Expiring<[u8; LOGIN_ID_LEN], PendingEnrolment>,
    pub credential_changes: Expiring<[u8; LOGIN_ID_LEN], PendingEnrolment>,
    pub replays: Expiring<ReplayKey, ()>,
    pub login_limiter: RateLimiter,
    pub login_source_limiter: RateLimiter,
    pub signup_limiter: RateLimiter,
    pub commit_limiter: RateLimiter,
    pub pairing_limiter: RateLimiter,
    pub mailbox_limiter: RateLimiter,
    pub receipt_key: SigningKey,
    pub ledger: Mutex<()>,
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
}

impl AppState {
    pub async fn open(config: &Config) -> Result<Self, StartError> {
        let db = store::connect(&config.database_url).await?;
        let opaque = setup_key::load_or_create(&config.opaque_setup_file)?;
        let receipt_key = setup_key::load_or_create_receipt_key(&config.receipt_key_file)?;
        let minute = Duration::from_secs(60);
        Ok(Self(Arc::new(Inner {
            db,
            opaque,
            public_url: config.public_url.clone(),
            signup: config.signup,
            proxies: config.trusted_proxies.clone(),
            registrations: Expiring::new(Duration::from_secs(300), PENDING_CAPACITY),
            logins: Expiring::reporting_expired(minute, PENDING_CAPACITY),
            enrolments: Expiring::new(Duration::from_secs(120), PENDING_CAPACITY),
            credential_changes: Expiring::new(Duration::from_secs(120), PENDING_CAPACITY),
            replays: Expiring::new(
                Duration::from_secs(2 * PROOF_CLOCK_WINDOW_SECS + 1),
                REPLAY_CAPACITY,
            ),
            login_limiter: RateLimiter::new(LOGIN_ATTEMPTS_PER_MINUTE, minute, LIMITER_CAPACITY),
            login_source_limiter: RateLimiter::new(
                LOGIN_STARTS_PER_SOURCE_PER_MINUTE,
                minute,
                LIMITER_CAPACITY,
            ),
            signup_limiter: RateLimiter::new(SIGNUPS_PER_MINUTE, minute, LIMITER_CAPACITY),
            commit_limiter: RateLimiter::new(COMMITS_PER_MINUTE, minute, LIMITER_CAPACITY),
            pairing_limiter: RateLimiter::new(
                PAIRINGS_PER_TEN_MINUTES,
                Duration::from_secs(600),
                LIMITER_CAPACITY,
            ),
            mailbox_limiter: RateLimiter::new(MAILBOX_READS_PER_MINUTE, minute, LIMITER_CAPACITY),
            receipt_key,
            ledger: Mutex::new(()),
        })))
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
