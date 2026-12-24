pub mod accounts;
pub mod admins;
pub mod aliases;
pub mod blobs;
pub mod blocks;
pub mod deletion;
pub mod devices;
pub mod emergency;
pub mod epochs;
pub mod hosted;
pub(crate) mod instance;
pub mod links;
pub mod membership;
pub mod operator;
pub mod org_recovery;
pub mod orgs;
pub mod pending;
pub mod plans;
pub mod recovery;
pub mod service_accounts;
pub mod sync;

use std::str::FromStr;

use sqlx::any::{AnyConnectOptions, AnyPoolOptions, install_default_drivers};
use sqlx::migrate::Migrator;
use sqlx::{Any, AnyPool, ConnectOptions, Transaction};

use crate::state::StartError;

static SQLITE_MIGRATIONS: Migrator = sqlx::migrate!("migrations/sqlite");
static POSTGRES_MIGRATIONS: Migrator = sqlx::migrate!("migrations/postgres");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

impl Dialect {
    pub fn from_url(url: &str) -> Option<Self> {
        if url.starts_with("sqlite:") {
            Some(Self::Sqlite)
        } else if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            Some(Self::Postgres)
        } else {
            None
        }
    }

    pub fn of(pool: &AnyPool) -> Option<Self> {
        Self::from_url(pool.connect_options().database_url.as_str())
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

pub async fn connect(url: &str) -> Result<AnyPool, StartError> {
    let dialect = Dialect::from_url(url).ok_or(StartError::UnsupportedDatabase)?;
    install_default_drivers();
    let options = AnyConnectOptions::from_str(url)?.disable_statement_logging();
    let pool = AnyPoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    match dialect {
        Dialect::Sqlite => {
            sqlx::query("PRAGMA journal_mode = WAL")
                .execute(&pool)
                .await?;
            SQLITE_MIGRATIONS.run(&pool).await?;
        }
        Dialect::Postgres => POSTGRES_MIGRATIONS.run(&pool).await?,
    }
    Ok(pool)
}

pub async fn connect_for_read(url: &str) -> Result<AnyPool, StartError> {
    connect_existing(url, "ro").await
}

pub async fn connect_for_operator(url: &str) -> Result<AnyPool, StartError> {
    connect_existing(url, "rw").await
}

async fn connect_existing(url: &str, sqlite_mode: &str) -> Result<AnyPool, StartError> {
    let dialect = Dialect::from_url(url).ok_or(StartError::UnsupportedDatabase)?;
    install_default_drivers();
    let mut options = AnyConnectOptions::from_str(url)?.disable_statement_logging();
    if dialect == Dialect::Sqlite {
        let parameters: Vec<_> = options
            .database_url
            .query_pairs()
            .filter(|(key, _)| key != "mode")
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        options
            .database_url
            .query_pairs_mut()
            .clear()
            .extend_pairs(parameters)
            .append_pair("mode", sqlite_mode);
    }
    Ok(AnyPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?)
}

pub async fn begin_write(pool: &AnyPool) -> Result<Transaction<'static, Any>, sqlx::Error> {
    if Dialect::of(pool) == Some(Dialect::Sqlite) {
        pool.begin_with("BEGIN IMMEDIATE").await
    } else {
        pool.begin().await
    }
}

pub async fn begin_read(pool: &AnyPool) -> Result<Transaction<'static, Any>, sqlx::Error> {
    if Dialect::of(pool) == Some(Dialect::Postgres) {
        pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
    } else {
        pool.begin().await
    }
}

pub fn busy(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .is_some_and(|code| matches!(&*code, "5" | "261" | "517" | "773"))
}
