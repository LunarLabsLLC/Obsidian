pub mod account;
pub mod admin;
pub mod alias;
pub mod api;
pub mod audit;
pub mod auth;
pub mod config;
pub mod entitlement;
pub mod instance;
pub mod mail;
pub mod operator;
pub mod serve;
pub mod state;
pub mod store;
pub mod sync;

pub const VERSION: &str = env!("OBSIDIAN_BUILD_VERSION");

#[cfg(debug_assertions)]
pub use api::older_router;
pub use api::router;
pub use config::{Config, ConfigError, OperatorApiConfig, SignupMode};
pub use operator::router as operator_router;
pub use state::{AppState, StartError};
