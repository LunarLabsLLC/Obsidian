use obsidian_cli::net::http::Http;

use crate::error::AppResult;

pub const USER_AGENT: &str = concat!("obsidian-desktop/", env!("CARGO_PKG_VERSION"));

pub fn http(url: &str) -> AppResult<Http> {
    Ok(Http::named(url, USER_AGENT)?)
}
