use std::net::Ipv6Addr;
use std::str::FromStr;

use crate::SyncError;

pub const MAX_URL_LEN: usize = 2048;

const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];

pub fn validate_server_url(url: &str) -> Result<(), SyncError> {
    let (rest, secure) = split_scheme(url)?;
    if rest.is_empty()
        || url.len() > MAX_URL_LEN
        || rest.contains(['@', '#', '?'])
        || !has_only_url_ascii(rest)
    {
        return Err(SyncError::InvalidField);
    }
    let authority = rest
        .split('/')
        .next()
        .filter(|part| !part.is_empty())
        .ok_or(SyncError::InvalidField)?;
    validate_authority(authority)?;
    require_tls_or_loopback(authority, secure)
}

pub fn validate_htu(url: &str) -> Result<(), SyncError> {
    let (rest, secure) = split_scheme(url)?;
    if rest.is_empty() || url.len() > MAX_URL_LEN || rest.contains('#') || !has_only_url_ascii(rest)
    {
        return Err(SyncError::InvalidField);
    }
    let authority = rest
        .split(['/', '?'])
        .next()
        .filter(|part| !part.is_empty())
        .ok_or(SyncError::InvalidField)?;
    if authority.contains('@') {
        return Err(SyncError::InvalidField);
    }
    validate_authority(authority)?;
    require_tls_or_loopback(authority, secure)
}

fn split_scheme(url: &str) -> Result<(&str, bool), SyncError> {
    url.strip_prefix("https://")
        .map(|rest| (rest, true))
        .or_else(|| url.strip_prefix("http://").map(|rest| (rest, false)))
        .ok_or(SyncError::InvalidField)
}

fn require_tls_or_loopback(authority: &str, secure: bool) -> Result<(), SyncError> {
    if secure || LOOPBACK_HOSTS.contains(&host_of(authority)) {
        Ok(())
    } else {
        Err(SyncError::InvalidField)
    }
}

fn host_of(authority: &str) -> &str {
    match authority.split_once(']') {
        Some((host, _)) => &authority[..=host.len()],
        None => authority.split(':').next().unwrap_or(authority),
    }
}

pub fn is_loopback_url(url: &str) -> bool {
    let Ok((rest, _)) = split_scheme(url) else {
        return false;
    };
    rest.split('/')
        .next()
        .filter(|authority| !authority.is_empty())
        .is_some_and(|authority| LOOPBACK_HOSTS.contains(&host_of(authority)))
}

pub fn loopback_breach_source_allowed(server: Option<&str>) -> bool {
    server.is_none_or(is_loopback_url)
}

pub fn breach_source_matches_server(source: &str, server: Option<&str>) -> bool {
    !is_loopback_url(source) || loopback_breach_source_allowed(server)
}

fn has_only_url_ascii(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'\\')
}

fn validate_authority(authority: &str) -> Result<(), SyncError> {
    if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or(SyncError::InvalidField)?;
        Ipv6Addr::from_str(host).map_err(|_| SyncError::InvalidField)?;
        if let Some(port) = after.strip_prefix(':') {
            return validate_port(port);
        }
        if !after.is_empty() {
            return Err(SyncError::InvalidField);
        }
        return Ok(());
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.bytes().all(|byte| byte == b'.')
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        return Err(SyncError::InvalidField);
    }
    if let Some(port) = port {
        validate_port(port)?;
    }
    Ok(())
}

fn validate_port(port: &str) -> Result<(), SyncError> {
    if port.is_empty() || port.starts_with('0') || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SyncError::InvalidField);
    }
    let parsed: u16 = port.parse().map_err(|_| SyncError::InvalidField)?;
    if parsed == 0 {
        return Err(SyncError::InvalidField);
    }
    Ok(())
}
