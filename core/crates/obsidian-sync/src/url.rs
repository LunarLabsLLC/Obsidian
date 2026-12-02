use std::net::Ipv6Addr;
use std::str::FromStr;

use crate::SyncError;

pub const MAX_URL_LEN: usize = 2048;

pub fn validate_server_url(url: &str) -> Result<(), SyncError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(SyncError::InvalidField)?;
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
    validate_authority(authority)
}

pub fn validate_htu(url: &str) -> Result<(), SyncError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(SyncError::InvalidField)?;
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
    validate_authority(authority)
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
