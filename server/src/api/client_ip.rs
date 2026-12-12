use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;

use super::error::ApiError;
use crate::AppState;
use crate::auth::pending::Quota;

const FORWARDED_FOR: &str = "x-forwarded-for";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    pub fn parse(value: &str) -> Option<Self> {
        if value.trim() == "none" {
            return Some(Self::default());
        }
        value
            .split(',')
            .map(|entry| parse_network(entry.trim()))
            .collect::<Option<Vec<_>>>()
            .filter(|networks| !networks.is_empty())
            .map(Self)
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.0
            .iter()
            .any(|&(network, prefix)| in_network(address, network, prefix))
    }

    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        if !self.contains(client) {
            if is_private(client) && headers.contains_key(FORWARDED_FOR) {
                warn_unlisted_proxy(client);
            }
            return client;
        }
        let hops: Vec<&str> = headers
            .get_all(FORWARDED_FOR)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .collect();
        for hop in hops.into_iter().rev() {
            let Ok(address) = hop.trim().parse::<IpAddr>() else {
                return client;
            };
            client = address.to_canonical();
            if !self.contains(client) {
                return client;
            }
        }
        client
    }
}

fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private() || address.is_loopback(),
        IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
    }
}

fn warn_unlisted_proxy(peer: IpAddr) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            %peer,
            "a proxy outside OBSIDIAN_TRUSTED_PROXIES forwards requests, so everyone behind it shares one rate limit and one connection limit"
        );
    }
}

fn parse_network(entry: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (address.parse::<IpAddr>().ok()?, prefix.parse().ok()?),
        None => {
            let address = entry.parse::<IpAddr>().ok()?;
            (address, max_prefix(address))
        }
    };
    let address = address.to_canonical();
    (prefix <= max_prefix(address)).then_some((address, prefix))
}

const fn max_prefix(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn in_network(address: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(address) & mask == u32::from(network) & mask
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(address) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

pub fn source_key(ip: IpAddr) -> Vec<u8> {
    match ip.to_canonical() {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets()[..8].to_vec(),
    }
}

pub fn source_quotas(
    scope: &[u8],
    ip: IpAddr,
    per_address: usize,
    per_network: usize,
) -> Vec<Quota> {
    let owner = |level: u8, prefix: &[u8]| {
        let mut owner = scope.to_vec();
        owner.push(level);
        owner.extend_from_slice(prefix);
        owner
    };
    let mut quotas = vec![Quota {
        owner: owner(0, &source_key(ip)),
        limit: per_address,
        source: true,
    }];
    if let IpAddr::V6(address) = ip.to_canonical() {
        quotas.push(Quota {
            owner: owner(1, &address.octets()[..6]),
            limit: per_network,
            source: true,
        });
        quotas[0].source = false;
    }
    quotas
}

pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let ConnectInfo(peer) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::Internal)?;
        Ok(Self(state.proxies.client_ip(peer.ip(), &parts.headers)))
    }
}
