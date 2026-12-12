use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustix::process::{Resource, getrlimit};

use crate::api::client_ip::{TrustedProxies, source_quotas};
use crate::auth::pending::{Expiring, Rejected};

pub const CONNECTIONS_PER_ADDRESS: usize = 256;
pub const CONNECTIONS_PER_NETWORK: usize = 1_024;
const RESERVED_FILES: u64 = 128;
const UNTIL_CLOSED: Duration = Duration::from_secs(u32::MAX as u64);

pub fn connection_capacity() -> usize {
    let files = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    usize::try_from(files - RESERVED_FILES.min(files / 2)).unwrap_or(usize::MAX)
}

pub struct Connections {
    proxies: TrustedProxies,
    open: Arc<Expiring<u64, ()>>,
    next: AtomicU64,
}

pub struct Admitted {
    open: Arc<Expiring<u64, ()>>,
    id: u64,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.open.take(&self.id);
    }
}

impl Connections {
    pub fn new(proxies: TrustedProxies, capacity: usize) -> Self {
        Self {
            proxies,
            open: Arc::new(Expiring::new(UNTIL_CLOSED, capacity)),
            next: AtomicU64::new(0),
        }
    }

    pub fn admit(&self, peer: IpAddr) -> Result<Option<Admitted>, Rejected> {
        let peer = peer.to_canonical();
        let quotas = if self.proxies.contains(peer) {
            Vec::new()
        } else if peer.is_loopback() {
            return Ok(None);
        } else {
            source_quotas(
                b"connection",
                peer,
                CONNECTIONS_PER_ADDRESS,
                CONNECTIONS_PER_NETWORK,
            )
        };
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.open.insert(id, (), &quotas)?;
        Ok(Some(Admitted {
            open: self.open.clone(),
            id,
        }))
    }
}
