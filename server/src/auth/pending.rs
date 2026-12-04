use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    Duplicate,
    OverQuota,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quota {
    pub owner: Vec<u8>,
    pub limit: usize,
}

pub fn account_quota(scope: &[u8], account: [u8; 16], limit: usize) -> Quota {
    let mut owner = scope.to_vec();
    owner.extend_from_slice(&account);
    Quota { owner, limit }
}

struct Entry<V> {
    serial: u64,
    expires: Instant,
    owners: Vec<Vec<u8>>,
    value: V,
}

struct Table<K, V> {
    entries: HashMap<K, Entry<V>>,
    order: VecDeque<(u64, K)>,
    held: HashMap<Vec<u8>, usize>,
    expired: Vec<V>,
    serial: u64,
}

impl<K: Eq + Hash + Clone, V> Table<K, V> {
    fn purge(&mut self, now: Instant, report: bool) {
        while let Some((serial, key)) = self.order.front() {
            match self.entries.get(key) {
                Some(entry) if entry.serial == *serial && entry.expires > now => break,
                Some(entry) if entry.serial == *serial => {
                    if let Some(entry) = self.entries.remove(key) {
                        release(&mut self.held, &entry.owners);
                        if report {
                            self.expired.push(entry.value);
                        }
                    }
                }
                _ => {}
            }
            self.order.pop_front();
        }
    }
}

pub struct Expiring<K, V> {
    table: Mutex<Table<K, V>>,
    ttl: Duration,
    capacity: usize,
    report: bool,
}

impl<K: Eq + Hash + Clone, V> Expiring<K, V> {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            table: Mutex::new(Table {
                entries: HashMap::new(),
                order: VecDeque::new(),
                held: HashMap::new(),
                expired: Vec::new(),
                serial: 0,
            }),
            ttl,
            capacity,
            report: false,
        }
    }

    pub fn reporting_expired(ttl: Duration, capacity: usize) -> Self {
        Self {
            report: true,
            ..Self::new(ttl, capacity)
        }
    }

    pub fn insert(&self, key: K, value: V, quotas: &[Quota]) -> Result<(), Rejected> {
        let now = Instant::now();
        let mut table = lock(&self.table);
        table.purge(now, self.report);
        if table.entries.contains_key(&key) {
            return Err(Rejected::Duplicate);
        }
        if quotas
            .iter()
            .any(|quota| table.held.get(&quota.owner).copied().unwrap_or(0) >= quota.limit)
        {
            return Err(Rejected::OverQuota);
        }
        if table.entries.len() >= self.capacity {
            return Err(Rejected::Full);
        }
        let owners: Vec<Vec<u8>> = quotas.iter().map(|quota| quota.owner.clone()).collect();
        for owner in &owners {
            *table.held.entry(owner.clone()).or_insert(0) += 1;
        }
        table.serial += 1;
        let serial = table.serial;
        table.order.push_back((serial, key.clone()));
        table.entries.insert(
            key,
            Entry {
                serial,
                expires: now + self.ttl,
                owners,
                value,
            },
        );
        Ok(())
    }

    pub fn take_expired(&self, now: Instant) -> Vec<V> {
        let mut table = lock(&self.table);
        table.purge(now, self.report);
        std::mem::take(&mut table.expired)
    }

    pub fn take(&self, key: &K) -> Option<V> {
        let now = Instant::now();
        let mut table = lock(&self.table);
        table.purge(now, self.report);
        let entry = table.entries.remove(key)?;
        release(&mut table.held, &entry.owners);
        Some(entry.value)
    }
}

fn release(held: &mut HashMap<Vec<u8>, usize>, owners: &[Vec<u8>]) {
    for owner in owners {
        if let Some(count) = held.get_mut(owner) {
            *count -= 1;
            if *count == 0 {
                held.remove(owner);
            }
        }
    }
}

struct Windows {
    counts: HashMap<Vec<u8>, (Instant, u32)>,
    order: VecDeque<(Instant, Vec<u8>)>,
}

impl Windows {
    fn drop_front(&mut self) -> bool {
        let Some((ends, key)) = self.order.pop_front() else {
            return false;
        };
        if self
            .counts
            .get(&key)
            .is_some_and(|(current, _)| *current == ends)
        {
            self.counts.remove(&key);
        }
        true
    }
}

pub struct RateLimiter {
    windows: Mutex<Windows>,
    limit: u32,
    window: Duration,
    capacity: usize,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration, capacity: usize) -> Self {
        Self {
            windows: Mutex::new(Windows {
                counts: HashMap::new(),
                order: VecDeque::new(),
            }),
            limit,
            window,
            capacity,
        }
    }

    pub fn allow(&self, key: Vec<u8>) -> bool {
        let now = Instant::now();
        let mut windows = lock(&self.windows);
        while windows.order.front().is_some_and(|(ends, _)| *ends <= now) {
            windows.drop_front();
        }
        if let Some((_, count)) = windows.counts.get_mut(&key) {
            *count = count.saturating_add(1);
            return *count <= self.limit;
        }
        while windows.counts.len() >= self.capacity && windows.drop_front() {}
        let ends = now + self.window;
        windows.order.push_back((ends, key.clone()));
        windows.counts.insert(key, (ends, 1));
        self.limit >= 1
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quota(owner: &[u8], limit: usize) -> Vec<Quota> {
        vec![Quota {
            owner: owner.to_vec(),
            limit,
        }]
    }

    #[test]
    fn an_owner_over_quota_does_not_block_another_owner() {
        let table = Expiring::new(Duration::from_secs(60), 10);
        for key in 0..3u8 {
            assert_eq!(table.insert(key, (), &quota(b"noisy", 3)), Ok(()));
        }
        assert_eq!(
            table.insert(3, (), &quota(b"noisy", 3)),
            Err(Rejected::OverQuota)
        );
        assert_eq!(table.insert(4, (), &quota(b"quiet", 3)), Ok(()));
        assert_eq!(
            table.insert(0, (), &quota(b"quiet", 3)),
            Err(Rejected::Duplicate)
        );
        assert_eq!(table.take(&1), Some(()));
        assert_eq!(table.insert(5, (), &quota(b"noisy", 3)), Ok(()));
    }

    #[test]
    fn expired_entries_free_their_quota_and_are_reported() {
        let table = Expiring::reporting_expired(Duration::ZERO, 1);
        assert_eq!(table.insert(1u8, "first", &quota(b"owner", 1)), Ok(()));
        assert_eq!(table.insert(2u8, "second", &quota(b"owner", 1)), Ok(()));
        assert_eq!(table.take_expired(Instant::now()), ["first", "second"]);
        assert_eq!(table.take(&2), None);
    }

    #[test]
    fn a_full_limiter_forgets_the_oldest_window_instead_of_refusing_everyone() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60), 2);
        assert!(limiter.allow(b"a".to_vec()));
        assert!(limiter.allow(b"b".to_vec()));
        assert!(!limiter.allow(b"b".to_vec()));
        assert!(limiter.allow(b"c".to_vec()));
        assert!(!limiter.allow(b"c".to_vec()));
        assert!(!limiter.allow(b"b".to_vec()));
    }
}
