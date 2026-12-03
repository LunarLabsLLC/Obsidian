use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    Duplicate,
    Full,
}

pub struct Expiring<K, V> {
    entries: Mutex<HashMap<K, (Instant, V)>>,
    ttl: Duration,
    capacity: usize,
}

impl<K: Eq + Hash + Clone, V> Expiring<K, V> {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            capacity,
        }
    }

    pub fn insert(&self, key: K, value: V) -> Result<(), Rejected> {
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        if entries.get(&key).is_some_and(|(expires, _)| *expires > now) {
            return Err(Rejected::Duplicate);
        }
        if entries.len() >= self.capacity {
            entries.retain(|_, (expires, _)| *expires > now);
            if entries.len() >= self.capacity {
                return Err(Rejected::Full);
            }
        }
        entries.insert(key, (now + self.ttl, value));
        Ok(())
    }

    pub fn take_expired(&self, now: Instant) -> Vec<V> {
        let mut entries = lock(&self.entries);
        let expired: Vec<K> = entries
            .iter()
            .filter(|(_, (expires, _))| *expires <= now)
            .map(|(key, _)| key.clone())
            .collect();
        expired
            .iter()
            .filter_map(|key| entries.remove(key))
            .map(|(_, value)| value)
            .collect()
    }

    pub fn take(&self, key: &K) -> Option<V> {
        lock(&self.entries)
            .remove(key)
            .filter(|(expires, _)| *expires > Instant::now())
            .map(|(_, value)| value)
    }
}

pub struct RateLimiter {
    windows: Mutex<HashMap<Vec<u8>, (Instant, u32)>>,
    limit: u32,
    window: Duration,
    capacity: usize,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration, capacity: usize) -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
            limit,
            window,
            capacity,
        }
    }

    pub fn allow(&self, key: Vec<u8>) -> bool {
        let now = Instant::now();
        let mut windows = lock(&self.windows);
        if windows.len() >= self.capacity {
            windows.retain(|_, (ends, _)| *ends > now);
            if windows.len() >= self.capacity {
                return false;
            }
        }
        let (ends, count) = windows.entry(key).or_insert((now + self.window, 0));
        if *ends <= now {
            *ends = now + self.window;
            *count = 0;
        }
        *count = count.saturating_add(1);
        *count <= self.limit
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
