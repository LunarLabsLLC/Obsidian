use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    Duplicate,
    OverQuota,
    Crowded,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quota {
    pub owner: Vec<u8>,
    pub limit: usize,
    pub source: bool,
}

pub fn account_quota(scope: &[u8], account: [u8; 16], limit: usize) -> Quota {
    let mut owner = scope.to_vec();
    owner.extend_from_slice(&account);
    Quota {
        owner,
        limit,
        source: false,
    }
}

struct Entry<V> {
    serial: u64,
    expires: Instant,
    owners: Vec<Vec<u8>>,
    source: Option<Vec<u8>>,
    value: V,
}

struct Table<K, V> {
    entries: HashMap<K, Entry<V>>,
    order: VecDeque<(u64, K)>,
    held: HashMap<Vec<u8>, usize>,
    sources: HashMap<Vec<u8>, BTreeMap<u64, K>>,
    expired: Vec<V>,
    serial: u64,
}

impl<K: Eq + Hash + Clone, V> Table<K, V> {
    fn purge(&mut self, now: Instant, report: bool) {
        while let Some((serial, key)) = self.order.front() {
            match live_entry(&self.entries, *serial, key) {
                Some(entry) if entry.expires > now => break,
                Some(_) => {
                    let key = key.clone();
                    if let Some(entry) = self.remove(&key)
                        && report
                    {
                        self.expired.push(entry.value);
                    }
                }
                None => {}
            }
            self.order.pop_front();
        }
    }

    fn compact_order(&mut self, capacity: usize) {
        if self.order.len() > 2 * capacity {
            let entries = &self.entries;
            self.order
                .retain(|(serial, key)| live_entry(entries, *serial, key).is_some());
        }
    }

    fn remove(&mut self, key: &K) -> Option<Entry<V>> {
        let entry = self.entries.remove(key)?;
        release(&mut self.held, &entry.owners);
        if let Some(source) = &entry.source
            && let Some(keys) = self.sources.get_mut(source)
        {
            keys.remove(&entry.serial);
            if keys.is_empty() {
                self.sources.remove(source);
            }
        }
        Some(entry)
    }

    fn evict_for(&mut self, requester: Option<&[u8]>, report: bool) -> bool {
        let requester_held = requester
            .and_then(|source| self.sources.get(source))
            .map_or(0, BTreeMap::len);
        let Some(keys) = self.sources.iter().max_by(|left, right| {
            left.1
                .len()
                .cmp(&right.1.len())
                .then_with(|| oldest_serial(right.1).cmp(&oldest_serial(left.1)))
        }) else {
            return false;
        };
        if keys.1.len() <= requester_held {
            return false;
        }
        let Some(key) = keys.1.values().next().cloned() else {
            return false;
        };
        match self.remove(&key) {
            Some(entry) => {
                if report {
                    self.expired.push(entry.value);
                }
                true
            }
            None => false,
        }
    }
}

pub struct Expiring<K, V> {
    table: Mutex<Table<K, V>>,
    ttl: Duration,
    capacity: usize,
    report: bool,
    evicting: bool,
    crowded_source: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> Expiring<K, V> {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            table: Mutex::new(Table {
                entries: HashMap::new(),
                order: VecDeque::new(),
                held: HashMap::new(),
                sources: HashMap::new(),
                expired: Vec::new(),
                serial: 0,
            }),
            ttl,
            capacity,
            report: false,
            evicting: false,
            crowded_source: None,
        }
    }

    pub fn admitting_light_sources(ttl: Duration, capacity: usize, per_source: usize) -> Self {
        Self {
            crowded_source: Some(per_source),
            ..Self::new(ttl, capacity)
        }
    }

    pub fn evicting_heaviest(ttl: Duration, capacity: usize) -> Self {
        Self {
            evicting: true,
            ..Self::new(ttl, capacity)
        }
    }

    pub fn reporting_expired(ttl: Duration, capacity: usize) -> Self {
        Self {
            report: true,
            evicting: true,
            ..Self::new(ttl, capacity)
        }
    }

    pub fn insert(&self, key: K, value: V, quotas: &[Quota]) -> Result<(), Rejected> {
        self.admit(key, value, quotas, false)
    }

    pub fn replace_from_same_source(
        &self,
        key: K,
        value: V,
        quotas: &[Quota],
    ) -> Result<(), Rejected> {
        self.admit(key, value, quotas, true)
    }

    fn admit(&self, key: K, value: V, quotas: &[Quota], replacing: bool) -> Result<(), Rejected> {
        let now = Instant::now();
        let source = quotas
            .iter()
            .rev()
            .find(|quota| quota.source)
            .map(|quota| quota.owner.clone());
        let mut table = lock(&self.table);
        table.purge(now, self.report);
        let owners: Vec<Vec<u8>> = quotas.iter().map(|quota| quota.owner.clone()).collect();
        let present = table.entries.get(&key).map(|entry| entry.owners == owners);
        if let Some(same_source) = present {
            if !(replacing && same_source) {
                return Err(Rejected::Duplicate);
            }
            table.remove(&key);
        }
        if quotas
            .iter()
            .any(|quota| table.held.get(&quota.owner).copied().unwrap_or(0) >= quota.limit)
        {
            return Err(Rejected::OverQuota);
        }
        if let Some(per_source) = self.crowded_source
            && 4 * table.entries.len() >= 3 * self.capacity
            && held_by(&table, source.as_deref()) >= per_source
        {
            return Err(Rejected::Crowded);
        }
        if table.entries.len() >= self.capacity {
            if !self.evicting {
                return Err(Rejected::Full);
            }
            if !table.evict_for(source.as_deref(), self.report) {
                return Err(Rejected::Crowded);
            }
        }
        for owner in &owners {
            *table.held.entry(owner.clone()).or_insert(0) += 1;
        }
        table.serial += 1;
        let serial = table.serial;
        table.order.push_back((serial, key.clone()));
        if let Some(source) = &source {
            table
                .sources
                .entry(source.clone())
                .or_default()
                .insert(serial, key.clone());
        }
        table.entries.insert(
            key,
            Entry {
                serial,
                expires: now + self.ttl,
                owners,
                source,
                value,
            },
        );
        table.compact_order(self.capacity);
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
        table.remove(key).map(|entry| entry.value)
    }
}

fn live_entry<'a, K: Eq + Hash, V>(
    entries: &'a HashMap<K, Entry<V>>,
    serial: u64,
    key: &K,
) -> Option<&'a Entry<V>> {
    entries.get(key).filter(|entry| entry.serial == serial)
}

fn held_by<K: Eq + Hash, V>(table: &Table<K, V>, source: Option<&[u8]>) -> usize {
    source
        .and_then(|source| table.sources.get(source))
        .map_or(0, BTreeMap::len)
}

fn oldest_serial<K>(keys: &BTreeMap<u64, K>) -> Option<u64> {
    keys.first_key_value().map(|(serial, _)| *serial)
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
            source: false,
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
    fn a_replacement_needs_the_same_owners_as_the_entry_it_replaces() {
        let table = Expiring::new(Duration::from_secs(60), 10);
        assert_eq!(table.insert(1u8, "first", &quota(b"mine", 2)), Ok(()));
        assert_eq!(
            table.replace_from_same_source(1, "theirs", &quota(b"theirs", 2)),
            Err(Rejected::Duplicate)
        );
        assert_eq!(
            table.replace_from_same_source(1, "second", &quota(b"mine", 2)),
            Ok(())
        );
        assert_eq!(table.insert(2, "other", &quota(b"mine", 2)), Ok(()));
        assert_eq!(table.take(&1), Some("second"));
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

    fn source(owner: &[u8], limit: usize) -> Vec<Quota> {
        vec![Quota {
            owner: owner.to_vec(),
            limit,
            source: true,
        }]
    }

    fn fill(table: &Expiring<u32, u32>, sources: &[(&[u8], u32)]) -> u32 {
        let mut next = 0;
        for (owner, count) in sources {
            for _ in 0..*count {
                assert_eq!(table.insert(next, next, &source(owner, 100)), Ok(()));
                next += 1;
            }
        }
        next
    }

    #[test]
    fn many_sources_filling_a_table_do_not_block_a_light_source() {
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), 10);
        let owners: Vec<Vec<u8>> = (0..5u8).map(|n| vec![n]).collect();
        let mut next = 0;
        for owner in &owners {
            for _ in 0..2 {
                assert_eq!(table.insert(next, next, &source(owner, 100)), Ok(()));
                next += 1;
            }
        }
        assert_eq!(table.insert(next, next, &source(b"light", 100)), Ok(()));
        assert_eq!(
            table.insert(next + 1, next + 1, &source(b"light", 100)),
            Ok(())
        );
    }

    #[test]
    fn eviction_never_frees_an_entry_of_a_source_that_is_not_heavier() {
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), 6);
        let next = fill(&table, &[(b"a", 3), (b"b", 3)]);
        assert_eq!(
            table.insert(next, next, &source(b"a", 100)),
            Err(Rejected::Crowded)
        );
        assert_eq!(
            table.insert(next, next, &source(b"b", 100)),
            Err(Rejected::Crowded)
        );
        assert_eq!(table.insert(next, next, &source(b"c", 100)), Ok(()));
        assert_eq!(table.insert(next + 1, next + 1, &source(b"c", 100)), Ok(()));
        assert_eq!(
            table.insert(next + 2, next + 2, &source(b"c", 100)),
            Err(Rejected::Crowded)
        );
        assert_eq!(table.take(&0), None);
        assert_eq!(table.take(&3), None);
        for key in [1, 2, 4, 5, next, next + 1] {
            assert_eq!(table.take(&key), Some(key), "key {key}");
        }
    }

    #[test]
    fn the_heaviest_sources_oldest_entry_is_the_one_evicted() {
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), 6);
        assert_eq!(table.insert(0u32, 0u32, &source(b"light", 100)), Ok(()));
        for key in 1..=3u32 {
            assert_eq!(table.insert(key, key, &source(b"heavy", 100)), Ok(()));
        }
        assert_eq!(table.insert(4, 4, &source(b"middle", 100)), Ok(()));
        assert_eq!(table.insert(5, 5, &source(b"middle", 100)), Ok(()));
        assert_eq!(table.insert(6, 6, &source(b"new", 100)), Ok(()));
        assert_eq!(table.take(&1), None);
        for key in [0, 2, 3, 4, 5, 6] {
            assert_eq!(table.take(&key), Some(key), "key {key}");
        }
    }

    #[test]
    fn an_evicted_source_keeps_consistent_counters_and_can_refill_to_its_quota() {
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), 4);
        for key in 0..3u32 {
            assert_eq!(table.insert(key, key, &source(b"heavy", 3)), Ok(()));
        }
        assert_eq!(table.insert(3, 3, &source(b"other", 3)), Ok(()));
        assert_eq!(table.insert(4, 4, &source(b"light", 3)), Ok(()));
        assert_eq!(table.take(&0), None);
        assert_eq!(table.take(&3), Some(3));
        assert_eq!(table.insert(5, 5, &source(b"heavy", 3)), Ok(()));
        assert_eq!(
            table.insert(6, 6, &source(b"heavy", 3)),
            Err(Rejected::OverQuota)
        );
    }

    #[test]
    fn an_evicted_entry_is_reported_like_an_expired_one() {
        let table = Expiring::reporting_expired(Duration::from_secs(60), 2);
        assert_eq!(table.insert(0u32, "first", &source(b"heavy", 5)), Ok(()));
        assert_eq!(table.insert(1u32, "second", &source(b"heavy", 5)), Ok(()));
        assert_eq!(table.insert(2u32, "third", &source(b"light", 5)), Ok(()));
        assert_eq!(table.take_expired(Instant::now()), ["first"]);
    }

    #[test]
    fn a_table_without_eviction_still_reports_full() {
        let table = Expiring::new(Duration::from_secs(60), 1);
        assert_eq!(table.insert(0u32, (), &source(b"heavy", 5)), Ok(()));
        assert_eq!(
            table.insert(1u32, (), &source(b"light", 5)),
            Err(Rejected::Full)
        );
    }

    #[test]
    fn among_equally_heavy_sources_the_one_with_the_oldest_entry_loses_it() {
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), 4);
        assert_eq!(table.insert(0u32, 0u32, &source(b"z", 100)), Ok(()));
        assert_eq!(table.insert(1, 1, &source(b"a", 100)), Ok(()));
        assert_eq!(table.insert(2, 2, &source(b"z", 100)), Ok(()));
        assert_eq!(table.insert(3, 3, &source(b"a", 100)), Ok(()));
        assert_eq!(table.insert(4, 4, &source(b"new", 100)), Ok(()));
        assert_eq!(table.take(&0), None);
        for key in [1, 2, 3, 4] {
            assert_eq!(table.take(&key), Some(key), "key {key}");
        }
    }

    fn order_length<V>(table: &Expiring<u32, V>) -> usize {
        lock(&table.table).order.len()
    }

    #[test]
    fn the_expiry_queue_stays_within_twice_the_capacity_under_insert_and_take() {
        let capacity = 4;
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), capacity);
        assert_eq!(
            table.insert(u32::MAX, (), &source(b"anchor", 1_000)),
            Ok(())
        );
        for key in 0..200u32 {
            assert_eq!(table.insert(key, (), &source(b"a", 1_000)), Ok(()));
            assert!(order_length(&table) <= 2 * capacity, "key {key}");
            assert_eq!(table.take(&key), Some(()));
        }
    }

    #[test]
    fn the_expiry_queue_stays_within_twice_the_capacity_under_insert_and_evict() {
        let capacity = 4;
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), capacity);
        for key in 0..capacity as u32 {
            assert_eq!(table.insert(key, (), &source(b"heavy", 1_000)), Ok(()));
        }
        for key in 100..300u32 {
            let owner = key.to_be_bytes();
            assert_eq!(table.insert(key, (), &source(&owner, 1_000)), Ok(()));
            assert!(order_length(&table) <= 2 * capacity, "key {key}");
        }
        assert_eq!(lock(&table.table).entries.len(), capacity);
    }

    fn counts(table: &Expiring<u32, ()>) -> HashMap<Vec<u8>, usize> {
        let table = lock(&table.table);
        assert_eq!(
            table.sources.values().map(BTreeMap::len).sum::<usize>(),
            table.entries.len()
        );
        table
            .sources
            .iter()
            .map(|(owner, keys)| {
                assert_eq!(table.held.get(owner), Some(&keys.len()));
                (owner.clone(), keys.len())
            })
            .collect()
    }

    #[test]
    fn under_pressure_a_heavy_source_is_refused_and_a_light_one_is_admitted() {
        let table = Expiring::admitting_light_sources(Duration::from_secs(60), 16, 4);
        let next = fill(&table, &[(b"heavy", 4), (b"light", 3), (b"other", 5)]);
        assert_eq!(lock(&table.table).entries.len(), 12);
        assert_eq!(
            table.insert(next, next, &source(b"heavy", 100)),
            Err(Rejected::Crowded)
        );
        assert_eq!(
            table.insert(next, next, &source(b"other", 100)),
            Err(Rejected::Crowded)
        );
        assert_eq!(table.insert(next, next, &source(b"light", 100)), Ok(()));
        assert_eq!(
            table.insert(next + 1, next + 1, &source(b"fresh", 100)),
            Ok(())
        );
        assert_eq!(lock(&table.table).entries.len(), 14);
        for key in 0..next {
            assert_eq!(table.take(&key), Some(key), "key {key}");
        }
    }

    #[test]
    fn below_pressure_a_heavy_source_is_still_admitted() {
        let table = Expiring::admitting_light_sources(Duration::from_secs(60), 16, 4);
        let next = fill(&table, &[(b"heavy", 11)]);
        assert_eq!(lock(&table.table).entries.len(), 11);
        assert_eq!(table.insert(next, next, &source(b"heavy", 100)), Ok(()));
        assert_eq!(
            table.insert(next + 1, next + 1, &source(b"heavy", 100)),
            Err(Rejected::Crowded)
        );
    }

    #[test]
    fn pressure_never_removes_an_entry_and_never_fills_past_capacity() {
        let capacity = 8;
        let table = Expiring::admitting_light_sources(Duration::from_secs(60), capacity, 2);
        let mut admitted = 0;
        for key in 0..100u32 {
            let owner = (key % 20).to_be_bytes();
            if table.insert(key, key, &source(&owner, 100)).is_ok() {
                admitted += 1;
            }
            assert!(lock(&table.table).entries.len() <= capacity, "key {key}");
            assert_eq!(lock(&table.table).entries.len(), admitted);
        }
        assert_eq!(admitted, capacity);
    }

    #[test]
    fn concurrent_inserts_stay_within_capacity_and_evict_only_the_heaviest() {
        let threads = 8u32;
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), 64);
        for key in 0..64u32 {
            assert_eq!(table.insert(key, (), &source(b"heavy", 100)), Ok(()));
        }
        let barrier = std::sync::Barrier::new(threads as usize);
        std::thread::scope(|scope| {
            for thread in 0..threads {
                let (table, barrier) = (&table, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    for n in 0..4 {
                        let owner = thread.to_be_bytes();
                        let key = 1_000 + thread * 4 + n;
                        assert_eq!(table.insert(key, (), &source(&owner, 100)), Ok(()));
                    }
                });
            }
        });
        let after = counts(&table);
        assert_eq!(after.get(b"heavy".as_slice()), Some(&32));
        for thread in 0..threads {
            assert_eq!(after.get(thread.to_be_bytes().as_slice()), Some(&4));
        }
        assert_eq!((0..32).filter_map(|key| table.take(&key)).count(), 0);
        assert_eq!((32..64).filter_map(|key| table.take(&key)).count(), 32);
    }

    #[test]
    fn concurrent_inserts_from_equally_heavy_sources_are_all_refused() {
        let threads = 8u32;
        let table = Expiring::evicting_heaviest(Duration::from_secs(60), threads as usize);
        for thread in 0..threads {
            let owner = thread.to_be_bytes();
            assert_eq!(table.insert(thread, (), &source(&owner, 100)), Ok(()));
        }
        let before = counts(&table);
        let barrier = std::sync::Barrier::new(threads as usize);
        std::thread::scope(|scope| {
            for thread in 0..threads {
                let (table, barrier) = (&table, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    let owner = thread.to_be_bytes();
                    assert_eq!(
                        table.insert(100 + thread, (), &source(&owner, 100)),
                        Err(Rejected::Crowded)
                    );
                });
            }
        });
        assert_eq!(counts(&table), before);
    }
}
