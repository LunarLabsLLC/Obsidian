use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use obsidian_vault::relay::RelayRegistry;
use sqlx::AnyPool;
use tokio::sync::Semaphore;

use super::error::SyncFailure;
use crate::store::sync::{self as db, Hash, SyncAccountId};

const CACHED_ACCOUNTS: usize = 256;
const COLD_VERIFIES: usize = 2;

type Cached = ((u64, Hash), RelayRegistry);

pub struct RegistryCache {
    states: Mutex<HashMap<SyncAccountId, Cached>>,
    cold: Semaphore,
}

impl Default for RegistryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryCache {
    pub fn new() -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            cold: Semaphore::new(COLD_VERIFIES),
        }
    }

    fn cached(&self, account: SyncAccountId) -> Option<Cached> {
        lock(&self.states).get(&account).cloned()
    }

    pub fn store(&self, account: SyncAccountId, registry: &RelayRegistry) {
        let mut states = lock(&self.states);
        if states.len() >= CACHED_ACCOUNTS && !states.contains_key(&account) {
            let Some(crowded_out) = states.keys().next().copied() else {
                return;
            };
            states.remove(&crowded_out);
        }
        states.insert(account, (registry.head(), registry.clone()));
    }

    pub async fn warm(&self, pool: &AnyPool, account: SyncAccountId) -> Result<(), SyncFailure> {
        let head = db::registry_head(pool, account).await?;
        if self
            .cached(account)
            .is_some_and(|(cached, _)| cached == head)
        {
            return Ok(());
        }
        let _permit = self
            .cold
            .acquire()
            .await
            .map_err(|_| SyncFailure::internal())?;
        let registry = verified(pool, account).await?;
        self.store(account, &registry);
        Ok(())
    }

    pub async fn current(
        &self,
        db: &mut sqlx::AnyConnection,
        account: SyncAccountId,
    ) -> Result<RelayRegistry, SyncFailure> {
        let head = db::registry_head(&mut *db, account).await?;
        if let Some((cached, mut registry)) = self.cached(account) {
            if cached == head {
                return Ok(registry);
            }
            if cached.0 < head.0 {
                let newer =
                    db::registry_entries(&mut *db, account, Some(cached.0), usize::MAX).await?;
                if registry.extend_stored(&newer).is_ok() && registry.head() == head {
                    self.store(account, &registry);
                    return Ok(registry);
                }
            }
        }
        let registry = verified(&mut *db, account).await?;
        self.store(account, &registry);
        Ok(registry)
    }
}

async fn verified<'e>(
    db: impl sqlx::Executor<'e, Database = sqlx::Any>,
    account: SyncAccountId,
) -> Result<RelayRegistry, SyncFailure> {
    let entries = db::registry_entries(db, account, None, usize::MAX).await?;
    RelayRegistry::from_stored(&entries).map_err(|_| SyncFailure::internal())
}

pub async fn backfill_recovery(pool: &AnyPool) -> Result<(), sqlx::Error> {
    for account in db::accounts_without_cached_recovery(pool).await? {
        let entries = db::registry_entries(pool, account, None, usize::MAX).await?;
        let Ok(registry) = RelayRegistry::from_stored(&entries) else {
            tracing::warn!(
                "a stored sync registry did not replay; its recovery key stays uncached"
            );
            continue;
        };
        db::set_registry_state(pool, account, registry.head(), registry.recovery()).await?;
    }
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
