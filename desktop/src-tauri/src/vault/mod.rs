pub mod account;
pub mod items;
pub mod settings;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use obsidian_vault::{ItemId, VaultId, VaultStore};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::transfer::import::PendingImport;

const KIT_PENDING_IDLE_GRACE: Duration = Duration::from_secs(10 * 60);

pub struct Open {
    pub store: VaultStore,
    pub handles: Handles,
}

impl Open {
    pub fn new(store: VaultStore) -> Self {
        Self {
            store,
            handles: Handles::default(),
        }
    }

    pub fn handle(&mut self, vault: VaultId, item: ItemId) -> u32 {
        self.handles.mint(vault, item)
    }

    pub fn resolve(&self, handle: u32) -> AppResult<(VaultId, ItemId)> {
        self.handles
            .ids
            .get(handle as usize)
            .copied()
            .ok_or_else(|| AppError::Invalid("that item is no longer available".to_owned()))
    }
}

#[derive(Default)]
pub struct Handles {
    ids: Vec<(VaultId, ItemId)>,
    index: HashMap<(VaultId, ItemId), u32>,
}

impl Handles {
    pub fn mint(&mut self, vault: VaultId, item: ItemId) -> u32 {
        *self.index.entry((vault, item)).or_insert_with(|| {
            self.ids.push((vault, item));
            u32::try_from(self.ids.len() - 1).expect("fewer than 2^32 items")
        })
    }
}

pub struct Kit {
    pub account: String,
    pub password: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub recovery_key: Zeroizing<String>,
    pub email: Option<String>,
    pub server: Option<String>,
}

pub struct Session {
    pub dir: PathBuf,
    pub keystore: bool,
    pub auto_lock_minutes: AtomicU32,
    open: Mutex<Option<Open>>,
    activity: Mutex<Instant>,
    pub kit: Mutex<Option<Kit>>,
    pub import: Mutex<Option<PendingImport>>,
}

impl Session {
    pub fn new(dir: PathBuf, keystore: bool) -> Self {
        Self {
            auto_lock_minutes: AtomicU32::new(settings::load(&dir).auto_lock_minutes),
            dir,
            keystore,
            open: Mutex::new(None),
            activity: Mutex::new(Instant::now()),
            kit: Mutex::new(None),
            import: Mutex::new(None),
        }
    }

    pub fn store_path(&self) -> PathBuf {
        self.dir.join("vault.sqlite")
    }

    #[cfg(test)]
    pub fn secret_key_path(&self) -> PathBuf {
        self.dir.join("secret-key")
    }

    pub fn guard(&self) -> MutexGuard<'_, Option<Open>> {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn with<T>(&self, work: impl FnOnce(&mut Open) -> AppResult<T>) -> AppResult<T> {
        let mut open = self.guard();
        work(open.as_mut().ok_or(AppError::Locked)?)
    }

    pub fn is_unlocked(&self) -> bool {
        self.guard().is_some()
    }

    pub fn set_open(&self, open: Open) {
        *self.guard() = Some(open);
        self.touch();
    }

    pub fn lock(&self) -> bool {
        self.kit.lock().map(|mut kit| kit.take()).ok();
        self.import.lock().map(|mut import| import.take()).ok();
        self.guard().take().is_some()
    }

    pub fn touch(&self) {
        if let Ok(mut activity) = self.activity.lock() {
            *activity = Instant::now();
        }
    }

    pub fn idle_expired(&self) -> bool {
        let configured =
            Duration::from_secs(u64::from(self.auto_lock_minutes.load(Ordering::Relaxed)) * 60);
        let limit = if self.kit_pending() {
            configured.max(KIT_PENDING_IDLE_GRACE)
        } else {
            configured
        };
        self.is_unlocked() && self.idle_for() >= limit
    }

    fn kit_pending(&self) -> bool {
        self.kit.lock().is_ok_and(|kit| kit.is_some())
    }

    pub fn set_auto_lock(&self, minutes: u32) -> AppResult<()> {
        if !settings::AUTO_LOCK_CHOICES.contains(&minutes) {
            return Err(AppError::Invalid("unsupported auto-lock time".to_owned()));
        }
        settings::save(
            &self.dir,
            settings::Settings {
                auto_lock_minutes: minutes,
            },
        )?;
        self.auto_lock_minutes.store(minutes, Ordering::Relaxed);
        Ok(())
    }

    pub fn idle_for(&self) -> Duration {
        self.activity
            .lock()
            .map(|activity| activity.elapsed())
            .unwrap_or_default()
    }
}

pub fn hex(bytes: [u8; 16]) -> String {
    data_encoding::HEXLOWER.encode(&bytes)
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
pub mod testing {
    use super::Session;

    pub struct Scratch {
        pub session: Session,
    }

    impl Scratch {
        pub fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "obsidian-desktop-{name}-{}-{}",
                std::process::id(),
                super::hex(obsidian_crypto::random_bytes::<16>().unwrap())
            ));
            Self {
                session: Session::new(dir, false),
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.session.dir);
        }
    }

    pub const PASSWORD: &str = "lantern-quartz-meadow-otter-41";
}
