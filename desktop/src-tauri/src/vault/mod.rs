pub mod account;
#[cfg(target_os = "linux")]
pub mod device_unlock;
pub mod items;
pub mod security;
pub mod settings;
pub mod share;
#[cfg(unix)]
pub mod ssh_agent;
pub mod ssh_approval;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use obsidian_crypto::{Purpose, SubKey, SymmetricKey};
use obsidian_keystore::Location;
use obsidian_model::{Field, Item};
use obsidian_vault::{ItemId, VaultId, VaultStore};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::transfer::import::PendingImport;
use crate::transfer::restore::PendingRestore;

pub struct Open {
    pub store: VaultStore,
    pub handles: Handles,
    pub restore: Option<PendingRestore>,
    pub listed_recoveries: BTreeSet<[u8; 16]>,
    generation: u64,
}

impl Open {
    pub fn new(store: VaultStore) -> AppResult<Self> {
        let field_key = SymmetricKey::generate()
            .map_err(|_| AppError::Failed("no randomness".to_owned()))?
            .derive(Purpose::BreachCacheIdentity);
        Ok(Self {
            store,
            handles: Handles {
                ids: Vec::new(),
                index: HashMap::new(),
                field_key,
            },
            restore: None,
            listed_recoveries: BTreeSet::new(),
            generation: 0,
        })
    }

    pub fn handle(&mut self, vault: VaultId, item: ItemId) -> u32 {
        self.handles.mint(vault, item)
    }

    pub fn field<'a>(&self, item: &'a Item, name: &str) -> Option<&'a Field> {
        item.field_or_website(name).or_else(|| {
            item.fields()
                .iter()
                .find(|field| self.handles.field(field) == name)
        })
    }

    pub fn resolve(&self, handle: u32) -> AppResult<(VaultId, ItemId)> {
        self.handles
            .ids
            .get(handle as usize)
            .copied()
            .ok_or_else(|| AppError::Invalid("that item is no longer available".to_owned()))
    }
}

pub struct Handles {
    ids: Vec<(VaultId, ItemId)>,
    index: HashMap<(VaultId, ItemId), u32>,
    field_key: SubKey,
}

impl Handles {
    pub fn mint(&mut self, vault: VaultId, item: ItemId) -> u32 {
        *self.index.entry((vault, item)).or_insert_with(|| {
            self.ids.push((vault, item));
            u32::try_from(self.ids.len() - 1).expect("fewer than 2^32 items")
        })
    }

    pub fn field(&self, field: &Field) -> String {
        let id = field
            .reference_id()
            .map(|id| id.0)
            .or(field.attachment_id().map(|id| id.0));
        let parts = [
            field.name().as_bytes(),
            field.kind().name().as_bytes(),
            field.as_text().unwrap_or_default().as_bytes(),
            field
                .as_bool()
                .map_or(&[], |flag| if flag { &[1] } else { &[0] }),
            id.as_ref().map_or(&[], |id| id.as_slice()),
            field.section().unwrap_or_default().as_bytes(),
        ];
        let length = parts.iter().map(|part| 8 + part.len()).sum();
        let mut content = Zeroizing::new(Vec::with_capacity(length));
        for part in parts {
            content.extend_from_slice(&(part.len() as u64).to_be_bytes());
            content.extend_from_slice(part);
        }
        let tag = self.field_key.mac(&content).expect("a MAC key");
        data_encoding::HEXLOWER.encode(&tag)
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

#[derive(Clone, Copy)]
pub struct Live<'a> {
    session: &'a Session,
    generation: u64,
}

impl Live<'_> {
    pub fn holds(self) -> bool {
        self.session.locks.load(Ordering::SeqCst) == self.generation
    }

    pub fn check(self) -> AppResult<()> {
        if self.holds() {
            Ok(())
        } else {
            Err(AppError::Locked)
        }
    }

    pub fn finish_open(self, mut open: Open) -> AppResult<()> {
        let mut current = self.session.guard();
        if !self.holds() {
            self.session.release(current);
            return Err(AppError::Locked);
        }
        self.session.ssh_approvals.clear();
        open.generation = self.generation;
        *current = Some(open);
        self.session.opened.store(self.generation, Ordering::SeqCst);
        self.session.release(current);
        self.check()?;
        self.session.touch();
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum Keeping {
    Platform,
    None,
    #[cfg(test)]
    Unusable,
    #[cfg(all(test, target_os = "linux"))]
    Memory,
    #[cfg(test)]
    Lockable,
}

#[derive(Clone, Copy)]
enum SecretKeyProtection {
    Unknown,
    Stored(Location),
    NotStored,
}

pub struct Session {
    pub dir: PathBuf,
    pub keeping: Keeping,
    secret_key_protection: Mutex<SecretKeyProtection>,
    account_operation: Mutex<()>,
    pub auto_lock_minutes: AtomicU32,
    open: Mutex<Option<Open>>,
    breach_send: Mutex<()>,
    weekly_breach: Mutex<()>,
    locks: AtomicU64,
    opened: AtomicU64,
    activity: Mutex<Instant>,
    pub kit: Mutex<Option<Kit>>,
    pub import: Mutex<Option<PendingImport>>,
    ssh_approvals: ssh_approval::SshApprovalStore,
    #[cfg(unix)]
    ssh_agent: ssh_agent::AgentState,
}

impl Session {
    pub fn new(dir: PathBuf, keeping: Keeping) -> Self {
        Self {
            auto_lock_minutes: AtomicU32::new(settings::load(&dir).auto_lock_minutes),
            dir,
            keeping,
            secret_key_protection: Mutex::new(SecretKeyProtection::Unknown),
            account_operation: Mutex::new(()),
            open: Mutex::new(None),
            breach_send: Mutex::new(()),
            weekly_breach: Mutex::new(()),
            locks: AtomicU64::new(0),
            opened: AtomicU64::new(u64::MAX),
            activity: Mutex::new(Instant::now()),
            kit: Mutex::new(None),
            import: Mutex::new(None),
            ssh_approvals: ssh_approval::SshApprovalStore::default(),
            #[cfg(unix)]
            ssh_agent: ssh_agent::AgentState::default(),
        }
    }

    pub fn store_path(&self) -> PathBuf {
        self.dir.join("vault.sqlite")
    }

    pub(crate) fn account_operation(&self) -> MutexGuard<'_, ()> {
        self.account_operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(test)]
    pub fn secret_key_path(&self) -> PathBuf {
        self.dir.join("secret-key")
    }

    fn guard(&self) -> MutexGuard<'_, Option<Open>> {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn try_guard(&self) -> Option<MutexGuard<'_, Option<Open>>> {
        match self.open.try_lock() {
            Ok(open) => Some(open),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    fn release<'a>(&'a self, mut open: MutexGuard<'a, Option<Open>>) {
        loop {
            let seen = self.locks.load(Ordering::SeqCst);
            if open
                .as_ref()
                .is_some_and(|current| current.generation != seen)
            {
                open.take();
            }
            drop(open);
            if self.locks.load(Ordering::SeqCst) == seen {
                return;
            }
            match self.try_guard() {
                Some(next) => open = next,
                None => return,
            }
        }
    }

    pub fn live(&self, open: &Open) -> Live<'_> {
        Live {
            session: self,
            generation: open.generation,
        }
    }

    pub fn with<T>(&self, work: impl FnOnce(&mut Open) -> AppResult<T>) -> AppResult<T> {
        if !self.is_unlocked() {
            return Err(AppError::Locked);
        }
        let mut open = self.guard();
        let generation = self.locks.load(Ordering::SeqCst);
        let outcome = match open.as_mut() {
            Some(current) if current.generation == generation => work(current),
            _ => Err(AppError::Locked),
        };
        self.release(open);
        if self.locks.load(Ordering::SeqCst) == generation {
            outcome
        } else {
            Err(AppError::Locked)
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.opened.load(Ordering::SeqCst) == self.locks.load(Ordering::SeqCst)
    }

    pub(crate) fn unlocked_generation(&self) -> Option<u64> {
        let opened = self.opened.load(Ordering::SeqCst);
        let locks = self.locks.load(Ordering::SeqCst);
        (opened == locks).then_some(locks)
    }

    pub fn opening(&self) -> Live<'_> {
        Live {
            session: self,
            generation: self.locks.load(Ordering::SeqCst),
        }
    }

    pub fn lock(&self) -> bool {
        let previous = self.locks.fetch_add(1, Ordering::SeqCst);
        let was_unlocked = self.opened.load(Ordering::SeqCst) == previous;
        if let Some(open) = self.try_guard() {
            self.release(open);
        }
        self.kit.lock().map(|mut kit| kit.take()).ok();
        self.import.lock().map(|mut import| import.take()).ok();
        self.ssh_approvals.clear();
        #[cfg(unix)]
        self.ssh_agent.stop();
        was_unlocked
    }

    pub fn lock_and_close(&self) {
        self.lock();
        self.release(self.guard());
    }

    pub fn touch(&self) {
        if let Ok(mut activity) = self.activity.lock() {
            *activity = Instant::now();
        }
    }

    pub fn idle_expired(&self) -> bool {
        let limit =
            Duration::from_secs(u64::from(self.auto_lock_minutes.load(Ordering::Relaxed)) * 60);
        self.is_unlocked() && self.idle_for() >= limit
    }

    pub fn set_auto_lock(&self, minutes: u32) -> AppResult<()> {
        if !settings::AUTO_LOCK_CHOICES.contains(&minutes) {
            return Err(AppError::Invalid("unsupported auto-lock time".to_owned()));
        }
        settings::save(
            &self.dir,
            settings::Settings {
                auto_lock_minutes: minutes,
                ..settings::load(&self.dir)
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
    use std::sync::atomic::{AtomicU16, Ordering};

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
                session: Session::new(dir, super::Keeping::None),
            }
        }

        #[cfg(test)]
        pub fn keystore_that_cannot_seal(&self) -> Session {
            Session::new(self.session.dir.clone(), super::Keeping::Unusable)
        }

        #[cfg(target_os = "linux")]
        pub fn with_memory_keyring(&self) -> Session {
            Session::new(self.session.dir.clone(), super::Keeping::Memory)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.session.dir);
        }
    }

    pub const PASSWORD: &str = "lantern-quartz-meadow-otter-41";

    pub fn free_port() -> u16 {
        static NEXT: AtomicU16 = AtomicU16::new(20_000);
        loop {
            let port = NEXT.fetch_add(1, Ordering::Relaxed);
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
    }

    pub fn idle_for_minutes(session: &Session, minutes: u64) {
        let past = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(minutes * 60))
            .unwrap();
        *session.activity.lock().unwrap() = past;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::time::Duration;

    use obsidian_crypto::Argon2Profile;
    use obsidian_vault::{Protection, Unlock, VaultStore};

    use super::Open;
    use super::testing::{PASSWORD, Scratch, idle_for_minutes};
    use crate::error::AppError;

    const PROMPTLY: Duration = Duration::from_secs(1);

    #[test]
    fn an_unlock_started_before_a_lock_cannot_reopen_the_vault() {
        let scratch = Scratch::new("lock-while-opening");
        let session = &scratch.session;
        std::fs::create_dir_all(&session.dir).unwrap();
        let path = session.store_path();
        let store = VaultStore::create(
            &path,
            Protection::Password(PASSWORD.as_bytes(), Argon2Profile::Constrained),
        )
        .unwrap();
        drop(store);

        let opening = session.opening();
        let store = VaultStore::unlock(&path, Unlock::Password(PASSWORD.as_bytes())).unwrap();
        assert!(!session.lock());
        assert_eq!(
            opening.finish_open(Open::new(store).unwrap()),
            Err(AppError::Locked)
        );
        assert!(session.guard().is_none());
        assert!(!session.is_unlocked());

        session.unlock(PASSWORD, None).unwrap();
        assert!(session.is_unlocked());
    }

    #[test]
    fn a_lock_takes_effect_while_a_command_waits_on_the_network() {
        let scratch = Scratch::new("lock-while-held");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        session.auto_lock_minutes.store(1, Ordering::Relaxed);
        let (entered, holding) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (observed, held) = std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                session.with(|_| {
                    entered.send(()).unwrap();
                    let _ = released.recv();
                    Ok(())
                })
            });
            holding.recv().unwrap();
            idle_for_minutes(session, 2);
            let (report, reports) = mpsc::channel();
            scope.spawn(move || {
                let idle = session.idle_expired();
                let locked = session.lock();
                let refused = session.with(|_| Ok(()));
                let _ = report.send((idle, locked, session.is_unlocked(), refused));
            });
            let observed = reports.recv_timeout(PROMPTLY).ok();
            drop(release);
            (observed, holder.join().unwrap())
        });
        assert_eq!(observed, Some((true, true, false, Err(AppError::Locked))));
        assert_eq!(held, Err(AppError::Locked));
        assert!(session.guard().is_none());
        assert!(!session.is_unlocked());
        assert_eq!(session.snapshot().err(), Some(AppError::Locked));
        session.unlock(PASSWORD, None).unwrap();
        assert!(session.is_unlocked());
        assert!(session.snapshot().is_ok());
    }
}
