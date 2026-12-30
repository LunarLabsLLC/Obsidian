use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey,
};
use obsidian_keystore::{DeviceWrappingKeyError, DeviceWrappingKeyStore};
use obsidian_vault::{AccountCredential, Unlock, VaultError, VaultStore, Via};
use zeroize::Zeroizing;

use super::account::parse_secret_key;
use super::{Keeping, Open, Session, hex};
use crate::error::{AppError, AppResult};
use crate::platform::files;
use crate::sync::server::over_sync;

type WrappingKey = Zeroizing<[u8; 32]>;

trait WrappingKeys {
    fn read(&self, binding: &str) -> Result<Option<WrappingKey>, DeviceWrappingKeyError>;
    fn persist(&self, binding: &str, key: &[u8; 32]) -> Result<(), DeviceWrappingKeyError>;
    fn remove(&self, binding: &str) -> Result<(), DeviceWrappingKeyError>;
}

impl WrappingKeys for DeviceWrappingKeyStore {
    fn read(&self, binding: &str) -> Result<Option<WrappingKey>, DeviceWrappingKeyError> {
        DeviceWrappingKeyStore::read(self, binding)
    }

    fn persist(&self, binding: &str, key: &[u8; 32]) -> Result<(), DeviceWrappingKeyError> {
        DeviceWrappingKeyStore::persist(self, binding, key)
    }

    fn remove(&self, binding: &str) -> Result<(), DeviceWrappingKeyError> {
        DeviceWrappingKeyStore::remove(self, binding)
    }
}

struct KeyringKey(SubKey);

impl KeyringKey {
    fn new(key: WrappingKey) -> Self {
        Self(SymmetricKey::from_zeroizing(key).derive(Purpose::KeyWrap))
    }
}

impl DeviceWrappingKey for KeyringKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::generate()?;
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(obsidian_crypto::encrypt(&self.0, &nonce, aad, key)?);
        Ok(wrapped)
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::DeviceKey)?;
        let plaintext =
            obsidian_crypto::decrypt(&self.0, &Nonce::from_bytes(*nonce), aad, ciphertext)?;
        Ok(Zeroizing::new(plaintext.as_bytes().to_vec()))
    }
}

fn unavailable(_: DeviceWrappingKeyError) -> AppError {
    AppError::DeviceUnlockUnavailable
}

fn kept_or_new(keys: &dyn WrappingKeys, binding: &str) -> AppResult<WrappingKey> {
    if let Some(kept) = keys.read(binding).map_err(unavailable)? {
        return Ok(kept);
    }
    let fresh = Zeroizing::new(
        obsidian_crypto::random_bytes::<32>()
            .map_err(|_| AppError::Failed("no randomness".to_owned()))?,
    );
    match keys.persist(binding, &fresh) {
        Ok(()) => Ok(fresh),
        Err(DeviceWrappingKeyError::Conflict) => keys
            .read(binding)
            .map_err(unavailable)?
            .ok_or(AppError::DeviceUnlockUnavailable),
        Err(error) => Err(unavailable(error)),
    }
}

impl Session {
    fn wrapping_keys(&self) -> Option<Box<dyn WrappingKeys>> {
        match self.keeping {
            Keeping::Platform => {
                let keys = DeviceWrappingKeyStore::default();
                keys.is_supported().then_some(Box::new(keys))
            }
            #[cfg(test)]
            Keeping::Memory => Some(Box::new(memory::Keys)),
            _ => None,
        }
    }

    fn binding(&self, account: AccountId) -> AppResult<String> {
        let canonical = self.dir.canonicalize()?;
        let scope = obsidian_crypto::sha256(canonical.as_os_str().as_encoded_bytes());
        Ok(format!(
            "{}#{}",
            data_encoding::HEXLOWER.encode(&scope),
            hex(account.0)
        ))
    }

    pub fn device_unlock(&self) -> &'static str {
        let path = self.store_path();
        if !path.is_file()
            || self.wrapping_keys().is_none()
            || !matches!(VaultStore::account_id(&path), Ok(Some(_)))
        {
            return "unsupported";
        }
        match VaultStore::unlock_methods(&path) {
            Ok(methods) if methods.device => "on",
            _ => "off",
        }
    }

    fn device_credential(&self) -> AppResult<(Box<dyn WrappingKeys>, String, SecretKey)> {
        let keys = self
            .wrapping_keys()
            .ok_or(AppError::DeviceUnlockUnsupported)?;
        let account = self.account()?;
        let (text, _) = self.secret_keys().load().ok_or(AppError::NeedsSecretKey)?;
        let secret_key = parse_secret_key(&text, account, false)?;
        Ok((keys, self.binding(account)?, secret_key))
    }

    pub fn enable_device_unlock(&self, password: &str) -> AppResult<()> {
        let _operation = self.account_operation();
        let (keys, binding, secret_key) = self.device_credential()?;
        let credential = AccountCredential {
            secret_key: &secret_key,
            password,
        };
        self.with(|open| {
            if !open.store.recovery_key_displayed() {
                return Err(AppError::Invalid(
                    "confirm your recovery kit before you turn on device unlock".to_owned(),
                ));
            }
            let proven = open.store.prove(Unlock::Account(credential))?;
            open.store.hold_identity_key(&proven);
            let device = KeyringKey::new(kept_or_new(&*keys, &binding)?);
            if open.store.reauthenticate(Unlock::Device(&device)).is_ok() {
                return Ok(());
            }
            let live = self.live(open);
            live.check()?;
            let store = &mut open.store;
            let enrol = |store: &mut VaultStore| {
                store.set_device_key(&device, Some(Unlock::Account(credential)))
            };
            if store.identity_needs_sync(!store.needs_device_enrolment())? {
                over_sync(store, live, |sync, client, store| {
                    sync.rotate_identity_then(client, store, Via::PasswordCredential, |store| {
                        store.with_landed_identity(enrol)
                    })
                })
            } else {
                Ok(enrol(store)?)
            }
        })
    }

    pub fn disable_device_unlock(&self, password: &str) -> AppResult<()> {
        let _operation = self.account_operation();
        let (keys, binding, secret_key) = self.device_credential()?;
        let credential = AccountCredential {
            secret_key: &secret_key,
            password,
        };
        self.with(|open| {
            open.store.reauthenticate(Unlock::Account(credential))?;
            keys.remove(&binding).map_err(unavailable)?;
            let live = self.live(open);
            live.check()?;
            let remove =
                |store: &mut VaultStore| store.remove_device_key(&Unlock::Account(credential));
            match remove(&mut open.store) {
                Err(VaultError::RotationRequired) => {
                    over_sync(&mut open.store, live, |sync, client, store| {
                        sync.rotate_identity_then(client, store, Via::PasswordCredential, |store| {
                            store.with_landed_identity(remove)
                        })
                    })
                }
                removed => Ok(removed?),
            }
        })
    }

    pub fn unlock_with_device(&self) -> AppResult<()> {
        let opening = self.opening();
        let _operation = self.account_operation();
        let keys = self
            .wrapping_keys()
            .ok_or(AppError::DeviceUnlockUnsupported)?;
        let path = self.store_path();
        if !path.exists() {
            return Err(AppError::NoVault);
        }
        files::private_dir(&self.dir)?;
        let account = VaultStore::account_id(&path)?.ok_or(AppError::DeviceUnlockUnsupported)?;
        if !VaultStore::unlock_methods(&path)?.device {
            return Err(AppError::DeviceUnlockUnavailable);
        }
        let key = keys
            .read(&self.binding(account)?)
            .map_err(unavailable)?
            .ok_or(AppError::DeviceUnlockUnavailable)?;
        let store = match VaultStore::unlock(&path, Unlock::Device(&KeyringKey::new(key))) {
            Err(VaultError::Crypto(_)) => return Err(AppError::DeviceUnlockUnavailable),
            opened => opened?,
        };
        opening.finish_open(Open::new(store)?)
    }

    pub(super) fn forget_device_key(&self) -> AppResult<()> {
        let path = self.store_path();
        if !path.try_exists()? {
            return Ok(());
        }
        let Some(account) = VaultStore::account_id(&path)? else {
            return Ok(());
        };
        let required = !matches!(VaultStore::unlock_methods(&path), Ok(methods) if !methods.device);
        let removal = self
            .wrapping_keys()
            .ok_or(AppError::DeviceUnlockUnavailable)
            .and_then(|keys| keys.remove(&self.binding(account)?).map_err(unavailable));
        if required { removal } else { Ok(()) }
    }
}

#[cfg(test)]
mod memory {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    use super::{DeviceWrappingKeyError, WrappingKey, WrappingKeys};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Entry {
        Key([u8; 32]),
        Unavailable,
    }

    static ENTRIES: Mutex<BTreeMap<String, Entry>> = Mutex::new(BTreeMap::new());

    struct ReadGate {
        reading: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    static READ_GATES: Mutex<BTreeMap<String, ReadGate>> = Mutex::new(BTreeMap::new());

    pub fn hold_read(binding: &str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (reading, entered) = mpsc::channel();
        let (resume, release) = mpsc::channel();
        READ_GATES
            .lock()
            .unwrap()
            .insert(binding.to_owned(), ReadGate { reading, release });
        (entered, resume)
    }

    pub fn get(binding: &str) -> Option<Entry> {
        ENTRIES.lock().unwrap().get(binding).copied()
    }

    pub fn set(binding: &str, entry: Option<Entry>) {
        let mut entries = ENTRIES.lock().unwrap();
        match entry {
            Some(entry) => entries.insert(binding.to_owned(), entry),
            None => entries.remove(binding),
        };
    }

    pub struct Keys;

    impl WrappingKeys for Keys {
        fn read(&self, binding: &str) -> Result<Option<WrappingKey>, DeviceWrappingKeyError> {
            let gate = READ_GATES.lock().unwrap().remove(binding);
            if let Some(gate) = gate {
                gate.reading.send(()).unwrap();
                gate.release.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            match get(binding) {
                None => Ok(None),
                Some(Entry::Key(key)) => Ok(Some(WrappingKey::new(key))),
                Some(Entry::Unavailable) => Err(DeviceWrappingKeyError::Unavailable),
            }
        }

        fn persist(&self, binding: &str, key: &[u8; 32]) -> Result<(), DeviceWrappingKeyError> {
            let mut entries = ENTRIES.lock().unwrap();
            match entries.get(binding) {
                None => {
                    entries.insert(binding.to_owned(), Entry::Key(*key));
                    Ok(())
                }
                Some(Entry::Key(stored)) if stored == key => Ok(()),
                Some(Entry::Key(_)) => Err(DeviceWrappingKeyError::Conflict),
                Some(Entry::Unavailable) => Err(DeviceWrappingKeyError::Unavailable),
            }
        }

        fn remove(&self, binding: &str) -> Result<(), DeviceWrappingKeyError> {
            let mut entries = ENTRIES.lock().unwrap();
            if entries.get(binding) == Some(&Entry::Unavailable) {
                return Err(DeviceWrappingKeyError::Unavailable);
            }
            entries.remove(binding);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::memory::{self, Entry};
    use crate::error::AppError;
    use crate::vault::Session;
    use crate::vault::testing::{PASSWORD, Scratch};

    const WRONG: &str = "a wrong password entirely";

    fn binding(session: &Session) -> String {
        session.binding(session.account().unwrap()).unwrap()
    }

    fn local(scratch: &Scratch) -> Session {
        let session = scratch.with_memory_keyring();
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        session
    }

    fn device(session: &Session) -> obsidian_vault::DeviceId {
        session.with(|open| Ok(open.store.device_id())).unwrap()
    }

    fn falls_back(session: &Session) {
        session.lock();
        assert_eq!(
            session.unlock_with_device(),
            Err(AppError::DeviceUnlockUnavailable)
        );
        assert!(!session.is_unlocked());
        session.unlock(PASSWORD, None).unwrap();
    }

    #[test]
    fn device_unlock_is_opt_in_and_needs_the_account_credentials() {
        let scratch = Scratch::new("device-opt-in");
        let session = local(&scratch);
        let binding = binding(&session);
        assert_eq!(session.status().device_unlock, "off");
        falls_back(&session);
        assert_eq!(memory::get(&binding), None);

        assert_eq!(
            session.enable_device_unlock(WRONG),
            Err(AppError::WrongPassword)
        );
        assert_eq!(memory::get(&binding), None);
        assert_eq!(session.status().device_unlock, "off");

        session.enable_device_unlock(PASSWORD).unwrap();
        let Some(Entry::Key(_)) = memory::get(&binding) else {
            panic!("no wrapping key was kept");
        };
        assert_eq!(session.status().device_unlock, "on");
        let enrolled = device(&session);
        session.enable_device_unlock(PASSWORD).unwrap();
        assert_eq!(device(&session), enrolled);

        assert!(session.lock());
        assert!(!session.is_unlocked());
        session.unlock_with_device().unwrap();
        assert!(session.is_unlocked());
        assert!(session.snapshot().is_ok());
        assert!(session.lock());
        session.unlock(PASSWORD, None).unwrap();
        assert!(session.snapshot().is_ok());
        session.forget_device().unwrap();
    }

    #[test]
    fn an_unconfirmed_kit_cannot_turn_on_device_unlock() {
        let scratch = Scratch::new("device-unconfirmed");
        let session = scratch.with_memory_keyring();
        session.create_account(PASSWORD, None, None).unwrap();
        assert!(matches!(
            session.enable_device_unlock(PASSWORD),
            Err(AppError::Invalid(_))
        ));
        assert_eq!(memory::get(&binding(&session)), None);
        assert_eq!(session.status().device_unlock, "off");
    }

    #[test]
    fn a_missing_wrong_or_unreachable_key_leaves_the_password_unlock() {
        let scratch = Scratch::new("device-fallback");
        let session = local(&scratch);
        let binding = binding(&session);
        session.enable_device_unlock(PASSWORD).unwrap();
        let kept = memory::get(&binding);

        for entry in [Some(Entry::Unavailable), Some(Entry::Key([9; 32])), None] {
            memory::set(&binding, entry);
            falls_back(&session);
            assert_eq!(session.status().device_unlock, "on");
        }

        memory::set(&binding, Some(Entry::Unavailable));
        assert_eq!(
            session.enable_device_unlock(PASSWORD),
            Err(AppError::DeviceUnlockUnavailable)
        );
        memory::set(&binding, None);
        session.enable_device_unlock(PASSWORD).unwrap();
        assert_ne!(memory::get(&binding), kept);
        session.lock();
        session.unlock_with_device().unwrap();

        memory::set(&binding, Some(Entry::Key([9; 32])));
        session.enable_device_unlock(PASSWORD).unwrap();
        session.lock();
        session.unlock_with_device().unwrap();
        session.forget_device().unwrap();
    }

    #[test]
    fn disabling_removes_the_keyring_entry_before_the_vault_slot() {
        let scratch = Scratch::new("device-disable");
        let session = local(&scratch);
        let binding = binding(&session);
        session.enable_device_unlock(PASSWORD).unwrap();
        let kept = memory::get(&binding);

        assert_eq!(
            session.disable_device_unlock(WRONG),
            Err(AppError::WrongPassword)
        );
        assert_eq!(memory::get(&binding), kept);
        memory::set(&binding, Some(Entry::Unavailable));
        assert_eq!(
            session.disable_device_unlock(PASSWORD),
            Err(AppError::DeviceUnlockUnavailable)
        );
        assert_eq!(session.status().device_unlock, "on");
        memory::set(&binding, kept);

        session.disable_device_unlock(PASSWORD).unwrap();
        assert_eq!(memory::get(&binding), None);
        assert_eq!(session.status().device_unlock, "off");
        falls_back(&session);
        session.disable_device_unlock(PASSWORD).unwrap();

        session.enable_device_unlock(PASSWORD).unwrap();
        session.lock();
        session.unlock_with_device().unwrap();
        session.forget_device().unwrap();
    }

    #[test]
    fn forgetting_the_device_stops_while_the_wrapping_key_cannot_be_removed() {
        let scratch = Scratch::new("device-forget");
        let session = local(&scratch);
        let binding = binding(&session);
        session.enable_device_unlock(PASSWORD).unwrap();
        let kept = memory::get(&binding);
        session.lock();

        memory::set(&binding, Some(Entry::Unavailable));
        assert_eq!(
            session.forget_device(),
            Err(AppError::DeviceUnlockUnavailable)
        );
        assert!(session.store_path().exists());
        assert_eq!(session.status().device_unlock, "on");

        memory::set(&binding, kept);
        session.forget_device().unwrap();
        assert_eq!(memory::get(&binding), None);
        assert!(!session.store_path().exists());
    }

    #[test]
    fn locking_during_a_keyring_read_cancels_device_unlock() {
        let scratch = Scratch::new("device-unlock-lock-race");
        let session = local(&scratch);
        session.enable_device_unlock(PASSWORD).unwrap();
        session.lock_and_close();
        let (reading, release) = memory::hold_read(&binding(&session));
        std::thread::scope(|scope| {
            let unlock = scope.spawn(|| session.unlock_with_device());
            reading
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert!(!session.lock());
            release.send(()).unwrap();
            assert_eq!(unlock.join().unwrap(), Err(AppError::Locked));
        });
        assert!(!session.is_unlocked());
        session.unlock_with_device().unwrap();
        assert!(session.is_unlocked());
        session.forget_device().unwrap();
    }

    #[test]
    fn forgetting_the_device_clears_a_key_left_before_the_slot_was_written() {
        let scratch = Scratch::new("forget-key-without-slot");
        let session = local(&scratch);
        let binding = binding(&session);
        memory::set(&binding, Some(Entry::Key([21; 32])));
        assert_eq!(session.status().device_unlock, "off");

        session.forget_device().unwrap();
        assert_eq!(memory::get(&binding), None);
        assert!(!session.store_path().exists());
    }

    #[test]
    fn two_sessions_enabling_the_same_vault_settle_on_one_key() {
        let scratch = Scratch::new("device-race");
        let first = local(&scratch);
        let second = scratch.with_memory_keyring();
        second.unlock(PASSWORD, None).unwrap();
        let binding = binding(&first);
        let start = std::sync::Barrier::new(2);
        let results: Vec<_> = std::thread::scope(|scope| {
            [&first, &second]
                .map(|session| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        session.enable_device_unlock(PASSWORD)
                    })
                })
                .map(|enabling| enabling.join().unwrap())
                .into_iter()
                .collect()
        });
        assert!(results.iter().any(Result::is_ok));
        assert!(
            results
                .iter()
                .all(|result| matches!(result, Ok(()) | Err(AppError::Failed(_))))
        );
        let Some(Entry::Key(_)) = memory::get(&binding) else {
            panic!("no wrapping key was kept");
        };
        for session in [&first, &second] {
            session.lock();
            session.unlock_with_device().unwrap();
            session.lock();
        }
        first.forget_device().unwrap();
    }

    #[test]
    fn a_synced_vault_turns_device_unlock_on_and_off_over_the_server() {
        let Some(server) = crate::sync::server::tests::server_with(&[]) else {
            return;
        };
        let email = format!(
            "device-{}@example.com",
            crate::vault::hex(obsidian_crypto::random_bytes::<16>().unwrap())
        );
        let scratch = Scratch::new("device-synced");
        let session = scratch.with_memory_keyring();
        let kit = session
            .create_account(PASSWORD, Some(&server.url), Some(&email))
            .unwrap();
        session.confirm_kit(false).unwrap();
        let binding = binding(&session);
        crate::vault::items::tests::add_login(&session, "Example Travel");
        session.sync_now().unwrap();

        let before = device(&session);
        session.enable_device_unlock(PASSWORD).unwrap();
        assert_ne!(device(&session), before);
        session.lock();
        session.unlock_with_device().unwrap();
        crate::vault::items::tests::add_login(&session, "Example Forge");
        assert_eq!(session.sync_now().unwrap().unwrap().items, 2);

        let other = Scratch::new("device-synced-other");
        other
            .session
            .sign_in(&server.url, &kit.account, PASSWORD, &kit.secret_key)
            .unwrap();
        assert_eq!(other.session.snapshot().unwrap().items.len(), 2);

        session.disable_device_unlock(PASSWORD).unwrap();
        assert_eq!(memory::get(&binding), None);
        assert_eq!(session.sync_now().unwrap().unwrap().items, 2);
        falls_back(&session);

        session.enable_device_unlock(PASSWORD).unwrap();
        session.lock();
        session.unlock_with_device().unwrap();
        session.lock();
        session.sign_out().unwrap();
        assert_eq!(memory::get(&binding), None);
        assert!(!session.store_path().exists());
    }

    #[test]
    fn an_interrupted_turn_off_is_finished_after_a_restart() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::sync::server::tests::{locked_after, server_with};
        use crate::vault::Keeping;
        use crate::vault::items::tests::add_login;

        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        front.set_nonblocking(true).unwrap();
        let url = format!("http://{}", front.local_addr().unwrap());
        let Some(server) = server_with(&[("OBSIDIAN_PUBLIC_URL", &url)]) else {
            return;
        };
        const CHANGE: &str = "POST /v1/registry";
        let scratch = Scratch::new("device-interrupted");
        let first = local(&scratch);
        let over = |session: &Session, answered: &str, work: &dyn Fn() -> Result<(), AppError>| {
            locked_after(session, &front, &server.url, answered, work).0
        };
        let restarted = |session: &Session| {
            session.lock();
            let session = Session::new(scratch.session.dir.clone(), Keeping::Memory);
            session.unlock(PASSWORD, None).unwrap();
            session
        };
        let enable = |session: &Session, answered| {
            over(session, answered, &|| {
                session.enable_device_unlock(PASSWORD)
            })
        };
        let sync = |session: &Session| over(session, "never", &|| session.sync_now().map(drop));
        over(&first, "never", &|| {
            first.connect_server(&url, None, false, PASSWORD).map(drop)
        })
        .unwrap();
        enable(&first, "never").unwrap();
        assert_eq!(
            over(&first, CHANGE, &|| first.disable_device_unlock(PASSWORD)),
            Err(AppError::Locked)
        );
        let second = restarted(&first);
        assert_eq!(second.status().device_unlock, "on");
        sync(&second).unwrap();
        assert_eq!(second.status().device_unlock, "off");
        add_login(&second, "Example Travel");
        sync(&second).unwrap();

        enable(&second, "never").unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    drop(front.accept());
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            let disabled = second.disable_device_unlock(PASSWORD);
            done.store(true, Ordering::SeqCst);
            assert_eq!(disabled, Err(AppError::Unreachable(url.clone())));
        });
        assert_eq!(enable(&second, CHANGE), Err(AppError::Locked));
        let third = restarted(&second);
        assert!(sync(&third).is_err());
        assert_eq!(third.status().device_unlock, "on");
        enable(&third, "never").unwrap();
        third.lock();
        third.unlock_with_device().unwrap();
        add_login(&third, "Example Forge");
        sync(&third).unwrap();
        third.forget_device().unwrap();
    }

    #[test]
    #[ignore = "requires a disposable Secret Service session"]
    fn the_secret_service_keeps_the_device_unlock_key() {
        let scratch = Scratch::new("device-secret-service");
        let session = Session::new(scratch.session.dir.clone(), crate::vault::Keeping::Platform);
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let binding = binding(&session);
        let keyring = obsidian_keystore::DeviceWrappingKeyStore::default();
        assert_eq!(session.status().device_unlock, "off");

        session.enable_device_unlock(PASSWORD).unwrap();
        assert!(keyring.read(&binding).unwrap().is_some());
        session.lock();
        session.unlock_with_device().unwrap();
        session.disable_device_unlock(PASSWORD).unwrap();
        assert!(keyring.read(&binding).unwrap().is_none());
        falls_back(&session);

        session.enable_device_unlock(PASSWORD).unwrap();
        session.lock();
        session.unlock_with_device().unwrap();
        session.lock();
        session.forget_device().unwrap();
        assert!(keyring.read(&binding).unwrap().is_none());
    }
}
