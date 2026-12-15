use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use oo7::zbus::{Connection, fdo::RequestNameFlags};
use zeroize::Zeroizing;

use crate::{Keystore, Location, scope};

const STORE_TIMEOUT: Duration = Duration::from_secs(30);
const LOAD_TIMEOUT: Duration = Duration::from_secs(5);
const WRAPPING_KEY_LEN: usize = 32;
const WRAPPING_KEY_WRITER: &str = "gg.scala.obsidian.DeviceWrappingKeyWriter";
const WRAPPING_KEY_LABEL: &str = "Obsidian Device Wrapping Key";
const WRITER_RETRY: Duration = Duration::from_millis(50);

pub struct SecretService {
    store: String,
    legacy_store: Option<String>,
    location: Location,
}

impl SecretService {
    pub fn new(dir: &Path) -> Self {
        let store = scope(dir);
        Self {
            legacy_store: legacy_scope(dir, &store),
            store,
            location: location(),
        }
    }
}

fn location() -> Location {
    if oo7::ashpd::is_sandboxed() {
        Location::SecretPortal
    } else {
        Location::SecretService
    }
}

async fn keyring(location: Location) -> Option<oo7::Keyring> {
    let keyring = match location {
        Location::SecretPortal => oo7::Keyring::sandboxed().await,
        _ => oo7::Keyring::host().await,
    }
    .ok()?;
    keyring.unlock().await.ok()?;
    Some(keyring)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceWrappingKeyError {
    Unavailable,
    Conflict,
    InvalidKey,
}

pub struct DeviceWrappingKeyStore {
    location: Location,
}

impl Default for DeviceWrappingKeyStore {
    fn default() -> Self {
        Self {
            location: location(),
        }
    }
}

impl DeviceWrappingKeyStore {
    pub fn is_supported(&self) -> bool {
        self.location == Location::SecretService
    }

    async fn keyring(&self) -> Option<oo7::Keyring> {
        if !self.is_supported() {
            return None;
        }
        keyring(self.location).await
    }

    async fn writer(&self) -> Option<Connection> {
        if !self.is_supported() {
            return None;
        }
        let connection = Connection::session().await.ok()?;
        loop {
            match connection
                .request_name_with_flags(WRAPPING_KEY_WRITER, RequestNameFlags::DO_NOT_QUEUE)
                .await
            {
                Ok(_) => return Some(connection),
                Err(oo7::zbus::Error::NameTaken) => tokio::time::sleep(WRITER_RETRY).await,
                Err(_) => return None,
            }
        }
    }

    pub fn persist(
        &self,
        vault_binding: &str,
        key: &[u8; WRAPPING_KEY_LEN],
    ) -> Result<(), DeviceWrappingKeyError> {
        within(STORE_TIMEOUT, async {
            let _writer = self.writer().await?;
            let keyring = self.keyring().await?;
            let attributes = wrapping_attributes(vault_binding);
            let stored = match read_wrapping_key(&keyring, &attributes).await {
                Ok(None) => {
                    keyring
                        .create_item(WRAPPING_KEY_LABEL, &attributes, key.as_slice(), false)
                        .await
                        .ok()?;
                    read_wrapping_key(&keyring, &attributes).await
                }
                stored => stored,
            };
            Some(match stored {
                Ok(Some(stored)) if stored.as_ref() == key => Ok(()),
                Ok(Some(_)) => Err(DeviceWrappingKeyError::Conflict),
                Ok(None) => Err(DeviceWrappingKeyError::Unavailable),
                Err(error) => Err(error),
            })
        })
        .unwrap_or(Err(DeviceWrappingKeyError::Unavailable))
    }

    pub fn read(
        &self,
        vault_binding: &str,
    ) -> Result<Option<Zeroizing<[u8; WRAPPING_KEY_LEN]>>, DeviceWrappingKeyError> {
        within(LOAD_TIMEOUT, async {
            let keyring = self.keyring().await?;
            Some(
                read_wrapping_key(&keyring, &wrapping_attributes(vault_binding))
                    .await
                    .map(|stored| {
                        stored.map(|stored| {
                            let mut key = Zeroizing::new([0; WRAPPING_KEY_LEN]);
                            key.copy_from_slice(stored.as_ref());
                            key
                        })
                    }),
            )
        })
        .unwrap_or(Err(DeviceWrappingKeyError::Unavailable))
    }

    pub fn remove(&self, vault_binding: &str) -> Result<(), DeviceWrappingKeyError> {
        within(STORE_TIMEOUT, async {
            let _writer = self.writer().await?;
            let keyring = self.keyring().await?;
            keyring
                .delete(&wrapping_attributes(vault_binding))
                .await
                .ok()
        })
        .ok_or(DeviceWrappingKeyError::Unavailable)
    }
}

fn wrapping_attributes(vault_binding: &str) -> HashMap<&str, &str> {
    HashMap::from([
        ("application", "gg.scala.obsidian"),
        ("purpose", "device-wrapping-key"),
        ("vault", vault_binding),
    ])
}

async fn read_wrapping_key(
    keyring: &oo7::Keyring,
    attributes: &HashMap<&str, &str>,
) -> Result<Option<oo7::Secret>, DeviceWrappingKeyError> {
    let items = keyring
        .search_items(attributes)
        .await
        .map_err(|_| DeviceWrappingKeyError::Unavailable)?;
    match items.as_slice() {
        [] => Ok(None),
        [item] => {
            let secret = item
                .secret()
                .await
                .map_err(|_| DeviceWrappingKeyError::Unavailable)?;
            if secret.as_ref().len() != WRAPPING_KEY_LEN {
                return Err(DeviceWrappingKeyError::InvalidKey);
            }
            Ok(Some(secret))
        }
        _ => Err(DeviceWrappingKeyError::Conflict),
    }
}

fn attributes(store: &str) -> HashMap<&str, &str> {
    HashMap::from([
        ("application", "gg.scala.obsidian"),
        ("purpose", "secret-key"),
        ("store", store),
    ])
}

trait ScopedSecrets {
    async fn read(&self, store: &str) -> Option<Zeroizing<Vec<u8>>>;
    async fn write(&self, store: &str, secret: &[u8]) -> bool;
    async fn remove(&self, store: &str) -> bool;
}

impl ScopedSecrets for oo7::Keyring {
    async fn read(&self, store: &str) -> Option<Zeroizing<Vec<u8>>> {
        let items = self.search_items(&attributes(store)).await.ok()?;
        Some(Zeroizing::new(items.first()?.secret().await.ok()?.to_vec()))
    }

    async fn write(&self, store: &str, secret: &[u8]) -> bool {
        self.create_item("Obsidian Secret Key", &attributes(store), secret, true)
            .await
            .is_ok()
    }

    async fn remove(&self, store: &str) -> bool {
        self.delete(&attributes(store)).await.is_ok()
    }
}

async fn read_migrating(
    secrets: &impl ScopedSecrets,
    store: &str,
    legacy_store: Option<&str>,
) -> Option<Zeroizing<Vec<u8>>> {
    if let Some(secret) = secrets.read(store).await {
        return Some(secret);
    }
    let legacy_store = legacy_store?;
    let secret = secrets.read(legacy_store).await?;
    if secrets.write(store, &secret).await {
        secrets.remove(legacy_store).await;
    }
    Some(secret)
}

fn legacy_scope(dir: &Path, store: &str) -> Option<String> {
    let raw = dir.to_string_lossy().into_owned();
    (dir.is_absolute() && raw != store).then_some(raw)
}

fn within<T: Send>(limit: Duration, work: impl Future<Output = Option<T>> + Send) -> Option<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?
                    .block_on(async { tokio::time::timeout(limit, work).await.ok()? })
            })
            .join()
            .ok()?
    })
}

impl Keystore for SecretService {
    fn location(&self) -> Location {
        self.location
    }

    fn put(&self, secret: &str) -> bool {
        within(STORE_TIMEOUT, async {
            let keyring = keyring(self.location).await?;
            keyring
                .write(&self.store, secret.as_bytes())
                .await
                .then_some(())?;
            if let Some(legacy_store) = &self.legacy_store {
                keyring.remove(legacy_store).await;
            }
            Some(())
        })
        .is_some()
    }

    fn get(&self) -> Option<Zeroizing<String>> {
        within(LOAD_TIMEOUT, async {
            let keyring = keyring(self.location).await?;
            let secret =
                read_migrating(&keyring, &self.store, self.legacy_store.as_deref()).await?;
            std::str::from_utf8(&secret)
                .ok()
                .map(|text| Zeroizing::new(text.to_owned()))
        })
    }

    fn delete(&self) -> bool {
        within(STORE_TIMEOUT, async {
            let keyring = keyring(self.location).await?;
            let removed = keyring.remove(&self.store).await;
            let legacy_removed = match &self.legacy_store {
                Some(legacy_store) => keyring.remove(legacy_store).await,
                None => true,
            };
            (removed && legacy_removed).then_some(())
        })
        .is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[derive(Default)]
    struct FakeSecrets {
        entries: RefCell<HashMap<String, Vec<u8>>>,
        refuse_writes: bool,
    }

    impl ScopedSecrets for FakeSecrets {
        async fn read(&self, store: &str) -> Option<Zeroizing<Vec<u8>>> {
            self.entries
                .borrow()
                .get(store)
                .map(|secret| Zeroizing::new(secret.clone()))
        }

        async fn write(&self, store: &str, secret: &[u8]) -> bool {
            if self.refuse_writes {
                return false;
            }
            self.entries
                .borrow_mut()
                .insert(store.to_owned(), secret.to_vec());
            true
        }

        async fn remove(&self, store: &str) -> bool {
            self.entries.borrow_mut().remove(store);
            true
        }
    }

    fn block_on<T>(work: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(work)
    }

    #[test]
    fn wrapping_key_operations_fail_closed_in_the_sandbox() {
        let store = DeviceWrappingKeyStore {
            location: Location::SecretPortal,
        };
        let key = Zeroizing::new([7; WRAPPING_KEY_LEN]);
        assert_eq!(
            store.persist("vault", &key),
            Err(DeviceWrappingKeyError::Unavailable)
        );
        assert!(matches!(
            store.read("vault"),
            Err(DeviceWrappingKeyError::Unavailable)
        ));
        assert_eq!(
            store.remove("vault"),
            Err(DeviceWrappingKeyError::Unavailable)
        );
    }

    #[test]
    #[ignore = "requires a disposable Secret Service session"]
    fn device_wrapping_keys_are_immutable_and_vault_scoped() {
        let store = DeviceWrappingKeyStore::default();
        let binding = "obsidian-test-vault";
        let other = "obsidian-other-test-vault";
        let account = SecretService::new(Path::new(binding));
        let first = Zeroizing::new([7; WRAPPING_KEY_LEN]);
        let second = Zeroizing::new([9; WRAPPING_KEY_LEN]);

        assert!(account.put("synthetic-account-key"));
        assert!(store.read(binding).unwrap().is_none());
        store.persist(binding, &first).unwrap();
        store.persist(binding, &first).unwrap();
        assert_eq!(
            store.persist(binding, &second),
            Err(DeviceWrappingKeyError::Conflict)
        );
        assert!(*store.read(binding).unwrap().unwrap() == *first);
        assert!(store.read(other).unwrap().is_none());
        store.persist(other, &second).unwrap();

        store.remove(binding).unwrap();
        store.remove(binding).unwrap();
        assert!(store.read(binding).unwrap().is_none());
        assert!(*store.read(other).unwrap().unwrap() == *second);
        assert_eq!(account.get().unwrap().as_str(), "synthetic-account-key");
        store.remove(other).unwrap();
        assert!(account.delete());
    }

    #[test]
    #[ignore = "requires a disposable Secret Service session"]
    fn a_writer_waits_for_the_one_holding_the_lock() {
        let store = DeviceWrappingKeyStore::default();
        let binding = "obsidian-contended-test-vault";
        let key = Zeroizing::new([11; WRAPPING_KEY_LEN]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let writer = runtime.block_on(store.writer()).unwrap();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| store.persist(binding, &key));
            std::thread::sleep(Duration::from_millis(500));
            assert!(!waiting.is_finished());
            assert!(store.read(binding).unwrap().is_none());
            assert!(
                runtime
                    .block_on(writer.release_name(WRAPPING_KEY_WRITER))
                    .unwrap()
            );
            assert_eq!(waiting.join().unwrap(), Ok(()));
        });
        assert!(*store.read(binding).unwrap().unwrap() == *key);
        store.remove(binding).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable Secret Service session"]
    fn simultaneous_first_writes_keep_exactly_one_key() {
        let store = DeviceWrappingKeyStore::default();
        let binding = "obsidian-first-write-test-vault";
        let keys: Vec<_> = (1..=4).map(|byte| [byte; WRAPPING_KEY_LEN]).collect();
        let start = std::sync::Barrier::new(keys.len());
        let results: Vec<_> = std::thread::scope(|scope| {
            let writers: Vec<_> = keys
                .iter()
                .map(|key| {
                    scope.spawn(|| {
                        start.wait();
                        store.persist(binding, key)
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|writer| writer.join().unwrap())
                .collect()
        });
        let winners: Vec<_> = keys
            .iter()
            .zip(&results)
            .filter(|(_, result)| result.is_ok())
            .map(|(key, _)| key)
            .collect();
        assert_eq!(winners.len(), 1);
        assert!(
            results
                .iter()
                .all(|result| matches!(result, Ok(()) | Err(DeviceWrappingKeyError::Conflict)))
        );
        assert!(*store.read(binding).unwrap().unwrap() == *winners[0]);
        store.remove(binding).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable Secret Service session"]
    fn a_removal_racing_a_save_leaves_one_whole_outcome() {
        let store = DeviceWrappingKeyStore::default();
        let binding = "obsidian-remove-race-test-vault";
        let key = Zeroizing::new([13; WRAPPING_KEY_LEN]);
        let other = Zeroizing::new([17; WRAPPING_KEY_LEN]);
        for _ in 0..8 {
            let start = std::sync::Barrier::new(2);
            let (saved, removed) = std::thread::scope(|scope| {
                let saving = scope.spawn(|| {
                    start.wait();
                    store.persist(binding, &key)
                });
                let removing = scope.spawn(|| {
                    start.wait();
                    store.remove(binding)
                });
                (saving.join().unwrap(), removing.join().unwrap())
            });
            assert_eq!((saved, removed), (Ok(()), Ok(())));
            if let Some(stored) = store.read(binding).unwrap() {
                assert!(*stored == *key);
                assert_eq!(
                    store.persist(binding, &other),
                    Err(DeviceWrappingKeyError::Conflict)
                );
            }
            store.remove(binding).unwrap();
            assert!(store.read(binding).unwrap().is_none());
        }
        store.persist(binding, &other).unwrap();
        assert!(*store.read(binding).unwrap().unwrap() == *other);
        store.remove(binding).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable Secret Service session"]
    fn malformed_and_ambiguous_wrapping_entries_refuse_writes() {
        let store = DeviceWrappingKeyStore::default();
        let binding = "obsidian-invalid-test-vault";
        let key = Zeroizing::new([5; WRAPPING_KEY_LEN]);
        let attributes = wrapping_attributes(binding);
        let insert = |secret: &[u8]| {
            within(STORE_TIMEOUT, async {
                keyring(store.location)
                    .await?
                    .create_item("Obsidian Test Key", &attributes, secret, false)
                    .await
                    .ok()
            })
            .unwrap();
        };

        insert(b"short");
        assert!(matches!(
            store.read(binding),
            Err(DeviceWrappingKeyError::InvalidKey)
        ));
        assert_eq!(
            store.persist(binding, &key),
            Err(DeviceWrappingKeyError::InvalidKey)
        );
        insert(key.as_slice());
        assert!(matches!(
            store.read(binding),
            Err(DeviceWrappingKeyError::Conflict)
        ));
        assert_eq!(
            store.persist(binding, &key),
            Err(DeviceWrappingKeyError::Conflict)
        );
        store.remove(binding).unwrap();
    }

    #[test]
    fn a_secret_stored_under_the_raw_directory_string_moves_to_the_new_scope() {
        let secrets = FakeSecrets::default();
        secrets
            .entries
            .borrow_mut()
            .insert("data/obsidian/".to_owned(), b"legacy-key".to_vec());
        let found = block_on(read_migrating(
            &secrets,
            "/work/data/obsidian",
            Some("data/obsidian/"),
        ))
        .unwrap();
        assert_eq!(found.as_slice(), b"legacy-key");
        let entries = secrets.entries.borrow();
        assert_eq!(entries["/work/data/obsidian"], b"legacy-key");
        assert!(!entries.contains_key("data/obsidian/"));
    }

    #[test]
    fn the_legacy_entry_stays_when_the_new_scope_cannot_be_written() {
        let secrets = FakeSecrets {
            refuse_writes: true,
            ..FakeSecrets::default()
        };
        secrets
            .entries
            .borrow_mut()
            .insert("data/obsidian/".to_owned(), b"legacy-key".to_vec());
        let found = block_on(read_migrating(
            &secrets,
            "/work/data/obsidian",
            Some("data/obsidian/"),
        ))
        .unwrap();
        assert_eq!(found.as_slice(), b"legacy-key");
        assert!(secrets.entries.borrow().contains_key("data/obsidian/"));
    }

    #[test]
    fn the_new_scope_wins_over_a_legacy_entry() {
        let secrets = FakeSecrets::default();
        secrets
            .entries
            .borrow_mut()
            .insert("/work/data".to_owned(), b"current".to_vec());
        secrets
            .entries
            .borrow_mut()
            .insert("data/".to_owned(), b"stale".to_vec());
        let found = block_on(read_migrating(&secrets, "/work/data", Some("data/"))).unwrap();
        assert_eq!(found.as_slice(), b"current");
        assert!(secrets.entries.borrow().contains_key("data/"));
    }

    #[test]
    fn a_relative_directory_adopts_no_legacy_entry() {
        let dir = Path::new("data/obsidian");
        let store = scope(dir);
        assert_eq!(legacy_scope(dir, &store), None);
        let secrets = FakeSecrets::default();
        secrets
            .entries
            .borrow_mut()
            .insert("data/obsidian".to_owned(), b"another-vaults-key".to_vec());
        assert!(block_on(read_migrating(&secrets, &store, None)).is_none());
        assert!(secrets.entries.borrow().contains_key("data/obsidian"));
    }

    #[test]
    fn an_absolute_directory_keeps_its_own_legacy_spelling() {
        let dir = Path::new("/work/./data/obsidian");
        let store = scope(dir);
        assert_eq!(store, "/work/data/obsidian");
        assert_eq!(
            legacy_scope(dir, &store).as_deref(),
            Some("/work/./data/obsidian")
        );
    }

    #[test]
    fn spellings_of_one_directory_share_one_scope() {
        let plain = scope(Path::new("/home/u/.local/share/obsidian"));
        assert_eq!(scope(Path::new("/home/u//.local/share/obsidian")), plain);
        assert_eq!(scope(Path::new("/home/u/.local/share/obsidian/")), plain);
        assert_eq!(scope(Path::new("/home/u/./.local/share/obsidian")), plain);
    }

    #[test]
    fn a_relative_directory_is_scoped_by_where_it_points() {
        let relative = scope(Path::new("data/obsidian"));
        let working = std::env::current_dir().unwrap();
        assert_eq!(
            relative,
            working.join("data/obsidian").to_string_lossy().into_owned()
        );
        assert_ne!(relative, "data/obsidian");
    }

    #[test]
    fn different_directories_get_different_scopes() {
        assert_ne!(
            scope(Path::new("/home/a/obsidian")),
            scope(Path::new("/home/b/obsidian"))
        );
    }
}
