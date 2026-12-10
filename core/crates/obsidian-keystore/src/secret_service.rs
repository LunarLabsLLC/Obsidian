use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::{Keystore, Location};

const STORE_TIMEOUT: Duration = Duration::from_secs(30);
const LOAD_TIMEOUT: Duration = Duration::from_secs(5);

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
            location: if oo7::ashpd::is_sandboxed() {
                Location::SecretPortal
            } else {
                Location::SecretService
            },
        }
    }

    async fn keyring(&self) -> Option<oo7::Keyring> {
        let keyring = match self.location {
            Location::SecretPortal => oo7::Keyring::sandboxed().await,
            _ => oo7::Keyring::host().await,
        }
        .ok()?;
        keyring.unlock().await.ok()?;
        Some(keyring)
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

fn scope(dir: &Path) -> String {
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(dir)
    };
    absolute
        .components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned()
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
            let keyring = self.keyring().await?;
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
            let keyring = self.keyring().await?;
            let secret =
                read_migrating(&keyring, &self.store, self.legacy_store.as_deref()).await?;
            std::str::from_utf8(&secret)
                .ok()
                .map(|text| Zeroizing::new(text.to_owned()))
        })
    }

    fn delete(&self) -> bool {
        within(STORE_TIMEOUT, async {
            let keyring = self.keyring().await?;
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
