pub mod protected;
#[cfg(target_os = "linux")]
mod secret_service;
#[cfg(target_os = "linux")]
pub use secret_service::{DeviceWrappingKeyError, DeviceWrappingKeyStore};
#[cfg(windows)]
mod windows;

#[cfg(all(windows, feature = "testing"))]
pub use windows::acl::{
    assert_current_user_dacl, assert_current_user_dir_dacl, assert_inherited_current_user_dacl,
};
#[cfg(windows)]
pub use windows::acl::{create_private, create_private_dir, restrict_private_dir};

use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    SecretService,
    SecretPortal,
    Dpapi,
    File,
}

impl Location {
    pub const ALL: [Self; 4] = [
        Self::SecretService,
        Self::SecretPortal,
        Self::Dpapi,
        Self::File,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::SecretService => "secret-service",
            Self::SecretPortal => "secret-portal",
            Self::Dpapi => "dpapi",
            Self::File => "file",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|location| location.id() == id)
    }
}

pub trait Keystore {
    fn location(&self) -> Location;
    fn put(&self, secret: &str) -> bool;
    fn get(&self) -> Option<Zeroizing<String>>;
    fn delete(&self) -> bool;

    fn required(&self) -> bool {
        false
    }

    fn verifies(&self) -> bool {
        false
    }
}

#[cfg(windows)]
pub fn wanted() -> bool {
    true
}

#[cfg(not(windows))]
pub fn wanted() -> bool {
    std::env::var_os("OBSIDIAN_KEYSTORE").is_none_or(|value| value != "off")
}

pub struct SecretKeyStore {
    file: PathBuf,
    keystore: Option<Box<dyn Keystore>>,
}

impl SecretKeyStore {
    pub fn new(file: PathBuf, keystore: Option<Box<dyn Keystore>>) -> Self {
        Self { file, keystore }
    }

    pub fn platform(dir: &Path, keystore: bool) -> Self {
        Self::new(
            dir.join("secret-key"),
            keystore.then(|| platform(dir)).flatten(),
        )
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    pub fn location(&self) -> Location {
        match &self.keystore {
            Some(keystore) if !self.file.exists() => keystore.location(),
            _ => Location::File,
        }
    }

    pub fn load(&self) -> Option<(Zeroizing<String>, Location)> {
        #[cfg(windows)]
        let legacy = windows::legacy_file::read(&self.file);
        #[cfg(not(windows))]
        let legacy = std::fs::read_to_string(&self.file).map(Zeroizing::new);
        match legacy {
            Ok(text) => {
                let location = self.migrate(text.trim());
                Some((text, location))
            }
            Err(_) => {
                let keystore = self.keystore.as_ref()?;
                Some((keystore.get()?, keystore.location()))
            }
        }
    }

    pub fn save(&self, text: &str) -> std::io::Result<()> {
        self.save_with_location(text).map(|_| ())
    }

    pub fn save_with_location(&self, text: &str) -> std::io::Result<Location> {
        if let Some(location) = self.copy_to_keystore(text) {
            remove(&self.file)?;
            return Ok(location);
        }
        if self
            .keystore
            .as_ref()
            .is_some_and(|keystore| keystore.required())
        {
            return Err(not_sealed());
        }
        write_private(&self.file, &[text.as_bytes(), b"\n"])?;
        Ok(Location::File)
    }

    pub fn reseal(&self, text: &str) -> std::io::Result<Location> {
        if self.location() == Location::File {
            return self.save_with_location(text);
        }
        self.copy_to_keystore(text).ok_or_else(not_sealed)
    }

    pub fn forget(&self) -> std::io::Result<()> {
        let kept_in_file = self.file.exists();
        let removed = remove(&self.file);
        if let Some(keystore) = &self.keystore
            && (!keystore.delete() || keystore.get().is_some())
            && !kept_in_file
        {
            return Err(std::io::Error::other(
                "the Secret Key could not be removed from the system keyring",
            ));
        }
        removed
    }

    fn copy_to_keystore(&self, text: &str) -> Option<Location> {
        let keystore = self.keystore.as_ref()?;
        if !keystore.put(text) {
            return None;
        }
        let kept =
            keystore.verifies() || keystore.get().is_some_and(|stored| stored.as_str() == text);
        kept.then(|| keystore.location())
    }

    fn migrate(&self, text: &str) -> Location {
        match self.copy_to_keystore(text) {
            Some(location) if remove(&self.file).is_ok() => location,
            _ => Location::File,
        }
    }
}

fn not_sealed() -> std::io::Error {
    std::io::Error::other("the keystore could not seal the Secret Key, so it was not saved")
}

#[cfg(target_os = "linux")]
fn platform(dir: &Path) -> Option<Box<dyn Keystore>> {
    Some(Box::new(secret_service::SecretService::new(dir)))
}

#[cfg(windows)]
fn platform(dir: &Path) -> Option<Box<dyn Keystore>> {
    Some(Box::new(protected::Protected::new(
        dir.join("secret-key-protected"),
        windows::protector(),
    )))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn platform(_dir: &Path) -> Option<Box<dyn Keystore>> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn scope(dir: &Path) -> String {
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

fn sync_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => sync_parent(path),
    }
}

fn write_private(path: &Path, parts: &[&[u8]]) -> std::io::Result<()> {
    let staging = path.with_extension("tmp");
    let _ = std::fs::remove_file(&staging);
    #[cfg(windows)]
    let mut file = create_private(&staging)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&staging)?
    };
    for part in parts {
        file.write_all(part)?;
    }
    file.sync_all()?;
    drop(file);
    std::fs::rename(&staging, path)?;
    sync_parent(path)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use super::*;

    const KEY: &str = "S1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH";
    const NEXT: &str = "S1-JJJJ-KKKK-MMMM-NNNN-PPPP-QQQQ-RRRR-SSSS";

    #[derive(Default)]
    struct Fake {
        stored: RefCell<Option<String>>,
        refuse_put: Cell<bool>,
        drop_put: Cell<bool>,
        unreachable: Cell<bool>,
    }

    struct Shared(Rc<Fake>);

    impl Keystore for Shared {
        fn location(&self) -> Location {
            Location::SecretService
        }

        fn put(&self, secret: &str) -> bool {
            if self.0.unreachable.get() || self.0.refuse_put.get() {
                return false;
            }
            if !self.0.drop_put.get() {
                *self.0.stored.borrow_mut() = Some(secret.to_owned());
            }
            true
        }

        fn get(&self) -> Option<Zeroizing<String>> {
            if self.0.unreachable.get() {
                return None;
            }
            self.0.stored.borrow().clone().map(Zeroizing::new)
        }

        fn delete(&self) -> bool {
            if self.0.unreachable.get() {
                return false;
            }
            self.0.stored.borrow_mut().take();
            true
        }
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("obsidian-keystore-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn store(&self, fake: &Rc<Fake>) -> SecretKeyStore {
            SecretKeyStore::new(
                self.0.join("secret-key"),
                Some(Box::new(Shared(Rc::clone(fake)))),
            )
        }

        fn file_only(&self) -> SecretKeyStore {
            SecretKeyStore::new(self.0.join("secret-key"), None)
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn loaded(store: &SecretKeyStore) -> (String, Location) {
        let (text, location) = store.load().unwrap();
        (text.trim().to_owned(), location)
    }

    #[test]
    fn without_a_keystore_the_key_is_a_private_file() {
        let scratch = Scratch::new("file");
        let store = scratch.file_only();
        store.save(KEY).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.file())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        #[cfg(windows)]
        windows::acl::assert_current_user_dacl(store.file());
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
        assert_eq!(store.location(), Location::File);
        assert_eq!(scratch.names(), ["secret-key"]);
    }

    #[test]
    fn a_reachable_keystore_keeps_the_key_and_no_file_is_written() {
        let scratch = Scratch::new("keystore");
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        store.save(KEY).unwrap();
        assert!(scratch.names().is_empty());
        assert_eq!(store.location(), Location::SecretService);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
    }

    #[test]
    fn an_unreachable_keystore_falls_back_to_the_file() {
        let scratch = Scratch::new("unreachable");
        let fake = Rc::new(Fake::default());
        fake.unreachable.set(true);
        let store = scratch.store(&fake);
        store.save(KEY).unwrap();
        assert_eq!(store.location(), Location::File);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
    }

    #[test]
    fn an_existing_file_store_opens_and_moves_into_the_keystore() {
        let scratch = Scratch::new("migrate");
        scratch.file_only().save(KEY).unwrap();
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
        assert!(scratch.names().is_empty());
        assert_eq!(fake.stored.borrow().as_deref(), Some(KEY));
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
    }

    #[test]
    fn a_failed_or_unverified_move_keeps_the_file() {
        let scratch = Scratch::new("failed-move");
        scratch.file_only().save(KEY).unwrap();
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        fake.refuse_put.set(true);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
        #[cfg(windows)]
        windows::acl::assert_current_user_dacl(store.file());
        fake.refuse_put.set(false);
        fake.drop_put.set(true);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
        *fake.stored.borrow_mut() = Some(NEXT.to_owned());
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
        assert_eq!(scratch.names(), ["secret-key"]);
        fake.drop_put.set(false);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
        assert!(scratch.names().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_legacy_file_that_cannot_be_protected_is_never_migrated() {
        let scratch = Scratch::new("blocked");
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        std::fs::write(store.file(), KEY).unwrap();
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(store.file())
            .unwrap();

        assert!(store.load().is_none());
        assert!(fake.stored.borrow().is_none());
        *fake.stored.borrow_mut() = Some(NEXT.to_owned());
        assert_eq!(loaded(&store), (NEXT.to_owned(), Location::SecretService));
        drop(writer);
        assert!(store.file().exists());
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
    }

    #[test]
    fn a_move_interrupted_before_the_file_is_removed_loses_nothing() {
        let scratch = Scratch::new("interrupted");
        scratch.file_only().save(KEY).unwrap();
        let fake = Rc::new(Fake::default());
        *fake.stored.borrow_mut() = Some(KEY.to_owned());
        let store = scratch.store(&fake);
        assert_eq!(store.location(), Location::File);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
        assert!(scratch.names().is_empty());
    }

    #[test]
    fn the_file_wins_over_a_stale_keystore_entry() {
        let scratch = Scratch::new("stale");
        let fake = Rc::new(Fake::default());
        *fake.stored.borrow_mut() = Some(NEXT.to_owned());
        scratch.file_only().save(KEY).unwrap();
        fake.unreachable.set(true);
        let store = scratch.store(&fake);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
        fake.unreachable.set(false);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
        assert_eq!(fake.stored.borrow().as_deref(), Some(KEY));
    }

    #[test]
    fn saving_a_new_key_replaces_the_old_one_wherever_it_was() {
        let scratch = Scratch::new("replace");
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        fake.unreachable.set(true);
        store.save(KEY).unwrap();
        fake.unreachable.set(false);
        store.save(NEXT).unwrap();
        assert!(scratch.names().is_empty());
        assert_eq!(loaded(&store), (NEXT.to_owned(), Location::SecretService));
        fake.unreachable.set(true);
        store.save(KEY).unwrap();
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
    }

    #[test]
    fn resealing_never_writes_a_file_while_the_keystore_holds_the_key() {
        let scratch = Scratch::new("reseal");
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        fake.unreachable.set(true);
        assert!(store.reseal(KEY).is_err());
        assert!(scratch.names().is_empty());
        assert_eq!(store.location(), Location::SecretService);
        assert!(store.load().is_none());
        fake.unreachable.set(false);
        assert_eq!(store.reseal(KEY).unwrap(), Location::SecretService);
        assert!(scratch.names().is_empty());
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::SecretService));
    }

    #[test]
    fn resealing_keeps_a_file_store_and_still_moves_it_when_it_can() {
        let scratch = Scratch::new("reseal-file");
        let fake = Rc::new(Fake::default());
        let store = scratch.store(&fake);
        scratch.file_only().save(NEXT).unwrap();
        fake.unreachable.set(true);
        assert_eq!(store.reseal(KEY).unwrap(), Location::File);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
        fake.unreachable.set(false);
        assert_eq!(store.reseal(KEY).unwrap(), Location::SecretService);
        assert!(scratch.names().is_empty());

        let off = scratch.file_only();
        assert_eq!(off.reseal(KEY).unwrap(), Location::File);
        assert_eq!(scratch.names(), ["secret-key"]);
    }

    #[test]
    fn a_leftover_staging_file_does_not_block_a_save() {
        let scratch = Scratch::new("staging");
        std::fs::write(scratch.0.join("secret-key.tmp"), "partial").unwrap();
        let store = scratch.file_only();
        store.save(KEY).unwrap();
        assert_eq!(scratch.names(), ["secret-key"]);
        assert_eq!(loaded(&store), (KEY.to_owned(), Location::File));
    }

    #[test]
    fn forgetting_removes_both_copies() {
        let scratch = Scratch::new("forget");
        let fake = Rc::new(Fake::default());
        *fake.stored.borrow_mut() = Some(NEXT.to_owned());
        scratch.file_only().save(KEY).unwrap();
        let store = scratch.store(&fake);
        store.forget().unwrap();
        assert!(scratch.names().is_empty());
        assert!(fake.stored.borrow().is_none());
        assert!(store.load().is_none());
    }

    #[test]
    fn forgetting_fails_while_the_keystore_cannot_delete_and_succeeds_once_it_can() {
        let scratch = Scratch::new("forget-unreachable");
        let fake = Rc::new(Fake::default());
        *fake.stored.borrow_mut() = Some(KEY.to_owned());
        let store = scratch.store(&fake);
        fake.unreachable.set(true);
        assert!(store.forget().is_err());
        fake.unreachable.set(false);
        assert_eq!(fake.stored.borrow().as_deref(), Some(KEY));
        store.forget().unwrap();
        assert!(fake.stored.borrow().is_none());
        assert!(store.load().is_none());
    }

    #[test]
    fn forgetting_a_file_kept_key_succeeds_without_a_keystore() {
        let scratch = Scratch::new("forget-file-unreachable");
        let fake = Rc::new(Fake::default());
        fake.unreachable.set(true);
        let store = scratch.store(&fake);
        store.save(KEY).unwrap();
        store.forget().unwrap();
        assert!(scratch.names().is_empty());
        assert!(store.load().is_none());
    }

    #[cfg(not(windows))]
    #[test]
    fn keystore_off_means_file_only() {
        let scratch = Scratch::new("off");
        let store = SecretKeyStore::platform(&scratch.0, false);
        assert_eq!(store.location(), Location::File);
        store.save(KEY).unwrap();
        assert_eq!(scratch.names(), ["secret-key"]);
    }
}
