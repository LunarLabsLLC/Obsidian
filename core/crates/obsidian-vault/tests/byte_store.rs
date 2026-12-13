use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use obsidian_crypto::Argon2Profile;
use obsidian_model::{Item, ItemKind};
use obsidian_vault::{
    ByteStore, Clock, Monotonic, Protection, RecordEdit, Unlock, VaultError, VaultStore,
};

const PASSWORD: &[u8] = b"correct horse battery staple";

#[derive(Default)]
struct MemoryStore {
    bytes: RefCell<Option<Vec<u8>>>,
    writes: Cell<u32>,
}

impl ByteStore for MemoryStore {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(self.bytes.borrow().clone())
    }

    fn replace(&self, bytes: &[u8]) -> Result<(), VaultError> {
        *self.bytes.borrow_mut() = Some(bytes.to_vec());
        self.writes.set(self.writes.get() + 1);
        Ok(())
    }
}

struct FailingStore;

impl ByteStore for FailingStore {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(None)
    }

    fn replace(&self, _: &[u8]) -> Result<(), VaultError> {
        Err(VaultError::Storage)
    }
}

struct FixedClock(AtomicU64);

impl Clock for FixedClock {
    fn unix_millis(&self) -> Option<u64> {
        Some(self.0.load(Ordering::Relaxed))
    }

    fn monotonic(&self) -> Monotonic {
        Monotonic::now()
    }
}

fn clock(millis: u64) -> Arc<FixedClock> {
    Arc::new(FixedClock(AtomicU64::new(millis)))
}

fn password() -> Protection<'static> {
    Protection::Password(PASSWORD, Argon2Profile::Constrained)
}

fn note(title: &str) -> Item {
    Item::new(ItemKind::Note, title).unwrap()
}

#[test]
fn a_store_round_trips_through_a_byte_store_with_the_injected_clock() {
    let storage = MemoryStore::default();
    let time = clock(1_700_000_000_000);
    let mut store = VaultStore::create_in(&storage, time.clone(), password()).unwrap();
    assert_eq!(storage.writes.get(), 1);
    let personal = store.personal_vault();
    let id = store.add_item(personal, note("first")).unwrap();
    store.persist(&storage).unwrap();
    assert_eq!(storage.writes.get(), 2);
    store.persist(&storage).unwrap();
    assert_eq!(storage.writes.get(), 2);
    time.0.store(1_800_000_000_000, Ordering::Relaxed);
    store
        .edit_item(personal, id, RecordEdit::Item(note("second")))
        .unwrap();
    store.persist(&storage).unwrap();
    drop(store);

    let reopened = VaultStore::unlock_in(&storage, clock(0), Unlock::Password(PASSWORD)).unwrap();
    let record = reopened.item(personal, id).unwrap();
    assert_eq!(record.item().title(), "second");
    assert_eq!(record.created(), 1_700_000_000);
    assert_eq!(record.updated(), 1_800_000_000);
    assert_eq!(reopened.search("second"), vec![(personal, id)]);
}

#[test]
fn extension_recent_survives_reopen_without_editing_items() {
    let storage = MemoryStore::default();
    let time = clock(1_700_000_000_000);
    let mut store = VaultStore::create_in(&storage, time.clone(), password()).unwrap();
    let vault = store.personal_vault();
    let first = store.add_item(vault, note("first")).unwrap();
    let second = store.add_item(vault, note("second")).unwrap();
    store
        .edit_item(vault, first, RecordEdit::Item(note("edited")))
        .unwrap();
    let updated = store.item(vault, first).unwrap().updated();
    assert!(store.extension_recent().is_empty());
    time.0.store(1_800_000_000_000, Ordering::Relaxed);
    store.record_extension_use(vault, first).unwrap();
    store.record_extension_use(vault, second).unwrap();
    store.record_extension_use(vault, first).unwrap();
    store.persist(&storage).unwrap();
    drop(store);

    let mut store =
        VaultStore::unlock_in(&storage, time.clone(), Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.extension_recent(), [(vault, first), (vault, second)]);
    let record = store.item(vault, first).unwrap();
    assert_eq!(record.updated(), updated);
    assert_eq!(record.history().len(), 1);
    assert_eq!(record.history()[0].item().unwrap().title(), "first");
    store.trash_item(vault, first).unwrap();
    assert_eq!(store.extension_recent(), [(vault, second)]);
    store.delete_forever(vault, first).unwrap();
    store.record_extension_use(vault, first).unwrap();
    store.persist(&storage).unwrap();
    drop(store);

    let store = VaultStore::unlock_in(&storage, time, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.extension_recent(), [(vault, second)]);
}

#[test]
fn unpersisted_writes_are_not_in_the_byte_store() {
    let storage = MemoryStore::default();
    let mut store = VaultStore::create_in(&storage, clock(1), password()).unwrap();
    let personal = store.personal_vault();
    let id = store.add_item(personal, note("lost")).unwrap();
    drop(store);
    let reopened = VaultStore::unlock_in(&storage, clock(1), Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(
        reopened.item(personal, id).err(),
        Some(VaultError::NotFound)
    );
}

#[test]
fn byte_store_creation_and_unlock_refuse_the_wrong_state() {
    let storage = MemoryStore::default();
    assert_eq!(
        VaultStore::unlock_in(&storage, clock(1), Unlock::Password(PASSWORD)).err(),
        Some(VaultError::NotFound)
    );
    VaultStore::create_in(&storage, clock(1), password()).unwrap();
    assert_eq!(
        VaultStore::create_in(&storage, clock(1), password()).err(),
        Some(VaultError::AlreadyExists)
    );
    assert!(matches!(
        VaultStore::unlock_in(&storage, clock(1), Unlock::Password(b"wrong password here")),
        Err(VaultError::Crypto(_))
    ));
    assert_eq!(
        VaultStore::create_in(&FailingStore, clock(1), password()).err(),
        Some(VaultError::Storage)
    );
    let garbage = MemoryStore::default();
    garbage.replace(b"not a database").unwrap();
    assert!(VaultStore::unlock_in(&garbage, clock(1), Unlock::Password(PASSWORD)).is_err());
}

#[test]
fn only_an_account_protected_store_requires_a_secret_key() {
    let account_storage = MemoryStore::default();
    let secret_key = obsidian_account::SecretKey::from_bytes([0x21; 16]);
    let credential = obsidian_vault::AccountCredential {
        secret_key: &secret_key,
        password: "correct horse battery staple",
    };
    VaultStore::create_in(
        &account_storage,
        clock(1_700_000_000_000),
        Protection::Account(credential, Argon2Profile::Constrained),
    )
    .unwrap();
    assert_eq!(
        VaultStore::requires_secret_key_in(&account_storage),
        Ok(true)
    );
    assert!(matches!(
        VaultStore::unlock_in(
            &account_storage,
            clock(1_700_000_000_000),
            Unlock::Password(PASSWORD)
        )
        .err(),
        Some(VaultError::NotFound)
    ));

    let password_storage = MemoryStore::default();
    VaultStore::create_in(&password_storage, clock(1_700_000_000_000), password()).unwrap();
    assert_eq!(
        VaultStore::requires_secret_key_in(&password_storage),
        Ok(false)
    );
    assert!(matches!(
        VaultStore::unlock_in(
            &password_storage,
            clock(1_700_000_000_000),
            Unlock::Password(b"the wrong password entirely")
        )
        .err(),
        Some(VaultError::Crypto(_))
    ));

    assert_eq!(
        VaultStore::requires_secret_key_in(&MemoryStore::default()),
        Err(VaultError::NotFound)
    );
}
