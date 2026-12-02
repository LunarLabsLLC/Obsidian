mod support;

use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Secret};
use obsidian_vault::{AddOutcome, ItemId, Protection, Unlock, VaultError, VaultId, VaultStore};
use support::{MemoryDeviceKey, TempDir, otp};

fn added(outcome: AddOutcome) -> ItemId {
    match outcome {
        AddOutcome::Added(id) => id,
        other => panic!("not added: {other:?}"),
    }
}

fn hotp() -> OtpUri {
    OtpUri::new(
        OtpKind::Hotp { counter: 0 },
        Secret::from_bytes(b"12345678901234567890".to_vec()).unwrap(),
        Algorithm::Sha1,
        Digits::DEFAULT,
        Some("Bank".to_owned()),
        "luna".to_owned(),
    )
    .unwrap()
}

fn counter(store: &VaultStore, vault: VaultId, item: ItemId) -> u64 {
    match store.entry(vault, item).unwrap().kind() {
        OtpKind::Hotp { counter } => counter,
        OtpKind::Totp { .. } => panic!("not counter based"),
    }
}

#[test]
fn a_stale_session_loses_no_entry_and_never_repeats_a_counter_code() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    let bank = added(store.add_entry(personal, hotp(), false).unwrap());
    drop(store);

    let mut first = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let mut second = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let only_copy = added(
        first
            .add_entry(
                work,
                otp("Bank", "work", b"the only copy of this seed"),
                false,
            )
            .unwrap(),
    );
    first.advance_counter(personal, bank).unwrap();
    let first_code = first.entry(personal, bank).unwrap().code(0).unwrap();

    assert_eq!(
        second.advance_counter(personal, bank).err(),
        Some(VaultError::Stale)
    );
    assert_eq!(
        second.delete_vault(work, false).err(),
        Some(VaultError::Stale)
    );
    assert_eq!(
        second
            .add_entry(
                personal,
                otp("GitHub", "luna", b"a stale session seed"),
                false
            )
            .err(),
        Some(VaultError::Stale)
    );
    drop((first, second));

    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(store.vault(work).is_some());
    assert!(store.entry(work, only_copy).is_ok());
    assert_eq!(counter(&store, personal, bank), 1);
    store.advance_counter(personal, bank).unwrap();
    assert_eq!(counter(&store, personal, bank), 2);
    assert_ne!(
        store.entry(personal, bank).unwrap().code(0).unwrap(),
        first_code
    );
}

#[test]
fn a_slot_only_write_makes_every_other_session_stale() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store.create_recovery_key().unwrap();
    drop(store);
    let mut first = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let mut second = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    first.mark_recovery_key_displayed().unwrap();
    assert_eq!(second.create_vault("Second").err(), Some(VaultError::Stale));
    assert!(first.create_vault("First").is_ok());
}

#[test]
fn deleting_a_vault_refuses_rows_the_session_never_saw() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let work = store.create_vault("Work").unwrap();
    added(
        store
            .add_entry(
                work,
                otp("Bank", "work", b"a seed the session knows"),
                false,
            )
            .unwrap(),
    );
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO records (vault_id, item_id, version, wrapped_key, envelope)
             SELECT vault_id, zeroblob(16), version, wrapped_key, envelope FROM records
             WHERE vault_id = ?1",
            [work.0],
        )
        .unwrap();
    assert_eq!(
        store.delete_vault(work, false).err(),
        Some(VaultError::Stale)
    );
    assert!(store.vault(work).is_some());
}

#[test]
fn a_stale_session_cannot_export_or_back_up_what_it_last_saw() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(
                personal,
                otp("GitHub", "luna", b"a seed about to change"),
                false,
            )
            .unwrap(),
    );
    drop(store);
    let mut first = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let second = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(second.export_entry_uri(personal, item).is_ok());
    first.trash_entry(personal, item).unwrap();
    first.delete_forever(personal, item).unwrap();
    assert_eq!(
        second.export_entry_uri(personal, item).err(),
        Some(VaultError::Stale)
    );
    assert_eq!(
        second
            .create_backup(obsidian_vault::BackupProtection::RecoveryKey, None)
            .err(),
        Some(VaultError::Stale)
    );
    assert_eq!(
        second
            .create_backup(
                obsidian_vault::BackupProtection::Password(b"chosen by whoever holds it"),
                Some(Unlock::RecoveryKey(&recovery_key)),
            )
            .err(),
        Some(VaultError::Stale)
    );
    assert!(
        first
            .create_backup(obsidian_vault::BackupProtection::RecoveryKey, None)
            .is_ok()
    );
}
