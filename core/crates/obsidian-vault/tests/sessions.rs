mod support;

use obsidian_vault::{ItemId, Protection, RecordEdit, Unlock, VaultError, VaultStore};
use support::{MemoryDeviceKey, TempDir, otp};

fn added(id: ItemId) -> ItemId {
    id
}

#[test]
fn a_stale_session_loses_no_item_and_keeps_the_newer_edit() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    let bank = added(
        store
            .add_item(personal, otp("Bank", "luna", b"12345678901234567890"))
            .unwrap(),
    );
    drop(store);

    let mut first = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let mut second = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let only_copy = added(
        first
            .add_item(work, otp("Bank", "work", b"the only copy of this seed"))
            .unwrap(),
    );
    first
        .edit_item(personal, bank, RecordEdit::Tags(vec!["first".to_owned()]))
        .unwrap();

    assert_eq!(
        second
            .edit_item(personal, bank, RecordEdit::Tags(vec!["second".to_owned()]))
            .err(),
        Some(VaultError::Stale)
    );
    assert_eq!(
        second.delete_vault(work, false).err(),
        Some(VaultError::Stale)
    );
    assert_eq!(
        second
            .add_item(personal, otp("GitHub", "luna", b"a stale session seed"))
            .err(),
        Some(VaultError::Stale)
    );
    drop((first, second));

    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(store.vault(work).is_some());
    assert!(store.item(work, only_copy).is_ok());
    assert_eq!(store.item(personal, bank).unwrap().tags(), ["first"]);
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
            .add_item(work, otp("Bank", "work", b"a seed the session knows"))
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
    store.mark_recovery_key_displayed().unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", b"a seed about to change"))
            .unwrap(),
    );
    drop(store);
    let mut first = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let second = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    first.trash_item(personal, item).unwrap();
    first.delete_forever(personal, item).unwrap();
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
