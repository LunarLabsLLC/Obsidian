mod support;

use std::path::Path;

use obsidian_crypto::RecoveryKey;
use obsidian_vault::{
    AddOutcome, ItemId, Protection, Rotation, RotationRecovery, Unlock, VaultError, VaultStore,
};
use support::{MemoryDeviceKey, TempDir, otp};

const PLANTED_TRIGGERS: &str = "
    CREATE TRIGGER keep_records AFTER DELETE ON records BEGIN
        INSERT INTO records VALUES (OLD.vault_id, OLD.item_id, OLD.version, OLD.wrapped_key, OLD.envelope);
    END;
    CREATE TRIGGER keep_recovery AFTER UPDATE OF data ON slots
    WHEN OLD.name IN ('recovery', 'recovery-public') BEGIN
        UPDATE slots SET data = OLD.data WHERE name = OLD.name;
    END;";

fn added(outcome: AddOutcome) -> ItemId {
    match outcome {
        AddOutcome::Added(id) => id,
        other => panic!("not added: {other:?}"),
    }
}

fn plant(path: &Path, sql: &str) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

fn record_count(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn planted_triggers_that_undo_delete_forever_and_key_replacement_are_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let old_key = store.create_recovery_key().unwrap();
    let personal = store.personal_vault();
    added(
        store
            .add_entry(
                personal,
                otp("GitHub", "luna", b"a compromised seed"),
                false,
            )
            .unwrap(),
    );
    drop(store);
    plant(&path, PLANTED_TRIGGERS);
    for unlock in [Unlock::Device(&device_key), Unlock::RecoveryKey(&old_key)] {
        assert_eq!(
            VaultStore::unlock(&path, unlock).err(),
            Some(VaultError::Tampered)
        );
    }
    assert_eq!(
        VaultStore::unlock_methods(&path).err(),
        Some(VaultError::Tampered)
    );
}

#[test]
fn triggers_planted_while_a_session_is_open_never_run_inside_its_writes() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let old_key = store.create_recovery_key().unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(
                personal,
                otp("GitHub", "luna", b"a compromised seed"),
                false,
            )
            .unwrap(),
    );
    plant(&path, PLANTED_TRIGGERS);
    store.trash_entry(personal, item).unwrap();
    store.delete_forever(personal, item).unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let new_key = RecoveryKey::generate().unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&new_key),
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    drop(store);
    assert_eq!(record_count(&path), 0);
    plant(
        &path,
        "DROP TRIGGER keep_records; DROP TRIGGER keep_recovery;",
    );
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&old_key)).is_err());
    let store = VaultStore::unlock(&path, Unlock::RecoveryKey(&new_key)).unwrap();
    assert!(store.entry(personal, item).is_err());
    assert!(store.recovery_key_displayed());
}

#[test]
fn any_object_or_definition_the_core_did_not_create_is_refused() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let plantings = [
        "CREATE VIEW every_slot AS SELECT * FROM slots",
        "CREATE INDEX records_by_version ON records (version)",
        "CREATE TABLE extra (value BLOB) STRICT",
        "ANALYZE",
        "PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET sql = replace(sql, ') STRICT', ')') WHERE name = 'records';",
        "PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET sql = replace(sql, 'data BLOB NOT NULL', 'data ANY NOT NULL')
         WHERE name = 'slots';",
        "ALTER TABLE records ADD COLUMN note TEXT",
    ];
    for (index, planting) in plantings.iter().enumerate() {
        let path = directory.path(&format!("vault-{index}.sqlite"));
        let store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
        drop(store);
        assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
        plant(&path, planting);
        assert_eq!(
            VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
            Some(VaultError::Tampered),
            "{planting}"
        );
    }
}

#[test]
fn a_decoy_index_planted_through_writable_schema_is_refused() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let plantings = [
        "PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET rootpage = CASE name
             WHEN 'sqlite_autoindex_slots_1'
                 THEN (SELECT rootpage FROM sqlite_schema WHERE name = 'sqlite_autoindex_records_1')
             ELSE (SELECT rootpage FROM sqlite_schema WHERE name = 'sqlite_autoindex_slots_1') END
         WHERE name IN ('sqlite_autoindex_slots_1', 'sqlite_autoindex_records_1');",
        "CREATE TABLE shadow (name TEXT PRIMARY KEY, data BLOB) STRICT;
         INSERT INTO shadow (rowid, name, data)
             SELECT rowid, CASE name WHEN 'recovery' THEN 'account' WHEN 'account' THEN 'recovery'
                 ELSE name END, x'' FROM slots;
         PRAGMA writable_schema = ON;
         UPDATE sqlite_schema
             SET rootpage = (SELECT rootpage FROM sqlite_schema WHERE name = 'sqlite_autoindex_shadow_1')
             WHERE name = 'sqlite_autoindex_slots_1';
         DELETE FROM sqlite_schema WHERE tbl_name = 'shadow';",
    ];
    for (index, planting) in plantings.iter().enumerate() {
        let path = directory.path(&format!("vault-{index}.sqlite"));
        let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
        store.create_recovery_key().unwrap();
        drop(store);
        plant(&path, planting);
        assert_eq!(
            VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
            Some(VaultError::Tampered),
            "{planting}"
        );
    }
}

#[test]
fn a_journal_mode_planted_in_the_file_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    drop(VaultStore::create(&path, Protection::Device(&device_key)).unwrap());
    let connection = rusqlite::Connection::open(&path).unwrap();
    let mode: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    drop(connection);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    assert_eq!(
        VaultStore::unlock_methods(&path).err(),
        Some(VaultError::Tampered)
    );
}

#[test]
fn a_record_removed_behind_a_session_fails_its_delete_instead_of_passing() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(
                personal,
                otp("GitHub", "luna", b"a seed removed by hand"),
                false,
            )
            .unwrap(),
    );
    store.trash_entry(personal, item).unwrap();
    plant(&path, "DELETE FROM records");
    assert_eq!(
        store.delete_forever(personal, item).err(),
        Some(VaultError::Tampered)
    );
    assert!(store.entry(personal, item).is_ok());
}
