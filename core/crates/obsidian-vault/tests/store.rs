mod support;

use obsidian_crypto::Argon2Profile;
use obsidian_vault::{
    Protection, RecordEdit, Rotation, RotationRecovery, Unlock, UnlockMethods, VaultError,
    VaultStore,
};
use support::{MemoryDeviceKey, TempDir, UnwrapFailsKey, otp};

const SECRET: &[u8] = b"12345678901234567890";

fn added(id: obsidian_vault::ItemId) -> obsidian_vault::ItemId {
    id
}

#[test]
fn each_unlock_method_opens_the_store_on_its_own() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(b"correct horse battery", Argon2Profile::Constrained, None)
        .unwrap();
    let code = store.item(personal, item).unwrap().otp().unwrap().to_uri();
    drop(store);
    assert_eq!(
        VaultStore::unlock_methods(&path).unwrap(),
        UnlockMethods {
            device: true,
            recovery_key: true,
            recovery_key_saved: false,
            password: true
        }
    );
    for unlock in [
        Unlock::Device(&device_key),
        Unlock::RecoveryKey(&recovery_key),
        Unlock::Password(b"correct horse battery"),
    ] {
        let store = VaultStore::unlock(&path, unlock).unwrap();
        assert_eq!(store.personal_vault(), personal);
        assert_eq!(
            store.item(personal, item).unwrap().otp().unwrap().to_uri(),
            code
        );
    }
    assert!(VaultStore::unlock(&path, Unlock::Password(b"wrong")).is_err());
    assert!(VaultStore::unlock(&path, Unlock::Device(&MemoryDeviceKey::new())).is_err());
    let other_key = obsidian_crypto::RecoveryKey::generate().unwrap();
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&other_key)).is_err());
}

#[test]
fn a_store_without_a_keystore_unlocks_with_the_master_password_only() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    drop(
        VaultStore::create(
            &path,
            Protection::Password(b"long master password", Argon2Profile::Constrained),
        )
        .unwrap(),
    );
    let methods = VaultStore::unlock_methods(&path).unwrap();
    assert!(methods.password && !methods.device && !methods.recovery_key);
    assert!(VaultStore::unlock(&path, Unlock::Password(b"long master password")).is_ok());
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&MemoryDeviceKey::new())).err(),
        Some(VaultError::NotFound)
    );
    assert_eq!(
        VaultStore::create(
            &path,
            Protection::Password(b"x", Argon2Profile::Constrained)
        )
        .err(),
        Some(VaultError::AlreadyExists)
    );
}

#[test]
fn a_device_key_can_be_enrolled_after_recovery() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let lost_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&lost_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let new_key = MemoryDeviceKey::new();
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    assert_eq!(
        store
            .set_device_key(&new_key, Some(Unlock::Device(&new_key)))
            .err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
    assert!(store.needs_device_enrolment());
    store.set_device_key(&new_key, None).unwrap();
    assert!(!store.needs_device_enrolment());
    assert_eq!(
        store.set_device_key(&MemoryDeviceKey::new(), None).err(),
        Some(VaultError::CredentialRequired)
    );
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Device(&new_key)).is_ok());
    assert!(VaultStore::unlock(&path, Unlock::Device(&lost_key)).is_err());
}

#[test]
fn a_weaker_master_password_profile_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(b"standard password", Argon2Profile::Standard, None)
        .unwrap();
    assert_eq!(
        store
            .set_master_password(b"constrained password", Argon2Profile::Constrained, None)
            .err(),
        Some(VaultError::Downgrade)
    );
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Password(b"standard password")).is_ok());
}

#[test]
fn a_rolled_back_password_slot_with_a_weaker_profile_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(
            b"old constrained password",
            Argon2Profile::Constrained,
            None,
        )
        .unwrap();
    let slot = || -> Vec<u8> {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT data FROM slots WHERE name = 'password'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    let old = slot();
    store
        .set_master_password(
            b"new standard password",
            Argon2Profile::Standard,
            Some(&device_key),
        )
        .unwrap();
    assert_ne!(slot(), old);
    drop(store);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("UPDATE slots SET data = ?1 WHERE name = 'password'", [old])
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"old constrained password")).err(),
        Some(VaultError::Tampered)
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
}

#[test]
fn empty_and_weak_passwords_are_refused_where_a_password_is_set() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    for password in [&b""[..], b"7 chars", b"aaaaaaaaaaaaaaaaaaaa"] {
        assert_eq!(
            VaultStore::create(
                &path,
                Protection::Password(password, Argon2Profile::Constrained)
            )
            .err(),
            Some(VaultError::WeakPassword)
        );
        assert!(!path.exists());
    }
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    assert_eq!(
        store
            .set_master_password(b"7 chars", Argon2Profile::Constrained, None)
            .err(),
        Some(VaultError::WeakPassword)
    );
    assert!(!VaultStore::unlock_methods(&path).unwrap().password);
    assert_eq!(
        store
            .set_master_password(b"Tr0ub4dour&3", Argon2Profile::Constrained, None)
            .err(),
        Some(VaultError::WeakPassword)
    );
    store
        .set_master_password(b"backup password", Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Password(b"backup password")).is_ok());
}

#[test]
fn vaults_folders_favourites_and_order_survive_a_restart() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let client = store.create_vault("Calder Works").unwrap();
    store.reorder_vault(client, 0).unwrap();
    let clients = store.create_folder(personal, "Clients", None).unwrap();
    let nested = store
        .create_folder(personal, "Calder", Some(clients))
        .unwrap();
    assert_eq!(
        store
            .create_folder(personal, "Too deep", Some(nested))
            .err(),
        Some(VaultError::FolderDepth)
    );
    let other = store.create_folder(personal, "Other", None).unwrap();
    store.reorder_folder(personal, other, 0).unwrap();
    let first = added(
        store
            .add_item(personal, otp("GitHub", "personal", SECRET))
            .unwrap(),
    );
    let second = added(
        store
            .add_item(personal, otp("GitHub", "work", b"another secret seed"))
            .unwrap(),
    );
    let third = added(
        store
            .add_item(client, otp("Fastmail", "billing", b"third secret seed!"))
            .unwrap(),
    );
    store.reorder_item(personal, second, 0).unwrap();
    store
        .edit_item(personal, second, RecordEdit::Folder(Some(nested)))
        .unwrap();
    store
        .edit_item(
            personal,
            second,
            RecordEdit::Tags(vec!["Work GitHub".to_owned()]),
        )
        .unwrap();
    store
        .edit_item(personal, first, RecordEdit::Tags(vec!["home".to_owned()]))
        .unwrap();
    store.set_favourite(personal, first, true).unwrap();
    store.set_favourite(client, third, true).unwrap();
    store.reorder_favourite(client, third, 0).unwrap();
    assert_eq!(
        store
            .edit_item(
                personal,
                first,
                RecordEdit::Folder(Some(obsidian_vault::ItemId([0; 16])))
            )
            .err(),
        Some(VaultError::NotFound)
    );
    drop(store);

    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let vaults: Vec<_> = store
        .vaults()
        .into_iter()
        .map(|(id, vault)| (id, vault.name().to_owned()))
        .collect();
    assert_eq!(
        vaults,
        [
            (client, "Calder Works".to_owned()),
            (personal, "Personal".to_owned())
        ]
    );
    let folders = store.folders(personal).unwrap();
    let top: Vec<_> = folders
        .iter()
        .filter(|(_, folder)| folder.parent().is_none())
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(top, [other, clients]);
    let children: Vec<_> = folders
        .iter()
        .filter(|(_, folder)| folder.parent() == Some(clients))
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(children, [nested]);
    let entries: Vec<_> = store
        .items(personal)
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(entries, [second, first]);
    assert_eq!(store.item_folder(personal, second).unwrap(), Some(nested));
    assert_eq!(
        store.item(personal, second).unwrap().tags(),
        ["Work GitHub"]
    );
    assert_eq!(store.item(personal, first).unwrap().tags(), ["home"]);
    assert_eq!(store.favourites(), [(client, third), (personal, first)]);
}

#[test]
fn trash_restores_and_deletes_forever() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    let kept = added(
        store
            .add_item(personal, otp("GitLab", "luna", SECRET))
            .unwrap(),
    );
    assert_eq!(
        store.delete_forever(personal, item).err(),
        Some(VaultError::NotTrashed)
    );
    store.trash_item(personal, item).unwrap();
    assert_eq!(store.trash(), [(personal, item)]);
    assert_eq!(store.items(personal).unwrap().len(), 1);
    assert_eq!(
        store
            .edit_item(personal, item, RecordEdit::Tags(vec!["x".to_owned()]))
            .err(),
        Some(VaultError::Trashed)
    );
    assert_eq!(
        store.trash_item(personal, item).err(),
        Some(VaultError::Trashed)
    );
    assert!(store.search("github").is_empty());
    store.restore_item(personal, item).unwrap();
    assert!(store.trash().is_empty());
    assert_eq!(
        store.restore_item(personal, item).err(),
        Some(VaultError::NotTrashed)
    );
    store.trash_item(personal, item).unwrap();
    drop(store);

    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.trash(), [(personal, item)]);
    store.delete_forever(personal, item).unwrap();
    drop(store);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.item(personal, item).err(), Some(VaultError::NotFound));
    assert!(store.trash().is_empty());
    assert!(store.item(personal, kept).is_ok());
}

#[test]
fn deleting_folders_and_vaults_keeps_their_entries() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(
        &directory.path("vault.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = store.personal_vault();
    assert_eq!(
        store.delete_vault(personal, false).err(),
        Some(VaultError::PersonalVault)
    );
    let folder = store.create_folder(personal, "Work", None).unwrap();
    let child = store
        .create_folder(personal, "Clients", Some(folder))
        .unwrap();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    store
        .edit_item(personal, item, RecordEdit::Folder(Some(folder)))
        .unwrap();
    store.delete_folder(personal, folder).unwrap();
    assert_eq!(store.item_folder(personal, item).unwrap(), None);
    assert_eq!(store.folders(personal).unwrap()[0].1.parent(), None);
    assert_eq!(store.folders(personal).unwrap()[0].0, child);

    let client = store.create_vault("Calder Works").unwrap();
    let kept = added(
        store
            .add_item(client, otp("Fastmail", "billing", SECRET))
            .unwrap(),
    );
    let trashed = added(
        store
            .add_item(client, otp("Linear", "billing", SECRET))
            .unwrap(),
    );
    store.trash_item(client, trashed).unwrap();
    store.delete_vault(client, false).unwrap();
    assert!(store.vault(client).is_none());
    assert!(store.item(personal, kept).unwrap().trashed().is_none());
    assert!(store.item(personal, trashed).unwrap().trashed().is_some());

    let other = store.create_vault("Old client").unwrap();
    let moved = added(store.add_item(other, otp("Slack", "old", SECRET)).unwrap());
    store.delete_vault(other, true).unwrap();
    assert!(store.item(personal, moved).unwrap().trashed().is_some());

    let target = store.create_vault("Target").unwrap();
    store
        .move_item_to_vault(personal, item, target, None)
        .unwrap();
    assert_eq!(store.item(personal, item).err(), Some(VaultError::NotFound));
    assert_eq!(store.item(target, item).unwrap().item().title(), "GitHub");
}

#[test]
fn storage_holds_no_plaintext_and_only_opaque_columns() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let vault = store.create_vault("MarkerVaultName").unwrap();
    let folder = store
        .create_folder(vault, "MarkerFolderName", None)
        .unwrap();
    let secret = b"MarkerSecretSeed0123";
    let item = added(
        store
            .add_item(
                vault,
                otp("MarkerIssuer", "marker-account@example.com", secret),
            )
            .unwrap(),
    );
    store
        .edit_item(vault, item, RecordEdit::Folder(Some(folder)))
        .unwrap();
    store
        .edit_item(
            vault,
            item,
            RecordEdit::Tags(vec!["MarkerCustomName".to_owned()]),
        )
        .unwrap();
    store
        .edit_item(vault, item, RecordEdit::Tags(vec!["MarkerTag".to_owned()]))
        .unwrap();
    store.trash_item(vault, item).unwrap();
    store.restore_item(vault, item).unwrap();
    store.create_recovery_key().unwrap();
    drop(store);

    let bytes = std::fs::read(&path).unwrap();
    let base32 = data_encoding::BASE32_NOPAD.encode(secret);
    for marker in [
        "MarkerVaultName",
        "MarkerFolderName",
        "MarkerIssuer",
        "marker-account",
        "MarkerCustomName",
        "MarkerTag",
        "MarkerSecretSeed",
        "Personal",
        base32.as_str(),
    ] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "{marker} found in the vault file"
        );
    }
    let connection = rusqlite::Connection::open(&path).unwrap();
    let mut columns: Vec<String> = connection
        .prepare(
            "SELECT m.name || '.' || p.name || ':' || p.type FROM sqlite_master m, pragma_table_info(m.name) p
             WHERE m.type = 'table' ORDER BY m.name, p.cid",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    columns.sort();
    assert_eq!(
        columns,
        [
            "commits.data:BLOB",
            "commits.seq:INTEGER",
            "commits.vault_id:BLOB",
            "outbox.data:BLOB",
            "outbox.nonce:BLOB",
            "outbox.vault_id:BLOB",
            "records.envelope:BLOB",
            "records.item_id:BLOB",
            "records.vault_id:BLOB",
            "records.version:INTEGER",
            "records.wrapped_key:BLOB",
            "registry.entry:BLOB",
            "registry.seq:INTEGER",
            "slots.data:BLOB",
            "slots.name:TEXT",
            "sync_state.name:TEXT",
            "sync_state.value:INTEGER",
            "tombstones.item_id:BLOB",
            "tombstones.vault_id:BLOB",
            "tombstones.version:INTEGER",
        ]
    );
    let slots: Vec<String> = connection
        .prepare("SELECT name FROM slots ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        slots,
        [
            "account",
            "backup-auth",
            "device",
            "identity",
            "recovery",
            "recovery-public",
            "store"
        ]
    );
}

#[test]
fn commit_counters_lists_the_same_values_commit_counter_reads() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let vault = store.create_vault("Calder Works").unwrap();
    store.rename_vault(vault, "Calder Works Ltd").unwrap();
    drop(store);
    let head = vault_rows(&path, vault).pop().unwrap().1;
    let counters = obsidian_vault::relay::commit_counters(&head).unwrap();
    assert!(!counters.is_empty());
    for (device, counter) in counters {
        assert_eq!(
            obsidian_vault::relay::commit_counter(&head, device).unwrap(),
            counter
        );
    }
    assert_eq!(
        obsidian_vault::relay::commit_counter(&head, obsidian_vault::DeviceId([0xaa; 16])).unwrap(),
        0
    );
}

#[test]
fn a_rolled_back_or_rewritten_commit_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let vault = store.create_vault("Calder Works").unwrap();
    store.rename_vault(vault, "Calder Works Ltd").unwrap();
    drop(store);
    let rows = vault_rows(&path, vault);
    assert_eq!(rows.len(), 2);
    let nonce = map_field(&head_field(&path, vault, "meta"), "nonce")
        .as_bytes()
        .unwrap()
        .clone();
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute(
            "DELETE FROM commits WHERE vault_id = ?1 AND seq = 1",
            [vault.0],
        )
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Rollback)
    );
    let mut forged = rows[1].1.clone();
    let at = forged
        .windows(nonce.len())
        .position(|window| window == nonce)
        .unwrap();
    forged[at] ^= 1;
    put_vault_rows(&path, vault, &[rows[0].clone(), (1, forged)]);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    let mut unsigned = rows[1].1.clone();
    unsigned[10] ^= 1;
    put_vault_rows(&path, vault, &[rows[0].clone(), (1, unsigned)]);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    put_vault_rows(&path, vault, &rows);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.vault(vault).unwrap().name(), "Calder Works Ltd");
}

#[cfg(windows)]
#[test]
fn the_vault_file_grants_only_the_current_user_on_windows() {
    let directory = TempDir::new();
    let folder = directory.path("nested").join("obsidian");
    let path = folder.join("vault.sqlite");
    drop(VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).unwrap());
    obsidian_keystore::assert_current_user_dir_dacl(&folder);
    obsidian_keystore::assert_current_user_dacl(&path);
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch("BEGIN IMMEDIATE; DELETE FROM slots;")
        .unwrap();
    let journal = folder.join("vault.sqlite-journal");
    obsidian_keystore::assert_inherited_current_user_dacl(&journal);
    connection.execute_batch("ROLLBACK;").unwrap();
    assert!(!journal.exists());
}

#[cfg(windows)]
#[test]
fn opening_an_existing_vault_restricts_its_directory_on_windows() {
    let directory = TempDir::new();
    let created = directory.path("created").join("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    drop(VaultStore::create(&created, Protection::Device(&device_key)).unwrap());
    let existing = directory.path("existing");
    std::fs::create_dir(&existing).unwrap();
    let moved = existing.join("vault.sqlite");
    std::fs::rename(&created, &moved).unwrap();
    drop(VaultStore::unlock(&moved, Unlock::Device(&device_key)).unwrap());
    obsidian_keystore::assert_current_user_dir_dacl(&existing);
    let child = existing.join("vault.sqlite-wal");
    std::fs::write(&child, b"wal").unwrap();
    obsidian_keystore::assert_inherited_current_user_dacl(&child);
}

#[cfg(unix)]
#[test]
fn the_directory_file_and_journal_are_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let folder = directory.path("nested").join("obsidian");
    let path = folder.join("vault.sqlite");
    drop(VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).unwrap());
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&folder), 0o700);
    assert_eq!(mode(&path), 0o600);
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch("BEGIN IMMEDIATE; DELETE FROM slots;")
        .unwrap();
    let journal = folder.join("vault.sqlite-journal");
    assert_eq!(mode(&journal), 0o600);
    connection.execute_batch("ROLLBACK;").unwrap();
    assert!(!journal.exists());
    assert_eq!(
        VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).err(),
        Some(VaultError::AlreadyExists)
    );
}

fn head_field(
    path: &std::path::Path,
    vault: obsidian_vault::VaultId,
    field: &str,
) -> ciborium::Value {
    let rows = vault_rows(path, vault);
    let commit: ciborium::Value = ciborium::from_reader(&rows[rows.len() - 1].1[..]).unwrap();
    let body = map_field(&commit, "body").as_bytes().unwrap().clone();
    let body: ciborium::Value = ciborium::from_reader(&body[..]).unwrap();
    map_field(&body, field).clone()
}

fn head_device(path: &std::path::Path, vault: obsidian_vault::VaultId) -> obsidian_vault::DeviceId {
    let bytes = head_field(path, vault, "device")
        .as_bytes()
        .unwrap()
        .clone();
    obsidian_vault::DeviceId(bytes.try_into().unwrap())
}

fn map_field<'a>(value: &'a ciborium::Value, name: &str) -> &'a ciborium::Value {
    value
        .as_map()
        .unwrap()
        .iter()
        .find(|(key, _)| key.as_text() == Some(name))
        .map(|(_, value)| value)
        .unwrap()
}

fn vault_rows(path: &std::path::Path, vault: obsidian_vault::VaultId) -> Vec<(i64, Vec<u8>)> {
    rusqlite::Connection::open(path)
        .unwrap()
        .prepare("SELECT seq, data FROM commits WHERE vault_id = ?1 ORDER BY seq")
        .unwrap()
        .query_map([vault.0], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn put_vault_rows(path: &std::path::Path, vault: obsidian_vault::VaultId, rows: &[(i64, Vec<u8>)]) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute("DELETE FROM commits WHERE vault_id = ?1", [vault.0])
        .unwrap();
    for (seq, data) in rows {
        connection
            .execute(
                "INSERT INTO commits (vault_id, seq, data) VALUES (?1, ?2, ?3)",
                rusqlite::params![vault.0, seq, data],
            )
            .unwrap();
    }
}

fn slot(path: &std::path::Path, name: &str) -> Vec<u8> {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("SELECT data FROM slots WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .unwrap()
}

fn put_slot(path: &std::path::Path, name: &str, data: &[u8]) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE slots SET data = ?1 WHERE name = ?2",
            rusqlite::params![data, name],
        )
        .unwrap();
}

fn all_slots(path: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    rusqlite::Connection::open(path)
        .unwrap()
        .prepare("SELECT name, data FROM slots ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn edit_map(
    bytes: &[u8],
    edit: impl FnOnce(&mut Vec<(ciborium::Value, ciborium::Value)>),
) -> Vec<u8> {
    let mut value: ciborium::Value = ciborium::from_reader(bytes).unwrap();
    edit(value.as_map_mut().unwrap());
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

#[test]
fn a_fallback_unlock_keeps_device_unlock_until_re_enrolment() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let first_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&first_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let vault = store.create_vault("Shared").unwrap();
    let enrolled = store.device_id();
    assert!(!store.needs_device_enrolment());
    drop(store);

    let mut fallback = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    assert!(fallback.needs_device_enrolment());
    assert_ne!(fallback.device_id(), enrolled);
    fallback.rename_vault(vault, "Renamed in recovery").unwrap();
    drop(fallback);
    assert!(VaultStore::unlock_methods(&path).unwrap().device);

    let mut device = VaultStore::unlock(&path, Unlock::Device(&first_key)).unwrap();
    assert!(!device.needs_device_enrolment());
    assert_eq!(device.device_id(), enrolled);
    assert_eq!(device.vault(vault).unwrap().name(), "Renamed in recovery");
    device.rename_vault(vault, "Renamed on the device").unwrap();
    assert_eq!(head_device(&path, vault), enrolled);
    drop(device);

    let second_key = MemoryDeviceKey::new();
    let mut fallback = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    fallback
        .set_device_key(&second_key, Some(Unlock::RecoveryKey(&recovery_key)))
        .unwrap();
    assert!(!fallback.needs_device_enrolment());
    let replaced = fallback.device_id();
    assert_ne!(replaced, enrolled);
    drop(fallback);
    assert!(VaultStore::unlock(&path, Unlock::Device(&first_key)).is_err());
    let device = VaultStore::unlock(&path, Unlock::Device(&second_key)).unwrap();
    assert_eq!(device.device_id(), replaced);
    assert_eq!(device.vault(vault).unwrap().name(), "Renamed on the device");
}

#[test]
fn copies_share_a_device_only_when_they_share_the_device_key() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let copy = directory.path("copy.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let vault = store.create_vault("Shared").unwrap();
    let enrolled = store.device_id();
    drop(store);
    std::fs::copy(&path, &copy).unwrap();

    VaultStore::unlock(&path, Unlock::Device(&device_key))
        .unwrap()
        .rename_vault(vault, "Renamed on A")
        .unwrap();
    let first = VaultStore::unlock(&copy, Unlock::RecoveryKey(&recovery_key)).unwrap();
    let mut second = VaultStore::unlock(&copy, Unlock::RecoveryKey(&recovery_key)).unwrap();
    assert!(first.device_id() != second.device_id() && second.device_id() != enrolled);
    second.rename_vault(vault, "Renamed on B").unwrap();
    let recovery_session = second.device_id();
    drop((first, second));
    assert_eq!(head_device(&path, vault), enrolled);
    assert_eq!(head_device(&copy, vault), recovery_session);
    assert_eq!(
        VaultStore::unlock(&copy, Unlock::Device(&device_key))
            .unwrap()
            .device_id(),
        enrolled
    );

    let foreign = vault_rows(&copy, vault);
    let original = vault_rows(&path, vault);
    put_vault_rows(&path, vault, &foreign);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    put_vault_rows(&path, vault, &original);
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
}

#[test]
fn a_grafted_signer_or_restored_old_rows_are_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let vault = store.create_vault("Shared").unwrap();
    drop(store);
    let old_rows = vault_rows(&path, vault);
    let old_account = slot(&path, "account");

    VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key))
        .unwrap()
        .rename_vault(vault, "Renamed in recovery")
        .unwrap();
    let new_rows = vault_rows(&path, vault);
    let new_account = slot(&path, "account");

    put_vault_rows(&path, vault, &old_rows);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).err(),
        Some(VaultError::Rollback)
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Rollback)
    );
    put_vault_rows(&path, vault, &new_rows);

    put_slot(&path, "account", &old_account);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).err(),
        Some(VaultError::Tampered)
    );
    let regenerated = edit_map(&new_account, |map| {
        for (key, value) in map.iter_mut() {
            if key.as_text() == Some("generation") {
                *value = ciborium::Value::Integer(1.into());
            }
        }
    });
    put_slot(&path, "account", &regenerated);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).err(),
        Some(VaultError::Damaged)
    );
    put_slot(&path, "account", &new_account);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.vault(vault).unwrap().name(), "Renamed in recovery");
}

#[test]
fn a_device_unlock_without_the_identity_device_fails_and_keeps_every_slot() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    drop(VaultStore::create(&path, Protection::Device(&device_key)).unwrap());
    let stripped = edit_map(&slot(&path, "identity"), |map| {
        map.retain(|(key, _)| key.as_text() != Some("device"));
    });
    put_slot(&path, "identity", &stripped);
    let before = all_slots(&path);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Malformed)
    );
    assert_eq!(all_slots(&path), before);
    assert!(VaultStore::unlock_methods(&path).unwrap().device);
}

#[cfg(unix)]
#[test]
fn a_read_only_file_still_unlocks_with_every_method() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(b"long master password", Argon2Profile::Constrained, None)
        .unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    drop(store);
    let before = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    for unlock in [
        Unlock::RecoveryKey(&recovery_key),
        Unlock::Password(b"long master password"),
        Unlock::Device(&device_key),
    ] {
        let mut store = VaultStore::unlock(&path, unlock).unwrap();
        assert_eq!(store.item(personal, item).unwrap().item().title(), "GitHub");
        assert_eq!(
            store.rename_vault(personal, "Read only").err(),
            Some(VaultError::Storage)
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn the_argon2_floor_lives_in_the_signed_head_commit() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(b"new standard password", Argon2Profile::Standard, None)
        .unwrap();
    let personal = store.personal_vault();
    drop(store);
    assert_eq!(
        head_field(&path, personal, "argon2").as_text(),
        Some("standard")
    );
    assert!(VaultStore::unlock(&path, Unlock::Password(b"new standard password")).is_ok());
}

#[test]
fn a_password_only_store_keeps_its_device_across_unlocks_and_rotates_it_on_a_password_change() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let created = VaultStore::create(
        &path,
        Protection::Password(b"long master password", Argon2Profile::Constrained),
    )
    .unwrap()
    .device_id();
    for _ in 0..2 {
        let store = VaultStore::unlock(&path, Unlock::Password(b"long master password")).unwrap();
        assert_eq!(store.device_id(), created);
        assert!(!store.needs_device_enrolment());
    }
    let old_file = directory.path("old.sqlite");
    std::fs::copy(&path, &old_file).unwrap();
    let mut store = VaultStore::unlock(&path, Unlock::Password(b"long master password")).unwrap();
    store
        .set_master_password(
            b"another long master password",
            Argon2Profile::Constrained,
            None,
        )
        .unwrap();
    let rotated = store.device_id();
    assert_ne!(rotated, created);
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Password(b"long master password")).is_err());
    let store =
        VaultStore::unlock(&path, Unlock::Password(b"another long master password")).unwrap();
    assert_eq!(store.device_id(), rotated);
    assert!(!store.needs_device_enrolment());
    drop(store);
    let old = VaultStore::unlock(&old_file, Unlock::Password(b"long master password")).unwrap();
    assert_eq!(old.device_id(), created);
    assert_eq!(old.active_devices(), [created]);
    drop(old);
    let current =
        VaultStore::unlock(&path, Unlock::Password(b"another long master password")).unwrap();
    assert_eq!(current.active_devices(), [rotated]);
}

#[test]
fn a_password_change_on_a_device_store_needs_the_device_key_and_rotates_the_identity() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let created = store.device_id();
    store
        .set_master_password(b"long master password", Argon2Profile::Constrained, None)
        .unwrap();
    assert_eq!(store.device_id(), created);
    assert_eq!(
        store
            .set_master_password(
                b"another long master password",
                Argon2Profile::Constrained,
                None
            )
            .err(),
        Some(VaultError::CredentialRequired)
    );
    store
        .set_master_password(
            b"another long master password",
            Argon2Profile::Constrained,
            Some(&device_key),
        )
        .unwrap();
    let rotated = store.device_id();
    assert_ne!(rotated, created);
    drop(store);
    for unlock in [
        Unlock::Device(&device_key),
        Unlock::Password(b"another long master password"),
    ] {
        let store = VaultStore::unlock(&path, unlock).unwrap();
        assert_eq!(store.device_id(), rotated);
        assert!(!store.needs_device_enrolment());
        assert_eq!(store.active_devices(), [rotated]);
    }
}

#[test]
fn a_changed_identity_slot_is_refused_by_every_unlock_method() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(b"long master password", Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    let original = slot(&path, "identity");
    let stripped = edit_map(&original, |map| {
        map.retain(|(key, _)| key.as_text() != Some("device"));
    });
    let renamed = edit_map(&original, |map| {
        for (key, value) in map.iter_mut() {
            if key.as_text() == Some("device") {
                *value = ciborium::Value::Bytes(vec![7; 16]);
            }
        }
    });
    for damaged in [stripped, renamed] {
        put_slot(&path, "identity", &damaged);
        assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_err());
        for unlock in [
            Unlock::RecoveryKey(&recovery_key),
            Unlock::Password(b"long master password"),
        ] {
            assert_eq!(
                VaultStore::unlock(&path, unlock).err(),
                Some(VaultError::Tampered)
            );
        }
    }
    put_slot(&path, "identity", &original);
    assert!(
        !VaultStore::unlock(&path, Unlock::Device(&device_key))
            .unwrap()
            .needs_device_enrolment()
    );
}

#[test]
fn a_stale_second_session_is_refused_instead_of_rewinding_a_head() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let vault = store.create_vault("Shared").unwrap();
    drop(store);
    let mut first = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let mut second = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    first.rename_vault(vault, "Renamed first").unwrap();
    assert_eq!(second.create_vault("Second").err(), Some(VaultError::Stale));
    assert_eq!(
        second.rename_vault(vault, "Renamed second").err(),
        Some(VaultError::Stale)
    );
    drop((first, second));
    for unlock in [
        Unlock::Device(&device_key),
        Unlock::RecoveryKey(&recovery_key),
    ] {
        let store = VaultStore::unlock(&path, unlock).unwrap();
        assert_eq!(store.vault(vault).unwrap().name(), "Renamed first");
        assert_eq!(store.vaults().len(), 2);
    }
}

#[test]
fn reauthentication_checks_every_credential_without_writing() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(b"correct horse battery", Argon2Profile::Constrained, None)
        .unwrap();
    let before = all_slots(&path);
    store.reauthenticate(Unlock::Device(&device_key)).unwrap();
    store
        .reauthenticate(Unlock::RecoveryKey(&recovery_key))
        .unwrap();
    store
        .reauthenticate(Unlock::Password(b"correct horse battery"))
        .unwrap();
    assert!(store.reauthenticate(Unlock::Password(b"wrong")).is_err());
    assert!(
        store
            .reauthenticate(Unlock::Device(&MemoryDeviceKey::new()))
            .is_err()
    );
    let other_key = obsidian_crypto::RecoveryKey::generate().unwrap();
    assert!(
        store
            .reauthenticate(Unlock::RecoveryKey(&other_key))
            .is_err()
    );
    assert_eq!(all_slots(&path), before);
    store.create_vault("Work").unwrap();
}

#[test]
fn reauthentication_refuses_a_credential_for_another_store() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut first = VaultStore::create(
        &directory.path("first.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let mut second = VaultStore::create(
        &directory.path("second.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let first_recovery = first.create_recovery_key().unwrap();
    second.create_recovery_key().unwrap();
    assert!(
        second
            .reauthenticate(Unlock::RecoveryKey(&first_recovery))
            .is_err()
    );
}

#[test]
fn a_device_key_that_does_not_round_trip_is_never_enrolled() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let broken = UnwrapFailsKey(MemoryDeviceKey::new());
    assert_eq!(
        VaultStore::create(&path, Protection::Device(&broken)).err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::DeviceKey))
    );
    assert!(!path.exists());
    let mut store = VaultStore::create(
        &path,
        Protection::Password(b"correct horse battery", Argon2Profile::Constrained),
    )
    .unwrap();
    let before = all_slots(&path);
    assert_eq!(
        store
            .set_device_key(&broken, Some(Unlock::Password(b"correct horse battery")))
            .err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::DeviceKey))
    );
    assert_eq!(all_slots(&path), before);
    assert!(!store.needs_device_enrolment());
    store.create_vault("Work").unwrap();
}

#[test]
fn the_recovery_key_display_state_follows_the_current_key() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    assert!(!store.recovery_key_displayed());
    assert_eq!(
        store.mark_recovery_key_displayed().err(),
        Some(VaultError::NoRecoveryKey)
    );
    let first = store.create_recovery_key().unwrap();
    assert!(!store.recovery_key_displayed());
    store.mark_recovery_key_displayed().unwrap();
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(store.recovery_key_displayed());
    let second = obsidian_crypto::RecoveryKey::generate().unwrap();
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        store.install_recovery_key(&second, false).err(),
        Some(VaultError::InvalidField)
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(store.recovery_key_displayed());
    let third = obsidian_crypto::RecoveryKey::generate().unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&third),
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    assert!(store.recovery_key_displayed());
    drop(store);
    assert!(
        VaultStore::unlock(&path, Unlock::Device(&device_key))
            .unwrap()
            .recovery_key_displayed()
    );
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&first)).is_err());
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&second)).is_err());
    VaultStore::unlock(&path, Unlock::RecoveryKey(&third)).unwrap();
}

#[test]
fn a_legacy_raw_blob_device_slot_is_rejected() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    drop(VaultStore::create(&path, Protection::Device(&device_key)).unwrap());
    let versioned = slot(&path, "device");
    let value: ciborium::Value = ciborium::from_reader(versioned.as_slice()).unwrap();
    let raw_blob = value
        .as_map()
        .unwrap()
        .iter()
        .find(|(key, _)| key.as_text() == Some("blob"))
        .and_then(|(_, blob)| blob.as_bytes())
        .unwrap()
        .clone();
    put_slot(&path, "device", &raw_blob);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Malformed)
    );
    put_slot(&path, "device", &versioned);
    VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
}

fn damage_first_record(path: &std::path::Path) {
    let connection = rusqlite::Connection::open(path).unwrap();
    let envelope: Vec<u8> = connection
        .query_row("SELECT envelope FROM records LIMIT 1", [], |row| row.get(0))
        .unwrap();
    let mut damaged = envelope.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    connection
        .execute(
            "UPDATE records SET envelope = ?1 WHERE envelope = ?2",
            rusqlite::params![damaged, envelope],
        )
        .unwrap();
}

#[test]
fn a_damaged_vault_is_told_apart_from_a_wrong_credential() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(b"correct horse battery", Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    let wrong = VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"wrong horse battery")).err(),
        Some(wrong)
    );
    assert_eq!(
        VaultStore::unlock(
            &path,
            Unlock::RecoveryKey(&obsidian_crypto::RecoveryKey::generate().unwrap())
        )
        .err(),
        Some(wrong)
    );
    damage_first_record(&path);
    for unlock in [
        Unlock::Device(&device_key),
        Unlock::RecoveryKey(&recovery_key),
        Unlock::Password(b"correct horse battery"),
    ] {
        assert_eq!(
            VaultStore::unlock(&path, unlock).err(),
            Some(VaultError::Tampered)
        );
    }
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"wrong horse battery")).err(),
        Some(wrong)
    );
}

#[test]
fn a_selection_is_deleted_forever_together_or_not_at_all() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let client = store.create_vault("Calder Works").unwrap();
    let first = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    let second = added(
        store
            .add_item(client, otp("Namecheap", "luna", SECRET))
            .unwrap(),
    );
    let live = added(
        store
            .add_item(personal, otp("Stripe", "luna", SECRET))
            .unwrap(),
    );
    store.trash_item(personal, first).unwrap();
    store.trash_item(client, second).unwrap();
    assert_eq!(
        store
            .delete_forever_selection(&[(personal, first), (client, second), (personal, live)])
            .err(),
        Some(VaultError::NotTrashed)
    );
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.trash().len(), 2);
    store
        .delete_forever_selection(&[(personal, first), (client, second), (personal, first)])
        .unwrap();
    drop(store);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(store.trash().is_empty());
    assert_eq!(
        store.item(personal, first).err(),
        Some(VaultError::NotFound)
    );
    assert_eq!(store.item(client, second).err(), Some(VaultError::NotFound));
    assert!(store.item(personal, live).is_ok());
}

#[test]
fn a_move_to_another_vault_can_land_in_one_of_its_folders() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let client = store.create_vault("Calder Works").unwrap();
    let home = store.create_folder(personal, "Home", None).unwrap();
    let ci = store.create_folder(client, "CI", None).unwrap();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    store
        .edit_item(personal, item, RecordEdit::Folder(Some(home)))
        .unwrap();
    assert_eq!(
        store
            .move_item_to_vault(personal, item, client, Some(home))
            .err(),
        Some(VaultError::NotFound)
    );
    assert_eq!(store.item_folder(personal, item).unwrap(), Some(home));
    let moved = store
        .move_item_to_vault(personal, item, client, Some(ci))
        .unwrap();
    assert_eq!(
        store
            .move_item_to_vault(client, moved, client, None)
            .unwrap(),
        moved
    );
    assert_eq!(store.item_folder(client, moved).unwrap(), None);
    store
        .move_item_to_vault(client, moved, client, Some(ci))
        .unwrap();
    drop(store);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.item(personal, item).err(), Some(VaultError::NotFound));
    assert_eq!(store.item_folder(client, moved).unwrap(), Some(ci));
}

fn normalization_case(name: &str) -> Vec<u8> {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../spec/vectors/vault/password-normalization.json"
    ))
    .unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    hex::decode(case["password_hex"].as_str().unwrap()).unwrap()
}

#[test]
fn canonically_and_compatibility_equivalent_passwords_open_the_same_store() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let (composed, decomposed) = (normalization_case("nfc"), normalization_case("nfd"));
    assert_ne!(composed, decomposed);
    let store = VaultStore::create(
        &path,
        Protection::Password(&composed, Argon2Profile::Constrained),
    )
    .unwrap();
    let backup = store
        .create_backup(
            obsidian_vault::BackupProtection::Password(&decomposed),
            None,
        )
        .unwrap();
    store.reauthenticate(Unlock::Password(&decomposed)).unwrap();
    drop(store);
    for password in [&composed, &decomposed] {
        assert!(VaultStore::unlock(&path, Unlock::Password(password)).is_ok());
        assert!(
            obsidian_vault::BackupFile::from_bytes(&backup)
                .unwrap()
                .open(obsidian_vault::BackupUnlock::Password(password))
                .is_ok()
        );
    }
    let compatibility = normalization_case("compatibility_folded");
    let device_key = MemoryDeviceKey::new();
    let other = directory.path("other.sqlite");
    let mut store = VaultStore::create(&other, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(&compatibility, Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    assert!(VaultStore::unlock(&other, Unlock::Password(&compatibility)).is_ok());
    assert!(VaultStore::unlock(&other, Unlock::Password(b"five fullwidth words")).is_ok());
    assert_eq!(
        VaultStore::unlock(&other, Unlock::Password(b"five fullwidth word")).err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
}

#[test]
fn display_text_with_bidirectional_or_invisible_characters_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let folder = store.create_folder(personal, "Work", None).unwrap();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    for spoofed in [
        "moc.buhtig\u{202E}",
        "Git\u{200B}Hub",
        "\u{2066}GitHub\u{2069}",
    ] {
        assert_eq!(
            store.create_vault(spoofed).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            store.rename_folder(personal, folder, spoofed).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            store
                .edit_item(personal, item, RecordEdit::Tags(vec![spoofed.to_owned()]))
                .err(),
            Some(VaultError::InvalidField)
        );
    }
    store
        .edit_item(
            personal,
            item,
            RecordEdit::Tags(vec!["GitHub (work)".to_owned()]),
        )
        .unwrap();
}

#[cfg(unix)]
#[test]
fn a_store_that_other_users_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let folder = directory.path("app");
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    drop(VaultStore::create(&path, Protection::Device(&device_key)).unwrap());
    let set = |path: &std::path::Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for (file, folder_mode) in [
        (0o666, 0o700),
        (0o620, 0o700),
        (0o602, 0o700),
        (0o600, 0o777),
        (0o600, 0o1777),
    ] {
        set(&path, file);
        set(&folder, folder_mode);
        assert_eq!(
            VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
            Some(VaultError::InsecurePermissions),
            "{file:o} {folder_mode:o}"
        );
    }
    for (file, folder_mode) in [(0o600, 0o700), (0o644, 0o771), (0o400, 0o755)] {
        set(&path, file);
        set(&folder, folder_mode);
        assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
    }
    set(&path, 0o600);
}

#[cfg(unix)]
#[test]
fn a_store_is_never_created_where_other_users_can_write() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new();
    let shared = directory.path("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let path = shared.join("vault.sqlite");
    assert_eq!(
        VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).err(),
        Some(VaultError::InsecurePermissions)
    );
    assert!(!path.exists());
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(VaultStore::create(&path, Protection::Device(&MemoryDeviceKey::new())).is_ok());
}

#[test]
fn a_never_synced_vault_at_the_item_limit_can_still_reorder_and_edit() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let mut ids = Vec::new();
    for chunk_start in (0..obsidian_vault::MAX_VAULT_ITEMS).step_by(2000) {
        let chunk_end = (chunk_start + 2000).min(obsidian_vault::MAX_VAULT_ITEMS);
        let records = (chunk_start..chunk_end)
            .map(|index| {
                let mut secret = [0u8; 20];
                secret[..8].copy_from_slice(&(index as u64).to_be_bytes());
                obsidian_vault::Record::new(otp("Issuer", &format!("user{index}"), &secret), 1)
            })
            .collect();
        ids.extend(
            store
                .import_items(personal, records, None, &mut |_, _| {})
                .unwrap(),
        );
    }
    assert_eq!(ids.len(), obsidian_vault::MAX_VAULT_ITEMS);
    let last = store.items(personal).unwrap().last().unwrap().0;
    store.reorder_item(personal, last, 0).unwrap();
    store
        .edit_item(
            personal,
            ids[0],
            RecordEdit::Tags(vec!["renamed".to_owned()]),
        )
        .unwrap();
}
