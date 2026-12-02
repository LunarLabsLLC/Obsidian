mod support;

use obsidian_crypto::{Argon2Profile, RecoveryKey};
use obsidian_vault::{
    AddOutcome, EntryEdit, ItemId, Protection, Rotation, RotationPassword, RotationRecovery,
    Unlock, VaultError, VaultId, VaultStore,
};
use rusqlite::{Connection, params};
use support::{MemoryDeviceKey, TempDir, otp};

const PASSWORD: &[u8] = b"long master password";

type Row = (i64, Vec<u8>, Vec<u8>);
type Slots = Vec<(&'static str, Option<Vec<u8>>)>;

fn added(outcome: AddOutcome) -> ItemId {
    match outcome {
        AddOutcome::Added(id) => id,
        other => panic!("not added: {other:?}"),
    }
}

fn open(path: &std::path::Path) -> Connection {
    Connection::open(path).unwrap()
}

fn record(path: &std::path::Path, vault: VaultId, item: ItemId) -> Row {
    open(path)
        .query_row(
            "SELECT version, wrapped_key, envelope FROM records WHERE vault_id = ?1 AND item_id = ?2",
            params![vault.0, item.0],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

fn put_record(path: &std::path::Path, vault: VaultId, item: ItemId, row: &Row) {
    open(path)
        .execute(
            "INSERT OR REPLACE INTO records (vault_id, item_id, version, wrapped_key, envelope)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![vault.0, item.0, row.0, row.1, row.2],
        )
        .unwrap();
}

fn delete_row(path: &std::path::Path, table: &str, vault: VaultId, item: ItemId) -> usize {
    open(path)
        .execute(
            &format!("DELETE FROM {table} WHERE vault_id = ?1 AND item_id = ?2"),
            params![vault.0, item.0],
        )
        .unwrap()
}

fn slot(path: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    open(path)
        .query_row("SELECT data FROM slots WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .ok()
}

fn put_slot(path: &std::path::Path, name: &str, data: Option<&[u8]>) {
    let connection = open(path);
    match data {
        Some(data) => connection
            .execute(
                "INSERT OR REPLACE INTO slots (name, data) VALUES (?1, ?2)",
                params![name, data],
            )
            .unwrap(),
        None => connection
            .execute("DELETE FROM slots WHERE name = ?1", [name])
            .unwrap(),
    };
}

fn registry(path: &std::path::Path) -> Vec<Vec<u8>> {
    open(path)
        .prepare("SELECT entry FROM registry ORDER BY seq")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn field<'a>(value: &'a ciborium::Value, name: &str) -> Option<&'a ciborium::Value> {
    value
        .as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some(name))
        .map(|(_, value)| value)
}

fn active_devices(path: &std::path::Path) -> usize {
    let mut active = std::collections::BTreeSet::new();
    for entry in registry(path) {
        let entry: ciborium::Value = ciborium::from_reader(&entry[..]).unwrap();
        let body: ciborium::Value =
            ciborium::from_reader(&field(&entry, "body").unwrap().as_bytes().unwrap()[..]).unwrap();
        let fields = field(&body, "body").unwrap();
        let id = |name| field(fields, name).unwrap().as_bytes().unwrap().clone();
        match field(&body, "type").unwrap().as_text().unwrap() {
            "genesis" | "add-device" => {
                active.insert(id("device"));
            }
            "replace-device" => {
                active.remove(&id("old"));
            }
            "revoke-device" => {
                active.remove(&id("device"));
            }
            _ => {}
        }
    }
    active.len()
}

#[test]
fn a_single_entry_rolled_back_to_an_older_row_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", b"first seed bytes"), false)
            .unwrap(),
    );
    drop(store);
    let old = record(&path, personal, item);
    let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    store
        .edit_entry(personal, item, EntryEdit::Name(Some("Renamed".to_owned())))
        .unwrap();
    drop(store);
    let current = record(&path, personal, item);
    put_record(&path, personal, item, &old);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(PASSWORD)).err(),
        Some(VaultError::Tampered)
    );
    put_record(&path, personal, item, &current);
    let store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.entry(personal, item).unwrap().name(), Some("Renamed"));
}

#[test]
fn a_deleted_entry_row_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = store.personal_vault();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", b"first seed bytes"), false)
            .unwrap(),
    );
    drop(store);
    let row = record(&path, personal, item);
    assert_eq!(delete_row(&path, "records", personal, item), 1);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    put_record(&path, personal, item, &row);
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
}

#[test]
fn an_entry_deleted_forever_cannot_be_brought_back() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let personal = store.personal_vault();
    let kept = added(
        store
            .add_entry(personal, otp("GitHub", "luna", b"first seed bytes"), false)
            .unwrap(),
    );
    let removed = added(
        store
            .add_entry(personal, otp("GitLab", "luna", b"second seed bytes"), false)
            .unwrap(),
    );
    drop(store);
    let old = record(&path, personal, removed);
    let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    store.trash_entry(personal, removed).unwrap();
    store.delete_forever(personal, removed).unwrap();
    drop(store);
    put_record(&path, personal, removed, &old);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(PASSWORD)).err(),
        Some(VaultError::Tampered)
    );
    assert_eq!(delete_row(&path, "tombstones", personal, removed), 1);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(PASSWORD)).err(),
        Some(VaultError::Tampered)
    );
    assert_eq!(delete_row(&path, "records", personal, removed), 1);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(PASSWORD)).err(),
        Some(VaultError::Tampered)
    );
    let bytes = std::fs::read(&path).unwrap();
    for secret in [
        &b"first seed bytes"[..],
        &b"second seed bytes"[..],
        b"GitHub",
        b"luna",
    ] {
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
    }
    let _ = kept;
}

#[test]
fn a_deleted_item_id_can_be_used_again_with_a_higher_version() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    let item = added(
        store
            .add_entry(personal, otp("GitHub", "luna", b"first seed bytes"), false)
            .unwrap(),
    );
    let moved = store
        .move_entry_to_vault(personal, item, work, None)
        .unwrap();
    assert_eq!(moved, item);
    let back = store
        .move_entry_to_vault(work, item, personal, None)
        .unwrap();
    assert_eq!(back, item);
    drop(store);
    let store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.entry(personal, item).unwrap().account(), "luna");
    assert!(store.entry(work, item).is_err());
    assert!(record(&path, personal, item).0 > 1);
}

fn rotated_store(
    path: &std::path::Path,
    device_key: &MemoryDeviceKey,
) -> (RecoveryKey, RecoveryKey, Slots) {
    let mut store = VaultStore::create(path, Protection::Device(device_key)).unwrap();
    let old_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(
            b"old master password here",
            Argon2Profile::Constrained,
            None,
        )
        .unwrap();
    drop(store);
    let old_slots = [
        "recovery",
        "recovery-public",
        "backup-auth",
        "recovery-displayed",
        "password",
    ]
    .into_iter()
    .map(|name| (name, slot(path, name)))
    .collect();
    let mut store = VaultStore::unlock(path, Unlock::Device(device_key)).unwrap();
    let new_key = RecoveryKey::generate().unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&new_key),
            device_key: Some(device_key),
            password: Some(RotationPassword::New(
                b"new master password here",
                Argon2Profile::Constrained,
            )),
        })
        .unwrap();
    let personal = store.personal_vault();
    added(
        store
            .add_entry(
                personal,
                otp("GitHub", "after", b"added after rotation"),
                false,
            )
            .unwrap(),
    );
    drop(store);
    (old_key, new_key, old_slots)
}

#[test]
fn old_recovery_and_password_slots_restored_into_the_current_file_are_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (old_key, new_key, old_slots) = rotated_store(&path, &device_key);
    let wrong = Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt));
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&old_key)).err(),
        wrong
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"old master password here")).err(),
        wrong
    );
    let current: Vec<_> = old_slots
        .iter()
        .map(|(name, _)| (*name, slot(&path, name)))
        .collect();
    let restore = |slots: &[(&'static str, Option<Vec<u8>>)]| {
        for (name, data) in slots {
            put_slot(&path, name, data.as_deref());
        }
    };
    let mut cases: Vec<Slots> = old_slots.iter().map(|old| vec![old.clone()]).collect();
    cases.push(old_slots.clone());
    for case in &cases {
        restore(case);
        for unlock in [
            Unlock::RecoveryKey(&old_key),
            Unlock::RecoveryKey(&new_key),
            Unlock::Password(b"old master password here"),
            Unlock::Password(b"new master password here"),
            Unlock::Device(&device_key),
        ] {
            let result = VaultStore::unlock(&path, unlock).err();
            assert!(
                matches!(
                    result,
                    Some(VaultError::Tampered | VaultError::Damaged)
                        | Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
                ),
                "{case:?}: {result:?}"
            );
        }
        assert!(matches!(
            VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
            Some(VaultError::Tampered | VaultError::Damaged)
        ));
        if case.len() == 1 && case[0].0 == "backup-auth" {
            assert_eq!(
                VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
                Some(VaultError::Tampered)
            );
            assert_eq!(
                VaultStore::unlock(&path, Unlock::RecoveryKey(&new_key)).err(),
                Some(VaultError::Tampered)
            );
            assert_eq!(
                VaultStore::unlock(&path, Unlock::Password(b"new master password here")).err(),
                Some(VaultError::Tampered)
            );
        }
        restore(&current);
    }
    restore(&old_slots);
    assert!(matches!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&old_key)).err(),
        Some(VaultError::Tampered | VaultError::Damaged)
    ));
    assert!(matches!(
        VaultStore::unlock(&path, Unlock::Password(b"old master password here")).err(),
        Some(VaultError::Tampered | VaultError::Damaged)
    ));
    restore(&current);
    let store = VaultStore::unlock(&path, Unlock::RecoveryKey(&new_key)).unwrap();
    assert_eq!(store.entries(store.personal_vault()).unwrap().len(), 1);
}

#[test]
fn an_old_or_removed_password_identity_slot_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(b"old master password here", Argon2Profile::Constrained),
    )
    .unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let old: Vec<_> = ["password", "password-identity"]
        .into_iter()
        .map(|name| (name, slot(&path, name)))
        .collect();
    let mut store =
        VaultStore::unlock(&path, Unlock::Password(b"old master password here")).unwrap();
    store
        .set_master_password(
            b"new master password here",
            Argon2Profile::Constrained,
            None,
        )
        .unwrap();
    drop(store);
    let current: Vec<_> = old
        .iter()
        .map(|(name, _)| (*name, slot(&path, name)))
        .collect();
    assert_ne!(current, old);
    let mut cases: Vec<Slots> = old.iter().map(|old| vec![old.clone()]).collect();
    cases.push(old.clone());
    cases.push(vec![("password-identity", None)]);
    for case in &cases {
        for (name, data) in case {
            put_slot(&path, name, data.as_deref());
        }
        for unlock in [
            Unlock::Password(b"old master password here"),
            Unlock::Password(b"new master password here"),
            Unlock::RecoveryKey(&recovery_key),
        ] {
            let result = VaultStore::unlock(&path, unlock).err();
            assert!(
                result == Some(VaultError::Tampered)
                    || result == Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
                    || result == Some(VaultError::Damaged),
                "{case:?}: {result:?}"
            );
        }
        assert_eq!(
            VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered),
            "{case:?}"
        );
        for (name, data) in &current {
            put_slot(&path, name, data.as_deref());
        }
    }
    assert!(VaultStore::unlock(&path, Unlock::Password(b"new master password here")).is_ok());
}

#[test]
fn a_removed_or_added_bound_slot_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (_, new_key, _) = rotated_store(&path, &device_key);
    for name in [
        "password",
        "recovery",
        "recovery-public",
        "backup-auth",
        "recovery-displayed",
        "identity",
    ] {
        let data = slot(&path, name);
        put_slot(&path, name, None);
        assert!(
            VaultStore::unlock(&path, Unlock::Device(&device_key)).is_err(),
            "{name}"
        );
        assert!(
            VaultStore::unlock(&path, Unlock::RecoveryKey(&new_key)).is_err(),
            "{name}"
        );
        put_slot(&path, name, data.as_deref());
    }
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(b"new master password here")).err(),
        None
    );
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let other = directory.path("other.sqlite");
    let mut donor = VaultStore::create(&other, Protection::Device(&device_key)).unwrap();
    donor
        .set_master_password(b"a donor master password", Argon2Profile::Constrained, None)
        .unwrap();
    drop(donor);
    put_slot(&path, "password", slot(&other, "password").as_deref());
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    put_slot(&path, "password", None);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).is_ok());
}

#[test]
fn a_rewritten_dropped_or_extra_registry_entry_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store.create_recovery_key().unwrap();
    let work = store.create_vault("Work").unwrap();
    drop(store);
    let entries = registry(&path);
    assert!(entries.len() >= 4);
    let last = i64::try_from(entries.len() - 1).unwrap();
    let connection = open(&path);
    connection
        .execute("DELETE FROM registry WHERE seq = ?1", [last])
        .unwrap();
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Rollback)
    );
    let mut forged = entries[entries.len() - 1].clone();
    let at = forged.len() - 10;
    forged[at] ^= 1;
    connection
        .execute(
            "INSERT INTO registry (seq, entry) VALUES (?1, ?2)",
            params![last, forged],
        )
        .unwrap();
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_err());
    connection
        .execute(
            "UPDATE registry SET entry = ?1 WHERE seq = ?2",
            params![entries[entries.len() - 1], last],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO registry (seq, entry) VALUES (?1, ?2)",
            params![last + 1, entries[entries.len() - 1]],
        )
        .unwrap();
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_err());
    connection
        .execute("DELETE FROM registry WHERE seq = ?1", [last + 1])
        .unwrap();
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(store.vault(work).is_some());
}

#[test]
fn a_hidden_vault_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let work = store.create_vault("Work").unwrap();
    added(
        store
            .add_entry(work, otp("Cloud", "ops", b"a seed in work"), false)
            .unwrap(),
    );
    drop(store);
    let connection = open(&path);
    for table in ["commits", "records"] {
        connection
            .execute(
                &format!("DELETE FROM {table} WHERE vault_id = ?1"),
                [work.0],
            )
            .unwrap();
    }
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Rollback)
    );
}

#[test]
fn a_recovery_key_unlock_enrols_without_a_second_credential_and_others_reauthenticate() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let lost_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&lost_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    {
        let replacement = MemoryDeviceKey::new();
        let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        assert!(store.needs_device_enrolment());
        let session = store.device_id();
        assert_eq!(
            store
                .set_device_key(
                    &replacement,
                    Some(Unlock::Password(b"not the password at all"))
                )
                .err(),
            Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
        );
        assert!(store.needs_device_enrolment());
        store.set_device_key(&replacement, None).unwrap();
        assert!(!store.needs_device_enrolment());
        assert_eq!(store.device_id(), session);
        drop(store);
        let mut store = VaultStore::unlock(&path, Unlock::Device(&replacement)).unwrap();
        assert_eq!(store.device_id(), session);
        let another = MemoryDeviceKey::new();
        assert_eq!(
            store.set_device_key(&another, None).err(),
            Some(VaultError::CredentialRequired)
        );
        assert_eq!(
            store
                .set_device_key(&another, Some(Unlock::Password(b"not the password at all")))
                .err(),
            Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
        );
        store
            .set_device_key(&another, Some(Unlock::Password(PASSWORD)))
            .unwrap();
        assert_ne!(store.device_id(), session);
        drop(store);
        assert!(VaultStore::unlock(&path, Unlock::Device(&replacement)).is_err());
        assert!(VaultStore::unlock(&path, Unlock::Device(&lost_key)).is_err());
        assert!(VaultStore::unlock(&path, Unlock::Device(&another)).is_ok());
        assert_eq!(active_devices(&path), 2);
    }
}

#[test]
fn the_master_password_re_enrols_a_device_store_whose_device_key_is_lost() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let lost_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&lost_key)).unwrap();
    store.create_recovery_key().unwrap();
    store
        .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    let created = store.device_id();
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.device_id(), created);
    assert!(!store.needs_device_enrolment());
    assert!(!store.is_read_only());
    store.create_vault("Work").unwrap();
    let replacement = MemoryDeviceKey::new();
    assert_eq!(
        store.set_device_key(&replacement, None).err(),
        Some(VaultError::CredentialRequired)
    );
    assert_eq!(
        store
            .set_device_key(
                &replacement,
                Some(Unlock::Password(b"not the password at all"))
            )
            .err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
    store
        .set_device_key(&replacement, Some(Unlock::Password(PASSWORD)))
        .unwrap();
    let rotated = store.device_id();
    assert_ne!(rotated, created);
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Device(&lost_key)).is_err());
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&replacement))
            .unwrap()
            .device_id(),
        rotated
    );
    let store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.device_id(), rotated);
    assert!(!store.is_read_only());
    assert_eq!(active_devices(&path), 1);
}

#[test]
fn a_password_unlock_stays_read_only_only_when_no_password_identity_names_the_device() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let lost_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&lost_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    store
        .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    let replacement = MemoryDeviceKey::new();
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    store.set_device_key(&replacement, None).unwrap();
    drop(store);
    assert!(slot(&path, "password-identity").is_none());
    let before = std::fs::read(&path).unwrap();
    let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert!(store.is_read_only());
    for credential in [None, Some(Unlock::Password(PASSWORD))] {
        assert_eq!(
            store
                .set_device_key(&MemoryDeviceKey::new(), credential)
                .err(),
            Some(VaultError::NotEnrolled)
        );
    }
    assert_eq!(
        store.create_vault("Work").err(),
        Some(VaultError::NotEnrolled)
    );
    drop(store);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let mut store = VaultStore::unlock(&path, Unlock::Device(&replacement)).unwrap();
    assert_eq!(
        store
            .keep_password_identity(b"not the password at all")
            .err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
    store.keep_password_identity(PASSWORD).unwrap();
    let device = store.device_id();
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.device_id(), device);
    store.create_vault("Work").unwrap();
    assert_eq!(active_devices(&path), 2);
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: Some(&replacement),
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    drop(store);
    assert_eq!(active_devices(&path), 1);
}

#[test]
fn repeated_password_unlocks_keep_the_active_device_set_bounded() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let store = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let personal = store.personal_vault();
    drop(store);
    for round in 0..60 {
        let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
        store
            .rename_vault(personal, &format!("Personal {round}"))
            .unwrap();
    }
    assert_eq!(active_devices(&path), 1);

    let device_key = MemoryDeviceKey::new();
    let path = directory.path("device.sqlite");
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    for round in 0..3 {
        let mut store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
        store
            .rename_vault(store.personal_vault(), &format!("Personal {round}"))
            .unwrap();
    }
    assert_eq!(active_devices(&path), 1);
    assert!(
        !VaultStore::unlock(&path, Unlock::Device(&device_key))
            .unwrap()
            .needs_device_enrolment()
    );
}

#[test]
fn a_pending_recovery_key_waits_in_the_store_and_cannot_come_back_after_confirming() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = RecoveryKey::generate().unwrap();
    assert_eq!(store.confirm_recovery_key(), Err(VaultError::NoRecoveryKey));
    store.install_pending_recovery_key(&recovery_key).unwrap();
    assert!(!store.recovery_key_displayed());
    drop(store);
    assert!(
        !VaultStore::unlock_methods(&path)
            .unwrap()
            .recovery_key_saved
    );
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let pending = store.pending_recovery_key().unwrap().unwrap();
    assert_eq!(*pending.encode(), *recovery_key.encode());
    let held = slot(&path, "recovery-pending").unwrap();
    store.confirm_recovery_key().unwrap();
    assert!(store.recovery_key_displayed());
    assert!(store.pending_recovery_key().unwrap().is_none());
    assert_eq!(slot(&path, "recovery-pending"), None);
    assert_eq!(store.confirm_recovery_key(), Err(VaultError::NotFound));
    drop(store);
    assert!(
        VaultStore::unlock_methods(&path)
            .unwrap()
            .recovery_key_saved
    );
    put_slot(&path, "recovery-pending", Some(&held));
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).err(),
        Some(VaultError::Tampered)
    );
    put_slot(&path, "recovery-pending", None);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert!(store.recovery_key_displayed());
}

#[test]
fn a_discarded_or_replaced_pending_recovery_key_leaves_no_slot() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .install_pending_recovery_key(&RecoveryKey::generate().unwrap())
        .unwrap();
    store.discard_pending_recovery_key().unwrap();
    assert_eq!(slot(&path, "recovery-pending"), None);
    assert!(!store.recovery_key_displayed());
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        store
            .install_pending_recovery_key(&RecoveryKey::generate().unwrap())
            .err(),
        Some(VaultError::InvalidField)
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_ok());
}

#[test]
fn a_pending_slot_from_another_key_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let first = RecoveryKey::generate().unwrap();
    store.install_pending_recovery_key(&first).unwrap();
    let stale = slot(&path, "recovery-pending").unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&RecoveryKey::generate().unwrap()),
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    drop(store);
    put_slot(&path, "recovery-pending", Some(&stale));
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );
}
