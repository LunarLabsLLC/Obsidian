mod support;

use obsidian_vault::{Protection, Unlock, VaultStore};
use support::{CountingKey, TempDir};

#[test]
fn every_device_unlock_and_reauthentication_is_one_platform_call() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = CountingKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&key)).unwrap();
    assert_eq!(key.take(), (1, 1));
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    for _ in 0..2 {
        let store = VaultStore::unlock(&path, Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (0, 1));
        assert!(!store.needs_device_enrolment());
        store.reauthenticate(Unlock::Device(&key)).unwrap();
        assert_eq!(key.take(), (0, 1));
    }

    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    assert_eq!(key.take(), (0, 0));
    let fresh = CountingKey::new();
    store
        .set_device_key(&fresh, Some(Unlock::RecoveryKey(&recovery_key)))
        .unwrap();
    assert_eq!(fresh.take(), (1, 1));
    drop(store);
    VaultStore::unlock(&path, Unlock::Device(&fresh)).unwrap();
    assert_eq!(fresh.take(), (0, 1));

    let connection = rusqlite::Connection::open(&path).unwrap();
    let identity: Vec<u8> = connection
        .query_row(
            "SELECT data FROM slots WHERE name = 'identity'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let identity: ciborium::Value = ciborium::from_reader(identity.as_slice()).unwrap();
    let fields: Vec<_> = identity
        .as_map()
        .unwrap()
        .iter()
        .map(|(name, _)| name.as_text().unwrap().to_owned())
        .collect();
    assert_eq!(fields, ["device"]);
}

#[test]
fn enrolling_over_an_existing_device_slot_needs_a_credential() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(
            b"correct horse battery",
            obsidian_crypto::Argon2Profile::Constrained,
        ),
    )
    .unwrap();
    let first = CountingKey::new();
    assert_eq!(
        store.set_device_key(&first, None).err(),
        Some(obsidian_vault::VaultError::CredentialRequired)
    );
    store
        .set_device_key(&first, Some(Unlock::Password(b"correct horse battery")))
        .unwrap();
    let second = CountingKey::new();
    assert_eq!(
        store.set_device_key(&second, None).err(),
        Some(obsidian_vault::VaultError::CredentialRequired)
    );
    assert_eq!(second.take(), (0, 0));
    store
        .set_device_key(&second, Some(Unlock::Password(b"correct horse battery")))
        .unwrap();
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Device(&second)).is_ok());
    assert!(VaultStore::unlock(&path, Unlock::Device(&first)).is_err());
}
