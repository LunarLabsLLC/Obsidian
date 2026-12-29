mod support;

use std::path::Path;

use obsidian_account::SecretKey;
use obsidian_crypto::{Argon2Profile, RecoveryKey};
use obsidian_vault::{AccountCredential, Protection, Unlock, VaultError, VaultStore};
use support::{CountingKey, MemoryDeviceKey, TempDir};

const PASSWORD: &[u8] = b"correct horse battery";
const NEW_PASSWORD: &[u8] = b"another long master password";

fn slots(path: &Path) -> Vec<(String, Vec<u8>)> {
    rusqlite::Connection::open(path)
        .unwrap()
        .prepare("SELECT name, data FROM slots ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn with_both(path: &Path, device_key: &MemoryDeviceKey) -> (VaultStore, RecoveryKey) {
    let protection = Protection::Password(PASSWORD, Argon2Profile::Constrained);
    let mut store = VaultStore::create(path, protection).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store
        .set_device_key(device_key, Some(Unlock::Password(PASSWORD)))
        .unwrap();
    (store, recovery_key)
}

fn assert_opens_enrolled(path: &Path, unlock: Unlock<'_>) {
    let mut store = VaultStore::unlock(path, unlock).unwrap();
    assert!(!store.needs_device_enrolment());
    store.create_vault("Work").unwrap();
}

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

#[test]
fn a_removed_device_slot_opens_nothing_and_retires_the_identity_it_held() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let copy = directory.path("copy.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (mut store, recovery_key) = with_both(&path, &device_key);
    let sealed = store.device_id();
    std::fs::copy(&path, &copy).unwrap();

    store
        .remove_device_key(&Unlock::Password(PASSWORD))
        .unwrap();
    assert_ne!(store.device_id(), sealed);
    assert!(!store.needs_device_enrolment());
    store
        .remove_device_key(&Unlock::RecoveryKey(&recovery_key))
        .unwrap();
    drop(store);

    let methods = VaultStore::unlock_methods(&path).unwrap();
    assert!(!methods.device && methods.password && methods.recovery_key);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Device(&device_key)).err(),
        Some(VaultError::NotFound)
    );
    assert_opens_enrolled(&path, Unlock::Password(PASSWORD));
    let store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    assert!(!store.active_devices().contains(&sealed));
    drop(store);

    let earlier = VaultStore::unlock(&copy, Unlock::Device(&device_key)).unwrap();
    assert_eq!(earlier.device_id(), sealed);
}

#[test]
fn a_refused_removal_changes_nothing() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (mut store, _) = with_both(&path, &device_key);
    let other = RecoveryKey::generate().unwrap();
    let before = slots(&path);
    assert_eq!(
        store.remove_device_key(&Unlock::Device(&device_key)).err(),
        Some(VaultError::CredentialRequired)
    );
    for wrong in [
        Unlock::Password(b"wrong horse battery"),
        Unlock::RecoveryKey(&other),
    ] {
        assert!(store.remove_device_key(&wrong).is_err());
    }
    assert_eq!(slots(&path), before);
    drop(store);
    assert_opens_enrolled(&path, Unlock::Device(&device_key));
}

#[test]
fn a_store_without_a_master_password_keeps_its_device_slot() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let before = slots(&path);
    for session in [
        Unlock::Device(&device_key),
        Unlock::RecoveryKey(&recovery_key),
    ] {
        let mut store = VaultStore::unlock(&path, session).unwrap();
        for credential in [
            Unlock::RecoveryKey(&recovery_key),
            Unlock::Password(PASSWORD),
        ] {
            assert_eq!(
                store.remove_device_key(&credential).err(),
                Some(VaultError::NoMasterPassword)
            );
        }
    }
    assert_eq!(slots(&path), before);
}

#[test]
fn the_recovery_key_never_drops_the_only_seal_of_the_identity_in_use() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (store, recovery_key) = with_both(&path, &MemoryDeviceKey::new());
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    store.set_device_key(&device_key, None).unwrap();
    drop(store);
    assert!(
        slots(&path)
            .iter()
            .all(|(name, _)| name != "password-identity")
    );

    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let before = slots(&path);
    assert_eq!(
        store
            .remove_device_key(&Unlock::RecoveryKey(&recovery_key))
            .err(),
        Some(VaultError::NoMasterPassword)
    );
    assert_eq!(slots(&path), before);
    store
        .remove_device_key(&Unlock::Password(PASSWORD))
        .unwrap();
    drop(store);
    assert_opens_enrolled(&path, Unlock::Password(PASSWORD));
}

#[test]
fn a_forgotten_password_is_replaced_once_the_lost_device_key_is_removed() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let lost = MemoryDeviceKey::new();
    let (store, recovery_key) = with_both(&path, &lost);
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    let change = |store: &mut VaultStore| {
        store.set_master_password(NEW_PASSWORD, Argon2Profile::Constrained, None)
    };
    assert_eq!(
        change(&mut store).err(),
        Some(VaultError::CredentialRequired)
    );
    store
        .remove_device_key(&Unlock::RecoveryKey(&recovery_key))
        .unwrap();
    let removed = directory.path("removed.sqlite");
    std::fs::copy(&path, &removed).unwrap();
    assert_opens_enrolled(&removed, Unlock::Password(PASSWORD));

    change(&mut store).unwrap();
    drop(store);
    for refused in [Unlock::Device(&lost), Unlock::Password(PASSWORD)] {
        assert!(VaultStore::unlock(&path, refused).is_err());
    }
    assert_opens_enrolled(&path, Unlock::Password(NEW_PASSWORD));
    VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
}

#[test]
fn a_checked_password_change_is_checked_again_once_device_unlock_changed() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let protection = Protection::Password(PASSWORD, Argon2Profile::Constrained);
    let mut store = VaultStore::create(&path, protection).unwrap();
    let checked = store
        .check_master_password(NEW_PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    let key = MemoryDeviceKey::new();
    store
        .set_device_key(&key, Some(Unlock::Password(PASSWORD)))
        .unwrap();
    let before = slots(&path);
    assert_eq!(
        store.set_checked_master_password(checked).err(),
        Some(VaultError::CredentialRequired)
    );
    assert_eq!(slots(&path), before);
}

#[test]
fn a_password_set_after_a_recovery_key_unlock_replaces_the_forgotten_one() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let protection = Protection::Password(PASSWORD, Argon2Profile::Constrained);
    let mut store = VaultStore::create(&path, protection).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    drop(store);
    let mut store = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    store
        .set_master_password(NEW_PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::Password(PASSWORD)).is_err());
    assert_opens_enrolled(&path, Unlock::Password(NEW_PASSWORD));
    VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
}

#[test]
fn an_account_store_loses_its_device_slot_with_either_credential() {
    let secret_key = SecretKey::generate().unwrap();
    let credential = AccountCredential {
        secret_key: &secret_key,
        password: "correct horse battery",
    };
    for by_recovery in [false, true] {
        let directory = TempDir::new();
        let path = directory.path("vault.sqlite");
        let device_key = MemoryDeviceKey::new();
        let protection = Protection::Account(credential, Argon2Profile::Constrained);
        let mut store = VaultStore::create(&path, protection).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store
            .set_device_key(&device_key, Some(Unlock::Account(credential)))
            .unwrap();
        store
            .remove_device_key(&if by_recovery {
                Unlock::RecoveryKey(&recovery_key)
            } else {
                Unlock::Account(credential)
            })
            .unwrap();
        drop(store);
        assert!(VaultStore::unlock(&path, Unlock::Device(&device_key)).is_err());
        assert_opens_enrolled(&path, Unlock::Account(credential));
    }
}
