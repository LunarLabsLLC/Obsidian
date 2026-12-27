mod support;

use obsidian_account::SecretKey;
use obsidian_crypto::{Argon2Profile, CryptoError, RecoveryKey};
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{
    AccountCredential, Protection, Rotation, RotationPassword, RotationRecovery, Unlock,
    VaultError, VaultStore,
};
use support::TempDir;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "another long passphrase here";

fn credential<'a>(secret_key: &'a SecretKey, password: &'a str) -> AccountCredential<'a> {
    AccountCredential {
        secret_key,
        password,
    }
}

fn note(title: &str) -> Item {
    let mut item = Item::new(ItemKind::Note, title).unwrap();
    item.push(Field::text("note", FieldKind::Multiline, "body").unwrap())
        .unwrap();
    item
}

fn title(store: &VaultStore, item: obsidian_vault::ItemId) -> String {
    store
        .item(store.personal_vault(), item)
        .unwrap()
        .item()
        .title()
        .to_owned()
}

fn refused(path: &std::path::Path, credential: AccountCredential<'_>) -> bool {
    matches!(
        VaultStore::unlock(path, Unlock::Account(credential)).err(),
        Some(VaultError::Crypto(_))
    )
}

#[test]
fn a_password_change_opens_with_the_new_password_only() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = SecretKey::from_bytes([0x21; 16]);
    let mut store = VaultStore::create(
        &path,
        Protection::Account(credential(&key, PASSWORD), Argon2Profile::Constrained),
    )
    .unwrap();
    let item = store
        .add_item(store.personal_vault(), note("Before"))
        .unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    let device = store.device_id();
    assert!(
        store
            .change_account_credential(
                credential(&key, "not the password at all"),
                credential(&key, NEW_PASSWORD),
                Argon2Profile::Constrained,
                None,
            )
            .is_err()
    );
    assert_eq!(
        store
            .change_account_credential(
                credential(&key, PASSWORD),
                credential(&key, "short"),
                Argon2Profile::Constrained,
                None,
            )
            .err(),
        Some(VaultError::WeakPassword)
    );
    store
        .change_account_credential(
            credential(&key, PASSWORD),
            credential(&key, NEW_PASSWORD),
            Argon2Profile::Constrained,
            None,
        )
        .unwrap();
    assert_ne!(store.device_id(), device);
    drop(store);

    assert!(refused(&path, credential(&key, PASSWORD)));
    let reopened =
        VaultStore::unlock(&path, Unlock::Account(credential(&key, NEW_PASSWORD))).unwrap();
    assert_eq!(title(&reopened, item), "Before");
    drop(reopened);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).is_ok());
}

#[test]
fn a_new_secret_key_replaces_the_old_one() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let old = SecretKey::from_bytes([0x22; 16]);
    let new = SecretKey::from_bytes([0x23; 16]);
    let mut store = VaultStore::create(
        &path,
        Protection::Account(credential(&old, PASSWORD), Argon2Profile::Constrained),
    )
    .unwrap();
    let account = VaultStore::account_id(&path).unwrap();
    let item = store
        .add_item(store.personal_vault(), note("Kept"))
        .unwrap();
    store
        .change_account_credential(
            credential(&old, PASSWORD),
            credential(&new, PASSWORD),
            Argon2Profile::Constrained,
            None,
        )
        .unwrap();
    drop(store);

    assert_eq!(VaultStore::account_id(&path).unwrap(), account);
    assert!(refused(&path, credential(&old, PASSWORD)));
    let reopened = VaultStore::unlock(&path, Unlock::Account(credential(&new, PASSWORD))).unwrap();
    assert_eq!(title(&reopened, item), "Kept");
}

#[test]
fn an_account_store_rotates_its_keys_with_the_account_credential() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = SecretKey::from_bytes([0x24; 16]);
    let mut store = VaultStore::create(
        &path,
        Protection::Account(credential(&key, PASSWORD), Argon2Profile::Constrained),
    )
    .unwrap();
    let before = store
        .add_item(store.personal_vault(), note("Before rotation"))
        .unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let epoch = store.epoch();
    for password in [
        None,
        Some(RotationPassword::Current(PASSWORD.as_bytes())),
        Some(RotationPassword::New(
            NEW_PASSWORD.as_bytes(),
            Argon2Profile::Constrained,
        )),
    ] {
        assert_eq!(
            store
                .rotate_keys(Rotation {
                    recovery: RotationRecovery::Entered(&recovery_key),
                    device_key: None,
                    password,
                })
                .err(),
            Some(VaultError::CredentialRequired)
        );
    }
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Account(credential(&key, PASSWORD))),
        })
        .unwrap();
    assert_eq!(store.epoch(), epoch + 1);
    let after = store
        .add_item(store.personal_vault(), note("After rotation"))
        .unwrap();
    drop(store);

    let reopened = VaultStore::unlock(&path, Unlock::Account(credential(&key, PASSWORD))).unwrap();
    assert_eq!(reopened.epoch(), epoch + 1);
    assert_eq!(title(&reopened, before), "Before rotation");
    assert_eq!(title(&reopened, after), "After rotation");
    drop(reopened);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).is_ok());
}

#[test]
fn a_typed_recovery_key_is_confirmed_only_with_the_account_credential() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = SecretKey::from_bytes([0x25; 16]);
    let other = SecretKey::from_bytes([0x26; 16]);
    let mut store = VaultStore::create(
        &path,
        Protection::Account(credential(&key, PASSWORD), Argon2Profile::Constrained),
    )
    .unwrap();
    let shown = RecoveryKey::generate().unwrap();
    let account = Unlock::Account(credential(&key, PASSWORD));
    assert_eq!(
        store.confirm_typed_recovery_key(&shown, account),
        Err(VaultError::NotFound)
    );
    store.install_pending_recovery_key(&shown).unwrap();
    let stranger = RecoveryKey::generate().unwrap();
    let wrong = VaultError::Crypto(CryptoError::Decrypt);
    for (typed, unlock, refused) in [
        (
            &stranger,
            Unlock::Account(credential(&key, PASSWORD)),
            VaultError::RecoveryKeyMismatch,
        ),
        (
            &shown,
            Unlock::RecoveryKey(&shown),
            VaultError::CredentialRequired,
        ),
        (
            &shown,
            Unlock::Account(credential(&key, NEW_PASSWORD)),
            wrong,
        ),
        (&shown, Unlock::Account(credential(&other, PASSWORD)), wrong),
    ] {
        assert_eq!(
            store.confirm_typed_recovery_key(typed, unlock),
            Err(refused)
        );
        assert!(store.pending_recovery_key().unwrap().is_some());
        assert!(!store.recovery_key_displayed());
    }
    store
        .confirm_typed_recovery_key(&shown, Unlock::Account(credential(&key, PASSWORD)))
        .unwrap();
    assert!(store.pending_recovery_key().unwrap().is_none());
    assert!(store.recovery_key_displayed());
}
