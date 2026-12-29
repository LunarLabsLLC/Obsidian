use obsidian_account::SecretKey;

use super::platform::SystemClock;
use super::tests::{FixedKey, fixture};
use super::*;
use crate::backup::BackupProtection;
use crate::keys::STRICTER_ESTIMATOR;
use crate::{Rotation, RotationPassword, RotationRecovery};

const PASSWORD: &str = "correct horse battery staple";

struct EmptyBytes;

impl ByteStore for EmptyBytes {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        Ok(None)
    }

    fn replace(&self, _: &[u8]) -> Result<(), VaultError> {
        Ok(())
    }
}

struct Stricter;

impl Stricter {
    fn on() -> Self {
        STRICTER_ESTIMATOR.set(true);
        assert_eq!(
            crate::password_strength(PASSWORD.as_bytes()),
            crate::PasswordStrength::Weak
        );
        Self
    }
}

impl Drop for Stricter {
    fn drop(&mut self) {
        STRICTER_ESTIMATOR.set(false);
    }
}

fn credential(key: &SecretKey) -> AccountCredential<'_> {
    AccountCredential {
        secret_key: key,
        password: PASSWORD,
    }
}

fn by_password() -> Protection<'static> {
    Protection::Password(PASSWORD.as_bytes(), Argon2Profile::Constrained)
}

#[test]
fn an_accepted_password_still_unlocks_after_the_estimator_gets_stricter() {
    let key = SecretKey::from_bytes([0x31; 16]);
    let (password, account) = (fixture(), fixture());
    std::fs::create_dir_all(&password.directory).unwrap();
    std::fs::create_dir_all(&account.directory).unwrap();
    VaultStore::create(&password.path, by_password()).unwrap();
    VaultStore::create(
        &account.path,
        Protection::Account(credential(&key), Argon2Profile::Constrained),
    )
    .unwrap();

    let _stricter = Stricter::on();
    VaultStore::unlock(&password.path, Unlock::Password(PASSWORD.as_bytes())).unwrap();
    let store = VaultStore::unlock(&account.path, Unlock::Account(credential(&key))).unwrap();
    account_root_slot(
        store.registry.account(),
        store.registry.epoch(),
        &store.user_key,
        credential(&key),
        store.argon2.unwrap(),
    )
    .unwrap();
}

#[test]
fn every_path_that_chooses_a_password_refuses_one_the_estimator_rejects() {
    let key = SecretKey::from_bytes([0x32; 16]);
    let device_key = FixedKey::fixed();
    let (created, by_device, by_master, by_account) = (fixture(), fixture(), fixture(), fixture());
    for each in [&created, &by_device, &by_master, &by_account] {
        std::fs::create_dir_all(&each.directory).unwrap();
    }
    let mut device_store =
        VaultStore::create(&by_device.path, Protection::Device(&device_key)).unwrap();
    let mut password_store = VaultStore::create(&by_master.path, by_password()).unwrap();
    let mut account_store = VaultStore::create(
        &by_account.path,
        Protection::Account(credential(&key), Argon2Profile::Constrained),
    )
    .unwrap();

    let _stricter = Stricter::on();
    let weak = Some(VaultError::WeakPassword);
    assert_eq!(VaultStore::create(&created.path, by_password()).err(), weak);
    assert_eq!(
        VaultStore::create(
            &created.path,
            Protection::Account(credential(&key), Argon2Profile::Constrained),
        )
        .err(),
        weak
    );
    assert!(!created.path.exists());
    assert_eq!(
        VaultStore::create_in(&EmptyBytes, Arc::new(SystemClock), by_password()).err(),
        weak
    );
    assert_eq!(
        device_store
            .set_master_password(PASSWORD.as_bytes(), Argon2Profile::Constrained, None)
            .err(),
        weak
    );
    assert_eq!(
        device_store
            .create_backup(
                BackupProtection::Password(PASSWORD.as_bytes()),
                Some(Unlock::Device(&device_key)),
            )
            .err(),
        weak
    );
    assert_eq!(
        password_store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::New(
                    PASSWORD.as_bytes(),
                    Argon2Profile::Constrained,
                )),
            })
            .err(),
        weak
    );
    assert_eq!(
        account_store
            .check_account_credential(credential(&key), Argon2Profile::Constrained)
            .err(),
        weak
    );
    assert_eq!(
        account_store
            .change_account_credential(
                credential(&key),
                credential(&key),
                Argon2Profile::Constrained,
                None,
            )
            .err(),
        weak
    );
}
