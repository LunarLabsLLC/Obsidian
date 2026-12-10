use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use data_encoding::BASE32_NOPAD;
use obsidian_crypto::{NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey};
use obsidian_ffi::{
    AgreementKey, AnchorError, AnchorPoint, AnchorWarning, BackupProtection, Credential, DeviceKey,
    DeviceKeyError, FreshnessAnchor, NewProtection, ObsidianError, ObsidianStore, PasswordProfile,
    PasswordStrength, ProtectionLevel, RecoveryKeyDisplay, SecretBytes, WrappingKey,
    password_strength,
};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;

struct TestKey {
    key: SubKey,
    level: Result<ProtectionLevel, DeviceKeyError>,
    refuse: Mutex<Option<DeviceKeyError>>,
    refuse_wraps: Mutex<bool>,
    calls: Mutex<(u32, u32)>,
}

impl TestKey {
    fn new(level: Result<ProtectionLevel, DeviceKeyError>) -> Arc<Self> {
        Arc::new(Self {
            key: SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap),
            level,
            refuse: Mutex::new(None),
            refuse_wraps: Mutex::new(false),
            calls: Mutex::new((0, 0)),
        })
    }

    fn refuse_with(&self, error: Option<DeviceKeyError>) {
        *self.refuse.lock().unwrap() = error;
    }

    fn check(&self) -> Result<(), DeviceKeyError> {
        self.refuse.lock().unwrap().map_or(Ok(()), Err)
    }
}

impl WrappingKey for TestKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.calls.lock().unwrap().0 += 1;
        self.check()?;
        if *self.refuse_wraps.lock().unwrap() {
            return Err(DeviceKeyError::Failed);
        }
        let nonce = Nonce::generate().unwrap();
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(obsidian_crypto::encrypt(&self.key, &nonce, &aad, &key).unwrap());
        Ok(wrapped)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.calls.lock().unwrap().1 += 1;
        self.check()?;
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(DeviceKeyError::Failed)?;
        obsidian_crypto::decrypt(&self.key, &Nonce::from_bytes(*nonce), &aad, ciphertext)
            .map(|plaintext| plaintext.as_bytes().to_vec().into())
            .map_err(|_| DeviceKeyError::Invalidated)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        self.level
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = BASE32_NOPAD.encode(&obsidian_crypto::random_bytes::<10>().unwrap());
        let path = std::env::temp_dir().join(format!("obsidian-ffi-test-{name}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn store(&self, name: &str) -> Arc<ObsidianStore> {
        ObsidianStore::new(self.0.join(name).to_string_lossy().into_owned())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wrapping(key: &Arc<TestKey>) -> DeviceKey {
    DeviceKey::Wrapping { key: key.clone() }
}

fn device(key: &Arc<TestKey>) -> Credential {
    Credential::Device { key: wrapping(key) }
}

fn new_device(key: &Arc<TestKey>) -> NewProtection {
    NewProtection::Device { key: wrapping(key) }
}

fn create(store: &ObsidianStore, protection: NewProtection) -> Arc<RecoveryKeyDisplay> {
    store.create(protection).unwrap();
    store.take_new_recovery_key().unwrap().unwrap()
}

#[test]
fn a_pending_recovery_key_survives_until_it_is_saved_or_skipped() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::SecureEnclave));
    let store = directory.store("vault.sqlite");
    store
        .create_with_pending_recovery_key(new_device(&key))
        .unwrap();
    assert!(store.take_new_recovery_key().unwrap().is_none());
    let shown = store.pending_new_recovery_key().unwrap().unwrap().grouped();
    assert!(!store.recovery_key_displayed().unwrap());
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        shown
    );
    store.finish_new_recovery_key(true).unwrap();
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert!(store.recovery_key_displayed().unwrap());
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: shown.into_bytes().into(),
        })
        .unwrap();

    let skipped = directory.store("skipped.sqlite");
    skipped
        .create_with_pending_recovery_key(new_device(&key))
        .unwrap();
    skipped.finish_new_recovery_key(false).unwrap();
    assert!(skipped.pending_new_recovery_key().unwrap().is_none());
    assert!(!skipped.recovery_key_displayed().unwrap());
}

#[test]
fn a_password_unlock_re_enrols_a_device_store_and_is_otherwise_not_enrolled() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    let recovery = || Credential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    store
        .set_master_password(
            recovery(),
            b"correct horse battery".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
    let replacement = TestKey::new(Ok(ProtectionLevel::Tee));
    assert_eq!(
        store.enrol_device(wrapping(&replacement), None, None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    store
        .enrol_device(wrapping(&replacement), Some(password_credential()), None)
        .unwrap();
    store.create_vault("Work".to_owned(), None).unwrap();
    store.lock();
    store.unlock(recovery()).unwrap();
    let other = TestKey::new(Ok(ProtectionLevel::Tee));
    store.enrol_device(wrapping(&other), None, None).unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert_eq!(
        store.enrol_device(wrapping(&replacement), None, None).err(),
        Some(ObsidianError::NotEnrolled)
    );
    assert_eq!(
        store.create_vault("Other".to_owned(), None).err(),
        Some(ObsidianError::NotEnrolled)
    );
}

#[test]
fn protection_is_only_what_the_platform_reported() {
    let directory = TempDir::new();
    let reported = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let store = directory.store("strongbox.sqlite");
    store.create(new_device(&reported)).unwrap();
    assert!(store.unlock_methods().unwrap().recovery_key);
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::StrongBox)
    );

    let silent = TestKey::new(Err(DeviceKeyError::Unavailable));
    let store = directory.store("silent.sqlite");
    store.create(new_device(&silent)).unwrap();
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );

    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
    store.lock();
    store
        .unlock(Credential::Password {
            password: b"correct horse battery".to_vec().into(),
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
}

#[test]
fn keystore_failures_keep_their_reason() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    store.lock();
    for reason in [
        DeviceKeyError::Cancelled,
        DeviceKeyError::Invalidated,
        DeviceKeyError::Unavailable,
    ] {
        key.refuse_with(Some(reason));
        assert_eq!(
            store.unlock(device(&key)).err(),
            Some(ObsidianError::DeviceKey { reason })
        );
        assert!(store.is_locked());
    }
    key.refuse_with(None);
    assert_eq!(
        store
            .unlock(device(&TestKey::new(Ok(ProtectionLevel::Tee))))
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Invalidated
        })
    );
    store.unlock(device(&key)).unwrap();
}

#[test]
fn replacing_the_recovery_key_is_two_phase() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let first = create(&store, new_device(&key));
    assert!(store.recovery_key_displayed().unwrap());
    let unlock_with = |display: &RecoveryKeyDisplay| {
        store.lock();
        store.unlock(Credential::RecoveryKey {
            recovery_key: display.grouped().into_bytes().into(),
        })
    };
    assert!(
        store
            .replace_recovery_key(Credential::RecoveryKey {
                recovery_key: b"not a key".to_vec().into()
            })
            .is_err()
    );
    assert_eq!(
        store.confirm_recovery_key(Some(wrapping(&key)), None).err(),
        Some(ObsidianError::NoPendingRecoveryKey)
    );
    let abandoned = store.replace_recovery_key(device(&key)).unwrap();
    assert_ne!(first.grouped(), abandoned.grouped());
    assert_eq!(
        unlock_with(&abandoned).err(),
        Some(ObsidianError::WrongCredential)
    );
    unlock_with(&first).unwrap();
    assert_eq!(
        store.confirm_recovery_key(Some(wrapping(&key)), None).err(),
        Some(ObsidianError::NoPendingRecoveryKey)
    );
    assert_eq!(
        store.replace_recovery_key(device(&key)).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    store.lock();
    store.unlock(device(&key)).unwrap();
    let second = store.replace_recovery_key(device(&key)).unwrap();
    store
        .confirm_recovery_key(Some(wrapping(&key)), None)
        .unwrap();
    assert!(store.recovery_key_displayed().unwrap());
    assert_eq!(
        unlock_with(&first).err(),
        Some(ObsidianError::WrongCredential)
    );
    let mut mistyped = second.grouped().into_bytes();
    mistyped[0] = if mistyped[0] == b'A' { b'B' } else { b'A' };
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::RecoveryKey {
                recovery_key: mistyped.into()
            })
            .err(),
        Some(ObsidianError::RecoveryKeyMistyped)
    );
    unlock_with(&second).unwrap();
    assert!(store.recovery_key_displayed().unwrap());
}

#[test]
fn a_recovery_key_never_shown_is_reported_as_not_displayed() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    assert!(!store.recovery_key_displayed().unwrap());
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(store.take_new_recovery_key().unwrap().map(|_| ()), None);
    assert!(!store.recovery_key_displayed().unwrap());
    assert!(store.unlock_methods().unwrap().recovery_key);
}

struct EnclaveStandIn {
    secret: p256::SecretKey,
    level: ProtectionLevel,
    refuse: Option<DeviceKeyError>,
    agreements: Mutex<u32>,
}

impl EnclaveStandIn {
    fn new(level: ProtectionLevel) -> Arc<Self> {
        Arc::new(Self {
            secret: p256::SecretKey::try_generate().unwrap(),
            level,
            refuse: None,
            agreements: Mutex::new(0),
        })
    }
}

impl AgreementKey for EnclaveStandIn {
    fn public_key(&self) -> Result<Vec<u8>, DeviceKeyError> {
        Ok(self
            .secret
            .public_key()
            .as_affine()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec())
    }

    fn agree(&self, ephemeral_public_key: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        *self.agreements.lock().unwrap() += 1;
        self.refuse.map_or(Ok(()), Err)?;
        let public = p256::PublicKey::from_sec1_bytes(&ephemeral_public_key)
            .map_err(|_| DeviceKeyError::Failed)?;
        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), public.as_affine());
        Ok(shared.raw_secret_bytes().to_vec().into())
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(self.level)
    }
}

fn agreement(key: &Arc<EnclaveStandIn>) -> DeviceKey {
    DeviceKey::Agreement { key: key.clone() }
}

#[test]
fn an_agreement_key_is_reported_only_as_the_platform_reported_it() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    create(
        &store,
        NewProtection::Device {
            key: agreement(&EnclaveStandIn::new(ProtectionLevel::Software)),
        },
    );
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );
}

struct MismatchedEnclave {
    reported: EnclaveStandIn,
    agreeing: EnclaveStandIn,
    public_key_calls: Mutex<u32>,
}

impl AgreementKey for MismatchedEnclave {
    fn public_key(&self) -> Result<Vec<u8>, DeviceKeyError> {
        *self.public_key_calls.lock().unwrap() += 1;
        self.reported.public_key()
    }

    fn agree(&self, ephemeral_public_key: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.agreeing.agree(ephemeral_public_key)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::SecureEnclave)
    }
}

fn stand_in() -> EnclaveStandIn {
    EnclaveStandIn {
        secret: p256::SecretKey::try_generate().unwrap(),
        level: ProtectionLevel::SecureEnclave,
        refuse: None,
        agreements: Mutex::new(0),
    }
}

struct UnwrapFails(Arc<TestKey>);

impl WrappingKey for UnwrapFails {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, _: Vec<u8>, _: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        Err(DeviceKeyError::Failed)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

#[test]
fn a_device_key_that_does_not_round_trip_is_never_enrolled() {
    let directory = TempDir::new();
    let mismatched = Arc::new(MismatchedEnclave {
        reported: stand_in(),
        agreeing: stand_in(),
        public_key_calls: Mutex::new(0),
    });
    let store = directory.store("agreement.sqlite");
    assert_eq!(
        store
            .create(NewProtection::Device {
                key: DeviceKey::Agreement {
                    key: mismatched.clone()
                }
            })
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Failed
        })
    );
    assert_eq!(*mismatched.public_key_calls.lock().unwrap(), 1);
    assert!(!store.exists());
    assert!(store.is_locked());

    let unwrap_fails = Arc::new(UnwrapFails(TestKey::new(Ok(ProtectionLevel::Tee))));
    let store = directory.store("wrapping.sqlite");
    assert!(
        store
            .create(NewProtection::Device {
                key: DeviceKey::Wrapping {
                    key: unwrap_fails.clone()
                }
            })
            .is_err()
    );
    assert!(!store.exists());
    assert!(store.is_locked());

    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(
        store
            .enrol_device(
                DeviceKey::Wrapping {
                    key: unwrap_fails.clone()
                },
                None,
                None
            )
            .err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert!(
        store
            .enrol_device(
                DeviceKey::Wrapping {
                    key: unwrap_fails.clone()
                },
                Some(password_credential()),
                None
            )
            .is_err()
    );
    assert!(
        store
            .enrol_device(
                DeviceKey::Agreement { key: mismatched },
                Some(password_credential()),
                None
            )
            .is_err()
    );
    assert!(!store.unlock_methods().unwrap().device_key);
    assert!(!store.needs_device_enrolment().unwrap());
    assert!(!store.is_locked());
}

struct ProbingKey {
    inner: Arc<TestKey>,
    store: std::sync::OnceLock<Arc<ObsidianStore>>,
    seen: Mutex<Vec<(bool, Option<ObsidianError>)>>,
    lock_during_call: bool,
    unlocks_after_lock: Mutex<Vec<Option<ObsidianError>>>,
}

impl ProbingKey {
    fn probe(&self) {
        let Some(store) = self.store.get().cloned() else {
            return;
        };
        let lock = self.lock_during_call;
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let seen = (store.is_locked(), store.vaults().err());
            let unlocked = lock.then(|| {
                store.lock();
                store.unlock(password_credential()).err()
            });
            let _ = sender.send((seen, unlocked));
        });
        let (seen, unlocked) = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the store blocked while a platform callback ran");
        self.seen.lock().unwrap().push(seen);
        self.unlocks_after_lock.lock().unwrap().extend(unlocked);
    }
}

impl WrappingKey for ProbingKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.inner.wrap(aad, key)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.probe();
        self.inner.unwrap(aad, wrapped)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

fn probing(lock_during_call: bool) -> Arc<ProbingKey> {
    Arc::new(ProbingKey {
        inner: TestKey::new(Ok(ProtectionLevel::Tee)),
        store: std::sync::OnceLock::new(),
        seen: Mutex::new(Vec::new()),
        lock_during_call,
        unlocks_after_lock: Mutex::new(Vec::new()),
    })
}

fn password_credential() -> Credential {
    Credential::Password {
        password: b"correct horse battery".to_vec().into(),
    }
}

#[test]
fn locking_during_a_create_removes_the_new_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = probing(true);
    key.store.set(store.clone()).ok().unwrap();
    assert_eq!(
        store
            .create(NewProtection::Device {
                key: DeviceKey::Wrapping { key: key.clone() },
            })
            .err(),
        Some(ObsidianError::Locked)
    );
    assert!(!store.exists());
    assert!(store.is_locked());
    let unlocks = key.unlocks_after_lock.lock().unwrap().clone();
    assert!(!unlocks.is_empty());
    assert!(
        unlocks
            .iter()
            .all(|error| *error == Some(ObsidianError::Busy))
    );
    assert_ne!(
        store.unlock(password_credential()).err(),
        Some(ObsidianError::Busy)
    );
    create(&store, new_device(&TestKey::new(Ok(ProtectionLevel::Tee))));
    assert!(store.exists());
    assert!(!store.is_locked());
}

struct ReportsAs(Arc<TestKey>, ProtectionLevel);

impl WrappingKey for ReportsAs {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        self.0.unwrap(aad, wrapped)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(self.1)
    }
}

#[test]
fn a_credential_key_reporting_software_is_too_weak_even_in_a_hardware_session() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    create(&store, new_device(&key));
    let reporting = |level| Credential::Device {
        key: DeviceKey::Wrapping {
            key: Arc::new(ReportsAs(key.clone(), level)),
        },
    };
    assert_eq!(
        store
            .replace_recovery_key(reporting(ProtectionLevel::Software))
            .err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        store
            .replace_recovery_key(reporting(ProtectionLevel::Keyring))
            .err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert!(
        store
            .replace_recovery_key(reporting(ProtectionLevel::Tee))
            .is_ok()
    );
}

#[test]
fn weak_passwords_are_refused_and_rated_without_leaving_the_core() {
    assert_eq!(
        password_strength(b"7 chars".to_vec().into()),
        PasswordStrength::Weak
    );
    assert_eq!(
        password_strength(b"8 letter".to_vec().into()),
        PasswordStrength::Weak
    );
    assert_eq!(
        password_strength(b"Tr0ub4dour&3".to_vec().into()),
        PasswordStrength::Fair
    );
    assert_eq!(
        password_strength(b"backup password".to_vec().into()),
        PasswordStrength::Strong
    );
    assert_eq!(
        password_strength(b"correct horse battery staple again".to_vec().into()),
        PasswordStrength::VeryStrong
    );
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    assert_eq!(
        store
            .create(NewProtection::Password {
                password: b"7 chars".to_vec().into(),
                profile: PasswordProfile::Constrained,
            })
            .err(),
        Some(ObsidianError::PasswordTooWeak)
    );
    assert!(!store.exists());
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    assert_eq!(
        store
            .create_backup(
                BackupProtection::Password {
                    password: b"short".to_vec().into(),
                },
                Some(device(&key)),
            )
            .err(),
        Some(ObsidianError::PasswordTooWeak)
    );
}

#[test]
fn setting_a_master_password_needs_a_verified_credential() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    let password = || -> SecretBytes { b"long master password".to_vec().into() };
    assert_eq!(
        store
            .set_master_password(
                device(&TestKey::new(Ok(ProtectionLevel::Tee))),
                password(),
                PasswordProfile::Constrained,
                false,
                None,
                None,
                None
            )
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Invalidated
        })
    );
    assert_eq!(
        store
            .set_master_password(
                device(&key),
                b"7 chars".to_vec().into(),
                PasswordProfile::Constrained,
                false,
                None,
                None,
                None
            )
            .err(),
        Some(ObsidianError::PasswordTooWeak)
    );
    assert!(!store.unlock_methods().unwrap().password);
    store
        .set_master_password(
            device(&key),
            password(),
            PasswordProfile::Standard,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        store
            .set_master_password(
                Credential::RecoveryKey {
                    recovery_key: recovery_key.grouped().into_bytes().into(),
                },
                password(),
                PasswordProfile::Constrained,
                false,
                None,
                None,
                None
            )
            .err(),
        Some(ObsidianError::NotAllowed)
    );
    assert_eq!(
        store
            .create_backup(
                BackupProtection::Password {
                    password: b"another strong password".to_vec().into(),
                },
                None,
            )
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    store
        .create_backup(
            BackupProtection::Password {
                password: password(),
            },
            None,
        )
        .unwrap();
    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
    assert!(!store.needs_device_enrolment().unwrap());

    let software = directory.store("software.sqlite");
    let weak_key = TestKey::new(Ok(ProtectionLevel::Keychain));
    software.create(new_device(&weak_key)).unwrap();
    assert_eq!(
        software
            .set_master_password(
                device(&weak_key),
                password(),
                PasswordProfile::Constrained,
                false,
                None,
                None,
                None
            )
            .err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        software.device_protection().unwrap(),
        Some(ProtectionLevel::Keychain)
    );
}

#[test]
fn a_weak_master_password_is_refused_before_any_prompt() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    store.create(new_device(&key)).unwrap();
    key.refuse_with(Some(DeviceKeyError::Cancelled));
    assert_eq!(
        store
            .set_master_password(
                device(&key),
                b"7 chars".to_vec().into(),
                PasswordProfile::Constrained,
                false,
                None,
                None,
                None
            )
            .err(),
        Some(ObsidianError::PasswordTooWeak)
    );
    assert_eq!(
        store
            .set_master_password(
                device(&key),
                b"long master password".to_vec().into(),
                PasswordProfile::Constrained,
                false,
                None,
                None,
                None
            )
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Cancelled
        })
    );
}

#[test]
fn a_master_password_that_may_have_leaked_rotates_with_the_recovery_key() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let recovery_key = create(&store, new_device(&key));
    let old = || -> SecretBytes { b"long master password".to_vec().into() };
    let new = || -> SecretBytes { b"another long master password".to_vec().into() };
    store
        .set_master_password(
            device(&key),
            old(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    let leaked = |recovery: Option<SecretBytes>| {
        store.set_master_password(
            device(&key),
            new(),
            PasswordProfile::Constrained,
            true,
            recovery,
            None,
            None,
        )
    };
    assert_eq!(leaked(None).err(), Some(ObsidianError::CredentialTooWeak));
    let other =
        RecoveryKeyDisplay::grouped(&create(&directory.store("other.sqlite"), new_device(&key)));
    assert_eq!(
        leaked(Some(other.into_bytes().into())).err(),
        Some(ObsidianError::WrongCredential)
    );
    assert!(!store.rotation_pending().unwrap());
    leaked(Some(recovery_key.grouped().into_bytes().into())).unwrap();
    store.lock();
    assert_eq!(
        store.unlock(Credential::Password { password: old() }).err(),
        Some(ObsidianError::WrongCredential)
    );
    store
        .unlock(Credential::Password { password: new() })
        .unwrap();
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
}

#[test]
fn a_keyring_store_changes_its_master_password_with_the_device_key_passed_separately() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Keyring));
    let recovery_key = create(&store, new_device(&key));
    let typed = || Credential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    let old = || -> SecretBytes { b"long master password".to_vec().into() };
    let new = || -> SecretBytes { b"another long master password".to_vec().into() };
    store
        .set_master_password(
            typed(),
            old(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    let change = |may_have_leaked: bool, key: Option<DeviceKey>| {
        store.set_master_password(
            Credential::Password { password: old() },
            new(),
            PasswordProfile::Constrained,
            may_have_leaked,
            Some(recovery_key.grouped().into_bytes().into()),
            key,
            None,
        )
    };
    assert_eq!(
        change(false, None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        change(true, None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    change(true, Some(wrapping(&key))).unwrap();
    store.lock();
    store.unlock(device(&key)).unwrap();
    store.lock();
    store
        .unlock(Credential::Password { password: new() })
        .unwrap();
}

#[test]
fn a_replacement_recovery_key_confirms_only_with_the_master_password_and_after_a_failure() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    create(&store, new_device(&key));
    let password = || -> SecretBytes { b"long master password".to_vec().into() };
    store
        .set_master_password(
            device(&key),
            password(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    let second = store.replace_recovery_key(device(&key)).unwrap();
    assert_eq!(
        store
            .confirm_recovery_key(
                Some(wrapping(&key)),
                Some(b"not the master password".to_vec().into())
            )
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    *key.refuse_wraps.lock().unwrap() = true;
    assert_eq!(
        store
            .confirm_recovery_key(Some(wrapping(&key)), Some(password()))
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Failed
        })
    );
    assert!(store.rotation_pending().unwrap());
    *key.refuse_wraps.lock().unwrap() = false;
    assert_eq!(
        store
            .resume_rotation(
                Some(wrapping(&key)),
                Some(b"not the master password".to_vec().into()),
                None
            )
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    store
        .confirm_recovery_key(Some(wrapping(&key)), Some(password()))
        .unwrap();
    assert!(!store.rotation_pending().unwrap());
    assert!(!store.master_password_needs_reentry().unwrap());
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: second.grouped().into_bytes().into(),
        })
        .unwrap();
    store.lock();
    store
        .unlock(Credential::Password {
            password: password(),
        })
        .unwrap();
}

#[test]
fn a_rotation_that_drops_the_master_password_reports_it() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    create(&store, new_device(&key));
    store
        .set_master_password(
            device(&key),
            b"long master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            None,
        )
        .unwrap();
    store.replace_recovery_key(device(&key)).unwrap();
    store
        .confirm_recovery_key(Some(wrapping(&key)), None)
        .unwrap();
    assert!(store.master_password_needs_reentry().unwrap());
    assert!(!store.unlock_methods().unwrap().password);
}

#[test]
fn revoking_a_device_refuses_a_weak_or_unreported_credential() {
    let unknown = "00".repeat(16);
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        let directory = TempDir::new();
        let store = directory.store("vault.sqlite");
        let key = TestKey::new(Ok(ProtectionLevel::Tee));
        create(&store, new_device(&key));
        let weak = TestKey::new(Ok(level));
        assert_eq!(
            store
                .revoke_device(unknown.clone(), device(&weak), None, None, None)
                .err(),
            Some(ObsidianError::CredentialTooWeak)
        );
    }
    let directory = TempDir::new();
    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(store.sync_ready().err(), None);
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
        ProtectionLevel::Tee,
    ] {
        assert_eq!(
            store
                .revoke_device(
                    unknown.clone(),
                    device(&TestKey::new(Ok(level))),
                    None,
                    None,
                    None,
                )
                .err(),
            Some(ObsidianError::CredentialTooWeak)
        );
    }
    assert_eq!(
        store
            .revoke_device(
                unknown.clone(),
                Credential::Password {
                    password: b"correct horse battery".to_vec().into(),
                },
                None,
                Some(b"correct horse battery".to_vec().into()),
                None,
            )
            .err(),
        Some(ObsidianError::NotFound)
    );
    let directory = TempDir::new();
    let store = directory.store("hardware.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    assert_eq!(
        store
            .revoke_device(
                unknown.clone(),
                device(&key),
                Some(wrapping(&key)),
                None,
                None
            )
            .err(),
        Some(ObsidianError::NotFound)
    );
    assert_eq!(
        store
            .revoke_device(
                unknown,
                Credential::RecoveryKey {
                    recovery_key: recovery_key.grouped().into_bytes().into(),
                },
                Some(wrapping(&key)),
                None,
                Some(recovery_key.grouped().into_bytes().into()),
            )
            .err(),
        Some(ObsidianError::NotFound)
    );
}

struct MemoryAnchor {
    stamps: Mutex<std::collections::BTreeMap<String, (u64, Vec<u8>)>>,
}

impl FreshnessAnchor for MemoryAnchor {
    fn anchor_read(&self, store: String) -> Result<Option<AnchorPoint>, AnchorError> {
        Ok(self
            .stamps
            .lock()
            .unwrap()
            .get(&store)
            .map(|(generation, digest)| AnchorPoint {
                generation: *generation,
                digest: digest.clone(),
            }))
    }

    fn anchor_write(
        &self,
        store: String,
        generation: u64,
        digest: Vec<u8>,
    ) -> Result<(), AnchorError> {
        self.stamps
            .lock()
            .unwrap()
            .insert(store, (generation, digest));
        Ok(())
    }
}

#[test]
fn a_missing_anchor_is_recreated_and_reported_when_sync_is_off() {
    let directory = TempDir::new();
    let anchor = Arc::new(MemoryAnchor {
        stamps: Mutex::new(std::collections::BTreeMap::new()),
    });
    let store = directory.store("vault.sqlite");
    store.bind_anchor(anchor.clone()).unwrap();
    let key = TestKey::new(Ok(ProtectionLevel::Keyring));
    create(&store, new_device(&key));
    assert_eq!(store.anchor_warning().unwrap(), None);
    store.lock();
    anchor.stamps.lock().unwrap().clear();
    store.unlock(device(&key)).unwrap();
    assert_eq!(
        store.anchor_warning().unwrap(),
        Some(AnchorWarning::Recreated)
    );
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(store.anchor_warning().unwrap(), None);
    assert_eq!(anchor.stamps.lock().unwrap().len(), 1);
}

const SYNC_SERVER: &str = "https://sync.example/obsidian";

struct SyncCallback<F>(F);

impl<F> obsidian_ffi::SyncTransport for SyncCallback<F>
where
    F: Fn(
            obsidian_ffi::SyncRequest,
        ) -> Result<obsidian_ffi::SyncResponse, obsidian_ffi::SyncTransportError>
        + Send
        + Sync,
{
    fn send(
        &self,
        request: obsidian_ffi::SyncRequest,
    ) -> Result<obsidian_ffi::SyncResponse, obsidian_ffi::SyncTransportError> {
        (self.0)(request)
    }
}

#[test]
fn sync_pins_once_and_rejects_unsigned_registration() {
    use obsidian_ffi::{SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError};
    use obsidian_sync::{AccountCreateRequest, ServerInfo, ServerLimits, SignupMode};

    let dir = TempDir::new();
    let store = dir.store("sync.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    create(&store, new_device(&key));
    let status = store.sync_status().unwrap();
    assert_eq!(status.server_url, None);
    assert!(!status.registered);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    let receipt_key = obsidian_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        assert!(request.proof.is_none());
        assert!(request.mailbox_read_secret.is_none());
        seen.lock().unwrap().push(request.url.clone());
        match request.method {
            SyncMethod::Get => {
                assert_eq!(request.url, format!("{SYNC_SERVER}/v1/info"));
                assert!(request.body.is_empty());
                Ok(SyncResponse {
                    status: 200,
                    body: ServerInfo {
                        pairing_commit_reveal: false,
                        versions: vec![1],
                        signup_mode: SignupMode::Invite,
                        receipt_key,
                        limits: ServerLimits::default(),
                    }
                    .to_cbor()
                    .unwrap(),
                })
            }
            SyncMethod::Post => {
                assert_eq!(request.url, format!("{SYNC_SERVER}/v1/accounts"));
                let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
                assert_eq!(account.invite, Some(vec![42]));
                assert!(!account.entries.is_empty());
                Ok::<_, SyncTransportError>(SyncResponse {
                    status: 201,
                    body: vec![0],
                })
            }
        }
    }));
    for _ in 0..2 {
        assert_eq!(
            store.turn_on_sync(
                SYNC_SERVER.to_owned(),
                Some(vec![42].into()),
                transport.clone()
            ),
            Err(ObsidianError::InvalidData)
        );
    }
    let status = store.sync_status().unwrap();
    assert_eq!(status.server_url, None);
    assert!(!status.registered);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    assert_eq!(
        &*requests.lock().unwrap(),
        &[
            format!("{SYNC_SERVER}/v1/info"),
            format!("{SYNC_SERVER}/v1/accounts"),
            format!("{SYNC_SERVER}/v1/info"),
            format!("{SYNC_SERVER}/v1/accounts"),
        ]
    );
}

#[test]
fn sync_verification_failures_map_to_sync_integrity_and_keep_wrong_credential_distinct() {
    use obsidian_crypto::{CryptoError, SigningKey, SymmetricKey, sha256};
    use obsidian_ffi::{SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError};
    use obsidian_sync::{
        AccountCreateRequest, AccountCreateResponse, ServerInfo, ServerLimits, ServerReceipt,
        SignupMode, SyncError, WIRE_VERSION,
    };
    use obsidian_vault::{Unlock, VaultError, VaultStore};

    for error in [
        SyncError::Vault(VaultError::Tampered),
        SyncError::Vault(VaultError::UnknownSigner),
        SyncError::Vault(VaultError::Downgrade),
        SyncError::Vault(VaultError::RetirementBelowPin),
        SyncError::Vault(VaultError::InvalidField),
        SyncError::Vault(VaultError::Crypto(CryptoError::Decrypt)),
        SyncError::Vault(VaultError::Crypto(CryptoError::Signature)),
        SyncError::Crypto(CryptoError::Decrypt),
        SyncError::Crypto(CryptoError::Signature),
    ] {
        assert_eq!(ObsidianError::from(error), ObsidianError::SyncIntegrity);
    }
    assert_eq!(
        ObsidianError::from(SyncError::WrongCredential),
        ObsidianError::WrongCredential
    );
    assert_eq!(
        ObsidianError::from(SyncError::InvalidField),
        ObsidianError::InvalidInput
    );

    let dir = TempDir::new();
    let store = dir.store("forged-receipt.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let raw = VaultStore::unlock(
        &dir.0.join("forged-receipt.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let local = raw.sync_state().unwrap();
    let account_id = local.account();
    let device_id = local.device();
    drop(raw);

    let advertised = SigningKey::from_seed(SymmetricKey::from_bytes([0x61; 32]));
    let forged = SigningKey::from_seed(SymmetricKey::from_bytes([0x62; 32]));
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        match request.method {
            SyncMethod::Get => Ok::<_, SyncTransportError>(SyncResponse {
                status: 200,
                body: ServerInfo {
                    pairing_commit_reveal: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Invite,
                    receipt_key: advertised.verifying_key(),
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            }),
            SyncMethod::Post => {
                let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
                let head = (
                    (account.entries.len() - 1) as u64,
                    sha256(account.entries.last().unwrap()),
                );
                let receipt = ServerReceipt::sign(
                    &forged,
                    SYNC_SERVER,
                    account_id,
                    device_id,
                    [0x11; 16],
                    1_700_000_000_000,
                    head,
                    Vec::new(),
                )
                .unwrap();
                Ok(SyncResponse {
                    status: 201,
                    body: AccountCreateResponse {
                        receipt: receipt.to_cbor(),
                    }
                    .to_cbor()
                    .unwrap(),
                })
            }
        }
    }));
    assert_eq!(
        store.turn_on_sync(SYNC_SERVER.to_owned(), Some(vec![7].into()), transport),
        Err(ObsidianError::SyncIntegrity)
    );
    let status = store.sync_status().unwrap();
    assert_eq!(status.server_url, None);
    assert!(!status.registered);
}

#[test]
fn sync_retries_after_http_413_and_pairing_preserves_scan_after_wrong_credential() {
    use obsidian_crypto::{SigningKey, SymmetricKey};
    use obsidian_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError, pairing_offer,
    };
    use obsidian_sync::{
        AccountCreateRequest, AccountCreateResponse, CommitWriteResponse, HeadsResponse,
        RequestProof, ServerInfo, ServerLimits, ServerReceipt, SignupMode, WIRE_VERSION,
    };
    use obsidian_vault::{Unlock, VaultStore};

    let dir = TempDir::new();
    let store = dir.store("pairing-retry.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x63; 32]));
    let raw = VaultStore::unlock(
        &dir.0.join("pairing-retry.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let device_id = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let rejected = Mutex::new(false);
    let pushed = Arc::new(Mutex::new(false));
    let pushed_cb = pushed.clone();
    let seen_registry_append = Arc::new(Mutex::new(0usize));
    let seen_cb = seen_registry_append.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            return Ok::<_, SyncTransportError>(SyncResponse {
                status: 200,
                body: ServerInfo {
                    pairing_commit_reveal: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") {
            let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
            assert_eq!(account.entries.len() as u64, head.0 + 1);
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                [0x21; 16],
                1_700_000_000_000,
                head,
                Vec::new(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: AccountCreateResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let current_vaults = || {
            if *pushed_cb.lock().unwrap() {
                vec![obsidian_vault::ReceiptVault {
                    vault: vault_id,
                    seq: vault_seq,
                    hash: vault_hash,
                    counter: vault_counter,
                }]
            } else {
                Vec::new()
            }
        };
        if request.url.ends_with("/v1/heads") {
            let vaults = current_vaults();
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                1_700_000_001_000,
                head,
                vaults.clone(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: HeadsResponse {
                    registry: obsidian_sync::HeadRef {
                        seq: head.0,
                        hash: head.1,
                    },
                    vaults: vaults
                        .into_iter()
                        .map(|v| obsidian_sync::VaultHead {
                            vault: v.vault,
                            seq: v.seq,
                            hash: v.hash,
                            counter: v.counter,
                        })
                        .collect(),
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.contains("/v1/vaults/") && request.url.ends_with("/commits") {
            if !std::mem::replace(&mut *rejected.lock().unwrap(), true) {
                return Ok(SyncResponse {
                    status: 413,
                    body: Vec::new(),
                });
            }
            *pushed_cb.lock().unwrap() = true;
            let vaults = current_vaults();
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                1_700_000_000_500,
                head,
                vaults,
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 200,
                body: CommitWriteResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/registry") && matches!(request.method, SyncMethod::Post) {
            *seen_cb.lock().unwrap() += 1;
            return Err(SyncTransportError::Failed);
        }
        panic!("unexpected request: {}", request.url);
    }));
    assert_eq!(
        store.turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone()),
        Err(ObsidianError::SyncHttp { status: 413 })
    );
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.vaults[0].last_synced_ms, None);
    assert!(!*pushed.lock().unwrap());
    store.sync_now(transport.clone()).unwrap();
    assert!(store.sync_status().unwrap().registered);
    assert_eq!(
        store.create_vault("Local only".to_owned(), None),
        Err(ObsidianError::SyncRequired)
    );
    assert_eq!(
        store.enrol_device(
            wrapping(&TestKey::new(Ok(ProtectionLevel::Tee))),
            Some(password_credential()),
            None
        ),
        Err(ObsidianError::RotationRequired)
    );
    assert_eq!(store.vaults().unwrap().len(), 1);

    let pairing = pairing_transport(204);
    let offer = pairing_offer(SYNC_SERVER.to_owned(), pairing.clone()).unwrap();
    let scan = store
        .pairing_scan(offer.qr().unwrap(), pairing.clone())
        .unwrap();
    let code = offer.pairing_code(pairing.clone()).unwrap().unwrap();
    assert_eq!(
        store
            .pairing_scan_code(scan.clone(), pairing)
            .unwrap()
            .as_deref(),
        Some(code.as_str())
    );
    assert_eq!(
        store.pairing_confirm(
            scan.clone(),
            code.clone(),
            Credential::Password {
                password: SecretBytes::from(b"wrong password guess!!".to_vec()),
            },
            transport.clone(),
        ),
        Err(ObsidianError::WrongCredential)
    );
    assert_eq!(*seen_registry_append.lock().unwrap(), 0);
    assert_eq!(
        store.pairing_confirm(
            scan,
            code,
            Credential::Password {
                password: SecretBytes::from(b"correct horse battery".to_vec()),
            },
            transport,
        ),
        Err(ObsidianError::PairingIncomplete)
    );
    assert_eq!(*seen_registry_append.lock().unwrap(), 1);
}

fn pairing_transport(reveal_status: u16) -> Arc<dyn obsidian_ffi::SyncTransport> {
    use obsidian_ffi::{SyncMethod, SyncRequest, SyncResponse};
    use obsidian_sync::{
        MailboxCreateRequest, MailboxCreateResponse, MailboxKind, MailboxReadResponse, ServerInfo,
        ServerLimits, SignupMode,
    };

    let challenge = Mutex::new(None);
    let reveal = Mutex::new(None);
    Arc::new(SyncCallback(move |request: SyncRequest| {
        let (status, body) = if request.url.ends_with("/v1/info") {
            let info = ServerInfo {
                pairing_commit_reveal: true,
                versions: vec![1],
                signup_mode: SignupMode::Invite,
                receipt_key: obsidian_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key(),
                limits: ServerLimits::default(),
            };
            (200, info.to_cbor().unwrap())
        } else if request.url.ends_with("/v1/mailboxes") {
            assert!(request.proof.is_some());
            let mailbox = MailboxCreateRequest::from_cbor(&request.body).unwrap();
            let MailboxKind::PairingChallenge { id, .. } = mailbox.kind else {
                panic!("expected a pairing challenge");
            };
            *challenge.lock().unwrap() = Some(mailbox.blob);
            (
                201,
                MailboxCreateResponse {
                    id,
                    expires_at: Some(1_900_000_000_000),
                }
                .to_cbor(),
            )
        } else if request.url.contains("/v1/mailboxes/") {
            assert!(request.mailbox_read_secret.is_some());
            let blob = challenge
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(stand_in_challenge);
            (200, MailboxReadResponse { blob }.to_cbor().unwrap())
        } else {
            assert!(request.url.contains("/v1/pairing/reveals/"));
            match request.method {
                SyncMethod::Post => {
                    assert!(request.mailbox_read_secret.is_some());
                    *reveal.lock().unwrap() = Some(request.body);
                    (reveal_status, Vec::new())
                }
                SyncMethod::Get => {
                    assert!(request.proof.is_some());
                    (200, reveal.lock().unwrap().take().unwrap())
                }
            }
        };
        Ok(SyncResponse { status, body })
    }))
}

fn stand_in_challenge() -> Vec<u8> {
    let approver = obsidian_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key()
        .to_bytes();
    [[7; 32], approver].concat()
}

#[test]
fn pairing_reveal_conflict_ends_the_offer() {
    let transport = pairing_transport(409);
    let offer = obsidian_ffi::pairing_offer(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
    assert_eq!(
        offer.pairing_code(transport.clone()),
        Err(ObsidianError::PairingUsed)
    );
    assert_eq!(
        offer.pairing_code(transport),
        Err(ObsidianError::PairingUsed)
    );
}

#[test]
fn pairing_refuses_a_server_without_commit_reveal() {
    use obsidian_ffi::{SyncRequest, SyncResponse, SyncTransport};
    use obsidian_sync::{ServerInfo, ServerLimits, SignupMode};

    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        assert!(request.url.ends_with("/v1/info"));
        let info = ServerInfo {
            pairing_commit_reveal: false,
            versions: vec![1],
            signup_mode: SignupMode::Open,
            receipt_key: obsidian_crypto::SigningKey::generate()
                .unwrap()
                .verifying_key(),
            limits: ServerLimits::default(),
        };
        Ok(SyncResponse {
            status: 200,
            body: info.to_cbor().unwrap(),
        })
    }));
    assert_eq!(
        obsidian_ffi::pairing_offer(SYNC_SERVER.to_owned(), transport).err(),
        Some(ObsidianError::Unsupported)
    );
}

#[test]
fn pairing_checks_confirmation_before_sending_the_mailbox_secret() {
    use obsidian_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, pairing_accept, pairing_offer,
    };

    let pairing = pairing_transport(204);
    let offer = pairing_offer(SYNC_SERVER.to_owned(), pairing.clone()).unwrap();
    let code = offer.pairing_code(pairing).unwrap().unwrap();
    let calls = Arc::new(Mutex::new(0));
    let seen = calls.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        let mut calls = seen.lock().unwrap();
        *calls += 1;
        assert!(matches!(request.method, SyncMethod::Get));
        assert!(
            request
                .url
                .starts_with(&format!("{SYNC_SERVER}/v1/mailboxes/"))
        );
        assert!(request.body.is_empty());
        assert!(request.proof.is_none());
        assert!(request.mailbox_read_secret.is_some());
        if *calls < 3 {
            Ok(SyncResponse {
                status: 404,
                body: Vec::new(),
            })
        } else {
            Ok(SyncResponse {
                status: 200,
                body: vec![0],
            })
        }
    }));
    let directory = TempDir::new();
    let destination = directory.store("paired.sqlite");
    let accept = |offer, code, transport| {
        pairing_accept(
            offer,
            code,
            transport,
            destination.clone(),
            NewProtection::Password {
                password: SecretBytes::from(b"correct horse battery".to_vec()),
                profile: PasswordProfile::Constrained,
            },
        )
    };
    assert_eq!(
        accept(offer.clone(), String::new(), transport.clone()),
        Err(ObsidianError::SyncIntegrity)
    );
    assert_eq!(*calls.lock().unwrap(), 0);
    for _ in 0..2 {
        assert_eq!(
            accept(offer.clone(), code.clone(), transport.clone()),
            Err(ObsidianError::SyncHttp { status: 404 })
        );
    }
    assert_eq!(*calls.lock().unwrap(), 2);
    assert!(offer.qr().is_ok());
    assert_eq!(
        accept(offer.clone(), code.clone(), transport.clone()),
        Err(ObsidianError::InvalidData)
    );
    assert!(matches!(offer.qr(), Err(ObsidianError::PairingUsed)));
    assert_eq!(
        accept(offer, code, transport),
        Err(ObsidianError::PairingUsed)
    );
    assert_eq!(*calls.lock().unwrap(), 3);
}
