use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use data_encoding::BASE32_NOPAD;
use obsidian_crypto::{NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey};
use obsidian_ffi::{
    AddResult, AgreementKey, AnchorError, AnchorPoint, AnchorWarning, BackupCredential,
    BackupProtection, Credential, DeviceKey, DeviceKeyError, EntryChange, EntryKind, EntryRef,
    ExistingEntry, FreshnessAnchor, ManualEntry, NewProtection, ObsidianError, ObsidianStore,
    OtpAlgorithm, PasswordProfile, PasswordStrength, ProtectionLevel, RecoveryKeyDisplay,
    RestoreItemView, RestoreOutcome, SecretBytes, WrappingKey, inspect_backup, password_strength,
};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;

const SEED: &[u8] = b"obsidian ffi test seed 0123456789";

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

    fn calls(&self) -> (u32, u32) {
        std::mem::take(&mut *self.calls.lock().unwrap())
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

fn seed_base32() -> String {
    BASE32_NOPAD.encode(SEED)
}

fn uri(issuer: &str, account: &str) -> SecretBytes {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}",
        seed_base32()
    )
    .into_bytes()
    .into()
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

fn added(result: AddResult) -> String {
    match result {
        AddResult::Added { entry_id } => entry_id,
        other => panic!("not added: {other:?}"),
    }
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
fn create_add_code_lock_and_unlock_end_to_end() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    assert!(!store.exists());
    let recovery_key = create(&store, new_device(&key));
    assert_eq!(recovery_key.grouped().len(), 69);
    assert!(store.take_new_recovery_key().unwrap().is_none());
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let code = store.current_code(personal.clone(), entry.clone()).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(matches!(code.seconds_remaining, Some(1..=30)));

    store.lock();
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
    assert_eq!(
        store.current_code(personal.clone(), entry.clone()).err(),
        Some(ObsidianError::Locked)
    );
    assert_eq!(store.device_protection().err(), Some(ObsidianError::Locked));

    assert_eq!(
        store.take_new_recovery_key().err(),
        Some(ObsidianError::Locked)
    );
    let methods = store.unlock_methods().unwrap();
    assert!(methods.device_key && methods.recovery_key && !methods.password);
    store.unlock(device(&key)).unwrap();
    assert!(store.take_new_recovery_key().unwrap().is_none());
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(
        store.entries(personal.clone()).unwrap()[0]
            .issuer
            .as_deref(),
        Some("GitHub")
    );
    assert_eq!(
        store.unlock(device(&key)).err(),
        Some(ObsidianError::AlreadyUnlocked)
    );

    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
    assert!(store.needs_device_enrolment().unwrap());
    assert_eq!(
        store.enrol_device(wrapping(&key), Some(device(&key))).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert!(store.needs_device_enrolment().unwrap());
    store.enrol_device(wrapping(&key), None).unwrap();
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Software)
    );
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(
        store.enrol_device(wrapping(&key), None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    store
        .enrol_device(
            wrapping(&key),
            Some(Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            }),
        )
        .unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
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
        )
        .unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
    let replacement = TestKey::new(Ok(ProtectionLevel::Tee));
    assert_eq!(
        store.enrol_device(wrapping(&replacement), None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    store
        .enrol_device(wrapping(&replacement), Some(password_credential()))
        .unwrap();
    store.create_vault("Work".to_owned()).unwrap();
    store.lock();
    store.unlock(recovery()).unwrap();
    let other = TestKey::new(Ok(ProtectionLevel::Tee));
    store.enrol_device(wrapping(&other), None).unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    assert_eq!(
        store.enrol_device(wrapping(&replacement), None).err(),
        Some(ObsidianError::NotEnrolled)
    );
    assert_eq!(
        store.create_vault("Other".to_owned()).err(),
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
fn website_edits_preserve_entry_fields_and_survive_reopen() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    use obsidian_vault::{EntryEdit, Unlock, VaultStore};

    let password = b"correct horse battery";
    let credential = || Credential::Password {
        password: password.to_vec().into(),
    };
    create(
        &store,
        NewProtection::Password {
            password: password.to_vec().into(),
            profile: PasswordProfile::Constrained,
        },
    );
    let vault = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(vault.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    store
        .set_favourite(vault.clone(), entry.clone(), true)
        .unwrap();
    let original = store.entries(vault.clone()).unwrap().remove(0);
    assert!(original.domains.is_empty());
    store.lock();

    let legacy = ["Existing.Example.net.", "https://legacy.example.org/login"];
    let path = directory.0.join("vault.sqlite");
    let mut raw = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
    let raw_vault = raw.vaults()[0].0;
    let raw_entry = raw.entries(raw_vault).unwrap()[0].0;
    raw.edit_entry(
        raw_vault,
        raw_entry,
        EntryEdit::Domains(legacy.map(str::to_owned).to_vec()),
    )
    .unwrap();
    raw.edit_entry(
        raw_vault,
        raw_entry,
        EntryEdit::Tags(vec!["work".to_owned()]),
    )
    .unwrap();
    raw.edit_entry(
        raw_vault,
        raw_entry,
        EntryEdit::Icon(Some("existing-icon".to_owned())),
    )
    .unwrap();
    drop(raw);
    store.unlock(credential()).unwrap();
    assert_eq!(store.entries(vault.clone()).unwrap()[0].domains, legacy);

    let edit = |previous: Option<&str>, hostname: Option<&str>| {
        store.edit_entry(
            vault.clone(),
            entry.clone(),
            EntryChange::Website {
                previous: previous.map(str::to_owned),
                hostname: hostname.map(str::to_owned),
            },
        )
    };
    edit(None, Some("  LOGIN.Example.com.  ")).unwrap();
    edit(None, Some("example.org")).unwrap();
    assert_eq!(
        edit(None, Some("existing.example.net")),
        Err(ObsidianError::DuplicateWebsite)
    );
    assert_eq!(
        edit(None, Some("Login.EXAMPLE.COM")),
        Err(ObsidianError::DuplicateWebsite)
    );
    for invalid in [
        "",
        "https://example.com",
        "user@example.com",
        "example.com:443",
        "example.com/path",
        "*.example.com",
        "example..com",
        "-example.com",
        "127.0.0.1",
        "127.0.0.0x1",
        "example.com..",
    ] {
        assert_eq!(
            edit(None, Some(invalid)),
            Err(ObsidianError::InvalidWebsite)
        );
    }
    edit(Some("login.example.com"), Some("auth.example.com")).unwrap();
    edit(Some("example.org"), None).unwrap();
    store.lock();

    let reopened = directory.store("vault.sqlite");
    reopened.unlock(credential()).unwrap();
    let mut saved = reopened.entries(vault).unwrap().remove(0);
    assert_eq!(
        std::mem::take(&mut saved.domains),
        [legacy[0], legacy[1], "auth.example.com"]
    );
    assert_eq!(saved, original);
    reopened.lock();

    let raw = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
    let saved = raw.entry(raw_vault, raw_entry).unwrap();
    assert_eq!(saved.tags(), ["work"]);
    assert_eq!(saved.icon(), Some("existing-icon"));
}

#[test]
fn display_models_and_codes_never_carry_the_seed() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    store.create(new_device(&key)).unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let folder = store
        .create_folder(personal.clone(), "Work".to_owned(), None)
        .unwrap();
    let from_uri = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let manual = added(
        store
            .add_manual(
                personal.clone(),
                ManualEntry {
                    issuer: Some("Forge".to_owned()),
                    label: "ops".to_owned(),
                    kind: EntryKind::Hotp { counter: 7 },
                    algorithm: OtpAlgorithm::Sha256,
                    digits: 8,
                },
                seed_base32().to_lowercase().into_bytes().into(),
                true,
            )
            .unwrap(),
    );
    store
        .move_entry_to_folder(personal.clone(), manual.clone(), Some(folder))
        .unwrap();
    store
        .set_favourite(personal.clone(), from_uri.clone(), true)
        .unwrap();
    store
        .edit_entry(
            personal.clone(),
            from_uri.clone(),
            EntryChange::CustomName {
                name: Some("Work GitHub".to_owned()),
            },
        )
        .unwrap();
    let mut rendered = format!(
        "{:?}{:?}{:?}{:?}{:?}{:?}",
        store.vaults().unwrap(),
        store.folders(personal.clone()).unwrap(),
        store.entries(personal.clone()).unwrap(),
        store.search("git".to_owned()).unwrap(),
        store.favourites().unwrap(),
        store
            .current_code(personal.clone(), from_uri.clone())
            .unwrap(),
    );
    rendered.push_str(&format!(
        "{:?}",
        store
            .current_code(personal.clone(), manual.clone())
            .unwrap()
    ));
    store.trash_entry(personal.clone(), manual.clone()).unwrap();
    rendered.push_str(&format!("{:?}", store.trash().unwrap()));
    let encoded = seed_base32();
    assert!(!rendered.contains(&encoded));
    assert!(!rendered.to_lowercase().contains(&encoded.to_lowercase()));
    assert!(!rendered.contains(String::from_utf8_lossy(SEED).as_ref()));
    assert!(!rendered.contains("secret"));
    assert!(rendered.contains("Work GitHub"));
    assert!(rendered.contains("Hotp { counter: 7 }"));
}

#[test]
fn export_requires_a_verified_credential() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let export =
        |credential| store.export_entry_uri_confirmed(personal.clone(), entry.clone(), credential);
    assert_eq!(
        export(Credential::Password {
            password: b"guess".to_vec().into()
        })
        .err(),
        Some(ObsidianError::NotFound)
    );
    assert!(export(device(&TestKey::new(Ok(ProtectionLevel::Tee)))).is_err());
    let exported = export(Credential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    })
    .unwrap();
    assert!(exported.contains(&seed_base32()));
    assert!(export(device(&key)).unwrap().contains(&seed_base32()));
}

#[test]
fn a_software_keyring_or_keychain_device_key_cannot_confirm_export_or_replacement() {
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        let directory = TempDir::new();
        let store = directory.store("vault.sqlite");
        let key = TestKey::new(Ok(level));
        let recovery_key = create(&store, new_device(&key));
        let personal = store.vaults().unwrap()[0].id.clone();
        let entry = added(
            store
                .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
                .unwrap(),
        );
        assert_eq!(
            store
                .export_entry_uri_confirmed(personal.clone(), entry.clone(), device(&key))
                .err(),
            Some(ObsidianError::CredentialTooWeak)
        );
        assert_eq!(
            store.replace_recovery_key(device(&key)).err(),
            Some(ObsidianError::CredentialTooWeak)
        );
        let credential = || Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        };
        assert!(
            store
                .export_entry_uri_confirmed(personal, entry, credential())
                .is_ok()
        );
        assert!(store.replace_recovery_key(credential()).is_ok());
    }
    let directory = TempDir::new();
    let store = directory.store("password.sqlite");
    store
        .create(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert_eq!(
        store
            .replace_recovery_key(device(&TestKey::new(Ok(ProtectionLevel::Tee))))
            .err(),
        Some(ObsidianError::CredentialTooWeak)
    );
}

#[test]
fn a_password_backup_needs_the_same_credential_as_export() {
    let chosen = || BackupProtection::Password {
        password: b"chosen by whoever holds the phone".to_vec().into(),
    };
    let both = || BackupProtection::RecoveryKeyAndPassword {
        password: b"chosen by whoever holds the phone".to_vec().into(),
    };
    for level in [
        ProtectionLevel::Software,
        ProtectionLevel::Keyring,
        ProtectionLevel::Keychain,
    ] {
        let directory = TempDir::new();
        let store = directory.store("vault.sqlite");
        let key = TestKey::new(Ok(level));
        let recovery_key = create(&store, new_device(&key));
        let personal = store.vaults().unwrap()[0].id.clone();
        let entry = added(
            store
                .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
                .unwrap(),
        );
        assert_eq!(
            store
                .export_entry_uri_confirmed(personal.clone(), entry.clone(), device(&key))
                .err(),
            Some(ObsidianError::CredentialTooWeak)
        );
        for protection in [chosen, both] {
            assert_eq!(
                store.create_backup(protection(), None).err(),
                Some(ObsidianError::CredentialTooWeak)
            );
            assert_eq!(
                store.create_backup(protection(), Some(device(&key))).err(),
                Some(ObsidianError::CredentialTooWeak)
            );
            let backup = store
                .create_backup(
                    protection(),
                    Some(Credential::RecoveryKey {
                        recovery_key: recovery_key.grouped().into_bytes().into(),
                    }),
                )
                .unwrap();
            assert!(inspect_backup(backup).unwrap().password);
        }
        assert!(
            store
                .create_backup(BackupProtection::RecoveryKey, None)
                .is_ok()
        );
    }

    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, new_device(&key));
    assert_eq!(
        store.create_backup(chosen(), None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        store
            .create_backup(
                chosen(),
                Some(device(&TestKey::new(Ok(ProtectionLevel::Tee))))
            )
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Invalidated
        })
    );
    assert!(store.create_backup(chosen(), Some(device(&key))).is_ok());
    store.lock();
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
    assert_eq!(store.device_protection().unwrap(), None);
    assert_eq!(
        store.create_backup(both(), Some(device(&key))).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    store
        .set_master_password(
            Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            },
            b"the real master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        store.create_backup(chosen(), None).err(),
        Some(ObsidianError::WrongCredential)
    );
    assert!(
        store
            .create_backup(
                BackupProtection::Password {
                    password: b"the real master password".to_vec().into(),
                },
                None,
            )
            .is_ok()
    );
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

#[test]
fn vaults_folders_moves_and_trash_round_trip() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    store.create(new_device(&key)).unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let work = store.create_vault("Work".to_owned()).unwrap();
    store
        .rename_vault(work.clone(), "Office".to_owned())
        .unwrap();
    store.reorder_vault(work.clone(), 0).unwrap();
    let names: Vec<_> = store
        .vaults()
        .unwrap()
        .into_iter()
        .map(|vault| (vault.name, vault.personal))
        .collect();
    assert_eq!(
        names,
        [("Office".to_owned(), false), ("Personal".to_owned(), true)]
    );
    let first = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let second = added(
        store
            .add_from_uri(personal.clone(), uri("GitLab", "luna"), false)
            .unwrap(),
    );
    assert_eq!(
        store.add_from_uri(personal.clone(), uri("GitHub", "luna"), false),
        Ok(AddResult::Duplicate {
            existing: ExistingEntry {
                entry_id: first.clone(),
                in_trash: false
            }
        })
    );
    store
        .reorder_entry(personal.clone(), second.clone(), 0)
        .unwrap();
    let order: Vec<_> = store
        .entries(personal.clone())
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(order, [second.clone(), first.clone()]);
    let parent = store
        .create_folder(work.clone(), "Infra".to_owned(), None)
        .unwrap();
    let child = store
        .create_folder(work.clone(), "Cloud".to_owned(), Some(parent.clone()))
        .unwrap();
    store
        .rename_folder(work.clone(), child.clone(), "Hosting".to_owned())
        .unwrap();
    store
        .move_folder(work.clone(), child.clone(), None)
        .unwrap();
    store
        .reorder_folder(work.clone(), child.clone(), 0)
        .unwrap();
    assert_eq!(store.folders(work.clone()).unwrap()[0].name, "Hosting");
    let moved = store
        .move_entry_to_vault(
            personal.clone(),
            first.clone(),
            work.clone(),
            Some(child.clone()),
        )
        .unwrap();
    assert_eq!(
        store.entries(work.clone()).unwrap()[0].folder_id,
        Some(child.clone())
    );
    assert_eq!(store.entries(work.clone()).unwrap()[0].vault_name, "Office");
    store.trash_entry(work.clone(), moved.clone()).unwrap();
    assert_eq!(store.trash().unwrap()[0].id, moved);
    assert_eq!(
        store.current_code(work.clone(), moved.clone()).err(),
        Some(ObsidianError::NotAllowed)
    );
    store.restore_entry(work.clone(), moved.clone()).unwrap();
    store.trash_entry(work.clone(), moved.clone()).unwrap();
    store.delete_forever(work.clone(), moved.clone()).unwrap();
    assert!(store.trash().unwrap().is_empty());
    store.delete_folder(work.clone(), parent).unwrap();
    store.delete_vault(work.clone(), true).unwrap();
    assert_eq!(
        store.delete_vault(personal.clone(), true).err(),
        Some(ObsidianError::NotAllowed)
    );
    assert_eq!(
        store.entries("zz".to_owned()).err(),
        Some(ObsidianError::InvalidInput)
    );
    assert_eq!(store.entries(work).err(), Some(ObsidianError::NotFound));
}

#[test]
fn backups_restore_into_a_new_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    let recovery_key = create(&store, new_device(&key));
    let personal = store.vaults().unwrap()[0].id.clone();
    added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let backup = store
        .create_backup(
            BackupProtection::RecoveryKeyAndPassword {
                password: b"backup password".to_vec().into(),
            },
            Some(Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            }),
        )
        .unwrap();
    let info = inspect_backup(backup.clone()).unwrap();
    assert!(info.recovery_key && info.password);
    assert!(!String::from_utf8_lossy(&backup).contains(&seed_base32()));

    let restored = directory.store("restored.sqlite");
    restored
        .create(new_device(&TestKey::new(Ok(ProtectionLevel::Software))))
        .unwrap();
    let restored_personal = restored.vaults().unwrap()[0].id.clone();
    assert_eq!(
        restored
            .preview_restore(
                backup.clone(),
                BackupCredential::Password {
                    password: b"wrong".to_vec().into()
                }
            )
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    let by_recovery_key = || BackupCredential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    let preview = restored
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    assert_eq!(preview.created_unix_seconds, info.created_unix_seconds);
    assert_eq!(preview.summary.added, 1);
    assert_eq!(
        preview.summary.items,
        [RestoreItemView {
            vault_id: restored_personal.clone(),
            vault_name: "Personal".to_owned(),
            folder_name: None,
            issuer: Some("GitHub".to_owned()),
            label: "luna".to_owned(),
            custom_name: None,
            outcome: RestoreOutcome::Added,
            matches: Vec::new(),
        }]
    );
    assert!(!format!("{preview:?}").contains(&seed_base32()));
    assert!(
        restored
            .entries(restored_personal.clone())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        restored.apply_restore("not the ticket".to_owned()).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    let summary = restored.apply_restore(preview.ticket.clone()).unwrap();
    assert_eq!(summary, preview.summary);
    assert_eq!(
        restored.apply_restore(preview.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    let again = restored
        .preview_restore(
            backup.clone(),
            BackupCredential::Password {
                password: b"backup password".to_vec().into(),
            },
        )
        .unwrap();
    assert_eq!((again.summary.added, again.summary.duplicates), (0, 1));
    assert_eq!(again.summary.items[0].outcome, RestoreOutcome::AlreadyHere);
    restored.apply_restore(again.ticket).unwrap();

    let outdated = directory.store("outdated.sqlite");
    let outdated_key = TestKey::new(Ok(ProtectionLevel::Software));
    outdated.create(new_device(&outdated_key)).unwrap();
    let first = outdated
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    let second = outdated
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    assert_eq!(
        outdated.apply_restore(first.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    outdated.create_vault("Changed".to_owned()).unwrap();
    assert_eq!(
        outdated.apply_restore(second.ticket).err(),
        Some(ObsidianError::RestoreOutdated)
    );
    let locked = outdated
        .preview_restore(backup.clone(), by_recovery_key())
        .unwrap();
    outdated.lock();
    assert_eq!(
        outdated.apply_restore(locked.ticket.clone()).err(),
        Some(ObsidianError::Locked)
    );
    outdated.unlock(device(&outdated_key)).unwrap();
    assert_eq!(
        outdated.apply_restore(locked.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    assert_eq!(outdated.vaults().unwrap().len(), 2);
    assert_eq!(
        inspect_backup(b"not a backup".to_vec()).err(),
        Some(ObsidianError::InvalidData)
    );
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
fn a_key_agreement_device_creates_locks_and_unlocks_the_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = EnclaveStandIn::new(ProtectionLevel::SecureEnclave);
    create(
        &store,
        NewProtection::Device {
            key: agreement(&key),
        },
    );
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::SecureEnclave)
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let code = store.current_code(personal.clone(), entry.clone()).unwrap();
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::Device {
                key: agreement(&EnclaveStandIn::new(ProtectionLevel::SecureEnclave))
            })
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    let refusing = Arc::new(EnclaveStandIn {
        secret: key.secret.clone(),
        level: ProtectionLevel::SecureEnclave,
        refuse: Some(DeviceKeyError::Cancelled),
        agreements: Mutex::new(0),
    });
    assert_eq!(
        store
            .unlock(Credential::Device {
                key: agreement(&refusing)
            })
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Cancelled
        })
    );
    assert!(store.is_locked());
    store
        .unlock(Credential::Device {
            key: agreement(&key),
        })
        .unwrap();
    assert!(!store.needs_device_enrolment().unwrap());
    assert_eq!(
        store
            .current_code(personal.clone(), entry.clone())
            .unwrap()
            .code
            .len(),
        code.code.len()
    );
    assert!(
        store
            .export_entry_uri_confirmed(
                personal,
                entry,
                Credential::Device {
                    key: agreement(&key)
                }
            )
            .unwrap()
            .contains(&seed_base32())
    );
}

#[test]
fn every_device_unlock_is_one_platform_call_for_both_key_kinds() {
    let directory = TempDir::new();
    let wrapped = directory.store("wrapped.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let recovery_key = create(&wrapped, new_device(&key));
    assert_eq!(key.calls(), (1, 1));
    let personal = wrapped.vaults().unwrap()[0].id.clone();
    let entry = added(
        wrapped
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    wrapped.lock();
    wrapped.unlock(device(&key)).unwrap();
    assert_eq!(key.calls(), (0, 1));
    wrapped
        .export_entry_uri_confirmed(personal, entry, device(&key))
        .unwrap();
    assert_eq!(key.calls(), (0, 1));
    wrapped.lock();
    wrapped
        .unlock(Credential::RecoveryKey {
            recovery_key: recovery_key.grouped().into_bytes().into(),
        })
        .unwrap();
    wrapped
        .enrol_device(
            wrapping(&key),
            Some(Credential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            }),
        )
        .unwrap();
    assert_eq!(key.calls(), (1, 1));

    let agreed = directory.store("agreed.sqlite");
    let enclave = EnclaveStandIn::new(ProtectionLevel::SecureEnclave);
    create(
        &agreed,
        NewProtection::Device {
            key: agreement(&enclave),
        },
    );
    assert_eq!(std::mem::take(&mut *enclave.agreements.lock().unwrap()), 1);
    agreed.lock();
    agreed
        .unlock(Credential::Device {
            key: agreement(&enclave),
        })
        .unwrap();
    assert_eq!(std::mem::take(&mut *enclave.agreements.lock().unwrap()), 1);
    agreed
        .replace_recovery_key(Credential::Device {
            key: agreement(&enclave),
        })
        .unwrap();
    assert_eq!(std::mem::take(&mut *enclave.agreements.lock().unwrap()), 1);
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
                Some(password_credential())
            )
            .is_err()
    );
    assert!(
        store
            .enrol_device(
                DeviceKey::Agreement { key: mismatched },
                Some(password_credential())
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
fn platform_callbacks_never_block_other_calls_into_the_store() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = probing(false);
    let credential = || Credential::Device {
        key: DeviceKey::Wrapping { key: key.clone() },
    };
    key.store.set(store.clone()).ok().unwrap();
    store
        .create(NewProtection::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        })
        .unwrap();
    assert!(!key.seen.lock().unwrap().is_empty());
    assert!(
        key.seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| *seen == (true, Some(ObsidianError::Locked)))
    );
    key.seen.lock().unwrap().clear();
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    store
        .export_entry_uri_confirmed(personal.clone(), entry.clone(), credential())
        .unwrap();
    assert!(
        key.seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| *seen == (false, Some(ObsidianError::Busy)))
    );
    assert!(!key.seen.lock().unwrap().is_empty());
    key.seen.lock().unwrap().clear();
    store.lock();
    store.unlock(credential()).unwrap();
    assert!(
        key.seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| *seen == (true, Some(ObsidianError::Locked)))
    );
    assert!(!key.seen.lock().unwrap().is_empty());
    assert_eq!(store.vaults().unwrap()[0].id, personal);
}

#[test]
fn locking_during_a_platform_callback_wins() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = probing(true);
    let credential = || Credential::Device {
        key: DeviceKey::Wrapping { key: key.clone() },
    };
    store
        .create(NewProtection::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        })
        .unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    key.store.set(store.clone()).ok().unwrap();
    assert_eq!(
        store
            .export_entry_uri_confirmed(personal, entry, credential())
            .err(),
        Some(ObsidianError::Locked)
    );
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
    assert_eq!(
        store.unlock(credential()).err(),
        Some(ObsidianError::Locked)
    );
    assert!(store.is_locked());

    let inner = Credential::Device {
        key: DeviceKey::Wrapping {
            key: key.inner.clone(),
        },
    };
    let other = TestKey::new(Ok(ProtectionLevel::Tee));
    store.unlock(inner).unwrap();
    let enrolling = Arc::new(ProbingKey {
        inner: other.clone(),
        store: std::sync::OnceLock::new(),
        seen: Mutex::new(Vec::new()),
        lock_during_call: true,
        unlocks_after_lock: Mutex::new(Vec::new()),
    });
    enrolling.store.set(store.clone()).ok().unwrap();
    store
        .enrol_device(
            DeviceKey::Wrapping {
                key: enrolling.clone(),
            },
            Some(Credential::Device {
                key: DeviceKey::Wrapping {
                    key: key.inner.clone(),
                },
            }),
        )
        .unwrap();
    assert!(!enrolling.seen.lock().unwrap().is_empty());
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
    store.unlock(device(&other)).unwrap();
    assert!(!store.needs_device_enrolment().unwrap());

    let confirming = Arc::new(ProbingKey {
        inner: other.clone(),
        store: std::sync::OnceLock::new(),
        seen: Mutex::new(Vec::new()),
        lock_during_call: true,
        unlocks_after_lock: Mutex::new(Vec::new()),
    });
    confirming.store.set(store.clone()).ok().unwrap();
    store
        .set_master_password(
            Credential::Device {
                key: DeviceKey::Wrapping { key: confirming },
            },
            b"long master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    assert!(store.is_locked());
    store
        .unlock(Credential::Password {
            password: b"long master password".to_vec().into(),
        })
        .unwrap();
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

struct PanickingKey(Arc<TestKey>, std::sync::atomic::AtomicBool);

impl WrappingKey for PanickingKey {
    fn wrap(&self, aad: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, DeviceKeyError> {
        self.0.wrap(aad, key)
    }

    fn unwrap(&self, aad: Vec<u8>, wrapped: Vec<u8>) -> Result<SecretBytes, DeviceKeyError> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            panic!("injected");
        }
        self.0.unwrap(aad, wrapped)
    }

    fn protection_level(&self) -> Result<ProtectionLevel, DeviceKeyError> {
        Ok(ProtectionLevel::Tee)
    }
}

#[test]
fn a_panic_in_a_platform_callback_leaves_the_store_locked_and_usable() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = Arc::new(PanickingKey(
        TestKey::new(Ok(ProtectionLevel::Tee)),
        std::sync::atomic::AtomicBool::new(false),
    ));
    let credential = || Credential::Device {
        key: DeviceKey::Wrapping { key: key.clone() },
    };
    store
        .create(NewProtection::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        })
        .unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let entry = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    key.1.store(true, std::sync::atomic::Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.export_entry_uri_confirmed(personal.clone(), entry.clone(), credential())
    }));
    assert!(panicked.is_err());
    assert!(store.is_locked());
    assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
    key.1.store(false, std::sync::atomic::Ordering::SeqCst);
    store.unlock(credential()).unwrap();
    assert_eq!(store.vaults().unwrap()[0].id, personal);
}

#[test]
fn weak_passwords_are_refused_and_rated_without_leaving_the_core() {
    assert_eq!(
        password_strength(b"7 chars".to_vec().into()),
        PasswordStrength::Weak
    );
    assert_eq!(
        password_strength(b"8 letter".to_vec().into()),
        PasswordStrength::Fair
    );
    assert_eq!(
        password_strength(b"backup password".to_vec().into()),
        PasswordStrength::Fair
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
fn a_second_handle_on_the_same_file_never_repeats_a_counter_code() {
    let directory = TempDir::new();
    let first = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    first.create(new_device(&key)).unwrap();
    let personal = first.vaults().unwrap()[0].id.clone();
    let counter = added(
        first
            .add_manual(
                personal.clone(),
                ManualEntry {
                    issuer: Some("Bank".to_owned()),
                    label: "luna".to_owned(),
                    kind: EntryKind::Hotp { counter: 0 },
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                },
                BASE32_NOPAD
                    .encode(b"12345678901234567890")
                    .into_bytes()
                    .into(),
                false,
            )
            .unwrap(),
    );
    let second = directory.store("vault.sqlite");
    second.unlock(device(&key)).unwrap();
    assert_eq!(
        first
            .next_code(personal.clone(), counter.clone())
            .unwrap()
            .code,
        "755224"
    );
    assert_eq!(
        second.next_code(personal.clone(), counter.clone()).err(),
        Some(ObsidianError::Stale)
    );
    assert!(second.is_locked());
    second.unlock(device(&key)).unwrap();
    assert_eq!(second.next_code(personal, counter).unwrap().code, "287082");
}

#[test]
fn a_stale_handle_cannot_export_or_back_up() {
    let directory = TempDir::new();
    let first = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&first, new_device(&key));
    let personal = first.vaults().unwrap()[0].id.clone();
    let entry = added(
        first
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let second = directory.store("vault.sqlite");
    second.unlock(device(&key)).unwrap();
    first.trash_entry(personal.clone(), entry.clone()).unwrap();
    key.calls();
    assert_eq!(
        second
            .export_entry_uri_confirmed(personal.clone(), entry.clone(), device(&key))
            .err(),
        Some(ObsidianError::Stale)
    );
    assert_eq!(key.calls(), (0, 0));
    assert!(second.is_locked());
    second.unlock(device(&key)).unwrap();
    first.restore_entry(personal, entry).unwrap();
    assert_eq!(
        second
            .create_backup(
                BackupProtection::Password {
                    password: b"chosen by whoever holds the phone".to_vec().into(),
                },
                Some(Credential::RecoveryKey {
                    recovery_key: recovery_key.grouped().into_bytes().into(),
                }),
            )
            .err(),
        Some(ObsidianError::Stale)
    );
    assert!(second.is_locked());
}

#[test]
fn counters_selections_and_trash_matches_cross_the_boundary() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    store.create(new_device(&key)).unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    let counter = added(
        store
            .add_manual(
                personal.clone(),
                ManualEntry {
                    issuer: Some("Bank".to_owned()),
                    label: "luna".to_owned(),
                    kind: EntryKind::Hotp { counter: 0 },
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                },
                BASE32_NOPAD
                    .encode(b"12345678901234567890")
                    .into_bytes()
                    .into(),
                false,
            )
            .unwrap(),
    );
    assert_eq!(
        store
            .current_code(personal.clone(), counter.clone())
            .unwrap()
            .code,
        "755224"
    );
    let next = store.next_code(personal.clone(), counter.clone()).unwrap();
    assert_eq!(
        (next.code.as_str(), next.seconds_remaining),
        ("755224", None)
    );
    assert_eq!(
        store
            .next_code(personal.clone(), counter.clone())
            .unwrap()
            .code,
        "287082"
    );
    assert_eq!(
        store.entries(personal.clone()).unwrap()[0].kind,
        EntryKind::Hotp { counter: 2 }
    );
    let timed = added(
        store
            .add_from_uri(personal.clone(), uri("GitHub", "luna"), false)
            .unwrap(),
    );
    assert_eq!(
        store.next_code(personal.clone(), timed.clone()).err(),
        Some(ObsidianError::NotAllowed)
    );
    store.trash_entry(personal.clone(), timed.clone()).unwrap();
    assert_eq!(
        store.add_from_uri(personal.clone(), uri("GitHub", "luna"), false),
        Ok(AddResult::Duplicate {
            existing: ExistingEntry {
                entry_id: timed.clone(),
                in_trash: true
            }
        })
    );
    let selection = |ids: &[&String]| -> Vec<EntryRef> {
        ids.iter()
            .map(|id| EntryRef {
                vault_id: personal.clone(),
                entry_id: (*id).clone(),
            })
            .collect()
    };
    assert_eq!(
        store
            .delete_forever_selection(selection(&[&timed, &counter]))
            .err(),
        Some(ObsidianError::NotAllowed)
    );
    assert_eq!(store.trash().unwrap().len(), 1);
    store
        .trash_entry(personal.clone(), counter.clone())
        .unwrap();
    store
        .delete_forever_selection(selection(&[&timed, &counter]))
        .unwrap();
    assert!(store.trash().unwrap().is_empty());
    assert!(store.entries(personal).unwrap().is_empty());
}

#[test]
fn a_damaged_backup_is_reported_apart_from_a_wrong_key() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let recovery_key = create(
        &store,
        new_device(&TestKey::new(Ok(ProtectionLevel::Software))),
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    added(
        store
            .add_from_uri(personal, uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let backup = store
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let right = || BackupCredential::RecoveryKey {
        recovery_key: recovery_key.grouped().into_bytes().into(),
    };
    let other = create(
        &directory.store("other.sqlite"),
        new_device(&TestKey::new(Ok(ProtectionLevel::Software))),
    );
    let wrong = || BackupCredential::RecoveryKey {
        recovery_key: other.grouped().into_bytes().into(),
    };
    let damaged = (0..backup.len())
        .map(|index| {
            let mut damaged = backup.clone();
            damaged[index] ^= 1;
            damaged
        })
        .find(|damaged| {
            store.preview_restore(damaged.clone(), right()).err() == Some(ObsidianError::Damaged)
        })
        .unwrap();
    assert_eq!(
        store.preview_restore(damaged, wrong()).err(),
        Some(ObsidianError::WrongCredential)
    );
    assert_eq!(
        store.preview_restore(backup, wrong()).err(),
        Some(ObsidianError::WrongCredential)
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
                None
            )
            .err(),
        Some(ObsidianError::DeviceKey {
            reason: DeviceKeyError::Cancelled
        })
    );
}

#[test]
fn a_failed_preview_clears_the_pending_ticket() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let recovery_key = create(
        &store,
        new_device(&TestKey::new(Ok(ProtectionLevel::Software))),
    );
    let personal = store.vaults().unwrap()[0].id.clone();
    added(
        store
            .add_from_uri(personal, uri("GitHub", "luna"), false)
            .unwrap(),
    );
    let backup = store
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let preview = store
        .preview_restore(
            backup.clone(),
            BackupCredential::RecoveryKey {
                recovery_key: recovery_key.grouped().into_bytes().into(),
            },
        )
        .unwrap();
    assert_eq!(
        store
            .preview_restore(
                backup,
                BackupCredential::Password {
                    password: b"no password slot here".to_vec().into(),
                },
            )
            .err(),
        Some(ObsidianError::NotFound)
    );
    assert_eq!(
        store.apply_restore(preview.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );
}

#[test]
fn confirming_a_replacement_recovery_key_rotates_every_key() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    let first = create(&store, new_device(&key));
    let password = || -> SecretBytes { b"long master password".to_vec().into() };
    store
        .set_master_password(
            device(&key),
            password(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
        )
        .unwrap();
    let personal = store.vaults().unwrap()[0].id.clone();
    store
        .add_from_uri(personal, uri("GitHub", "luna"), false)
        .unwrap();
    let second = store.replace_recovery_key(device(&key)).unwrap();
    assert_eq!(
        store.confirm_recovery_key(None, Some(password())).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert!(!store.rotation_pending().unwrap());
    store
        .confirm_recovery_key(Some(wrapping(&key)), Some(password()))
        .unwrap();
    assert!(!store.rotation_pending().unwrap());
    assert!(store.recovery_key_displayed().unwrap());
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::RecoveryKey {
                recovery_key: first.grouped().into_bytes().into(),
            })
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    for credential in [
        Credential::RecoveryKey {
            recovery_key: second.grouped().into_bytes().into(),
        },
        Credential::Password {
            password: password(),
        },
        device(&key),
    ] {
        store.lock();
        store.unlock(credential).unwrap();
        assert_eq!(store.search("GitHub".to_owned()).unwrap().len(), 1);
    }
    store.resume_rotation(None, None, None).unwrap();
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
    use obsidian_vault::{EnvelopeError, Unlock, VaultError, VaultStore};

    for error in [
        SyncError::Vault(VaultError::Tampered),
        SyncError::Vault(VaultError::UnknownSigner),
        SyncError::Vault(VaultError::Downgrade),
        SyncError::Vault(VaultError::RetirementBelowPin),
        SyncError::Vault(VaultError::InvalidField),
        SyncError::Vault(VaultError::Crypto(CryptoError::Decrypt)),
        SyncError::Vault(VaultError::Crypto(CryptoError::Signature)),
        SyncError::Vault(VaultError::Envelope(EnvelopeError::Crypto(
            CryptoError::Decrypt,
        ))),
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
fn oversized_sync_uploads_stage_atomically_and_restart_after_reopen() {
    use obsidian_crypto::{Argon2Profile, SigningKey};
    use obsidian_otp::{MAX_TEXT_LEN, OtpUri};
    use obsidian_sync::{
        AccountCreateResponse, Client, CommitWriteRequest, CommitWriteResponse,
        MAX_COMMIT_REQUEST_LEN, PushOutcome, RequestProof, RequestStamp, ServerReceipt, SyncError,
        UploadChunkRequest, UploadCreateResponse,
    };
    use obsidian_vault::{Protection, ReceiptVault, Unlock, VaultStore};

    let dir = TempDir::new();
    let password = b"correct horse battery";
    let server = SigningKey::generate().unwrap();
    let stamp = |id| RequestStamp {
        now_secs: 100,
        jti: [id; 16],
    };

    for first_upload in [true, false] {
        let path = dir.0.join(format!("oversized-{first_upload}.sqlite"));
        let mut store = VaultStore::create(
            &path,
            Protection::Password(password, Argon2Profile::Constrained),
        )
        .unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let vault = store.personal_vault();
        store.create_folder(vault, "Local", None).unwrap();
        let mut client =
            Client::turn_on_sync(&mut store, SYNC_SERVER, server.verifying_key()).unwrap();
        let receipt = |client: &Client, jti, vaults| {
            ServerReceipt::sign(
                &server,
                SYNC_SERVER,
                client.state().account(),
                client.state().device(),
                jti,
                100_000,
                client.state().registry_head(),
                vaults,
            )
            .unwrap()
            .to_cbor()
        };
        let register = client.register(None, stamp(1)).unwrap();
        let registration = AccountCreateResponse {
            receipt: receipt(&client, [1; 16], Vec::new()),
        };
        client
            .accept_registration(&mut store, &register, &registration.to_cbor().unwrap())
            .unwrap();

        let push = client
            .push_vault(
                &store.sync_signer().unwrap(),
                &store.sync_state().unwrap(),
                vault,
                stamp(2),
            )
            .unwrap();
        let inline = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
        assert!(!inline.history.is_empty());
        assert_eq!(inline.records.len(), 1);
        if !first_upload {
            let (seq, hash, counter) = client.state().vault_head(vault).unwrap();
            let proof =
                RequestProof::from_header(push.request().unwrap().proof().unwrap()).unwrap();
            let response = CommitWriteResponse {
                receipt: receipt(
                    &client,
                    *proof.jti(),
                    vec![ReceiptVault {
                        vault,
                        seq,
                        hash,
                        counter,
                    }],
                ),
            };
            assert_eq!(
                client.accept_push(&mut store, push, 201, &response.to_cbor().unwrap()),
                Ok(PushOutcome::Accepted)
            );
        }

        let before = store.sync_state().unwrap().vault_head(vault).unwrap();
        let last_synced = client.last_synced(vault);
        let issuer = "i".repeat(MAX_TEXT_LEN);
        let secret = "JBSWY3DPEHPK3PXP".repeat(12);
        let entries = (0..3_000)
            .map(|index| {
                let account = format!("{index:04}{}", "a".repeat(MAX_TEXT_LEN - 4));
                OtpUri::parse(&format!(
                    "otpauth://totp/{issuer}:{account}?secret={secret}"
                ))
                .unwrap()
            })
            .collect();
        assert_eq!(
            store
                .import_entries(vault, entries, None, &mut |_, _| {})
                .unwrap()
                .len(),
            3_000
        );
        let local_head = store.sync_state().unwrap().vault_head(vault).unwrap();
        assert_eq!(local_head.0, before.0 + 1);

        let upload_id = |attempt: u8| UploadCreateResponse {
            id: [attempt; 16],
            expires_at: Some(3_700_000),
        };
        for attempt in 3..=5u8 {
            if attempt == 5 {
                drop(store);
                store = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
                client = Client::open(&store).unwrap();
            }
            let state = store.sync_state().unwrap();
            let signer = store.sync_signer().unwrap();
            let mut push = client
                .push_vault(&signer, &state, vault, stamp(attempt))
                .unwrap();
            assert!(push.chunk_count() > 1);
            assert!(push.request().is_none());
            let start = client
                .next_upload(&signer, &mut push, stamp(attempt))
                .unwrap()
                .unwrap();
            assert!(start.starts_upload() && start.body().is_empty());
            assert!(start.url().ends_with("/uploads"));
            let created = upload_id(attempt).to_cbor();
            client.accept_upload(&mut push, &start, &created).unwrap();
            let mut history = Vec::new();
            let mut records = Vec::new();
            while let Some(chunk) = client
                .next_upload(&signer, &mut push, stamp(attempt))
                .unwrap()
            {
                assert!(chunk.body().len() <= MAX_COMMIT_REQUEST_LEN);
                assert!(
                    chunk
                        .url()
                        .ends_with(&data_encoding::HEXLOWER.encode(&[attempt; 16]))
                );
                assert_eq!(
                    client.accept_upload(&mut push, &chunk, &upload_id(0xee).to_cbor()),
                    Err(SyncError::StaleResponse)
                );
                let staged = UploadChunkRequest::from_cbor(chunk.body()).unwrap();
                history.extend(staged.history);
                records.extend(staged.records);
                if attempt == 3 {
                    break;
                }
                client.accept_upload(&mut push, &chunk, &created).unwrap();
            }
            assert_eq!(state.vault_head(vault), Some(local_head));
            assert_eq!(client.last_synced(vault), last_synced);
            assert_eq!(store.entries(vault).unwrap().len(), 3_000);
            if attempt == 3 {
                continue;
            }
            let commit = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
            assert_eq!(commit.upload, Some([attempt; 16]));
            assert!(commit.records.is_empty() && commit.history.is_empty());
            let (head, full) = state.vault_snapshot(vault).unwrap();
            assert_eq!(commit.commit, head);
            assert_eq!(history.is_empty(), !first_upload);
            if first_upload {
                assert_eq!(history, signer.first_upload_history(vault, &head).unwrap());
                assert_eq!(records, full);
            } else {
                assert_eq!(records.len(), 3_000);
            }
            if attempt == 4 {
                continue;
            }
            let proof =
                RequestProof::from_header(push.request().unwrap().proof().unwrap()).unwrap();
            let (seq, hash, counter) = local_head;
            let response = CommitWriteResponse {
                receipt: receipt(
                    &client,
                    *proof.jti(),
                    vec![ReceiptVault {
                        vault,
                        seq,
                        hash,
                        counter,
                    }],
                ),
            };
            assert_eq!(
                client.accept_push(&mut store, push, 200, &response.to_cbor().unwrap()),
                Ok(PushOutcome::Accepted)
            );
            assert_eq!(client.last_synced(vault), Some(100_000));
            assert_eq!(client.state().vault_head(vault), Some(local_head));
        }
        drop(store);
        let store = VaultStore::unlock(&path, Unlock::Password(password)).unwrap();
        assert_eq!(
            Client::open(&store).unwrap().last_synced(vault),
            Some(100_000)
        );
        drop(store);
        let recovered = VaultStore::unlock(&path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        assert_eq!(recovered.entries(vault).unwrap().len(), 3_000);
    }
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

    let offer = pairing_offer(SYNC_SERVER.to_owned()).unwrap();
    let scan = store.pairing_scan(offer.qr().unwrap()).unwrap();
    let code = scan.verification_code();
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

#[test]
fn pairing_checks_confirmation_before_sending_the_mailbox_secret() {
    use obsidian_ffi::{
        SyncMethod, SyncRequest, SyncResponse, SyncTransport, pairing_accept, pairing_offer,
    };

    let offer = pairing_offer(SYNC_SERVER.to_owned()).unwrap();
    let code = offer.verification_code().unwrap();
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

#[test]
fn sync_server_info_and_turning_on_sync_preserve_existing_entries() {
    use obsidian_crypto::{SigningKey, SymmetricKey};
    use obsidian_ffi::{
        SyncRequest, SyncResponse, SyncSignupMode, SyncTransport, SyncTransportError,
        sync_server_info,
    };
    use obsidian_sync::{
        AccountCreateResponse, CommitWriteResponse, HeadsResponse, RequestProof, ServerInfo,
        ServerLimits, ServerReceipt, SignupMode, WIRE_VERSION,
    };

    let dir = TempDir::new();
    let store = dir.store("existing-vault.sqlite");
    create(
        &store,
        NewProtection::Password {
            password: SecretBytes::from(b"correct horse battery".to_vec()),
            profile: PasswordProfile::Constrained,
        },
    );
    let vault = store.vaults().unwrap()[0].id.clone();
    let added = store
        .add_from_uri(
            vault.clone(),
            SecretBytes::from(
                b"otpauth://totp/GitHub:mira?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".to_vec(),
            ),
            false,
        )
        .unwrap();
    let entry_id = match added {
        AddResult::Added { entry_id } => entry_id,
        _ => panic!("expected added"),
    };

    let server_key = SigningKey::from_seed(SymmetricKey::from_bytes([0x64; 32]));
    let raw = obsidian_vault::VaultStore::unlock(
        &dir.0.join("existing-vault.sqlite"),
        obsidian_vault::Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let codes_at = |store: &obsidian_vault::VaultStore| {
        let (local_vault, _) = store.vaults()[0];
        store
            .entries(local_vault)
            .unwrap()
            .into_iter()
            .map(|(item, entry)| (item, entry.code(1_700_000_000).unwrap()))
            .collect::<Vec<_>>()
    };
    let codes_before = codes_at(&raw);
    assert_eq!(codes_before.len(), 1);
    let staged = raw
        .prepare_server_pin(SYNC_SERVER, server_key.verifying_key())
        .unwrap();
    let account_id = staged.account();
    let device_id = staged.device();
    let head = staged.registry_head();
    let vault_id = staged.vault_ids().next().unwrap();
    let (vault_seq, vault_hash, vault_counter) = staged.vault_head(vault_id).unwrap();
    drop(raw);

    let pushed = Arc::new(Mutex::new(false));
    let pushed_cb = pushed.clone();
    let clock = Arc::new(Mutex::new(1_700_000_000_000u64));
    let clock_cb = clock.clone();

    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/info") {
            return Ok::<_, SyncTransportError>(SyncResponse {
                status: 200,
                body: ServerInfo {
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Invite,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        if request.url.ends_with("/v1/accounts") {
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
        let next_time = || {
            let mut now = clock_cb.lock().unwrap();
            *now += 1_000;
            *now
        };
        if request.url.ends_with("/v1/heads") {
            let vaults = current_vaults();
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                next_time(),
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
                        .iter()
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
            *pushed_cb.lock().unwrap() = true;
            let receipt = ServerReceipt::sign(
                &server_key,
                SYNC_SERVER,
                account_id,
                device_id,
                *proof.jti(),
                next_time(),
                head,
                current_vaults(),
            )
            .unwrap();
            return Ok(SyncResponse {
                status: 201,
                body: CommitWriteResponse {
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            });
        }
        panic!("unexpected request {}", request.url);
    }));

    let info = sync_server_info(SYNC_SERVER.to_owned(), transport.clone()).unwrap();
    assert_eq!(info.signup_mode, SyncSignupMode::Invite);

    store
        .turn_on_sync(
            SYNC_SERVER.to_owned(),
            Some(SecretBytes::from(b"invite-token".to_vec())),
            transport.clone(),
        )
        .unwrap();
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.account_id.len(), 32);

    store.sync_now(transport).unwrap();
    assert!(*pushed.lock().unwrap());
    let entries = store.entries(vault).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, entry_id);
    let reopened = obsidian_vault::VaultStore::unlock(
        &dir.0.join("existing-vault.sqlite"),
        obsidian_vault::Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    assert_eq!(codes_at(&reopened), codes_before);
}
