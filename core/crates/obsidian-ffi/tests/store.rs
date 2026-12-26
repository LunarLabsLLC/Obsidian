use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use data_encoding::BASE32_NOPAD;
use obsidian_crypto::{NONCE_LEN, Nonce, Purpose, SubKey, SymmetricKey};
use obsidian_ffi::{
    AgreementKey, AnchorError, AnchorPoint, AnchorWarning, BackupInfo, Credential, DeviceKey,
    DeviceKeyError, FreshnessAnchor, LoginInput, NewProtection, ObsidianError, ObsidianStore,
    PasswordProfile, PasswordStrength, ProtectionLevel, RecoveryKeyDisplay, SecretBytes,
    SyncBreachSource, SyncNowOutcome, SyncServerInfo, SyncSignupMode, WrappingKey, inspect_backup,
    password_strength, sync_server_info,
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
    assert_eq!(
        ObsidianError::from(obsidian_vault::VaultError::RecoveryKeyPending),
        ObsidianError::NotAllowed
    );
    assert_eq!(store.create_backup().err(), Some(ObsidianError::NotAllowed));
    store.lock();
    store.unlock(device(&key)).unwrap();
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        shown
    );
    store.finish_new_recovery_key(true).unwrap();
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert!(store.recovery_key_displayed().unwrap());
    store.create_backup().unwrap();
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
    assert_eq!(
        skipped.create_backup().err(),
        Some(ObsidianError::NotAllowed)
    );
}

#[test]
fn a_backup_opens_with_one_result_and_stays_open_until_applied_cancelled_or_locked() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let source = directory.store("source.sqlite");
    let recovery_key = create(&source, new_device(&key)).grouped();
    source
        .create_vault("Calder Works".to_owned(), None)
        .unwrap();
    let bytes = source.create_backup().unwrap();
    let typed = || -> SecretBytes { recovery_key.clone().into_bytes().into() };

    assert_eq!(
        inspect_backup(bytes.clone()).unwrap(),
        BackupInfo {
            recovery_key: true,
            password: false,
        }
    );
    let mut flipped = bytes.clone();
    flipped[bytes.len() / 2] ^= 1;
    let truncated = bytes[..bytes.len() / 2].to_vec();
    let created = obsidian_vault::BackupFile::from_bytes(&bytes)
        .unwrap()
        .created();
    let header = (0..bytes.len())
        .map(|index| {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            changed
        })
        .find(|changed| {
            obsidian_vault::BackupFile::from_bytes(changed)
                .is_ok_and(|file| file.created() != created)
        })
        .unwrap();
    assert_eq!(
        inspect_backup(truncated.clone()).err(),
        Some(ObsidianError::BackupUnopened)
    );

    let target_key = TestKey::new(Ok(ProtectionLevel::Tee));
    let target = directory.store("target.sqlite");
    let own = create(&target, new_device(&target_key)).grouped();
    for (file, recovery_key) in [
        (bytes.clone(), own.into_bytes()),
        (flipped, recovery_key.clone().into_bytes()),
        (truncated, recovery_key.clone().into_bytes()),
        (header, recovery_key.clone().into_bytes()),
    ] {
        assert_eq!(
            target.preview_restore(file, recovery_key.into()).err(),
            Some(ObsidianError::BackupUnopened)
        );
    }
    let mut mistyped = recovery_key.clone().into_bytes();
    mistyped[0] = if mistyped[0] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        target.preview_restore(bytes.clone(), mistyped.into()).err(),
        Some(ObsidianError::RecoveryKeyMistyped)
    );

    let password_only = {
        let path = directory.0.join("password.sqlite");
        let store = obsidian_vault::VaultStore::create(
            &path,
            obsidian_vault::Protection::Password(
                b"master password",
                obsidian_crypto::Argon2Profile::Constrained,
            ),
        )
        .unwrap();
        store
            .create_backup(
                obsidian_vault::BackupProtection::Password(b"master password"),
                None,
            )
            .unwrap()
    };
    assert!(!inspect_backup(password_only.clone()).unwrap().recovery_key);
    assert!(inspect_backup(password_only.clone()).unwrap().password);
    assert_eq!(
        target.preview_restore(password_only, typed()).err(),
        Some(ObsidianError::BackupUnopened)
    );

    let preview = target.preview_restore(bytes.clone(), typed()).unwrap();
    assert_eq!(preview.summary.vaults_created, 1);
    assert!(!preview.adds_vaults_to_server);
    assert!(preview.created_unix_seconds > 0);
    target
        .create_vault("Changed since".to_owned(), None)
        .unwrap();
    assert_eq!(
        target.apply_restore(preview.ticket.clone(), None).err(),
        Some(ObsidianError::RestoreOutdated)
    );
    assert_eq!(
        target.apply_restore(preview.ticket.clone(), None).err(),
        Some(ObsidianError::RestoreOutdated)
    );
    assert_eq!(
        target.recount_restore("stale".to_owned()).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    let recounted = target.recount_restore(preview.ticket.clone()).unwrap();
    assert_eq!(recounted.ticket, preview.ticket);
    assert_eq!(recounted.summary, preview.summary);
    assert_eq!(
        target.apply_restore("stale".to_owned(), None).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    assert_eq!(
        target
            .apply_restore(recounted.ticket.clone(), None)
            .unwrap(),
        recounted.summary
    );
    assert!(
        target
            .vaults()
            .unwrap()
            .iter()
            .any(|vault| vault.name == "Calder Works")
    );
    assert_eq!(
        target.recount_restore(recounted.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );

    let again = target.preview_restore(bytes.clone(), typed()).unwrap();
    assert_eq!(again.summary.vaults_created, 0);
    target.cancel_restore().unwrap();
    assert_eq!(
        target.recount_restore(again.ticket.clone()).err(),
        Some(ObsidianError::NoPendingRestore)
    );
    let locked = target.preview_restore(bytes.clone(), typed()).unwrap();
    target.lock();
    target.unlock(device(&target_key)).unwrap();
    assert_eq!(
        target.recount_restore(locked.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );
}

#[test]
fn a_newer_backup_asks_to_update_obsidian() {
    let error = ObsidianError::from(obsidian_vault::BackupOpenError::Newer);
    assert_eq!(error, ObsidianError::BackupNewer);
    assert!(error.to_string().contains("update Obsidian"));
    assert_ne!(error, ObsidianError::BackupUnopened);
}

#[test]
fn the_recovery_kit_id_stays_out_of_files_and_errors() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let store = directory.store("vault.sqlite");
    let recovery_key = create(&store, new_device(&key)).grouped();
    let id = store.recovery_kit_id().unwrap().unwrap();
    let bytes = store.create_backup().unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(&id));
    for name in [
        "obsidian-backup.obsidian",
        "obsidian-recovery-kit.txt",
        "obsidian-export.json",
    ] {
        assert!(!name.contains(&id), "{name}");
    }
    let error = store
        .preview_restore(vec![0], recovery_key.into_bytes().into())
        .unwrap_err();
    assert!(!error.to_string().contains(&id));
}

#[test]
fn a_linked_restore_creates_its_vaults_on_the_server_and_runs_again_after_a_failure() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let source = directory.store("source.sqlite");
    let recovery_key = create(&source, new_device(&key)).grouped();
    let work = source
        .create_vault("Calder Works".to_owned(), None)
        .unwrap();
    source
        .save_login(login(&work, "Payroll", "calder", "payroll password"))
        .unwrap();
    let bytes = source.create_backup().unwrap();
    let typed = || -> SecretBytes { recovery_key.clone().into_bytes().into() };

    let relay = Relay::new();
    let (linked, _) = linked_store(&directory, &relay, master_protection());
    let preview = linked.preview_restore(bytes.clone(), typed()).unwrap();
    assert_eq!(preview.summary.vaults_created, 1);
    assert_eq!(preview.summary.added, 1);
    assert!(preview.adds_vaults_to_server);
    assert_eq!(
        linked.apply_restore(preview.ticket.clone(), None).err(),
        Some(ObsidianError::SyncRequired)
    );
    assert_eq!(
        linked.apply_restore(preview.ticket.clone(), None).err(),
        Some(ObsidianError::SyncRequired)
    );
    linked.recount_restore(preview.ticket.clone()).unwrap();
    linked
        .save_login(login(
            &personal_vault(&linked),
            "Changed since",
            "mara",
            "password",
        ))
        .unwrap();
    assert_eq!(
        linked
            .apply_restore(preview.ticket.clone(), Some(relay.transport()))
            .err(),
        Some(ObsidianError::RestoreOutdated)
    );
    linked.recount_restore(preview.ticket.clone()).unwrap();

    relay.fail(Fault::After, "/v1/vaults/");
    assert_eq!(
        linked
            .apply_restore(preview.ticket.clone(), Some(relay.transport()))
            .err(),
        Some(ObsidianError::SyncTransport)
    );
    let recounted = linked.recount_restore(preview.ticket.clone()).unwrap();
    assert_eq!(recounted.summary.added, 1);
    assert_eq!(
        linked
            .apply_restore("stale".to_owned(), Some(relay.transport()))
            .err(),
        Some(ObsidianError::NoPendingRestore)
    );
    let applied = linked
        .apply_restore(preview.ticket.clone(), Some(relay.transport()))
        .unwrap();
    assert_eq!(applied.added, 1);
    let works: Vec<_> = linked
        .vaults()
        .unwrap()
        .into_iter()
        .filter(|vault| vault.name == "Calder Works")
        .collect();
    assert_eq!(works.len(), 1);
    assert_eq!(
        linked
            .items(None)
            .unwrap()
            .iter()
            .filter(|item| item.vault_id == works[0].id)
            .count(),
        1
    );
    let status = linked.sync_status().unwrap();
    assert_eq!(status.vaults.len(), 2);
    assert!(
        status
            .vaults
            .iter()
            .all(|vault| vault.last_synced_ms.is_some())
    );
    assert_eq!(
        linked
            .apply_restore(preview.ticket, Some(relay.transport()))
            .err(),
        Some(ObsidianError::NoPendingRestore)
    );

    let again = linked.preview_restore(bytes, typed()).unwrap();
    assert_eq!(again.summary.vaults_created, 0);
    assert_eq!(again.summary.duplicates, 1);
    assert!(!again.adds_vaults_to_server);
    let repeated = linked
        .apply_restore(again.ticket, Some(relay.transport()))
        .unwrap();
    assert_eq!((repeated.vaults_created, repeated.added), (0, 0));
    assert_eq!(linked.vaults().unwrap().len(), 2);
}

#[test]
fn a_lock_during_a_linked_restore_drops_the_opened_backup() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let source = directory.store("source.sqlite");
    let recovery_key = create(&source, new_device(&key)).grouped();
    let work = source
        .create_vault("Calder Works".to_owned(), None)
        .unwrap();
    source
        .save_login(login(&work, "Payroll", "calder", "payroll password"))
        .unwrap();
    let bytes = source.create_backup().unwrap();

    let relay = Relay::new();
    let (linked, _) = linked_store(&directory, &relay, master_protection());
    let preview = linked
        .preview_restore(bytes, recovery_key.into_bytes().into())
        .unwrap();
    assert!(preview.adds_vaults_to_server);
    let locking = linked.clone();
    let forward = relay.transport();
    let transport: Arc<dyn obsidian_ffi::SyncTransport> =
        Arc::new(SyncCallback(move |request: obsidian_ffi::SyncRequest| {
            if request.url.contains("/v1/vaults/") {
                locking.lock();
            }
            forward.send(request)
        }));
    assert_eq!(
        linked
            .apply_restore(preview.ticket.clone(), Some(transport))
            .err(),
        Some(ObsidianError::Locked)
    );
    assert!(linked.is_locked());
    linked
        .unlock(Credential::Password {
            password: master_password(),
        })
        .unwrap();
    assert_eq!(
        linked.recount_restore(preview.ticket).err(),
        Some(ObsidianError::NoPendingRestore)
    );
}

#[test]
fn a_new_recovery_key_is_confirmed_with_the_typed_master_password() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    store
        .create_with_pending_recovery_key(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    assert!(!store.revocation_unfinished().unwrap());
    assert!(
        store
            .confirm_new_recovery_key(b"wrong horse battery".to_vec().into())
            .is_err()
    );
    assert!(store.pending_new_recovery_key().unwrap().is_some());
    store
        .confirm_new_recovery_key(b"correct horse battery".to_vec().into())
        .unwrap();
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert!(store.recovery_key_displayed().unwrap());
}

#[test]
fn a_store_with_only_a_device_key_confirms_a_new_recovery_key_by_typing_it_back() {
    let directory = TempDir::new();
    let key = TestKey::new(Ok(ProtectionLevel::SecureEnclave));
    let store = directory.store("vault.sqlite");
    store
        .create_with_pending_recovery_key(new_device(&key))
        .unwrap();
    let waiting = store.pending_new_recovery_key().unwrap().unwrap().grouped();
    assert_eq!(
        store
            .confirm_new_recovery_key(b"correct horse battery".to_vec().into())
            .err(),
        Some(ObsidianError::NoMasterPassword)
    );
    assert!(
        store
            .confirm_new_recovery_key_by_typing_it(b"not a recovery key".to_vec().into())
            .is_err()
    );
    assert!(store.pending_new_recovery_key().unwrap().is_some());
    assert!(!store.recovery_key_displayed().unwrap());
    store
        .confirm_new_recovery_key_by_typing_it(waiting.clone().into_bytes().into())
        .unwrap();
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert!(store.recovery_key_displayed().unwrap());

    let with_password = directory.store("password.sqlite");
    with_password
        .create_with_pending_recovery_key(NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        })
        .unwrap();
    let typed = with_password
        .pending_new_recovery_key()
        .unwrap()
        .unwrap()
        .grouped();
    assert_eq!(
        with_password
            .confirm_new_recovery_key_by_typing_it(typed.into_bytes().into())
            .err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert!(with_password.pending_new_recovery_key().unwrap().is_some());
    with_password
        .confirm_new_recovery_key(b"correct horse battery".to_vec().into())
        .unwrap();
    assert!(with_password.pending_new_recovery_key().unwrap().is_none());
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
fn the_security_report_and_dismissals_cross_the_binding() {
    use obsidian_ffi::SecurityCheck;
    use obsidian_model::{Field, FieldKind, Item, ItemKind};

    let password = b"correct horse battery".to_vec();
    let directory = TempDir::new();
    let path = directory.0.join("security.sqlite");
    let (vault_id, item_id) = {
        let mut seeded = obsidian_vault::VaultStore::create(
            &path,
            obsidian_vault::Protection::Password(
                &password,
                obsidian_crypto::Argon2Profile::Constrained,
            ),
        )
        .unwrap();
        let vault = seeded.personal_vault();
        let mut item = Item::new(ItemKind::Login, "NAS admin").unwrap();
        item.push(Field::text("password", FieldKind::Hidden, "1234").unwrap())
            .unwrap();
        let id = seeded.add_item(vault, item).unwrap();
        (
            data_encoding::HEXLOWER.encode(&vault.0),
            data_encoding::HEXLOWER.encode(&id.0),
        )
    };

    let store = directory.store("security.sqlite");
    store
        .unlock(Credential::Password {
            password: password.clone().into(),
        })
        .unwrap();

    let report = store.security_report().unwrap();
    assert_eq!(report.checked, 1);
    assert_eq!(report.entries.len(), 1);
    let entry = &report.entries[0];
    assert_eq!(entry.item_id, item_id);
    assert_eq!(entry.vault_id, vault_id);
    assert_eq!(entry.title, "NAS admin");
    assert_eq!(entry.findings.len(), 1);
    assert_eq!(entry.findings[0].check, SecurityCheck::Weak);
    assert_eq!(entry.findings[0].score, Some(0));
    assert!(!entry.findings[0].dismissed);

    for refused in [
        "http://127.0.0.2",
        "http://localhost.",
        "http://[::ffff:127.0.0.1]",
        "HTTP://127.0.0.1:9001",
        "http://breach.example.com",
        "not a url",
    ] {
        assert_eq!(
            store.breach_plan(Some(refused.to_owned()), no_policy()),
            Err(ObsidianError::InvalidInput),
            "{refused}"
        );
    }

    for status in ["200 OK", "503 Service Unavailable"] {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let source = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let headers: Vec<_> = BufReader::new(&stream)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();
            assert_eq!(headers[0], "GET /range/7110E HTTP/1.1");
            assert!(
                headers
                    .iter()
                    .any(|line| line.eq_ignore_ascii_case("add-padding: true"))
            );
            let body = "DA4D09E062AA5E4A390B0A572AC0D2C0220:5\r\n";
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let plan = store
            .breach_plan(Some(source.clone()), no_policy())
            .unwrap();
        store
            .set_breach_consent(
                Some(source.clone()),
                Some(source.clone()),
                plan.generation,
                no_policy(),
            )
            .unwrap();
        let result = store
            .run_breach_check(Some(source.clone()), source, plan.generation, no_policy())
            .unwrap();
        if status == "200 OK" {
            assert_eq!(result.outcome, obsidian_ffi::BreachOutcome::Completed);
            let found = result.findings;
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].item_id, item_id);
            assert!(!found[0].dismissed);
        } else {
            assert_eq!(result.outcome, obsidian_ffi::BreachOutcome::Partial);
            assert_eq!(result.answered, 0);
        }
        server.join().unwrap();
    }

    store
        .dismiss_finding(vault_id.clone(), item_id.clone(), SecurityCheck::Weak)
        .unwrap();
    let dismissed = store.security_report().unwrap();
    assert!(dismissed.entries[0].findings[0].dismissed);
    store
        .show_finding(vault_id.clone(), item_id.clone(), SecurityCheck::Weak)
        .unwrap();
    assert!(!store.security_report().unwrap().entries[0].findings[0].dismissed);

    assert_eq!(
        store.dismiss_finding(vault_id, "00".repeat(16), SecurityCheck::Weak),
        Err(ObsidianError::NotFound)
    );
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
    let first_kit = store.recovery_kit_id().unwrap().unwrap();
    assert_eq!(first_kit.len(), 64);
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
    assert_eq!(store.recovery_kit_id().unwrap().unwrap(), first_kit);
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
    let second_kit = store.recovery_kit_id().unwrap().unwrap();
    assert_ne!(second_kit, first_kit);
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
    assert_eq!(store.recovery_kit_id().unwrap().unwrap(), second_kit);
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
                None,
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
                .revoke_device(unknown.clone(), device(&weak), None, None, None, None)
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
                None,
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
fn signup_does_not_call_transport_before_the_recovery_key_is_confirmed() {
    let dir = TempDir::new();
    let store = dir.store("signup.sqlite");
    let created = store
        .create_account(master_password(), PasswordProfile::Constrained)
        .unwrap();
    let transport = Arc::new(SyncCallback(|_: obsidian_ffi::SyncRequest| {
        panic!("signup called transport with an unconfirmed Recovery Key")
    }));

    assert_eq!(
        store.sign_up_server(
            SYNC_SERVER.to_owned(),
            None,
            created.secret_key,
            master_password(),
            transport,
        ),
        Err(ObsidianError::NotAllowed)
    );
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
                        identity: obsidian_sync::AccountIdentity::Local,
                        pairing_commit_reveal: false,
                        versions: vec![1],
                        signup_mode: SignupMode::Invite,
                        receipt_key,
                        limits: ServerLimits::default(),
                        breach_source: None,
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
            SyncMethod::Delete => unreachable!("unexpected DELETE request"),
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
                    identity: obsidian_sync::AccountIdentity::Local,
                    pairing_commit_reveal: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Invite,
                    receipt_key: advertised.verifying_key(),
                    limits: ServerLimits::default(),
                    breach_source: None,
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
            SyncMethod::Delete => unreachable!("unexpected DELETE request"),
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
                    identity: obsidian_sync::AccountIdentity::Local,
                    pairing_commit_reveal: false,
                    versions: vec![WIRE_VERSION],
                    signup_mode: SignupMode::Open,
                    receipt_key: server_key.verifying_key(),
                    limits: ServerLimits::default(),
                    breach_source: None,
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
        if request.url.ends_with("/v1/instance/maintenance") {
            return Ok(relay_response(404, Vec::new()));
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
            device(&TestKey::new(Ok(ProtectionLevel::Software))),
            transport.clone(),
        ),
        Err(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(*seen_registry_append.lock().unwrap(), 0);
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
                identity: obsidian_sync::AccountIdentity::Local,
                pairing_commit_reveal: true,
                versions: vec![1],
                signup_mode: SignupMode::Invite,
                receipt_key: obsidian_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key(),
                limits: ServerLimits::default(),
                breach_source: None,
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
                SyncMethod::Delete => unreachable!("unexpected DELETE request"),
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
            identity: obsidian_sync::AccountIdentity::Local,
            pairing_commit_reveal: false,
            versions: vec![1],
            signup_mode: SignupMode::Open,
            receipt_key: obsidian_crypto::SigningKey::generate()
                .unwrap()
                .verifying_key(),
            limits: ServerLimits::default(),
            breach_source: None,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Before,
    After,
}

#[derive(Default)]
struct RelayVault {
    commits: Vec<obsidian_vault::relay::RelayCommit>,
    leaves: std::collections::BTreeMap<obsidian_vault::ItemId, obsidian_vault::relay::RelayLeaf>,
    records: std::collections::BTreeMap<obsidian_vault::ItemId, (u64, obsidian_sync::WireRecord)>,
}

#[derive(Default)]
struct RelayState {
    registry: Vec<Vec<u8>>,
    vaults: std::collections::BTreeMap<obsidian_vault::VaultId, RelayVault>,
    epochs: std::collections::BTreeMap<obsidian_vault::DeviceId, obsidian_sync::EpochBlobResponse>,
    mailboxes: std::collections::BTreeMap<String, Option<Vec<u8>>>,
    reveals: std::collections::BTreeMap<String, Vec<u8>>,
    fault: Option<(Fault, &'static str)>,
    serve_revoked: bool,
}

struct Relay {
    key: obsidian_crypto::SigningKey,
    state: Mutex<RelayState>,
}

fn relay_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn relay_response(status: u16, body: Vec<u8>) -> obsidian_ffi::SyncResponse {
    obsidian_ffi::SyncResponse { status, body }
}

impl Relay {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            key: obsidian_crypto::SigningKey::generate().unwrap(),
            state: Mutex::new(RelayState::default()),
        })
    }

    fn transport(self: &Arc<Self>) -> Arc<dyn obsidian_ffi::SyncTransport> {
        self.clone()
    }

    fn fail(&self, fault: Fault, route: &'static str) {
        self.state.lock().unwrap().fault = Some((fault, route));
    }

    fn registry(&self) -> obsidian_vault::relay::RelayRegistry {
        obsidian_vault::relay::RelayRegistry::from_stored(&self.state.lock().unwrap().registry)
            .unwrap()
    }

    fn receipt(
        &self,
        state: &RelayState,
        device: obsidian_vault::DeviceId,
        jti: [u8; 16],
    ) -> Vec<u8> {
        let registry = obsidian_vault::relay::RelayRegistry::from_stored(&state.registry).unwrap();
        obsidian_sync::ServerReceipt::sign(
            &self.key,
            SYNC_SERVER,
            registry.account(),
            device,
            jti,
            relay_now_ms(),
            registry.head(),
            Self::heads(state, device),
        )
        .unwrap()
        .to_cbor()
    }

    fn heads(
        state: &RelayState,
        device: obsidian_vault::DeviceId,
    ) -> Vec<obsidian_sync::ReceiptVault> {
        state
            .vaults
            .iter()
            .filter_map(|(vault, stored)| {
                let head = stored.commits.last()?;
                Some(obsidian_sync::ReceiptVault {
                    vault: *vault,
                    seq: head.seq,
                    hash: head.hash,
                    counter: obsidian_vault::relay::commit_counter(&head.bytes, device).unwrap(),
                })
            })
            .collect()
    }

    fn pins(state: &RelayState) -> Vec<Vec<u8>> {
        state
            .vaults
            .values()
            .filter_map(|stored| stored.commits.last().map(|head| head.bytes.clone()))
            .collect()
    }

    fn head_moved(head: (u64, [u8; 32])) -> obsidian_ffi::SyncResponse {
        relay_response(
            409,
            obsidian_sync::SyncErrorBody::head_moved(obsidian_sync::HeadRef {
                seq: head.0,
                hash: head.1,
            })
            .to_cbor()
            .unwrap(),
        )
    }

    fn handle(
        &self,
        state: &mut RelayState,
        request: &obsidian_ffi::SyncRequest,
        route: &str,
        query: Option<&str>,
    ) -> obsidian_ffi::SyncResponse {
        use obsidian_ffi::SyncMethod;
        use obsidian_sync::*;
        use obsidian_vault::relay::{CommitWrite, RelayError, RelayRegistry};

        let post = matches!(request.method, SyncMethod::Post);
        if route == "/v1/info" {
            return relay_response(
                200,
                ServerInfo {
                    identity: obsidian_sync::AccountIdentity::Local,
                    versions: vec![WIRE_VERSION],
                    pairing_commit_reveal: true,
                    signup_mode: SignupMode::Open,
                    receipt_key: self.key.verifying_key(),
                    limits: ServerLimits::default(),
                    breach_source: None,
                }
                .to_cbor()
                .unwrap(),
            );
        }
        if let Some(id) = route.strip_prefix("/v1/pairing/reveals/")
            && post
        {
            assert!(request.mailbox_read_secret.is_some());
            if state.reveals.contains_key(id) {
                return relay_response(409, Vec::new());
            }
            let reveal = PairingRevealRequest::from_cbor(&request.body).unwrap();
            state.reveals.insert(id.to_owned(), reveal.nonce.to_vec());
            return relay_response(204, Vec::new());
        }
        if let Some(id) = route.strip_prefix("/v1/mailboxes/")
            && !post
        {
            assert!(request.mailbox_read_secret.is_some());
            return match state.mailboxes.get_mut(id).and_then(Option::take) {
                Some(blob) => relay_response(200, MailboxReadResponse { blob }.to_cbor().unwrap()),
                None => relay_response(404, Vec::new()),
            };
        }
        if route == "/v1/accounts" {
            let account = AccountCreateRequest::from_cbor(&request.body).unwrap();
            let (registry, signer) = RelayRegistry::register(&account.entries).unwrap();
            state.registry = account.entries;
            let receipt = ServerReceipt::sign(
                &self.key,
                SYNC_SERVER,
                registry.account(),
                signer,
                [0x21; 16],
                relay_now_ms(),
                registry.head(),
                Vec::new(),
            )
            .unwrap()
            .to_cbor();
            return relay_response(201, AccountCreateResponse { receipt }.to_cbor().unwrap());
        }
        if route == "/v1/instance/maintenance" {
            assert!(!post);
            assert!(request.proof.is_none());
            return relay_response(404, Vec::new());
        }
        let proof = RequestProof::from_header(request.proof.as_deref().unwrap()).unwrap();
        let (device, jti) = (proof.device(), *proof.jti());
        let mut registry = RelayRegistry::from_stored(&state.registry).unwrap();
        if !state.serve_revoked && !registry.is_active(device) {
            return relay_response(403, Vec::new());
        }
        let pins = Self::pins(state);
        let pins: Vec<&[u8]> = pins.iter().map(Vec::as_slice).collect();
        match (post, route) {
            (_, "/v1/account/recovery-confirmation") => relay_response(404, Vec::new()),
            (false, "/v1/heads") => {
                let (seq, hash) = registry.head();
                let body = HeadsResponse {
                    registry: HeadRef { seq, hash },
                    vaults: Self::heads(state, device)
                        .into_iter()
                        .map(|head| VaultHead {
                            vault: head.vault,
                            seq: head.seq,
                            hash: head.hash,
                            counter: head.counter,
                        })
                        .collect(),
                    receipt: self.receipt(state, device, jti),
                };
                relay_response(200, body.to_cbor().unwrap())
            }
            (false, "/v1/registry") => {
                let first = match query {
                    None => 0,
                    Some(query) => {
                        query
                            .strip_prefix("after=")
                            .unwrap()
                            .parse::<usize>()
                            .unwrap()
                            + 1
                    }
                };
                let entries = state
                    .registry
                    .iter()
                    .skip(first)
                    .take(MAX_REGISTRY_BATCH_ENTRIES)
                    .cloned()
                    .collect();
                let body = RegistryResponse {
                    entries,
                    receipt: None,
                };
                relay_response(200, body.to_cbor().unwrap())
            }
            (true, "/v1/registry") => {
                let append = RegistryAppendRequest::from_cbor(&request.body).unwrap();
                match registry.append(&append.entries, &pins) {
                    Ok(()) => {}
                    Err(RelayError::HeadMoved) => return Self::head_moved(registry.head()),
                    Err(_) => return relay_response(400, Vec::new()),
                }
                state.registry.extend(append.entries);
                let receipt = self.receipt(state, device, jti);
                relay_response(200, RegistryAppendResponse { receipt }.to_cbor().unwrap())
            }
            (false, reveal) if reveal.starts_with("/v1/pairing/reveals/") => {
                let id = reveal.trim_start_matches("/v1/pairing/reveals/");
                match state.reveals.get(id) {
                    Some(nonce) => relay_response(
                        200,
                        PairingRevealRequest {
                            nonce: nonce.as_slice().try_into().unwrap(),
                        }
                        .to_cbor(),
                    ),
                    None => relay_response(404, Vec::new()),
                }
            }
            (true, "/v1/mailboxes") => {
                let mailbox = MailboxCreateRequest::from_cbor(&request.body).unwrap();
                let id = match mailbox.kind {
                    MailboxKind::Pairing { id, .. } | MailboxKind::PairingChallenge { id, .. } => {
                        id
                    }
                    _ => return relay_response(400, Vec::new()),
                };
                let key = data_encoding::HEXLOWER.encode(&id);
                let status = match state.mailboxes.entry(key) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(Some(mailbox.blob));
                        201
                    }
                    std::collections::btree_map::Entry::Occupied(slot)
                        if slot.get().as_ref() == Some(&mailbox.blob) =>
                    {
                        200
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return relay_response(409, Vec::new());
                    }
                };
                let body = MailboxCreateResponse {
                    id,
                    expires_at: Some(relay_now_ms() + PAIRING_TTL_MS / 2),
                };
                relay_response(status, body.to_cbor())
            }
            (true, "/v1/epochs") => {
                let write = EpochWriteRequest::from_cbor(&request.body).unwrap();
                let rotated = match registry.rotate(&write.entries, &pins) {
                    Ok(rotated) => rotated,
                    Err(RelayError::HeadMoved) => return Self::head_moved(registry.head()),
                    Err(_) => return relay_response(400, Vec::new()),
                };
                let sealed: std::collections::BTreeMap<_, _> = write
                    .blobs
                    .iter()
                    .map(|(device, blob)| (*device, obsidian_crypto::sha256(blob)))
                    .collect();
                if sealed != rotated.sealed
                    || write.recovery.as_deref().map(obsidian_crypto::sha256) != rotated.recovery
                    || write.sign_in.is_some()
                {
                    return relay_response(400, Vec::new());
                }
                let mut accepted = Vec::new();
                for staged in &write.vaults {
                    let stored = &state.vaults[&staged.vault];
                    let checked = CommitWrite {
                        vault: staged.vault,
                        head: stored.commits.last().map(|head| head.bytes.as_slice()),
                        stored: &stored.leaves,
                        history: &[],
                        commit: &staged.commit,
                        records: &staged.records,
                        now_ms: relay_now_ms(),
                    }
                    .check_rekey(&registry);
                    match checked {
                        Ok(write) => accepted.push(write),
                        Err(_) => return relay_response(400, Vec::new()),
                    }
                }
                state.registry.extend(write.entries);
                for (staged, write) in write.vaults.iter().zip(accepted) {
                    let stored = state.vaults.get_mut(&staged.vault).unwrap();
                    let seq = write.commits.last().unwrap().seq;
                    stored.commits.extend(write.commits);
                    for (record, leaf) in staged.records.iter().zip(write.records) {
                        stored.leaves.insert(leaf.item, leaf);
                        stored.records.insert(record.item, (seq, record.clone()));
                    }
                }
                state.epochs = write
                    .blobs
                    .into_iter()
                    .map(|(device, blob)| {
                        (
                            device,
                            EpochBlobResponse {
                                epoch: rotated.epoch,
                                blob,
                                recovery: write.recovery.clone(),
                            },
                        )
                    })
                    .collect();
                let receipt = self.receipt(state, device, jti);
                relay_response(200, EpochWriteResponse { receipt }.to_cbor().unwrap())
            }
            (false, epoch) if epoch.starts_with("/v1/epochs/") => {
                let epoch: u64 = epoch["/v1/epochs/".len()..].parse().unwrap();
                match state.epochs.get(&device).filter(|blob| blob.epoch == epoch) {
                    Some(blob) => relay_response(200, blob.to_cbor().unwrap()),
                    None => relay_response(404, Vec::new()),
                }
            }
            (_, vault_route) if vault_route.starts_with("/v1/vaults/") => {
                let (vault, kind) = vault_route["/v1/vaults/".len()..].split_once('/').unwrap();
                let vault = obsidian_vault::VaultId(
                    data_encoding::HEXLOWER
                        .decode(vault.as_bytes())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                match (post, kind) {
                    (false, "snapshot") => {
                        let stored = &state.vaults[&vault];
                        let body = SnapshotPageResponse {
                            commit: stored.commits.last().unwrap().bytes.clone(),
                            records: stored
                                .records
                                .values()
                                .map(|(_, record)| record.clone())
                                .collect(),
                            next_page: None,
                            receipt: self.receipt(state, device, jti),
                        };
                        relay_response(200, body.to_cbor().unwrap())
                    }
                    (false, "commits") => {
                        let (after, history) = match query {
                            None => (None, false),
                            Some("history") => (None, true),
                            Some(query) => match query.strip_prefix("after=") {
                                Some(after) => (Some(after.parse::<u64>().unwrap()), false),
                                None => (
                                    Some(
                                        query
                                            .strip_prefix("history=")
                                            .unwrap()
                                            .parse::<u64>()
                                            .unwrap(),
                                    ),
                                    true,
                                ),
                            },
                        };
                        let stored = &state.vaults[&vault];
                        let newer = |seq: u64| after.is_none_or(|after| seq > after);
                        let commits: Vec<_> = stored
                            .commits
                            .iter()
                            .filter(|commit| newer(commit.seq))
                            .collect();
                        let records = if history {
                            Vec::new()
                        } else {
                            stored
                                .records
                                .values()
                                .filter(|(seq, _)| newer(*seq))
                                .map(|(_, record)| record.clone())
                                .collect()
                        };
                        let body = CommitsReadResponse {
                            commits: commits.iter().map(|commit| commit.bytes.clone()).collect(),
                            records,
                            receipt: Some(self.receipt(state, device, jti)),
                        };
                        relay_response(200, body.to_cbor().unwrap())
                    }
                    (true, "commits") => {
                        let write = CommitWriteRequest::from_cbor(&request.body).unwrap();
                        if !write.registry.is_empty() {
                            match registry.add_vault(vault, &write.registry) {
                                Ok(()) => {}
                                Err(RelayError::HeadMoved) => {
                                    return Self::head_moved(registry.head());
                                }
                                Err(_) => return relay_response(400, Vec::new()),
                            }
                        }
                        let empty = std::collections::BTreeMap::new();
                        let stored = state.vaults.get(&vault);
                        let checked = CommitWrite {
                            vault,
                            head: stored
                                .and_then(|stored| stored.commits.last())
                                .map(|head| head.bytes.as_slice()),
                            stored: stored.map_or(&empty, |stored| &stored.leaves),
                            history: &write.history,
                            commit: &write.commit,
                            records: &write.records,
                            now_ms: relay_now_ms(),
                        }
                        .check(&registry);
                        let accepted = match checked {
                            Ok(accepted) => accepted,
                            Err(RelayError::HeadMoved) => {
                                let head = stored.unwrap().commits.last().unwrap();
                                return Self::head_moved((head.seq, head.hash));
                            }
                            Err(_) => return relay_response(400, Vec::new()),
                        };
                        state.registry.extend(write.registry);
                        let stored = state.vaults.entry(vault).or_default();
                        let created = stored.commits.is_empty();
                        let seq = accepted.commits.last().unwrap().seq;
                        stored.commits.extend(accepted.commits);
                        for (record, leaf) in write.records.iter().zip(accepted.records) {
                            stored.leaves.insert(leaf.item, leaf);
                            stored.records.insert(record.item, (seq, record.clone()));
                        }
                        let receipt = self.receipt(state, device, jti);
                        relay_response(
                            if created { 201 } else { 200 },
                            CommitWriteResponse { receipt }.to_cbor().unwrap(),
                        )
                    }
                    _ => panic!("unexpected vault route {vault_route}"),
                }
            }
            (false, "/v1/orgs") => relay_response(200, vec![0xa0]),
            (false, "/v1/service-accounts/writes") => relay_response(404, Vec::new()),
            _ => panic!("unexpected route {route}"),
        }
    }
}

impl obsidian_ffi::SyncTransport for Relay {
    fn send(
        &self,
        request: obsidian_ffi::SyncRequest,
    ) -> Result<obsidian_ffi::SyncResponse, obsidian_ffi::SyncTransportError> {
        let path = request.url.strip_prefix(SYNC_SERVER).unwrap().to_owned();
        let (route, query) = match path.split_once('?') {
            Some((route, query)) => (route, Some(query)),
            None => (path.as_str(), None),
        };
        let mut state = self.state.lock().unwrap();
        let fault = match state.fault {
            Some((fault, faulted))
                if (faulted == route || faulted.ends_with('/') && route.starts_with(faulted))
                    && matches!(request.method, obsidian_ffi::SyncMethod::Post) =>
            {
                state.fault = None;
                Some(fault)
            }
            _ => None,
        };
        if fault == Some(Fault::Before) {
            return Err(obsidian_ffi::SyncTransportError::Failed);
        }
        let response = self.handle(&mut state, &request, route, query);
        if fault == Some(Fault::After) {
            return Err(obsidian_ffi::SyncTransportError::Failed);
        }
        Ok(response)
    }
}

const MASTER_PASSWORD: &[u8] = b"correct horse battery";

fn master_password() -> SecretBytes {
    MASTER_PASSWORD.to_vec().into()
}

fn master_protection() -> NewProtection {
    NewProtection::Password {
        password: master_password(),
        profile: PasswordProfile::Constrained,
    }
}

fn linked_store(
    directory: &TempDir,
    relay: &Arc<Relay>,
    protection: NewProtection,
) -> (Arc<ObsidianStore>, String) {
    let store = directory.store("linked.sqlite");
    let recovery_key = create(&store, protection).grouped();
    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, relay.transport())
        .unwrap();
    (store, recovery_key)
}

fn account_deletion_transport_that_reunlocks(
    store: &Arc<ObsidianStore>,
    response: Result<(u16, Vec<u8>), obsidian_ffi::SyncTransportError>,
) -> Arc<dyn obsidian_ffi::SyncTransport> {
    use obsidian_ffi::{SyncRequest, SyncResponse};
    use std::sync::mpsc;
    use std::time::Duration;

    let store = Arc::clone(store);
    Arc::new(SyncCallback(move |_: SyncRequest| {
        let store = Arc::clone(&store);
        let (completed, waiting) = mpsc::channel();
        std::thread::spawn(move || {
            store.lock();
            let result = store.unlock(password_credential());
            let _ = completed.send(result);
        });
        waiting
            .recv_timeout(Duration::from_secs(10))
            .expect("re-unlocking waited for the account deletion response")
            .unwrap();
        response
            .clone()
            .map(|(status, body)| SyncResponse { status, body })
    }))
}

#[test]
fn account_deletion_cancel_preserves_success_after_reunlock() {
    let directory = TempDir::new();
    let (store, _) = linked_store(&directory, &Relay::new(), master_protection());
    let transport = account_deletion_transport_that_reunlocks(&store, Ok((204, Vec::new())));
    assert_eq!(store.cancel_account_deletion(transport), Ok(()));
    assert!(!store.is_locked());
}

#[test]
fn account_deletion_cancel_reports_unknown_after_reunlock_and_transport_failure() {
    let directory = TempDir::new();
    let (store, _) = linked_store(&directory, &Relay::new(), master_protection());
    let transport = account_deletion_transport_that_reunlocks(
        &store,
        Err(obsidian_ffi::SyncTransportError::Failed),
    );
    assert_eq!(
        store.cancel_account_deletion(transport),
        Err(ObsidianError::AccountDeletionOutcomeUnknown)
    );
    assert!(!store.is_locked());
}

#[test]
fn account_deletion_status_discards_the_response_after_reunlock() {
    use obsidian_sync::{auth::AccountDeletionStatus, cbor::encode};

    let directory = TempDir::new();
    let (store, _) = linked_store(&directory, &Relay::new(), master_protection());
    let body = encode(&AccountDeletionStatus {
        due_at: Some(1_765_000_000),
        blocking_orgs: Vec::new(),
    });
    let transport = account_deletion_transport_that_reunlocks(&store, Ok((200, body)));
    assert_eq!(
        store.account_deletion_status(transport),
        Err(ObsidianError::Locked)
    );
    assert!(!store.is_locked());
}

#[test]
fn a_linked_native_breach_check_distinguishes_a_refused_source() {
    let directory = TempDir::new();
    let (store, _) = linked_store(&directory, &Relay::new(), master_protection());
    let vault = personal_vault(&store);
    store
        .save_login(login(&vault, "Shop", "user", "password"))
        .unwrap();
    for resolved_here in [
        "https://localhost",
        "https://127.0.0.2:1",
        "https://0.0.0.0:1",
        "https://[0:0:0:0:0:0:0:1]:1",
        "https://[::]:1",
        "https://[::ffff:127.0.0.1]:1",
        "https://[::ffff:0.0.0.0]:1",
        "https://[::127.0.0.1]:1",
    ] {
        let source = resolved_here.to_owned();
        let plan = store
            .breach_plan(Some(source.clone()), pinned_policy(None))
            .unwrap();
        if !plan.refused {
            let approved = store
                .set_breach_consent(
                    Some(source.clone()),
                    Some(source.clone()),
                    plan.generation,
                    pinned_policy(None),
                )
                .unwrap();
            assert_eq!(approved.consent, obsidian_ffi::BreachConsentState::On);
        }
        let result = store
            .run_breach_check(
                Some(source.clone()),
                source,
                plan.generation,
                pinned_policy(None),
            )
            .unwrap();
        assert_eq!(
            result.outcome,
            obsidian_ffi::BreachOutcome::Refused,
            "{resolved_here}"
        );
        assert_eq!(result.answered, 0);
    }
}

fn confirmed_pairing(
    sender: &ObsidianStore,
    relay: &Arc<Relay>,
) -> (
    Arc<obsidian_ffi::PairingOffer>,
    Arc<obsidian_ffi::PairingScan>,
    String,
) {
    let offer = obsidian_ffi::pairing_offer(SYNC_SERVER.to_owned(), relay.transport()).unwrap();
    let scan = sender
        .pairing_scan(offer.qr().unwrap(), relay.transport())
        .unwrap();
    let code = offer.pairing_code(relay.transport()).unwrap().unwrap();
    assert_eq!(
        sender
            .pairing_scan_code(scan.clone(), relay.transport())
            .unwrap(),
        Some(code.clone())
    );
    (offer, scan, code)
}

fn paired_store(
    directory: &TempDir,
    relay: &Arc<Relay>,
    sender: &ObsidianStore,
    credential: Credential,
    name: &str,
) -> (Arc<ObsidianStore>, obsidian_vault::DeviceId, String) {
    let (offer, scan, code) = confirmed_pairing(sender, relay);
    sender
        .pairing_confirm(scan, code.clone(), credential, relay.transport())
        .unwrap();
    let paired = directory.store(name);
    obsidian_ffi::pairing_accept(
        offer,
        code,
        relay.transport(),
        paired.clone(),
        master_protection(),
    )
    .unwrap();
    paired.sync_now(relay.transport()).unwrap();
    paired.lock();
    let device = obsidian_vault::VaultStore::unlock(
        &directory.0.join(name),
        obsidian_vault::Unlock::Password(MASTER_PASSWORD),
    )
    .unwrap()
    .device_id();
    paired.unlock(password_credential()).unwrap();
    let id = data_encoding::HEXLOWER.encode(&device.0);
    (paired, device, id)
}

fn revoke_over(
    store: &ObsidianStore,
    device: &str,
    transport: Option<Arc<dyn obsidian_ffi::SyncTransport>>,
) -> Result<Arc<RecoveryKeyDisplay>, ObsidianError> {
    store.revoke_device(
        device.to_owned(),
        password_credential(),
        None,
        Some(master_password()),
        None,
        transport,
    )
}

fn personal_vault(store: &ObsidianStore) -> String {
    store
        .vaults()
        .unwrap()
        .into_iter()
        .find(|vault| vault.personal)
        .unwrap()
        .id
}

fn pull_only_transport(
    relay: &Arc<Relay>,
    status: Result<(u16, &'static [u8]), obsidian_ffi::SyncTransportError>,
    registering: bool,
) -> Arc<dyn obsidian_ffi::SyncTransport> {
    use obsidian_ffi::{SyncMethod, SyncRequest};

    let relay = relay.transport();
    Arc::new(SyncCallback(move |request: SyncRequest| {
        if request.url.ends_with("/v1/instance/maintenance") {
            assert!(matches!(request.method, SyncMethod::Get));
            assert!(request.proof.is_none());
            assert!(request.body.is_empty());
            return status.map(|(code, body)| relay_response(code, body.to_vec()));
        }
        assert!(
            matches!(request.method, SyncMethod::Get)
                || (registering && request.url.ends_with("/v1/accounts")),
            "unexpected write to {}",
            request.url
        );
        relay.send(request)
    }))
}

#[test]
fn maintenance_sync_preserves_registered_drafts_until_an_old_server_resumes_uploads() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let store = directory.store("draft.sqlite");
    create(&store, master_protection());
    let extra = store.create_vault("Preset".to_owned(), None).unwrap();
    let item = store
        .save_login(login(&extra, "Draft", "user", "password"))
        .unwrap();
    let transport = pull_only_transport(&relay, Ok((200, b"\xa2fbanner`genabled\xf5")), true);
    store
        .turn_on_sync(SYNC_SERVER.to_owned(), None, transport.clone())
        .unwrap();
    let status = store.sync_status().unwrap();
    assert!(status.registered);
    assert_eq!(status.vaults.len(), 2);
    assert!(
        status
            .vaults
            .iter()
            .all(|vault| vault.last_synced_ms.is_none())
    );
    assert!(relay.state.lock().unwrap().vaults.is_empty());

    store.lock();
    store.unlock(password_credential()).unwrap();
    store.sync_now(transport).unwrap();
    assert_eq!(store.items(None).unwrap()[0].item_id, item);
    assert!(relay.state.lock().unwrap().vaults.is_empty());

    store.sync_now(relay.transport()).unwrap();
    assert_eq!(relay.state.lock().unwrap().vaults.len(), 2);
    assert!(
        store
            .sync_status()
            .unwrap()
            .vaults
            .iter()
            .all(|vault| vault.last_synced_ms.is_some())
    );
}

#[test]
fn maintenance_sync_pulls_remote_changes_and_surfaces_status_failures() {
    use obsidian_ffi::SyncTransportError;

    let directory = TempDir::new();
    let relay = Relay::new();
    let (local, _) = linked_store(&directory, &relay, master_protection());
    let (remote, _, _) = paired_store(
        &directory,
        &relay,
        &local,
        password_credential(),
        "remote.sqlite",
    );
    let vault = personal_vault(&local);
    let pending = local
        .save_login(login(&vault, "Local", "user", "password"))
        .unwrap();
    for (title, status, expected) in [
        (
            "Enabled",
            Ok((200, &b"\xa2fbanner`genabled\xf5"[..])),
            Ok(SyncNowOutcome::Maintenance { banner: None }),
        ),
        (
            "Refused",
            Ok((503, &b""[..])),
            Err(ObsidianError::SyncHttp { status: 503 }),
        ),
        (
            "Malformed",
            Ok((200, &b"\xa0"[..])),
            Err(ObsidianError::InvalidData),
        ),
        (
            "Unreachable",
            Err(SyncTransportError::Failed),
            Err(ObsidianError::SyncTransport),
        ),
    ] {
        let item = remote
            .save_login(login(&vault, title, "user", "password"))
            .unwrap();
        remote.sync_now(relay.transport()).unwrap();
        assert_eq!(
            local.sync_now(pull_only_transport(&relay, status, false)),
            expected
        );
        let items = local.items(None).unwrap();
        assert!(items.iter().any(|entry| entry.item_id == item));
        assert!(items.iter().any(|entry| entry.item_id == pending));
        assert!(
            remote
                .items(None)
                .unwrap()
                .iter()
                .all(|entry| entry.item_id != pending)
        );
    }
    local.sync_now(relay.transport()).unwrap();
    remote.sync_now(relay.transport()).unwrap();
    assert!(
        remote
            .items(None)
            .unwrap()
            .iter()
            .any(|entry| entry.item_id == pending)
    );
}

#[test]
fn maintenance_sync_reports_the_operator_banner_after_a_refused_write() {
    use obsidian_ffi::{SyncMethod, SyncRequest};
    use obsidian_sync::{MaintenanceStatus, cbor};

    let directory = TempDir::new();
    let relay = Relay::new();
    let (local, _) = linked_store(&directory, &relay, master_protection());
    let vault = personal_vault(&local);
    local
        .save_login(login(&vault, "Pending", "user", "password"))
        .unwrap();
    let banner = "We are upgrading the server.";
    let disabled = cbor::encode(&MaintenanceStatus {
        enabled: false,
        banner: String::new(),
    });
    let enabled = cbor::encode(&MaintenanceStatus {
        enabled: true,
        banner: banner.to_owned(),
    });
    let relay = relay.transport();
    let status_reads = Arc::new(Mutex::new(0));
    let observed = status_reads.clone();
    let transport = Arc::new(SyncCallback({
        let relay = relay.clone();
        move |request: SyncRequest| {
            let url = request.url.as_str();
            if url.ends_with("/v1/instance/maintenance") {
                let reads = {
                    let mut reads = observed.lock().unwrap();
                    *reads += 1;
                    *reads
                };
                let body = if reads == 1 {
                    disabled.clone()
                } else {
                    enabled.clone()
                };
                return Ok(relay_response(200, body));
            }
            if matches!(request.method, SyncMethod::Post) && url.ends_with("/commits") {
                return Ok(relay_response(503, maintenance_rejection()));
            }
            relay.send(request)
        }
    }));
    assert_eq!(
        local.sync_now(transport).unwrap(),
        SyncNowOutcome::Maintenance {
            banner: Some(banner.to_owned()),
        }
    );
}

#[test]
fn maintenance_upload_race_repulls_after_conflict_and_resumes_pending_upload() {
    use obsidian_ffi::{SyncMethod, SyncRequest};
    use obsidian_sync::{SyncErrorBody, SyncErrorCode};

    let directory = TempDir::new();
    let relay = Relay::new();
    let (local, _) = linked_store(&directory, &relay, master_protection());
    let (remote, _, _) = paired_store(
        &directory,
        &relay,
        &local,
        password_credential(),
        "remote.sqlite",
    );
    let vault = personal_vault(&local);
    let pending = local
        .save_login(login(&vault, "Pending", "user", "password"))
        .unwrap();
    let remote_item = remote
        .save_login(login(&vault, "Remote", "user", "password"))
        .unwrap();
    for (rejection, expected, expected_requests) in [
        (
            SyncErrorBody {
                error: SyncErrorCode::Other("busy".to_owned()),
                head: None,
                retry_after: Some(5),
            }
            .to_cbor()
            .unwrap(),
            Err(ObsidianError::SyncHttp { status: 503 }),
            (1, 1),
        ),
        (
            vec![0xff],
            Err(ObsidianError::SyncHttp { status: 503 }),
            (1, 1),
        ),
        (
            maintenance_rejection(),
            Ok(SyncNowOutcome::Maintenance { banner: None }),
            (2, 3),
        ),
    ] {
        let requests = Arc::new(Mutex::new((0, 0)));
        let observed = requests.clone();
        let transport = relay.transport();
        let remote = remote.clone();
        let allow_conflict = expected.is_ok();
        let response = Arc::new(SyncCallback(move |request: SyncRequest| {
            let mut counts = observed.lock().unwrap();
            if matches!(request.method, SyncMethod::Post) {
                assert!(request.url.ends_with("/commits"));
                counts.0 += 1;
                if allow_conflict && counts.0 == 1 {
                    remote.sync_now(transport.clone()).unwrap();
                    let response = transport.send(request)?;
                    assert_eq!(response.status, 409);
                    return Ok(response);
                }
                return Ok(relay_response(503, rejection.clone()));
            }
            if request.url.ends_with("/heads") {
                counts.1 += 1;
            }
            transport.send(request)
        }));
        assert_eq!(local.sync_now(response), expected);
        assert_eq!(*requests.lock().unwrap(), expected_requests);
    }
    let items = local.items(None).unwrap();
    assert!(items.iter().any(|entry| entry.item_id == pending));
    assert!(items.iter().any(|entry| entry.item_id == remote_item));
    assert!(
        remote
            .items(None)
            .unwrap()
            .iter()
            .all(|entry| entry.item_id != pending)
    );
    local.sync_now(relay.transport()).unwrap();
    remote.sync_now(relay.transport()).unwrap();
    assert!(
        remote
            .items(None)
            .unwrap()
            .iter()
            .any(|entry| entry.item_id == pending)
    );
}

fn maintenance_rejection() -> Vec<u8> {
    obsidian_sync::SyncErrorBody {
        error: obsidian_sync::SyncErrorCode::Maintenance,
        head: None,
        retry_after: None,
    }
    .to_cbor()
    .unwrap()
}

#[test]
fn maintenance_upload_race_stops_at_each_initial_staged_write() {
    use obsidian_ffi::{SyncMethod, SyncRequest};
    use obsidian_sync::{CommitWriteRequest, UploadChunkRequest, UploadCreateResponse};

    let directory = TempDir::new();
    let relay = Relay::new();
    let store = directory.store("staged.sqlite");
    create(&store, master_protection());
    let vault = personal_vault(&store);
    let note = "x".repeat(32 * 1024);
    for index in 0..65 {
        let mut input = login(&vault, &format!("Draft {index}"), "user", "password");
        input.note.clone_from(&note);
        store.save_login(input).unwrap();
    }
    store
        .turn_on_sync(
            SYNC_SERVER.to_owned(),
            None,
            pull_only_transport(&relay, Ok((200, b"\xa2fbanner`genabled\xf5")), true),
        )
        .unwrap();
    let upload = UploadCreateResponse {
        id: [42; 16],
        expires_at: None,
    };
    for (stop, status, expected) in [
        ("create", 404, Err(ObsidianError::SyncUploadTooLarge)),
        ("create", 405, Err(ObsidianError::SyncUploadTooLarge)),
        (
            "create",
            503,
            Ok(SyncNowOutcome::Maintenance { banner: None }),
        ),
        (
            "chunk",
            503,
            Ok(SyncNowOutcome::Maintenance { banner: None }),
        ),
        (
            "commit",
            503,
            Ok(SyncNowOutcome::Maintenance { banner: None }),
        ),
    ] {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let observed = trace.clone();
        let transport = relay.transport();
        let response = Arc::new(SyncCallback(move |request: SyncRequest| {
            let mut trace = observed.lock().unwrap();
            if matches!(request.method, SyncMethod::Post) {
                let phase = if request.url.ends_with("/uploads") {
                    "create"
                } else if request.url.contains("/uploads/") {
                    UploadChunkRequest::from_cbor(&request.body).unwrap();
                    "chunk"
                } else {
                    assert!(request.url.ends_with("/commits"));
                    let write = CommitWriteRequest::from_cbor(&request.body).unwrap();
                    assert_eq!(write.upload, Some(upload.id));
                    "commit"
                };
                assert!(!trace.contains(&stop));
                trace.push(phase);
                if phase == stop {
                    return Ok(relay_response(status, maintenance_rejection()));
                }
                return Ok(relay_response(201, upload.to_cbor()));
            }
            if request.url.ends_with("/heads") {
                trace.push("heads");
            }
            transport.send(request)
        }));
        assert_eq!(store.sync_now(response), expected);
        let trace = trace.lock().unwrap();
        if status != 503 {
            assert_eq!(*trace, ["create"]);
        } else {
            assert_eq!(trace[trace.len() - 2..], [stop, "heads"]);
        }
        assert_eq!(store.items(None).unwrap().len(), 65);
        assert!(relay.state.lock().unwrap().vaults.is_empty());
    }
}

#[test]
fn maintenance_sync_rejects_omission_of_a_receipted_vault() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let (store, _) = linked_store(&directory, &relay, master_protection());
    let vault = personal_vault(&store);
    let pending = store
        .save_login(login(&vault, "Local", "user", "password"))
        .unwrap();
    let before = store.sync_status().unwrap().vaults[0].last_synced_ms;
    assert!(before.is_some());
    relay.state.lock().unwrap().vaults.clear();
    let transport = pull_only_transport(&relay, Ok((200, b"\xa2fbanner`genabled\xf5")), false);

    assert_eq!(store.sync_now(transport), Err(ObsidianError::SyncIntegrity));
    assert_eq!(
        store.sync_status().unwrap().vaults[0].last_synced_ms,
        before
    );
    assert_eq!(store.items(None).unwrap()[0].item_id, pending);
}

#[test]
fn pairing_finishes_when_the_registry_append_reply_is_lost() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let (store, _) = linked_store(&directory, &relay, master_protection());
    let (offer, scan, code) = confirmed_pairing(&store, &relay);
    relay.fail(Fault::After, "/v1/registry");
    assert_eq!(
        store.pairing_confirm(
            scan.clone(),
            code.clone(),
            password_credential(),
            relay.transport(),
        ),
        Err(ObsidianError::PairingIncomplete)
    );
    store
        .pairing_confirm(scan, code.clone(), password_credential(), relay.transport())
        .unwrap();
    let joined = directory.store("resumed.sqlite");
    obsidian_ffi::pairing_accept(
        offer,
        code,
        relay.transport(),
        joined.clone(),
        master_protection(),
    )
    .unwrap();
    joined.sync_now(relay.transport()).unwrap();
    joined.lock();
    let device = obsidian_vault::VaultStore::unlock(
        &directory.0.join("resumed.sqlite"),
        obsidian_vault::Unlock::Password(MASTER_PASSWORD),
    )
    .unwrap()
    .device_id();
    assert!(relay.registry().is_active(device));
    store.lock();
    let sender = obsidian_vault::VaultStore::unlock(
        &directory.0.join("linked.sqlite"),
        obsidian_vault::Unlock::Password(MASTER_PASSWORD),
    )
    .unwrap();
    assert!(
        sender
            .devices()
            .iter()
            .any(|listed| listed.device == device && listed.revoked.is_none())
    );
}

#[test]
fn pairing_resumes_from_the_qr_after_restart_at_either_append_boundary() {
    for (fault, route) in [
        (Fault::Before, "/v1/mailboxes"),
        (Fault::After, "/v1/registry"),
    ] {
        let directory = TempDir::new();
        let relay = Relay::new();
        let (store, _) = linked_store(&directory, &relay, master_protection());
        let (offer, scan, code) = confirmed_pairing(&store, &relay);
        let before = relay.registry().head();
        relay.fail(fault, route);
        assert_eq!(
            store.pairing_confirm(scan, code.clone(), password_credential(), relay.transport()),
            Err(ObsidianError::PairingIncomplete),
            "{route}"
        );
        let appended = relay.registry().head();
        assert_eq!(appended.0, before.0 + 1, "{route}");
        assert_eq!(relay.state.lock().unwrap().mailboxes.len(), 1, "{route}");
        drop(store);

        let persisted = obsidian_vault::VaultStore::unlock(
            &directory.0.join("linked.sqlite"),
            obsidian_vault::Unlock::Password(MASTER_PASSWORD),
        )
        .unwrap()
        .sync_state()
        .unwrap()
        .registry_head();
        assert_eq!(
            persisted,
            if fault == Fault::Before {
                appended
            } else {
                before
            },
            "{route}"
        );
        let store = directory.store("linked.sqlite");
        store.unlock(password_credential()).unwrap();
        store
            .pairing_resume(
                offer.qr().unwrap(),
                password_credential(),
                relay.transport(),
            )
            .unwrap();
        let qr = offer.qr().unwrap();
        assert_eq!(
            store.pairing_resume(
                offer.qr().unwrap(),
                password_credential(),
                relay.transport()
            ),
            Err(ObsidianError::SyncHttp { status: 409 })
        );

        let joined = directory.store("resumed.sqlite");
        obsidian_ffi::pairing_accept(
            offer,
            code,
            relay.transport(),
            joined.clone(),
            master_protection(),
        )
        .unwrap();
        joined.sync_now(relay.transport()).unwrap();
        assert_eq!(
            store.pairing_resume(qr, password_credential(), relay.transport()),
            Err(ObsidianError::SyncHttp { status: 409 })
        );
        assert_eq!(relay.registry().head(), appended, "{route}");
    }
}

#[test]
fn pairing_resume_requires_an_append_fresh_credentials_and_the_original_signer_at_the_tip() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let (store, _) = linked_store(&directory, &relay, master_protection());
    let (other, _, _) = paired_store(
        &directory,
        &relay,
        &store,
        password_credential(),
        "other.sqlite",
    );
    let (offer, scan, code) = confirmed_pairing(&store, &relay);
    let resume = |store: &ObsidianStore, credential| {
        store.pairing_resume(offer.qr().unwrap(), credential, relay.transport())
    };
    let before = relay.registry().head();
    assert_eq!(
        resume(&store, password_credential()),
        Err(ObsidianError::PairingIncomplete)
    );
    assert_eq!(relay.registry().head(), before);

    relay.fail(Fault::Before, "/v1/mailboxes");
    assert_eq!(
        store.pairing_confirm(scan, code, password_credential(), relay.transport()),
        Err(ObsidianError::PairingIncomplete)
    );
    let appended = relay.registry().head();
    let mailbox_count = relay.state.lock().unwrap().mailboxes.len();
    assert_eq!(
        resume(
            &store,
            Credential::Password {
                password: b"wrong password".to_vec().into(),
            },
        ),
        Err(ObsidianError::WrongCredential)
    );
    assert_eq!(
        resume(&store, device(&TestKey::new(Ok(ProtectionLevel::Software)))),
        Err(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        resume(&other, password_credential()),
        Err(ObsidianError::SyncIntegrity)
    );
    assert_eq!(relay.registry().head(), appended);
    assert_eq!(relay.state.lock().unwrap().mailboxes.len(), mailbox_count);

    paired_store(
        &directory,
        &relay,
        &other,
        password_credential(),
        "next.sqlite",
    );
    let advanced = relay.registry().head();
    let mailbox_count = relay.state.lock().unwrap().mailboxes.len();
    assert_eq!(
        resume(&store, password_credential()),
        Err(ObsidianError::SyncIntegrity)
    );
    assert_eq!(relay.registry().head(), advanced);
    assert_eq!(relay.state.lock().unwrap().mailboxes.len(), mailbox_count);
}

#[test]
fn pairing_retries_the_same_mailbox_when_the_publication_reply_is_lost() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let (store, _) = linked_store(&directory, &relay, master_protection());
    let (offer, scan, code) = confirmed_pairing(&store, &relay);
    relay.fail(Fault::After, "/v1/mailboxes");
    assert_eq!(
        store.pairing_confirm(
            scan.clone(),
            code.clone(),
            password_credential(),
            relay.transport()
        ),
        Err(ObsidianError::PairingIncomplete)
    );
    let appended = relay.registry().head();
    store
        .pairing_confirm(scan, code.clone(), password_credential(), relay.transport())
        .unwrap();
    let joined = directory.store("resumed.sqlite");
    obsidian_ffi::pairing_accept(
        offer,
        code,
        relay.transport(),
        joined.clone(),
        master_protection(),
    )
    .unwrap();
    joined.sync_now(relay.transport()).unwrap();
    assert_eq!(relay.registry().head(), appended);
}

#[test]
fn a_linked_store_revokes_a_device_and_confirms_the_new_key_with_the_master_password() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let (store, old_key) = linked_store(&directory, &relay, master_protection());
    let (revoked, revoked_device, revoked_id) = paired_store(
        &directory,
        &relay,
        &store,
        password_credential(),
        "revoked.sqlite",
    );
    assert!(relay.registry().is_active(revoked_device));

    assert_eq!(
        revoke_over(&store, &revoked_id, None).err(),
        Some(ObsidianError::SyncRequired)
    );
    assert_eq!(relay.registry().epoch(), 0);
    assert!(relay.registry().is_active(revoked_device));
    let old_kit = store.recovery_kit_id().unwrap().unwrap();

    let shown = revoke_over(&store, &revoked_id, Some(relay.transport())).unwrap();
    assert_ne!(shown.grouped(), old_key);
    let new_kit = store.recovery_kit_id().unwrap().unwrap();
    assert_ne!(new_kit, old_kit);
    let registry = relay.registry();
    assert_eq!(registry.epoch(), 1);
    assert!(!registry.is_active(revoked_device));
    assert!(!store.revocation_unfinished().unwrap());
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        shown.grouped()
    );
    assert!(!store.recovery_key_displayed().unwrap());
    assert_eq!(
        store.finish_new_recovery_key(true).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        store.finish_new_recovery_key(false).err(),
        Some(ObsidianError::NotAllowed)
    );
    assert_eq!(
        store
            .confirm_new_recovery_key(b"wrong horse battery".to_vec().into())
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    assert!(!store.revocation_unfinished().unwrap());
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        shown.grouped()
    );
    assert!(!store.recovery_key_displayed().unwrap());

    let vault = personal_vault(&store);
    store
        .create_folder(vault.clone(), "After the revocation".to_owned(), None)
        .unwrap();
    store.sync_now(relay.transport()).unwrap();
    assert_eq!(
        revoked.sync_now(relay.transport()).err(),
        Some(ObsidianError::SyncHttp { status: 403 })
    );
    relay.state.lock().unwrap().serve_revoked = true;
    assert!(revoked.sync_now(relay.transport()).is_err());
    assert!(
        revoked
            .folders(vault)
            .unwrap()
            .iter()
            .all(|folder| folder.name != "After the revocation")
    );
    relay.state.lock().unwrap().serve_revoked = false;

    store.confirm_new_recovery_key(master_password()).unwrap();
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert_eq!(store.recovery_kit_id().unwrap().unwrap(), new_kit);
    assert!(store.recovery_key_displayed().unwrap());
    assert!(!store.revocation_unfinished().unwrap());
    store.lock();
    assert_eq!(
        store
            .unlock(Credential::RecoveryKey {
                recovery_key: old_key.into_bytes().into(),
            })
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: shown.grouped().into_bytes().into(),
        })
        .unwrap();
    store.lock();
    let local = obsidian_vault::VaultStore::unlock(
        &directory.0.join("linked.sqlite"),
        obsidian_vault::Unlock::Password(MASTER_PASSWORD),
    )
    .unwrap();
    assert_eq!(local.epoch(), 1);
    assert!(
        local
            .devices()
            .iter()
            .any(|listed| listed.device == revoked_device && listed.revoked.is_some())
    );
}

#[test]
fn an_interrupted_linked_revocation_reports_what_changed_and_resumes() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let (store, old_key) = linked_store(&directory, &relay, master_protection());
    let mut devices = Vec::new();
    for name in [
        "first.sqlite",
        "second.sqlite",
        "third.sqlite",
        "fourth.sqlite",
        "fifth.sqlite",
    ] {
        let (_, device, id) = paired_store(&directory, &relay, &store, password_credential(), name);
        devices.push((device, id));
    }
    let resume = |transport| store.resume_rotation(None, Some(master_password()), None, transport);

    relay.fail(Fault::Before, "/v1/epochs");
    assert_eq!(
        revoke_over(&store, &devices[0].1, Some(relay.transport())).err(),
        Some(ObsidianError::SyncTransport)
    );
    assert!(store.revocation_unfinished().unwrap());
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    resume(Some(relay.transport())).unwrap();
    assert!(!store.revocation_unfinished().unwrap());
    let unsent = store.pending_new_recovery_key().unwrap().unwrap().grouped();
    assert_ne!(unsent, old_key);
    assert_eq!(relay.registry().epoch(), 1);
    assert!(!relay.registry().is_active(devices[0].0));
    store.sync_now(relay.transport()).unwrap();
    store.confirm_new_recovery_key(master_password()).unwrap();

    relay.fail(Fault::After, "/v1/epochs");
    assert_eq!(
        revoke_over(&store, &devices[1].1, Some(relay.transport())).err(),
        Some(ObsidianError::SyncTransport)
    );
    assert!(store.revocation_unfinished().unwrap());
    assert!(store.pending_new_recovery_key().unwrap().is_none());
    assert!(!relay.registry().is_active(devices[1].0));
    assert_eq!(resume(None).err(), Some(ObsidianError::SyncRequired));
    assert!(store.revocation_unfinished().unwrap());
    resume(Some(relay.transport())).unwrap();
    assert!(!store.revocation_unfinished().unwrap());
    let first = store.pending_new_recovery_key().unwrap().unwrap().grouped();
    assert_ne!(first, unsent);
    assert_eq!(relay.registry().epoch(), 2);
    store.sync_now(relay.transport()).unwrap();

    relay.fail(Fault::After, "/v1/epochs");
    assert_eq!(
        revoke_over(&store, &devices[2].1, Some(relay.transport())).err(),
        Some(ObsidianError::SyncTransport)
    );
    assert!(store.revocation_unfinished().unwrap());
    let second = revoke_over(&store, &devices[2].1, Some(relay.transport()))
        .unwrap()
        .grouped();
    assert!(!store.revocation_unfinished().unwrap());
    assert_ne!(second, first);
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        second
    );
    assert_eq!(relay.registry().epoch(), 3);
    assert!(!relay.registry().is_active(devices[2].0));

    relay.fail(Fault::After, "/v1/epochs");
    assert_eq!(
        revoke_over(&store, &devices[3].1, Some(relay.transport())).err(),
        Some(ObsidianError::SyncTransport)
    );
    let third = revoke_over(&store, &devices[4].1, Some(relay.transport()))
        .unwrap()
        .grouped();
    let registry = relay.registry();
    assert_eq!(registry.epoch(), 5);
    assert!(!registry.is_active(devices[3].0));
    assert!(!registry.is_active(devices[4].0));
    assert!(!store.revocation_unfinished().unwrap());
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        third
    );
    store.sync_now(relay.transport()).unwrap();
    store.confirm_new_recovery_key(master_password()).unwrap();
    store.lock();
    for stale in [old_key, unsent, first, second] {
        assert_eq!(
            store
                .unlock(Credential::RecoveryKey {
                    recovery_key: stale.into_bytes().into(),
                })
                .err(),
            Some(ObsidianError::WrongCredential)
        );
    }
    store
        .unlock(Credential::RecoveryKey {
            recovery_key: third.into_bytes().into(),
        })
        .unwrap();
}

fn recovery_credential(recovery_key: &str) -> Credential {
    Credential::RecoveryKey {
        recovery_key: recovery_key.as_bytes().to_vec().into(),
    }
}

#[test]
fn a_lost_device_key_is_removed_before_a_forgotten_password_is_replaced() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&store, master_protection()).grouped();
    store
        .enrol_device(wrapping(&key), Some(password_credential()), None)
        .unwrap();
    assert_eq!(
        store.remove_device(device(&key), None).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        store.device_protection().unwrap(),
        Some(ProtectionLevel::Tee)
    );
    store.lock();
    key.refuse_with(Some(DeviceKeyError::Invalidated));
    store.unlock(recovery_credential(&recovery_key)).unwrap();
    let forgotten = || {
        store.set_master_password(
            recovery_credential(&recovery_key),
            b"another long master password".to_vec().into(),
            PasswordProfile::Constrained,
            false,
            None,
            None,
            None,
        )
    };
    assert_eq!(forgotten().err(), Some(ObsidianError::CredentialTooWeak));
    store
        .remove_device(recovery_credential(&recovery_key), None)
        .unwrap();
    assert!(!store.unlock_methods().unwrap().device_key);
    assert_eq!(store.device_protection().unwrap(), None);
    forgotten().unwrap();
    store.lock();
    assert_eq!(
        store.unlock(password_credential()).err(),
        Some(ObsidianError::WrongCredential)
    );
    store.unlock(recovery_credential(&recovery_key)).unwrap();
    store.lock();
    store
        .unlock(Credential::Password {
            password: b"another long master password".to_vec().into(),
        })
        .unwrap();
    store.create_vault("Work".to_owned(), None).unwrap();

    let device_only = directory.store("device.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let recovery_key = create(&device_only, new_device(&key)).grouped();
    assert_eq!(
        device_only
            .remove_device(recovery_credential(&recovery_key), None)
            .err(),
        Some(ObsidianError::NoMasterPassword)
    );
}

#[test]
fn a_linked_store_removes_device_unlock_over_sync_and_survives_a_lost_reply() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let (store, recovery_key) = linked_store(&directory, &relay, master_protection());
    let enrol = || {
        store.enrol_device(
            wrapping(&key),
            Some(password_credential()),
            Some(relay.transport()),
        )
    };
    let device_id = || {
        obsidian_vault::VaultStore::unlock(
            &directory.0.join("linked.sqlite"),
            obsidian_vault::Unlock::Password(MASTER_PASSWORD),
        )
        .unwrap()
        .device_id()
    };
    enrol().unwrap();
    let sealed = device_id();
    assert_eq!(
        store
            .remove_device(
                Credential::Password {
                    password: b"wrong horse battery".to_vec().into(),
                },
                Some(relay.transport()),
            )
            .err(),
        Some(ObsidianError::WrongCredential)
    );
    assert_eq!(
        store.remove_device(password_credential(), None).err(),
        Some(ObsidianError::SyncRequired)
    );
    relay.fail(Fault::After, "/v1/registry");
    assert_eq!(
        store
            .remove_device(password_credential(), Some(relay.transport()))
            .err(),
        Some(ObsidianError::SyncTransport)
    );
    assert!(store.unlock_methods().unwrap().device_key);
    store.lock();
    store.unlock(device(&key)).unwrap();
    store.lock();
    store.unlock(password_credential()).unwrap();
    store
        .remove_device(password_credential(), Some(relay.transport()))
        .unwrap();
    assert!(!store.unlock_methods().unwrap().device_key);
    assert!(!relay.registry().is_active(sealed));
    assert!(relay.registry().is_active(device_id()));
    store.sync_now(relay.transport()).unwrap();

    enrol().unwrap();
    let kept = device_id();
    store
        .remove_device(recovery_credential(&recovery_key), None)
        .unwrap();
    assert!(!store.unlock_methods().unwrap().device_key);
    assert_eq!(store.device_protection().unwrap(), None);
    assert_eq!(device_id(), kept);
    store.sync_now(relay.transport()).unwrap();

    enrol().unwrap();
    store.lock();
    store.unlock(recovery_credential(&recovery_key)).unwrap();
    assert_eq!(
        store
            .remove_device(recovery_credential(&recovery_key), Some(relay.transport()))
            .err(),
        Some(ObsidianError::NotEnrolled)
    );
    assert!(store.unlock_methods().unwrap().device_key);
}

#[test]
fn device_unlock_stays_until_an_unfinished_linked_rotation_is_resumed() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let (store, _) = linked_store(&directory, &relay, master_protection());
    let (_, _, revoked_id) = paired_store(
        &directory,
        &relay,
        &store,
        password_credential(),
        "revoked.sqlite",
    );
    store
        .enrol_device(
            wrapping(&key),
            Some(password_credential()),
            Some(relay.transport()),
        )
        .unwrap();
    relay.fail(Fault::Before, "/v1/epochs");
    assert_eq!(
        store
            .revoke_device(
                revoked_id,
                password_credential(),
                Some(wrapping(&key)),
                Some(master_password()),
                None,
                Some(relay.transport()),
            )
            .err(),
        Some(ObsidianError::SyncTransport)
    );
    assert_eq!(
        store
            .remove_device(password_credential(), Some(relay.transport()))
            .err(),
        Some(ObsidianError::RotationRequired)
    );
    assert!(store.unlock_methods().unwrap().device_key);
    store
        .resume_rotation(
            Some(wrapping(&key)),
            Some(master_password()),
            None,
            Some(relay.transport()),
        )
        .unwrap();
    store.sync_now(relay.transport()).unwrap();
    store
        .remove_device(password_credential(), Some(relay.transport()))
        .unwrap();
    assert!(!store.unlock_methods().unwrap().device_key);
}

#[test]
fn a_device_key_store_cannot_confirm_a_revocation_key_without_a_master_password() {
    let directory = TempDir::new();
    let relay = Relay::new();
    let key = TestKey::new(Ok(ProtectionLevel::Tee));
    let (store, _) = linked_store(&directory, &relay, new_device(&key));
    let (_, revoked_device, revoked_id) =
        paired_store(&directory, &relay, &store, device(&key), "revoked.sqlite");
    let shown = store
        .revoke_device(
            revoked_id,
            device(&key),
            Some(wrapping(&key)),
            None,
            None,
            Some(relay.transport()),
        )
        .unwrap();
    assert!(!relay.registry().is_active(revoked_device));
    assert_eq!(
        store.confirm_new_recovery_key(master_password()).err(),
        Some(ObsidianError::NoMasterPassword)
    );
    assert_eq!(
        store.finish_new_recovery_key(true).err(),
        Some(ObsidianError::CredentialTooWeak)
    );
    assert_eq!(
        store.pending_new_recovery_key().unwrap().unwrap().grouped(),
        shown.grouped()
    );
    assert!(!store.recovery_key_displayed().unwrap());
    store.sync_now(relay.transport()).unwrap();
}

#[test]
fn reads_during_a_released_write_are_served_from_the_snapshot() {
    use obsidian_ffi::{SyncRequest, SyncTransport, SyncTransportError};

    let directory = TempDir::new();
    let store = directory.store("sync.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::Software));
    create(&store, new_device(&key));
    let vault = store.create_vault("Work".to_owned(), None).unwrap();
    store
        .create_folder(vault.clone(), "Team".to_owned(), None)
        .unwrap();
    let expected_vaults = store.vaults().unwrap();
    let expected_folders = store.folders(vault.clone()).unwrap();
    let expected_account = store.sync_status().unwrap().account_id;
    let during = Arc::new(Mutex::new(None));
    let seen = during.clone();
    let probe = store.clone();
    let probed = vault.clone();
    let transport: Arc<dyn SyncTransport> = Arc::new(SyncCallback(move |_: SyncRequest| {
        *seen.lock().unwrap() = Some((
            probe.vaults(),
            probe.folders(probed.clone()),
            probe.sync_status(),
            probe.folders(hex_id(0x11)),
            probe
                .rename_vault(probed.clone(), "Renamed".to_owned())
                .err(),
            probe.create_backup().err(),
        ));
        Err(SyncTransportError::Failed)
    }));
    assert!(
        store
            .turn_on_sync(SYNC_SERVER.to_owned(), None, transport)
            .is_err()
    );
    let (vaults, folders, status, missing, rename, backup) = during.lock().unwrap().take().unwrap();
    assert_eq!(vaults.unwrap(), expected_vaults);
    assert_eq!(folders.unwrap(), expected_folders);
    assert_eq!(status.unwrap().account_id, expected_account);
    assert_eq!(missing.err(), Some(ObsidianError::NotFound));
    assert_eq!(rename, Some(ObsidianError::Busy));
    assert_eq!(backup, Some(ObsidianError::Busy));
    assert_eq!(store.vaults().unwrap(), expected_vaults);
    store.rename_vault(vault, "Renamed".to_owned()).unwrap();
}

fn hex_id(byte: u8) -> String {
    data_encoding::HEXLOWER.encode(&[byte; 16])
}

#[test]
fn server_info_reports_the_breach_source_the_instance_pins() {
    use obsidian_sync::{BreachSource, ServerInfo, ServerLimits, SignupMode};

    let receipt_key = obsidian_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key();
    for (pinned, expected) in [
        (None, None),
        (Some(BreachSource::Off), Some(SyncBreachSource::Off)),
        (
            Some(BreachSource::HaveIBeenPwned),
            Some(SyncBreachSource::HaveIBeenPwned),
        ),
        (
            Some(BreachSource::Mirror(
                "https://breach.example.com".to_owned(),
            )),
            Some(SyncBreachSource::Mirror {
                url: "https://breach.example.com".to_owned(),
            }),
        ),
    ] {
        let transport: Arc<dyn obsidian_ffi::SyncTransport> =
            Arc::new(SyncCallback(move |_: obsidian_ffi::SyncRequest| {
                Ok(obsidian_ffi::SyncResponse {
                    status: 200,
                    body: ServerInfo {
                        identity: obsidian_sync::AccountIdentity::Local,
                        pairing_commit_reveal: false,
                        versions: vec![1],
                        signup_mode: SignupMode::Open,
                        receipt_key,
                        limits: ServerLimits::default(),
                        breach_source: pinned.clone(),
                    }
                    .to_cbor()
                    .unwrap(),
                })
            }));
        assert_eq!(
            sync_server_info(SYNC_SERVER.to_owned(), transport).unwrap(),
            SyncServerInfo {
                signup_mode: SyncSignupMode::Open,
                breach_source: expected,
            }
        );
    }
}

fn login(vault_id: &str, title: &str, username: &str, password: &str) -> LoginInput {
    LoginInput {
        vault_id: vault_id.to_owned(),
        item_id: None,
        title: title.to_owned(),
        username: username.to_owned(),
        password: Some(password.as_bytes().to_vec().into()),
        website: String::new(),
        note: String::new(),
    }
}

#[test]
fn logins_are_listed_searched_read_and_edited_over_the_binding() {
    let directory = TempDir::new();
    let store = directory.store("vault.sqlite");
    let key = TestKey::new(Ok(ProtectionLevel::StrongBox));
    create(&store, new_device(&key));
    let personal = store
        .vaults()
        .unwrap()
        .into_iter()
        .find(|vault| vault.personal)
        .unwrap()
        .id;

    let mail = store
        .save_login(LoginInput {
            website: "https://Mail.Example.COM:8443/inbox".to_owned(),
            note: "shared with the team".to_owned(),
            ..login(
                &personal,
                "Example Mail",
                "mara@example.com",
                "first-password",
            )
        })
        .unwrap();
    store
        .save_login(login(&personal, "Bank", "mara", "second-password"))
        .unwrap();

    let all = store.items(None).unwrap();
    assert_eq!(all.len(), 2);
    let listed = all.iter().find(|item| item.item_id == mail).unwrap();
    assert_eq!(listed.kind, "login");
    assert_eq!(listed.title, "Example Mail");
    assert_eq!(listed.subtitle, "mara@example.com");
    assert_eq!(listed.host.as_deref(), Some("mail.example.com"));
    assert_eq!(listed.vault_id, personal);

    let found = store.items(Some("  MAIL.example  ".to_owned())).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item_id, mail);
    assert!(
        store
            .items(Some("nothing here".to_owned()))
            .unwrap()
            .is_empty()
    );

    let view = store.item(personal.clone(), mail.clone()).unwrap();
    let password = view
        .fields
        .iter()
        .find(|field| field.name == "password")
        .unwrap();
    assert!(password.concealed);
    assert_eq!(password.value, None);
    assert_eq!(password.kind, "hidden");
    let note = view
        .fields
        .iter()
        .find(|field| field.name == "note")
        .unwrap();
    assert!(!note.concealed);
    assert_eq!(note.value.as_deref(), Some("shared with the team"));

    assert!(
        store
            .reveal_field(personal.clone(), mail.clone(), "password".to_owned())
            .is_ok()
    );
    assert_eq!(
        store
            .reveal_field(personal.clone(), mail.clone(), "nothing".to_owned())
            .err(),
        Some(ObsidianError::NotFound)
    );

    let same = store
        .save_login(LoginInput {
            item_id: Some(mail.clone()),
            password: None,
            username: "mara.renamed@example.com".to_owned(),
            ..login(&personal, "Example Mail", "", "unused")
        })
        .unwrap();
    assert_eq!(same, mail);
    let edited = store.item(personal.clone(), mail.clone()).unwrap();
    assert_eq!(edited.summary.subtitle, "mara.renamed@example.com");
    assert!(!edited.fields.iter().any(|field| field.name == "note"));

    assert_eq!(
        store
            .save_login(login(&personal, "   ", "mara", "password"))
            .err(),
        Some(ObsidianError::InvalidInput)
    );
    store.lock();
    assert_eq!(store.items(None).err(), Some(ObsidianError::Locked));
}

const BREACHED_RANGE: &str =
    "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n0000000000000000000000000000000000A:0\r\n";
const CLEAN_RANGE: &str =
    "DA4D09E062AA5E4A390B0A572AC0D2C0221:0\r\n0000000000000000000000000000000000B:0\r\n";

type SeenRequests = Arc<Mutex<Vec<Vec<String>>>>;

fn range_endpoint(
    mut answer: impl FnMut(&str) -> (u16, &'static str) + Send + 'static,
) -> (String, SeenRequests) {
    use std::io::{BufRead, BufReader, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = SeenRequests::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let head: Vec<String> = BufReader::new(&stream)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();
            let prefix = head[0]
                .strip_prefix("GET /range/")
                .and_then(|rest| rest.strip_suffix(" HTTP/1.1"))
                .unwrap_or_default()
                .to_owned();
            log.lock().unwrap().push(head);
            let (status, body) = answer(&prefix);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, seen)
}

fn no_policy() -> Arc<dyn obsidian_ffi::SyncTransport> {
    Arc::new(SyncCallback(|_: obsidian_ffi::SyncRequest| {
        panic!("an unlinked vault has no account policy to read")
    }))
}

fn pinned_policy(
    pinned: Option<obsidian_sync::BreachSource>,
) -> Arc<dyn obsidian_ffi::SyncTransport> {
    use obsidian_sync::{ServerInfo, ServerLimits, SignupMode, WIRE_VERSION};

    let receipt_key = obsidian_crypto::SigningKey::generate()
        .unwrap()
        .verifying_key();
    Arc::new(SyncCallback(move |request: obsidian_ffi::SyncRequest| {
        assert_eq!(request.url, format!("{SYNC_SERVER}/v1/info"));
        Ok(obsidian_ffi::SyncResponse {
            status: 200,
            body: ServerInfo {
                identity: obsidian_sync::AccountIdentity::Local,
                pairing_commit_reveal: false,
                versions: vec![WIRE_VERSION],
                signup_mode: SignupMode::Open,
                receipt_key,
                limits: ServerLimits::default(),
                breach_source: pinned.clone(),
            }
            .to_cbor()
            .unwrap(),
        })
    }))
}

struct BreachVault {
    directory: TempDir,
    store: Arc<ObsidianStore>,
    breached: String,
}

impl BreachVault {
    fn new() -> Self {
        let directory = TempDir::new();
        let store = directory.store("breach.sqlite");
        create(&store, master_protection());
        let vault = personal_vault(&store);
        let breached = store
            .save_login(login(&vault, "Forum", "alice@example.com", "password"))
            .unwrap();
        store
            .save_login(login(&vault, "NAS", "alice@example.com", "1234"))
            .unwrap();
        Self {
            directory,
            store,
            breached,
        }
    }

    fn approve(&self, source: &str) -> u64 {
        let plan = self
            .store
            .breach_plan(Some(source.to_owned()), no_policy())
            .unwrap();
        let approved = self
            .store
            .set_breach_consent(
                Some(source.to_owned()),
                Some(source.to_owned()),
                plan.generation,
                no_policy(),
            )
            .unwrap();
        assert_eq!(approved.consent, obsidian_ffi::BreachConsentState::On);
        approved.generation
    }

    fn run(
        &self,
        source: &str,
        generation: u64,
    ) -> Result<obsidian_ffi::BreachRunView, ObsidianError> {
        self.store.run_breach_check(
            Some(source.to_owned()),
            source.to_owned(),
            generation,
            no_policy(),
        )
    }

    fn stored(&self) -> (Vec<String>, usize, Option<u64>, bool) {
        self.store.lock();
        let raw = obsidian_vault::VaultStore::unlock(
            &self.directory.0.join("breach.sqlite"),
            obsidian_vault::Unlock::Password(MASTER_PASSWORD),
        )
        .unwrap();
        let (findings, unchecked) = raw.security_breach_cache().unwrap();
        let schedule = raw.breach_schedule().unwrap();
        (
            findings
                .into_iter()
                .map(|(_, item)| data_encoding::HEXLOWER.encode(&item.0))
                .collect(),
            unchecked,
            schedule.last_finished,
            schedule.incomplete,
        )
    }
}

#[test]
fn a_manual_breach_check_needs_consent_and_sends_only_padded_prefixes() {
    use obsidian_ffi::{BreachConsentState, BreachOutcome};

    let vault = BreachVault::new();
    let (source, seen) = range_endpoint(|prefix| match prefix {
        "5BAA6" => (200, BREACHED_RANGE),
        _ => (200, CLEAN_RANGE),
    });

    let plan = vault
        .store
        .breach_plan(Some(source.clone()), no_policy())
        .unwrap();
    assert_eq!(plan.source.as_deref(), Some(source.as_str()));
    assert_eq!(plan.consent, BreachConsentState::Pending);
    assert_eq!((plan.passwords, plan.lookups), (2, 2));
    assert!(!plan.refused && !plan.policy_unknown && plan.pinned.is_none());
    assert_eq!(
        vault.run(&source, plan.generation),
        Err(ObsidianError::NotAllowed)
    );
    assert!(seen.lock().unwrap().is_empty());

    let generation = vault.approve(&source);
    let result = vault.run(&source, generation).unwrap();
    assert_eq!(result.outcome, BreachOutcome::Completed);
    assert_eq!((result.lookups, result.answered), (2, 2));
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].item_id, vault.breached);

    let seen = seen.lock().unwrap().clone();
    let mut prefixes = Vec::new();
    for head in &seen {
        let prefix = head[0]
            .strip_prefix("GET /range/")
            .and_then(|rest| rest.strip_suffix(" HTTP/1.1"))
            .unwrap();
        assert_eq!(prefix.len(), 5);
        assert!(prefix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        prefixes.push(prefix.to_owned());
        assert!(
            head.iter()
                .any(|line| line.eq_ignore_ascii_case("add-padding: true"))
        );
        for line in &head[1..] {
            let name = line.split_once(':').unwrap().0.to_ascii_lowercase();
            assert!(
                [
                    "host",
                    "user-agent",
                    "accept",
                    "accept-encoding",
                    "add-padding"
                ]
                .contains(&name.as_str()),
                "{line}"
            );
        }
        let text = head.join("\n");
        for private in ["alice", "password", "1E4C9B93", "DA4D09E0"] {
            assert!(!text.contains(private), "{text}");
        }
    }
    prefixes.sort();
    assert_eq!(prefixes, ["5BAA6", "7110E"]);

    let declined = vault
        .store
        .set_breach_consent(Some(source.clone()), None, generation, no_policy())
        .unwrap();
    assert_eq!(declined.consent, BreachConsentState::Off);
    assert_eq!(
        vault.run(&source, generation),
        Err(ObsidianError::NotAllowed)
    );
    assert_eq!(vault.stored().1, 2);
}

#[test]
fn a_completed_breach_check_keeps_its_answers() {
    let vault = BreachVault::new();
    let (source, _) = range_endpoint(|prefix| match prefix {
        "5BAA6" => (200, BREACHED_RANGE),
        _ => (200, CLEAN_RANGE),
    });
    let generation = vault.approve(&source);
    vault.run(&source, generation).unwrap();
    let (findings, unchecked, last_finished, incomplete) = vault.stored();
    assert_eq!(findings, [vault.breached.as_str()]);
    assert_eq!(unchecked, 0);
    assert!(last_finished.is_some());
    assert!(!incomplete);
}

#[test]
fn mobile_breach_report_tracks_the_current_password_and_source_consent() {
    use obsidian_ffi::{SecurityCheck, SecurityReportView};

    let vault = BreachVault::new();
    let vault_id = personal_vault(&vault.store);
    let finding = |report: &SecurityReportView| {
        report
            .entries
            .iter()
            .find(|entry| entry.vault_id == vault_id && entry.item_id == vault.breached)
            .and_then(|entry| {
                entry
                    .findings
                    .iter()
                    .find(|finding| finding.check == SecurityCheck::Breached)
            })
            .map(|finding| finding.dismissed)
    };
    let flagged = || {
        vault
            .store
            .flagged_items()
            .unwrap()
            .into_iter()
            .map(|flagged| (flagged.vault_id, flagged.item_id, flagged.check))
            .collect::<Vec<_>>()
    };
    let breached = [(
        vault_id.clone(),
        vault.breached.clone(),
        SecurityCheck::Breached,
    )];
    let (source, seen) = range_endpoint(|prefix| {
        if prefix == "5BAA6" {
            (200, BREACHED_RANGE)
        } else {
            (200, CLEAN_RANGE)
        }
    });
    let generation = vault.approve(&source);
    vault.run(&source, generation).unwrap();
    vault.store.lock();
    vault
        .store
        .unlock(Credential::Password {
            password: master_password(),
        })
        .unwrap();

    assert_eq!(finding(&vault.store.security_report().unwrap()), None);
    let view = vault.store.security_report_with_breach_coverage().unwrap();
    assert_eq!(finding(&view.report), Some(false));
    assert_eq!(flagged(), breached);
    let breach = view.breach.unwrap();
    assert_eq!(breach.source, source);
    assert_eq!(breach.unchecked, 0);
    assert!(breach.last_finished.is_some());
    assert!(!breach.incomplete);

    vault
        .store
        .dismiss_finding(
            vault_id.clone(),
            vault.breached.clone(),
            SecurityCheck::Breached,
        )
        .unwrap();
    let view = vault.store.security_report_with_breach_coverage().unwrap();
    assert_eq!(finding(&view.report), Some(true));
    assert!(flagged().is_empty());
    vault
        .store
        .show_finding(
            vault_id.clone(),
            vault.breached.clone(),
            SecurityCheck::Breached,
        )
        .unwrap();
    let view = vault.store.security_report_with_breach_coverage().unwrap();
    assert_eq!(finding(&view.report), Some(false));

    let mut updated = login(
        &vault_id,
        "Forum",
        "alice@example.com",
        "different-password",
    );
    updated.item_id = Some(vault.breached.clone());
    assert_eq!(flagged(), breached);
    vault.store.save_login(updated).unwrap();
    assert!(flagged().is_empty());
    let view = vault.store.security_report_with_breach_coverage().unwrap();
    assert_eq!(finding(&view.report), None);
    assert_eq!(view.breach.unwrap().unchecked, 1);

    let plan = vault
        .store
        .breach_plan(Some(source.clone()), no_policy())
        .unwrap();
    vault
        .store
        .set_breach_consent(Some(source), None, plan.generation, no_policy())
        .unwrap();
    let view = vault.store.security_report_with_breach_coverage().unwrap();
    assert!(view.breach.is_none());
    assert_eq!(finding(&view.report), None);
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn a_stale_breach_confirmation_sends_nothing() {
    use obsidian_ffi::{BreachConsentState, BreachOutcome};

    let vault = BreachVault::new();
    let (source, seen) = range_endpoint(|_| (200, CLEAN_RANGE));
    let (other, other_seen) = range_endpoint(|_| (200, CLEAN_RANGE));
    let stale = vault.approve(&source);

    vault.store.lock();
    vault
        .store
        .unlock(Credential::Password {
            password: master_password(),
        })
        .unwrap();
    assert_eq!(vault.run(&source, stale), Err(ObsidianError::Locked));
    assert_eq!(
        vault.store.set_breach_consent(
            Some(source.clone()),
            Some(source.clone()),
            stale,
            no_policy()
        ),
        Err(ObsidianError::Locked)
    );
    assert!(seen.lock().unwrap().is_empty());

    let plan = vault
        .store
        .breach_plan(Some(source.clone()), no_policy())
        .unwrap();
    assert_ne!(plan.generation, stale);
    assert_eq!(plan.consent, BreachConsentState::On);
    assert_eq!(
        vault.run(&source, plan.generation).unwrap().outcome,
        BreachOutcome::Completed
    );
    assert_eq!(seen.lock().unwrap().len(), 2);

    assert_eq!(
        vault.store.run_breach_check(
            Some(other.clone()),
            source.clone(),
            plan.generation,
            no_policy()
        ),
        Err(ObsidianError::NotAllowed)
    );
    assert_eq!(
        vault
            .store
            .breach_plan(Some(source.clone()), no_policy())
            .unwrap()
            .consent,
        BreachConsentState::Paused
    );
    assert_eq!(
        vault.run(&source, plan.generation),
        Err(ObsidianError::NotAllowed)
    );
    assert!(other_seen.lock().unwrap().is_empty());
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn a_second_manual_breach_check_cannot_send_duplicate_lookups() {
    use std::sync::mpsc;
    use std::time::Duration;

    let vault = BreachVault::new();
    let (started, running) = mpsc::channel();
    let (release, waiting) = mpsc::channel();
    let mut started = Some(started);
    let (source, seen) = range_endpoint(move |_| {
        if let Some(started) = started.take() {
            started.send(()).unwrap();
            waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        (200, CLEAN_RANGE)
    });
    let generation = vault.approve(&source);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| vault.run(&source, generation));
        running.recv_timeout(Duration::from_secs(10)).unwrap();
        let second = vault.run(&source, generation);
        release.send(()).unwrap();
        assert_eq!(second, Err(ObsidianError::Busy));
        assert_eq!(
            first.join().unwrap().unwrap().outcome,
            obsidian_ffi::BreachOutcome::Completed
        );
    });
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn locking_stops_a_breach_check_without_waiting_for_it() {
    use std::sync::mpsc;
    use std::time::Duration;

    let vault = BreachVault::new();
    let locker = vault.store.clone();
    let (source, seen) = range_endpoint(move |_| {
        let locker = locker.clone();
        let (locked, waited) = mpsc::channel();
        std::thread::spawn(move || {
            locker.lock();
            locked.send(()).unwrap();
        });
        waited
            .recv_timeout(Duration::from_secs(10))
            .expect("locking waited for the breach lookup");
        (200, BREACHED_RANGE)
    });
    let generation = vault.approve(&source);
    assert_eq!(vault.run(&source, generation), Err(ObsidianError::Locked));
    assert!(vault.store.is_locked());
    assert_eq!(seen.lock().unwrap().len(), 1);
    let (findings, unchecked, last_finished, incomplete) = vault.stored();
    assert!(findings.is_empty());
    assert_eq!(unchecked, 2);
    assert_eq!((last_finished, incomplete), (None, false));
}

#[test]
fn partial_breach_answers_are_kept_and_reported_as_partial() {
    use obsidian_ffi::BreachOutcome;

    for unusable in [(503, ""), (200, "not a range")] {
        let vault = BreachVault::new();
        let (source, seen) = range_endpoint(move |prefix| match prefix {
            "5BAA6" => (200, BREACHED_RANGE),
            _ => unusable,
        });
        let generation = vault.approve(&source);
        let result = vault.run(&source, generation).unwrap();
        assert_eq!(result.outcome, BreachOutcome::Partial, "{unusable:?}");
        assert_eq!((result.lookups, result.answered), (2, 1));
        assert_eq!(result.findings.len(), 1);
        assert_eq!(seen.lock().unwrap().len(), 2);
        let (findings, unchecked, last_finished, incomplete) = vault.stored();
        assert_eq!(findings, [vault.breached.as_str()]);
        assert_eq!(unchecked, 1);
        assert_eq!((last_finished, incomplete), (None, true));
    }
}

#[test]
fn a_linked_breach_check_follows_the_account_policy() {
    use obsidian_ffi::{BreachConsentState, BreachOutcome};
    use obsidian_sync::BreachSource;

    let directory = TempDir::new();
    let (store, _) = linked_store(&directory, &Relay::new(), master_protection());
    let vault = personal_vault(&store);
    store
        .save_login(login(&vault, "Shop", "alice@example.com", "password"))
        .unwrap();
    let (local, seen) = range_endpoint(|_| (200, BREACHED_RANGE));
    let mirror = "https://breach.example.com".to_owned();
    let moved = "https://moved.example.com".to_owned();
    let generation = store
        .breach_plan(None, pinned_policy(None))
        .unwrap()
        .generation;

    let off = || pinned_policy(Some(BreachSource::Off));
    let plan = store
        .set_breach_consent(None, Some(mirror.clone()), generation, off())
        .unwrap();
    assert_eq!(plan.source, None);
    assert_eq!(plan.pinned.as_deref(), Some("off"));
    assert_eq!(plan.consent, BreachConsentState::Pending);
    assert_eq!(plan.lookups, 0);
    let result = store
        .run_breach_check(None, mirror.clone(), generation, off())
        .unwrap();
    assert_eq!(result.outcome, BreachOutcome::Off);
    assert_eq!(result.lookups, 0);

    let pinned = || pinned_policy(Some(BreachSource::Mirror(mirror.clone())));
    let plan = store
        .set_breach_consent(None, Some(mirror.clone()), generation, pinned())
        .unwrap();
    assert_eq!(plan.source.as_deref(), Some(mirror.as_str()));
    assert_eq!(plan.consent, BreachConsentState::On);
    assert_eq!(
        store.breach_plan(Some(moved.clone()), pinned()),
        Err(ObsidianError::InvalidInput)
    );

    let unreadable: Arc<dyn obsidian_ffi::SyncTransport> =
        Arc::new(SyncCallback(|_: obsidian_ffi::SyncRequest| {
            Err(obsidian_ffi::SyncTransportError::Failed)
        }));
    let plan = store.breach_plan(None, unreadable.clone()).unwrap();
    assert!(plan.policy_unknown);
    assert_eq!((plan.source, plan.lookups), (None, 0));
    assert_eq!(
        store.run_breach_check(None, mirror.clone(), generation, unreadable),
        Err(ObsidianError::SyncTransport)
    );
    assert_eq!(
        store.breach_plan(None, pinned()).unwrap().consent,
        BreachConsentState::On
    );

    let moved_policy = pinned_policy(Some(BreachSource::Mirror(moved.clone())));
    assert_eq!(
        store.run_breach_check(None, mirror.clone(), generation, moved_policy),
        Err(ObsidianError::NotAllowed)
    );
    assert_eq!(
        store.breach_plan(None, pinned()).unwrap().consent,
        BreachConsentState::Paused
    );

    let here = || pinned_policy(Some(BreachSource::Mirror(local.clone())));
    let plan = store
        .set_breach_consent(None, Some(local.clone()), generation, here())
        .unwrap();
    assert!(plan.refused);
    assert_ne!(plan.consent, BreachConsentState::On);
    let result = store
        .run_breach_check(None, local.clone(), generation, here())
        .unwrap();
    assert_eq!(result.outcome, BreachOutcome::Refused);
    assert_eq!((result.lookups, result.answered), (1, 0));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn recoveries_and_emergency_requests_end_only_when_the_server_confirms() {
    use obsidian_ffi::{EmergencyRequestView, RecoveryClaimView, SyncMethod, SyncTransportError};
    use obsidian_sync::emergency::{EmergencyGrantId, EmergencyRequest, EmergencyRequests};
    use obsidian_sync::recovery::{RecoveryClaim, RecoveryClaims};
    use obsidian_sync::{SyncErrorBody, SyncErrorCode};

    type Answer = Result<(u16, Vec<u8>), SyncTransportError>;

    let directory = TempDir::new();
    let relay = Relay::new();
    let answer: Arc<Mutex<Answer>> = Arc::new(Mutex::new(Ok((204, Vec::new()))));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport: Arc<dyn obsidian_ffi::SyncTransport> = {
        let (answer, sent) = (answer.clone(), sent.clone());
        Arc::new(SyncCallback(move |request: obsidian_ffi::SyncRequest| {
            assert!(request.proof.is_some());
            let method = match request.method {
                SyncMethod::Get => "GET",
                SyncMethod::Post => "POST",
                SyncMethod::Delete => "DELETE",
            };
            let path = request.url.strip_prefix(SYNC_SERVER).unwrap();
            sent.lock().unwrap().push(format!("{method} {path}"));
            let (status, body) = answer.lock().unwrap().clone()?;
            Ok(relay_response(status, body))
        }))
    };
    let next = |value: Answer| *answer.lock().unwrap() = value;
    let (claim, grant) = ("c1".repeat(16), "e1".repeat(16));

    let local = directory.store("local.sqlite");
    create(&local, master_protection());
    assert_eq!(
        local.recovery_claims(transport.clone()),
        Err(ObsidianError::NotAllowed)
    );
    assert_eq!(
        local.cancel_recovery(claim.clone(), transport.clone()),
        Err(ObsidianError::NotAllowed)
    );
    assert_eq!(
        local.emergency_requests(transport.clone()),
        Err(ObsidianError::NotAllowed)
    );
    assert_eq!(
        local.deny_emergency_request(grant.clone(), transport.clone()),
        Err(ObsidianError::NotAllowed)
    );
    assert!(sent.lock().unwrap().is_empty());

    let (store, _) = linked_store(&directory, &relay, master_protection());
    assert_eq!(
        store.cancel_recovery("C1".repeat(16), transport.clone()),
        Err(ObsidianError::InvalidInput)
    );
    assert_eq!(
        store.deny_emergency_request("e1".to_owned(), transport.clone()),
        Err(ObsidianError::InvalidInput)
    );
    assert!(sent.lock().unwrap().is_empty());

    let refusal = |status, error| -> Answer {
        Ok((
            status,
            SyncErrorBody {
                error,
                head: None,
                retry_after: None,
            }
            .to_cbor()
            .unwrap(),
        ))
    };
    assert_eq!(
        store.cancel_recovery(claim.clone(), transport.clone()),
        Err(ObsidianError::NotAllowed)
    );
    assert!(sent.lock().unwrap().is_empty());

    next(Ok((
        200,
        RecoveryClaims {
            claims: vec![RecoveryClaim {
                claim: [0xc1; 16],
                started_at: 1_765_000_000_000,
                ready_at: 1_765_604_800_000,
            }],
        }
        .to_cbor()
        .unwrap(),
    )));
    assert_eq!(
        store.recovery_claims(transport.clone()),
        Ok(vec![RecoveryClaimView {
            id: claim.clone(),
            started_at_unix_seconds: 1_765_000_000,
            ready_at_unix_seconds: 1_765_604_800,
        }])
    );
    next(Ok((
        200,
        EmergencyRequests {
            requests: vec![EmergencyRequest {
                grant: EmergencyGrantId([0xe1; 16]),
                requested_at: 1_765_000_000,
                release_at: 1_765_086_400,
            }],
        }
        .to_cbor()
        .unwrap(),
    )));
    assert_eq!(
        store.emergency_requests(transport.clone()),
        Ok(vec![EmergencyRequestView {
            grant_id: grant.clone(),
            requested_at_unix_seconds: 1_765_000_000,
            release_at_unix_seconds: 1_765_086_400,
        }])
    );

    for (unconfirmed, error) in [
        (
            Err(SyncTransportError::Failed),
            ObsidianError::SyncTransport,
        ),
        (
            Ok((200, Vec::new())),
            ObsidianError::SyncHttp { status: 200 },
        ),
        (
            Ok((404, Vec::new())),
            ObsidianError::SyncHttp { status: 404 },
        ),
        (
            refusal(401, SyncErrorCode::Proof),
            ObsidianError::SyncHttp { status: 401 },
        ),
        (
            Ok((502, Vec::new())),
            ObsidianError::SyncHttp { status: 502 },
        ),
    ] {
        next(unconfirmed);
        assert_eq!(
            store.cancel_recovery(claim.clone(), transport.clone()),
            Err(error)
        );
        assert_eq!(
            store.deny_emergency_request(grant.clone(), transport.clone()),
            Err(error)
        );
    }

    next(refusal(404, SyncErrorCode::NotFound));
    assert_eq!(
        store.cancel_recovery(claim.clone(), transport.clone()),
        Ok(())
    );
    assert_eq!(
        store.deny_emergency_request(grant.clone(), transport.clone()),
        Err(ObsidianError::SyncHttp { status: 404 })
    );

    next(Ok((204, Vec::new())));
    sent.lock().unwrap().clear();
    assert_eq!(
        store.cancel_recovery(claim.clone(), transport.clone()),
        Ok(())
    );
    assert_eq!(
        store.deny_emergency_request(grant.clone(), transport.clone()),
        Ok(())
    );
    assert_eq!(
        *sent.lock().unwrap(),
        [
            format!("DELETE /v1/recovery/claims/{claim}"),
            format!("POST /v1/emergency/grants/{grant}/deny"),
        ]
    );

    let locking = {
        let store = store.clone();
        Arc::new(SyncCallback(move |_| {
            store.lock();
            Ok(relay_response(204, Vec::new()))
        }))
    };
    assert_eq!(
        store.cancel_recovery(claim, locking),
        Err(ObsidianError::Locked)
    );
}
