mod support;

use obsidian_crypto::Argon2Profile;
use obsidian_vault::{
    Attachment, AttachmentId, BackupFile, BackupOpenError, BackupProtection, BackupUnlock,
    Protection, RecordEdit, RestoreOutcome, RestoreReport, Rotation, RotationRecovery, Unlock,
    VaultError, VaultStore, open_backup,
};
use support::{MemoryDeviceKey, TempDir, otp};

const SECRET: &[u8] = b"12345678901234567890";

fn added(id: obsidian_vault::ItemId) -> obsidian_vault::ItemId {
    id
}

fn counts(report: &RestoreReport) -> (usize, usize, usize, usize) {
    (
        report.vaults_created,
        report.folders_created,
        report.added,
        report.duplicates,
    )
}

fn populated(directory: &TempDir, device_key: &MemoryDeviceKey) -> VaultStore {
    let mut store = VaultStore::create(
        &directory.path("source.sqlite"),
        Protection::Device(device_key),
    )
    .unwrap();
    let personal = store.personal_vault();
    let client = store.create_vault("Calder Works").unwrap();
    let folder = store.create_folder(personal, "Work", None).unwrap();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    store
        .edit_item(personal, item, RecordEdit::Folder(Some(folder)))
        .unwrap();
    added(
        store
            .add_item(client, otp("Fastmail", "billing", b"client secret seed"))
            .unwrap(),
    );
    let trashed = added(
        store
            .add_item(personal, otp("Old", "gone", b"trashed secret seed"))
            .unwrap(),
    );
    store.trash_item(personal, trashed).unwrap();
    store
}

#[test]
fn a_wrong_password_restores_nothing() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let source = populated(&directory, &device_key);
    let bytes = source
        .create_backup(
            BackupProtection::Password(b"backup password"),
            Some(Unlock::Device(&device_key)),
        )
        .unwrap();
    let backup = BackupFile::from_bytes(&bytes).unwrap();
    assert!(backup.has_password_slot() && !backup.has_recovery_slot());
    assert!(
        backup
            .open(BackupUnlock::Password(b"backup passwore"))
            .is_err()
    );
    let target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    assert_eq!(target.vaults().len(), 1);
    assert!(target.items(target.personal_vault()).unwrap().is_empty());
}

#[test]
fn restoring_twice_adds_nothing_the_second_time() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let bytes = source
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let contents = BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(BackupUnlock::RecoveryKey(&recovery_key))
        .unwrap();
    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let first = target.restore_backup(&contents).unwrap();
    assert_eq!(counts(&first), (1, 1, 3, 0));
    assert_eq!(first.added_in_trash, 1);
    assert!(
        target
            .vaults()
            .iter()
            .all(|(id, _)| contents.vaults().iter().all(|backup| backup.id() != *id))
    );
    let again = target.restore_backup(&contents).unwrap();
    assert_eq!(counts(&again), (0, 0, 0, 3));
    assert_eq!(again.added_in_trash, 0);
    assert!(
        again
            .items
            .iter()
            .all(|item| item.outcome == RestoreOutcome::AlreadyHere)
    );
    let trash = target.trash();
    assert_eq!(trash.len(), 1);
    let (vault, item) = trash[0];
    assert_eq!(vault, target.personal_vault());
    assert_eq!(target.item(vault, item).unwrap().item().title(), "Old");
    assert_eq!(target.items(vault).unwrap().len(), 1);
}

#[test]
fn a_different_item_with_the_same_title_is_added_beside_it() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let source = populated(&directory, &device_key);
    let bytes = source
        .create_backup(
            BackupProtection::Password(b"backup password"),
            Some(Unlock::Device(&device_key)),
        )
        .unwrap();
    let contents = BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(BackupUnlock::Password(b"backup password"))
        .unwrap();
    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = target.personal_vault();
    let mine = added(
        target
            .add_item(personal, otp("GitHub", "luna", b"a different seed"))
            .unwrap(),
    );
    let report = target.restore_backup(&contents).unwrap();
    assert_eq!(report.added, 3);
    assert_eq!(target.items(personal).unwrap().len(), 2);
    assert!(target.item(personal, mine).is_ok());
}

#[test]
fn recovery_protection_needs_a_recovery_key_and_backups_hold_no_plaintext() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    assert_eq!(
        source
            .create_backup(BackupProtection::RecoveryKey, None)
            .err(),
        Some(VaultError::NoRecoveryKey)
    );
    source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let bytes = source
        .create_backup(
            BackupProtection::RecoveryKeyAndPassword(b"backup password"),
            Some(Unlock::Device(&device_key)),
        )
        .unwrap();
    let backup = BackupFile::from_bytes(&bytes).unwrap();
    assert!(backup.has_password_slot() && backup.has_recovery_slot());
    for marker in [
        "GitHub",
        "Calder Works",
        "Fastmail",
        "Work",
        "Personal",
        "luna",
    ] {
        assert!(
            !bytes
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "{marker} found in the backup"
        );
    }
    assert!(!bytes.windows(SECRET.len()).any(|window| window == SECRET));
    let master = VaultStore::create(
        &directory.path("master.sqlite"),
        Protection::Password(b"master password", Argon2Profile::Constrained),
    )
    .unwrap();
    assert!(
        master
            .create_backup(BackupProtection::Password(b"master password"), None,)
            .is_ok()
    );
}

fn open_with_password(bytes: &[u8], password: &[u8]) -> obsidian_vault::BackupContents {
    BackupFile::from_bytes(bytes)
        .unwrap()
        .open(BackupUnlock::Password(password))
        .unwrap()
}

#[test]
fn a_preview_writes_nothing_and_names_every_account() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let source = populated(&directory, &device_key);
    let contents = open_with_password(
        &source
            .create_backup(
                BackupProtection::Password(b"backup password"),
                Some(Unlock::Device(&device_key)),
            )
            .unwrap(),
        b"backup password",
    );
    let path = directory.path("target.sqlite");
    let mut target = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = target.personal_vault();
    let swapped = added(
        target
            .add_item(personal, otp("GitHub", "luna", b"a different seed"))
            .unwrap(),
    );
    target.trash_item(personal, swapped).unwrap();
    let before = std::fs::read(&path).unwrap();
    let preview = target.preview_restore(&contents).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(target.vaults().len(), 1);
    let report = preview.report().clone();
    assert_eq!(counts(&report), (1, 1, 3, 0));
    let mut items: Vec<_> = report
        .items
        .iter()
        .map(|item| {
            (
                item.vault_name.as_str(),
                item.folder_name.as_deref(),
                item.title.as_str(),
                item.outcome,
                item.matches.clone(),
            )
        })
        .collect();
    items.sort_by_key(|item| item.0);
    assert_eq!(
        items,
        [
            (
                "Calder Works",
                None,
                "Fastmail",
                RestoreOutcome::Added,
                Vec::new()
            ),
            (
                "Personal",
                Some("Work"),
                "GitHub",
                RestoreOutcome::Added,
                Vec::new()
            ),
            ("Personal", None, "Old", RestoreOutcome::Added, Vec::new()),
        ]
    );
    assert_eq!(target.apply_restore(preview).unwrap(), report);
    drop(target);
    let target = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(target.vaults().len(), 2);
    assert_eq!(target.items(personal).unwrap().len(), 1);
    let again = target.preview_restore(&contents).unwrap();
    assert!(
        again
            .report()
            .items
            .iter()
            .any(|item| item.outcome == RestoreOutcome::AlreadyHere)
    );
}

#[test]
fn a_preview_is_refused_once_the_store_changed() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let source = populated(&directory, &device_key);
    let contents = open_with_password(
        &source
            .create_backup(
                BackupProtection::Password(b"backup password"),
                Some(Unlock::Device(&device_key)),
            )
            .unwrap(),
        b"backup password",
    );
    let path = directory.path("target.sqlite");
    let mut target = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let personal = target.personal_vault();
    let preview = target.preview_restore(&contents).unwrap();
    added(
        target
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    assert_eq!(
        target.apply_restore(preview).err(),
        Some(VaultError::PreviewOutdated)
    );
    assert_eq!(target.vaults().len(), 1);
    let other = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let foreign = other.preview_restore(&contents).unwrap();
    assert_eq!(
        target.apply_restore(foreign).err(),
        Some(VaultError::PreviewOutdated)
    );
    let fresh = target.preview_restore(&contents).unwrap();
    assert_eq!(fresh.report().duplicates, 1);
    target.apply_restore(fresh).unwrap();
    assert_eq!(target.vaults().len(), 2);
}

#[test]
fn a_backup_sealed_with_both_secrets_opens_with_each() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    source
        .set_master_password(b"long master password", Argon2Profile::Constrained, None)
        .unwrap();
    let bytes = source
        .create_backup(
            BackupProtection::RecoveryKeyAndPassword(b"long master password"),
            None,
        )
        .unwrap();
    let backup = BackupFile::from_bytes(&bytes).unwrap();
    for unlock in [
        BackupUnlock::RecoveryKey(&recovery_key),
        BackupUnlock::Password(b"long master password"),
    ] {
        let contents = backup.open(unlock).unwrap();
        let names: Vec<_> = contents
            .vaults()
            .iter()
            .map(|vault| vault.vault().name().to_owned())
            .collect();
        assert_eq!(names, ["Personal", "Calder Works"]);
    }
}

#[test]
fn a_backup_password_is_checked_before_anything_is_sealed() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    for protection in [
        BackupProtection::Password(b"chosen by whoever holds it"),
        BackupProtection::RecoveryKeyAndPassword(b"chosen by whoever holds it"),
    ] {
        assert_eq!(
            source.create_backup(protection, None).err(),
            Some(VaultError::CredentialRequired)
        );
    }
    assert_eq!(
        source
            .create_backup(
                BackupProtection::Password(b"chosen by whoever holds it"),
                Some(Unlock::Device(&MemoryDeviceKey::new())),
            )
            .err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
    assert!(
        source
            .create_backup(
                BackupProtection::Password(b"chosen by whoever holds it"),
                Some(Unlock::RecoveryKey(&recovery_key)),
            )
            .is_ok()
    );
    assert_eq!(
        source
            .create_backup(
                BackupProtection::Password(b"7 chars"),
                Some(Unlock::Device(&device_key)),
            )
            .err(),
        Some(VaultError::WeakPassword)
    );
    assert_eq!(
        source
            .create_backup(
                BackupProtection::RecoveryKeyAndPassword(b"short"),
                Some(Unlock::Device(&device_key)),
            )
            .err(),
        Some(VaultError::WeakPassword)
    );
    source
        .set_master_password(b"long master password", Argon2Profile::Constrained, None)
        .unwrap();
    let wrong = Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt));
    assert_eq!(
        source
            .create_backup(
                BackupProtection::Password(b"long master passwore"),
                Some(Unlock::Device(&device_key)),
            )
            .err(),
        wrong
    );
    assert_eq!(
        source
            .create_backup(
                BackupProtection::RecoveryKeyAndPassword(b"a different strong password"),
                Some(Unlock::Device(&device_key)),
            )
            .err(),
        wrong
    );
    assert!(
        source
            .create_backup(
                BackupProtection::Password(b"long master password"),
                Some(Unlock::Device(&device_key)),
            )
            .is_ok()
    );
}

#[test]
fn every_backup_that_does_not_open_gives_one_result() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let bytes = source
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let (contents, created) = open_backup(&bytes, &recovery_key).unwrap();
    assert_eq!(created, BackupFile::from_bytes(&bytes).unwrap().created());
    assert_eq!(contents.vaults().len(), 2);
    let other = obsidian_crypto::RecoveryKey::generate().unwrap();
    let mut flipped = bytes.clone();
    flipped[bytes.len() / 2] ^= 1;
    let mut version = bytes.clone();
    version[0] ^= 0x1f;
    for (file, key) in [
        (&bytes[..], &other),
        (&flipped[..], &recovery_key),
        (&bytes[..bytes.len() / 2], &recovery_key),
        (&bytes[..1], &recovery_key),
        (&version[..], &recovery_key),
        (&[][..], &recovery_key),
    ] {
        assert_eq!(
            open_backup(file, key).err(),
            Some(BackupOpenError::Unopened)
        );
    }
    let password_only = source
        .create_backup(
            BackupProtection::Password(b"backup password"),
            Some(Unlock::Device(&device_key)),
        )
        .unwrap();
    assert_eq!(
        open_backup(&password_only, &recovery_key).err(),
        Some(BackupOpenError::PasswordOnly)
    );
}

#[test]
fn a_damaged_backup_is_told_apart_from_a_wrong_secret() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let bytes = source
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let backup = BackupFile::from_bytes(&bytes).unwrap();
    let other = obsidian_crypto::RecoveryKey::generate().unwrap();
    assert_eq!(
        backup.open(BackupUnlock::RecoveryKey(&other)).err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
    let marker = &backup.to_bytes();
    let position = (0..marker.len())
        .find(|&index| {
            let mut damaged = marker.clone();
            damaged[index] ^= 1;
            BackupFile::from_bytes(&damaged).is_ok_and(|file| {
                file.created() == backup.created()
                    && file.open(BackupUnlock::RecoveryKey(&recovery_key)).err()
                        == Some(VaultError::Damaged)
            })
        })
        .unwrap();
    let mut damaged = marker.clone();
    damaged[position] ^= 1;
    let damaged = BackupFile::from_bytes(&damaged).unwrap();
    assert_eq!(
        damaged.open(BackupUnlock::RecoveryKey(&other)).err(),
        Some(VaultError::Crypto(obsidian_crypto::CryptoError::Decrypt))
    );
}

#[test]
fn a_pair_kept_on_purpose_restores_as_a_pair() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = VaultStore::create(
        &directory.path("source.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = source.personal_vault();
    added(
        source
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    added(
        source
            .add_item(personal, otp("GitHub", "luna", b"a different seed"))
            .unwrap(),
    );
    let contents = open_with_password(
        &source
            .create_backup(
                BackupProtection::Password(b"backup password"),
                Some(Unlock::Device(&device_key)),
            )
            .unwrap(),
        b"backup password",
    );
    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let report = target.restore_backup(&contents).unwrap();
    assert_eq!(report.added, 2);
    assert_eq!(target.items(target.personal_vault()).unwrap().len(), 2);
}

#[test]
fn a_preview_names_the_folder_as_it_is_called_here_now() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(
        &directory.path("vault.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let personal = store.personal_vault();
    let folder = store.create_folder(personal, "Work", None).unwrap();
    let item = added(
        store
            .add_item(personal, otp("GitHub", "luna", SECRET))
            .unwrap(),
    );
    store
        .edit_item(personal, item, RecordEdit::Folder(Some(folder)))
        .unwrap();
    store.rename_vault(personal, "Mine").unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let contents = BackupFile::from_bytes(
        &store
            .create_backup(BackupProtection::RecoveryKey, None)
            .unwrap(),
    )
    .unwrap()
    .open(BackupUnlock::RecoveryKey(&recovery_key))
    .unwrap();
    store.rename_folder(personal, folder, "Office").unwrap();
    store.rename_vault(personal, "Personal").unwrap();
    let preview = store.preview_restore(&contents).unwrap();
    let item = &preview.report().items[0];
    assert_eq!(item.outcome, RestoreOutcome::AlreadyHere);
    assert_eq!(
        (item.vault_name.as_str(), item.folder_name.as_deref()),
        ("Personal", Some("Office"))
    );
}

#[test]
fn a_backup_restores_into_the_store_after_its_vault_was_deleted() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let work = store.create_vault("Work").unwrap();
    store
        .add_item(work, support::otp("Cloud", "ops", b"a seed in work"))
        .unwrap();
    let bytes = store
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    store.delete_vault(work, true).unwrap();
    store.delete_forever_selection(&store.trash()).unwrap();
    assert!(store.vault(work).is_none());
    let contents = BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(BackupUnlock::RecoveryKey(&recovery_key))
        .unwrap();
    let report = store.restore_backup(&contents).unwrap();
    assert!(report.items.iter().all(|item| item.vault != work));
    assert_eq!(store.restore_backup(&contents).unwrap().added, 0);
    drop(store);
    let store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(store.vaults().len(), 2);
    assert!(store.vault(work).is_none());
    let restored: Vec<String> = store
        .vaults()
        .iter()
        .flat_map(|(vault, _)| store.items(*vault).unwrap())
        .map(|(_, entry)| entry.item().title().to_owned())
        .collect();
    assert_eq!(restored, ["Cloud"]);
}

#[test]
fn restoring_the_same_backup_after_a_key_rotation_recognises_its_vaults() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let bytes = source
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    let contents = BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(BackupUnlock::RecoveryKey(&recovery_key))
        .unwrap();
    let target_path = directory.path("target.sqlite");
    let mut target = VaultStore::create(&target_path, Protection::Device(&device_key)).unwrap();
    assert_eq!(
        counts(&target.restore_backup(&contents).unwrap()),
        (1, 1, 3, 0)
    );
    let restored_vaults = target.vaults().len();
    target
        .rotate_keys(Rotation {
            recovery: RotationRecovery::None,
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    assert_eq!(target.epoch(), 1);
    assert_eq!(
        counts(&target.restore_backup(&contents).unwrap()),
        (0, 0, 0, 3)
    );
    drop(target);
    let mut reopened = VaultStore::unlock(&target_path, Unlock::Device(&device_key)).unwrap();
    assert_eq!(
        counts(&reopened.restore_backup(&contents).unwrap()),
        (0, 0, 0, 3)
    );
    assert_eq!(reopened.vaults().len(), restored_vaults);
}

#[test]
fn a_backup_restores_when_its_surviving_parent_folder_was_nested_since() {
    let directory = TempDir::new();
    let mut store = VaultStore::create(
        &directory.path("vault.sqlite"),
        Protection::Password(b"master password", Argon2Profile::Constrained),
    )
    .unwrap();
    let personal = store.personal_vault();
    let work = store.create_folder(personal, "Work", None).unwrap();
    let clients = store
        .create_folder(personal, "Clients", Some(work))
        .unwrap();
    let item = added(
        store
            .add_item(personal, otp("Bank", "luna", SECRET))
            .unwrap(),
    );
    store
        .edit_item(personal, item, RecordEdit::Folder(Some(clients)))
        .unwrap();
    let bytes = store
        .create_backup(BackupProtection::Password(b"master password"), None)
        .unwrap();
    let contents = open_with_password(&bytes, b"master password");
    store.delete_folder(personal, clients).unwrap();
    store.trash_item(personal, item).unwrap();
    store.delete_forever(personal, item).unwrap();
    let archive = store.create_folder(personal, "Archive", None).unwrap();
    store.move_folder(personal, work, Some(archive)).unwrap();
    let report = store.restore_backup(&contents).unwrap();
    assert_eq!((report.folders_created, report.added), (1, 1));
    let (_, restored) = store
        .folders(personal)
        .unwrap()
        .into_iter()
        .find(|(id, _)| *id == clients)
        .unwrap();
    assert_eq!(restored.parent(), None);
    assert_eq!(store.restore_backup(&contents).unwrap().added, 0);
}

fn open_with_recovery_key(
    bytes: &[u8],
    recovery_key: &obsidian_crypto::RecoveryKey,
) -> obsidian_vault::BackupContents {
    BackupFile::from_bytes(bytes)
        .unwrap()
        .open(BackupUnlock::RecoveryKey(recovery_key))
        .unwrap()
}

#[test]
fn a_backup_keeps_each_file_key_but_not_the_file() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = VaultStore::create(
        &directory.path("source.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let personal = source.personal_vault();
    let item = source
        .add_item(personal, otp("Bank", "luna", SECRET))
        .unwrap();
    let file: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
    let id = AttachmentId([0x44; 16]);
    let attachment = Attachment::new(
        id,
        "statement.pdf",
        file.len() as u64,
        obsidian_crypto::sha256(&file),
        1,
    )
    .unwrap();
    let mut offset = 0;
    let sealed: Vec<Vec<u8>> = (0..attachment.chunks())
        .map(|index| {
            let length = attachment.chunk_plaintext_len(index).unwrap();
            let chunk = attachment
                .seal_chunk(index, &file[offset..offset + length])
                .unwrap();
            offset += length;
            chunk
        })
        .collect();
    source
        .edit_item(personal, item, RecordEdit::Attach(attachment))
        .unwrap();
    let bytes = source
        .create_backup(BackupProtection::RecoveryKey, None)
        .unwrap();
    assert!(bytes.len() < file.len());
    drop(source);

    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&MemoryDeviceKey::new()),
    )
    .unwrap();
    let report = target
        .restore_backup(&open_with_recovery_key(&bytes, &recovery_key))
        .unwrap();
    assert_eq!(report.added, 1);
    let restored = target.item(target.personal_vault(), item).unwrap();
    let kept = restored.attachment(id).unwrap();
    assert_eq!(
        (kept.name(), kept.size(), kept.sha256()),
        (
            "statement.pdf",
            file.len() as u64,
            &obsidian_crypto::sha256(&file)
        )
    );
    let opened: Vec<u8> = sealed
        .iter()
        .enumerate()
        .flat_map(|(index, chunk)| {
            kept.open_chunk(index as u64, chunk)
                .unwrap()
                .as_bytes()
                .to_vec()
        })
        .collect();
    assert_eq!(opened, file);
    assert_eq!(
        target.attachments_in_use().into_iter().collect::<Vec<_>>(),
        [id]
    );
}

#[test]
fn a_restore_into_an_account_with_a_vault_adds_beside_and_changes_nothing_there() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut source = populated(&directory, &device_key);
    let recovery_key = source.create_recovery_key().unwrap();
    source.mark_recovery_key_displayed().unwrap();
    let source_personal = source.personal_vault();
    let shared = source
        .add_item(
            source_personal,
            otp("Shared", "both", b"a seed on both sides"),
        )
        .unwrap();
    let contents = open_with_recovery_key(
        &source
            .create_backup(BackupProtection::RecoveryKey, None)
            .unwrap(),
        &recovery_key,
    );

    let mut target = VaultStore::create(
        &directory.path("target.sqlite"),
        Protection::Device(&MemoryDeviceKey::new()),
    )
    .unwrap();
    let personal = target.personal_vault();
    let family = target.create_vault("Family").unwrap();
    let folder = target.create_folder(personal, "Home", None).unwrap();
    let mine = target
        .add_item(personal, otp("GitHub", "luna", b"this account's own seed"))
        .unwrap();
    target
        .edit_item(personal, mine, RecordEdit::Folder(Some(folder)))
        .unwrap();
    let twin = target
        .add_item(personal, otp("Shared", "both", b"a seed on both sides"))
        .unwrap();
    let streaming = target
        .add_item(family, otp("Streaming", "home", b"family seed"))
        .unwrap();
    let retired = target
        .add_item(personal, otp("Retired", "luna", b"a seed in the trash"))
        .unwrap();
    target.trash_item(personal, retired).unwrap();
    let describe = |store: &VaultStore| {
        let mut items: Vec<_> = store
            .vaults()
            .into_iter()
            .flat_map(|(vault, _)| {
                store
                    .items(vault)
                    .unwrap()
                    .into_iter()
                    .map(move |(id, record)| {
                        (
                            vault,
                            id,
                            record.item().title().to_owned(),
                            record.folder(),
                            record.updated(),
                            record.history().len(),
                        )
                    })
            })
            .collect();
        items.sort_by_key(|item| (item.0, item.1));
        items
    };
    let before = describe(&target);

    let report = target.restore_backup(&contents).unwrap();
    assert_eq!(counts(&report), (1, 1, 3, 1));
    let shared_outcome = report
        .items
        .iter()
        .find(|restored| restored.item == shared)
        .unwrap();
    assert_eq!(
        (shared_outcome.outcome, shared_outcome.matches.as_slice()),
        (RestoreOutcome::AlreadyHere, [twin].as_slice())
    );
    let after = describe(&target);
    assert!(before.iter().all(|item| after.contains(item)));
    assert_eq!(target.vaults().len(), 3);
    assert_eq!(target.vault(family).unwrap().name(), "Family");
    assert_eq!(target.items(family).unwrap().len(), 1);
    assert!(target.item(family, streaming).is_ok());
    let mut titles: Vec<_> = target
        .items(personal)
        .unwrap()
        .into_iter()
        .map(|(_, record)| record.item().title().to_owned())
        .collect();
    titles.sort();
    assert_eq!(titles, ["GitHub", "GitHub", "Shared"]);
    let trash = target.trash();
    assert_eq!(trash.len(), 2);
    assert!(trash.contains(&(personal, retired)));
    assert!(target.item(personal, retired).unwrap().trashed().is_some());
}

#[test]
fn a_restore_keeps_an_item_edited_since_the_backup_as_it_is_now() {
    let directory = TempDir::new();
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(
        &directory.path("vault.sqlite"),
        Protection::Device(&device_key),
    )
    .unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let personal = store.personal_vault();
    let item = store
        .add_item(personal, otp("Bank", "luna", SECRET))
        .unwrap();
    let contents = open_with_recovery_key(
        &store
            .create_backup(BackupProtection::RecoveryKey, None)
            .unwrap(),
        &recovery_key,
    );
    store
        .edit_item(
            personal,
            item,
            RecordEdit::Item(otp("Bank renamed", "luna", b"a newer seed")),
        )
        .unwrap();
    let report = store.restore_backup(&contents).unwrap();
    assert_eq!(counts(&report), (0, 0, 0, 1));
    assert_eq!(report.items[0].matches, [item]);
    let kept = store.item(personal, item).unwrap();
    assert_eq!(kept.item().title(), "Bank renamed");
    assert_eq!(kept.history().len(), 1);
    assert_eq!(store.items(personal).unwrap().len(), 1);
}
