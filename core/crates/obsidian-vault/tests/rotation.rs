mod support;

use obsidian_crypto::{Argon2Profile, RecoveryKey};
use obsidian_vault::{
    ItemId, Protection, Rotation, RotationPassword, RotationRecovery, Unlock, VaultError,
    VaultStore,
};
use rusqlite::Connection;
use support::{MemoryDeviceKey, TempDir, otp};

const PASSWORD: &[u8] = b"long master password";
const NEW_PASSWORD: &[u8] = b"another long master password";

fn added(id: ItemId) -> ItemId {
    id
}

fn slot(path: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    Connection::open(path)
        .unwrap()
        .query_row("SELECT data FROM slots WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .ok()
}

fn put_slot(path: &std::path::Path, name: &str, data: &[u8]) {
    Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE slots SET data = ?2 WHERE name = ?1",
            rusqlite::params![name, data],
        )
        .unwrap();
}

fn store(path: &std::path::Path, device_key: &MemoryDeviceKey) -> (VaultStore, RecoveryKey) {
    let mut store = VaultStore::create(path, Protection::Device(device_key)).unwrap();
    store
        .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    let recovery_key = store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let personal = store.personal_vault();
    added(
        store
            .add_item(personal, otp("GitHub", "before", b"added before rotation"))
            .unwrap(),
    );
    (store, recovery_key)
}

#[test]
fn an_old_recovery_key_an_old_password_and_an_old_file_open_nothing_written_after() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (mut store, old_key) = store(&path, &device_key);
    let old_file = directory.path("old.sqlite");
    std::fs::copy(&path, &old_file).unwrap();
    let old_slots: Vec<_> = [
        "recovery",
        "recovery-public",
        "recovery-displayed",
        "password",
    ]
    .into_iter()
    .map(|name| (name, slot(&path, name).unwrap()))
    .collect();
    let new_key = RecoveryKey::generate().unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&new_key),
            device_key: Some(&device_key),
            password: Some(RotationPassword::New(
                NEW_PASSWORD,
                Argon2Profile::Constrained,
            )),
        })
        .unwrap();
    assert_eq!(store.epoch(), 1);
    let personal = store.personal_vault();
    added(
        store
            .add_item(personal, otp("GitHub", "after", b"added after rotation"))
            .unwrap(),
    );
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&old_key)).is_err());
    assert!(VaultStore::unlock(&path, Unlock::Password(PASSWORD)).is_err());
    for unlock in [
        Unlock::RecoveryKey(&new_key),
        Unlock::Password(NEW_PASSWORD),
        Unlock::Device(&device_key),
    ] {
        let opened = VaultStore::unlock(&path, unlock).unwrap();
        assert_eq!(opened.items(personal).unwrap().len(), 2);
    }
    for unlock in [Unlock::RecoveryKey(&old_key), Unlock::Password(PASSWORD)] {
        let old = VaultStore::unlock(&old_file, unlock).unwrap();
        let accounts: Vec<_> = old
            .items(personal)
            .unwrap()
            .into_iter()
            .map(|(_, entry)| entry.item().title().to_owned())
            .collect();
        assert_eq!(accounts, ["GitHub"]);
    }
    for (name, data) in &old_slots {
        let planted = directory.path(&format!("planted-{name}.sqlite"));
        std::fs::copy(&path, &planted).unwrap();
        put_slot(&planted, name, data);
        for unlock in [
            Unlock::RecoveryKey(&old_key),
            Unlock::Password(PASSWORD),
            Unlock::Device(&device_key),
        ] {
            assert!(VaultStore::unlock(&planted, unlock).is_err(), "{name}");
        }
    }
}

#[test]
fn a_planted_recovery_key_does_not_survive_a_rotation_after_a_compromise() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (mut store, own_key) = store(&path, &device_key);
    let planted = RecoveryKey::generate().unwrap();
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        store.install_recovery_key(&planted, true).err(),
        Some(VaultError::InvalidField)
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(store.epoch(), 0);
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&own_key),
            device_key: Some(&device_key),
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&planted)).is_err());
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&own_key))
            .unwrap()
            .epoch(),
        1
    );
}

#[test]
fn a_pending_or_skipped_recovery_key_allows_only_a_rotation_that_replaces_it() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let skipped = RecoveryKey::generate().unwrap();
    store.install_pending_recovery_key(&skipped).unwrap();
    let entered = |recovery_key| Rotation {
        recovery: RotationRecovery::Entered(recovery_key),
        device_key: None,
        password: Some(RotationPassword::Current(PASSWORD)),
    };
    assert_eq!(
        store.rotate_keys(entered(&skipped)).err(),
        Some(VaultError::RecoveryKeyUnconfirmed)
    );
    store.discard_pending_recovery_key().unwrap();
    assert_eq!(
        store.rotate_keys(entered(&skipped)).err(),
        Some(VaultError::RecoveryKeyUnconfirmed)
    );
    assert!(!store.rotation_pending().unwrap());
    let replacement = RecoveryKey::generate().unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&replacement),
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    assert!(store.recovery_key_displayed());
    assert!(store.pending_recovery_key().unwrap().is_none());
    store.rotate_keys(entered(&replacement)).unwrap();
    assert_eq!(store.epoch(), 2);
    drop(store);
    assert!(VaultStore::unlock(&path, Unlock::RecoveryKey(&skipped)).is_err());
    assert_eq!(
        VaultStore::unlock(&path, Unlock::RecoveryKey(&replacement))
            .unwrap()
            .epoch(),
        2
    );
}

#[test]
fn a_rotation_without_the_password_on_a_device_store_drops_the_old_password() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (mut store, recovery_key) = store(&path, &device_key);
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    drop(store);
    let methods = VaultStore::unlock_methods(&path).unwrap();
    assert!(methods.device && methods.recovery_key && !methods.password);
    assert!(VaultStore::unlock(&path, Unlock::Password(PASSWORD)).is_err());
    let mut store = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    store
        .set_master_password(NEW_PASSWORD, Argon2Profile::Constrained, None)
        .unwrap();
    drop(store);
    assert_eq!(
        VaultStore::unlock(&path, Unlock::Password(NEW_PASSWORD))
            .unwrap()
            .epoch(),
        1
    );
}

#[test]
fn a_password_only_store_cannot_rotate_without_a_password() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let mut store = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    assert_eq!(
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: None,
            })
            .err(),
        Some(VaultError::CredentialRequired)
    );
    assert_eq!(
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::New(
                    NEW_PASSWORD,
                    Argon2Profile::Constrained
                )),
            })
            .map(|()| store.epoch()),
        Ok(1)
    );
}

#[test]
fn attachment_manifests_survive_a_rotation_that_replaces_every_item_key() {
    use obsidian_vault::{Attachment, AttachmentId, RecordEdit};
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let (mut store, recovery_key) = store(&path, &device_key);
    let personal = store.personal_vault();
    let item = store.items(personal).unwrap()[0].0;
    let file = b"attached before rotation".to_vec();
    let attachment = Attachment::new(
        AttachmentId([0x44; 16]),
        "scan.pdf",
        file.len() as u64,
        obsidian_crypto::sha256(&file),
        1,
    )
    .unwrap();
    let sealed = attachment.seal_chunk(0, &file).unwrap();
    store
        .edit_item(personal, item, RecordEdit::Attach(attachment))
        .unwrap();
    assert_eq!(
        store
            .edit_item(personal, item, RecordEdit::Detach(AttachmentId([0x45; 16])))
            .err(),
        Some(VaultError::NotFound)
    );
    let before = std::fs::read(&path).unwrap();
    assert!(!before.windows(8).any(|window| window == b"scan.pdf"));
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Entered(&recovery_key),
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    drop(store);
    let mut opened = VaultStore::unlock(&path, Unlock::Device(&device_key)).unwrap();
    let record = opened.item(personal, item).unwrap();
    let kept = record.attachment(AttachmentId([0x44; 16])).unwrap();
    assert_eq!(kept.name(), "scan.pdf");
    assert_eq!(kept.open_chunk(0, &sealed).unwrap().as_bytes(), file);
    assert_eq!(
        opened.attachments_in_use().into_iter().collect::<Vec<_>>(),
        vec![AttachmentId([0x44; 16])]
    );
    opened
        .edit_item(personal, item, RecordEdit::Detach(AttachmentId([0x44; 16])))
        .unwrap();
    assert!(opened.attachments_in_use().is_empty());
}

#[test]
fn a_password_slot_deleted_from_the_file_or_put_back_is_refused() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let device_key = MemoryDeviceKey::new();
    let mut store = VaultStore::create(&path, Protection::Device(&device_key)).unwrap();
    store
        .set_master_password(PASSWORD, Argon2Profile::Standard, None)
        .unwrap();
    let kept = slot(&path, "password").unwrap();
    let deleted = directory.path("deleted.sqlite");
    std::fs::copy(&path, &deleted).unwrap();
    let removed = Connection::open(&deleted)
        .unwrap()
        .execute("DELETE FROM slots WHERE name = 'password'", [])
        .unwrap();
    assert_eq!(removed, 1);
    assert_eq!(
        VaultStore::unlock(&deleted, Unlock::Device(&device_key)).err(),
        Some(VaultError::Tampered)
    );

    let new_key = RecoveryKey::generate().unwrap();
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&new_key),
            device_key: Some(&device_key),
            password: None,
        })
        .unwrap();
    drop(store);
    for unlock in [Unlock::Device(&device_key), Unlock::RecoveryKey(&new_key)] {
        VaultStore::unlock(&path, unlock).unwrap();
    }
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO slots (name, data) VALUES ('password', ?1)",
            [kept],
        )
        .unwrap();
    for unlock in [
        Unlock::Device(&device_key),
        Unlock::RecoveryKey(&new_key),
        Unlock::Password(PASSWORD),
    ] {
        assert!(VaultStore::unlock(&path, unlock).is_err());
    }
}
