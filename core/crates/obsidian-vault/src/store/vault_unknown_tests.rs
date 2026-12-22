use obsidian_model::UnknownFields;

use super::rebase_folder_tests::{pause, pull, reopen, synced};
use super::tests::fixture;
use super::*;
use crate::commit::{RekeyRecords, verify_rekey};

const PASSWORD: &[u8] = b"correct horse battery";

fn icon(value: u8) -> UnknownFields {
    UnknownFields::from_cbor(&[b"\xa1\x64icon".as_slice(), &[value]].concat()).unwrap()
}

fn plant(store: &mut VaultStore, id: VaultId, value: u8) {
    let vault = store.vaults[&id].vault.clone().with_unknown(icon(value));
    store.apply(vec![Change::Vault(id, vault)]).unwrap();
}

fn assert_vault(store: &VaultStore, id: VaultId, name: &str, value: u8) {
    let vault = store.vault(id).unwrap();
    assert_eq!(vault.name(), name);
    assert_eq!(vault.unknown(), &icon(value));
    let state = &store.vaults[&id];
    assert!(state.head.open_meta(&state.key).unwrap() == *vault);
}

fn create(path: &std::path::Path) -> VaultStore {
    VaultStore::create(
        path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap()
}

#[test]
fn unknown_vault_fields_survive_every_local_rewrite() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let id = store.create_vault("Work").unwrap();
    plant(&mut store, id, 1);
    store.rename_vault(id, "Renamed").unwrap();
    assert_vault(&store, id, "Renamed", 1);
    store.reorder_vault(id, 0).unwrap();
    assert_eq!(store.vault(id).unwrap().order(), 0);
    assert_vault(&store, id, "Renamed", 1);
    store
        .add_item(
            id,
            obsidian_model::Item::new(obsidian_model::ItemKind::Login, "One").unwrap(),
        )
        .unwrap();
    assert_vault(&store, id, "Renamed", 1);
    store
        .rotate_keys(Rotation {
            recovery: RotationRecovery::None,
            device_key: None,
            password: Some(RotationPassword::Current(PASSWORD)),
        })
        .unwrap();
    assert_eq!(store.epoch(), 1);
    assert_vault(&store, id, "Renamed", 1);
    drop(store);
    let store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_vault(&store, id, "Renamed", 1);
}

#[test]
fn a_restored_vault_keeps_its_unknown_fields() {
    let source = fixture();
    let mut store = create(&source.path);
    let id = store.create_vault("Work").unwrap();
    plant(&mut store, id, 1);
    let bytes = store
        .create_backup(crate::BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = crate::BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap();
    let target = fixture();
    let mut fresh = create(&target.path);
    fresh.restore_backup(&contents).unwrap();
    let restored = fresh
        .vaults()
        .into_iter()
        .find(|(_, vault)| vault.name() == "Work")
        .unwrap()
        .0;
    assert_vault(&fresh, restored, "Work", 1);
}

#[test]
fn an_offline_rename_keeps_the_unknown_fields_a_peer_wrote() {
    for rename_first in [true, false] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let id = ctx.id;
        plant(&mut synced.remote, id, 1);
        assert_eq!(pull(&mut synced, id, 0), Ok(()));
        assert_vault(&synced.store, id, "Personal", 1);
        if rename_first {
            synced.store.rename_vault(id, "Local").unwrap();
            pause();
        }
        plant(&mut synced.remote, id, 2);
        pause();
        if !rename_first {
            synced.store.rename_vault(id, "Local").unwrap();
        }
        reopen(&mut synced, &fixture.path);
        assert_eq!(pull(&mut synced, id, 1), Ok(()));
        assert_vault(&synced.store, id, "Local", 2);
        reopen(&mut synced, &fixture.path);
        plant(&mut synced.remote, id, 3);
        assert_eq!(pull(&mut synced, id, 2), Ok(()));
        assert_vault(&synced.store, id, "Local", 3);
    }
}

#[test]
fn a_rekey_that_changes_an_unknown_field_is_tampered() {
    let fixture = fixture();
    let store = create(&fixture.path);
    let state = &store.vaults[&store.personal_vault()];
    let changed = state.vault.clone().with_unknown(icon(1));
    let tombstones = BTreeMap::new();
    let records = || RekeyRecords {
        key: &state.key,
        records: &[],
        tombstones: &tombstones,
    };
    let verify = |after: &Vault| {
        verify_rekey(
            store.personal_vault(),
            records(),
            records(),
            &state.vault,
            after,
            1,
        )
    };
    assert_eq!(verify(&state.vault), Ok(()));
    assert_eq!(verify(&changed), Err(VaultError::Tampered));
}
