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

fn meta(store: &VaultStore, id: VaultId) -> Vec<u8> {
    store.vault(id).unwrap().meta_to_cbor().to_vec()
}

fn head(store: &VaultStore, id: VaultId) -> u64 {
    store.vaults[&id].head.header().seq
}

#[test]
fn an_icon_and_an_account_name_are_written_only_once_chosen() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    assert_eq!(
        meta(&store, personal),
        b"\xa2\x64name\x68Personal\x65order\x00"
    );
    assert_eq!(meta(&store, work), b"\xa2\x64name\x64Work\x65order\x01");
    assert_eq!(store.vault_icon(personal), VaultIcon::Home);
    assert_eq!(store.vault_icon(work), VaultIcon::Vault);
    assert_eq!(store.account_name(), None);

    let before = (head(&store, personal), head(&store, work));
    store
        .edit_vault(personal, None, Some(VaultIcon::Home))
        .unwrap();
    store
        .edit_vault(work, None, Some(VaultIcon::Vault))
        .unwrap();
    store.set_account_name(None).unwrap();
    assert_eq!((head(&store, personal), head(&store, work)), before);

    store
        .edit_vault(work, None, Some(VaultIcon::Server))
        .unwrap();
    store.set_account_name(Some("Mara Demo")).unwrap();
    assert_eq!(
        meta(&store, work),
        b"\xa3\x64icon\x66server\x64name\x64Work\x65order\x01"
    );
    assert_eq!(
        meta(&store, personal),
        b"\xa3\x64name\x68Personal\x65order\x00\x6caccount_name\x69Mara Demo"
    );
    store.rename_vault(work, "Homelab").unwrap();
    store.rename_vault(personal, "Private").unwrap();
    drop(store);

    let mut store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.vault(work).unwrap().name(), "Homelab");
    assert_eq!(store.vault_icon(work), VaultIcon::Server);
    assert_eq!(store.account_name(), Some("Mara Demo"));
    store
        .edit_vault(work, None, Some(VaultIcon::Vault))
        .unwrap();
    store
        .edit_vault(personal, None, Some(VaultIcon::Vault))
        .unwrap();
    store.set_account_name(None).unwrap();
    assert!(store.vault(work).unwrap().unknown().is_empty());
    assert_eq!(store.vault_icon(personal), VaultIcon::Vault);
    assert_eq!(store.account_name(), None);
}

#[test]
fn every_icon_has_one_fixed_identifier() {
    let names = VaultIcon::ALL.map(VaultIcon::name);
    assert_eq!(
        names,
        ["home", "briefcase", "people", "server", "plane", "vault"]
    );
    for icon in VaultIcon::ALL {
        assert_eq!(VaultIcon::from_name(icon.name()), Some(icon));
    }
    assert_eq!(VaultIcon::from_name("rocket"), None);
}

#[test]
fn unsafe_account_names_are_refused_and_never_shown() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let personal = store.personal_vault();
    store.set_account_name(Some(&"x".repeat(256))).unwrap();
    store.set_account_name(Some("Mara")).unwrap();
    let long = "x".repeat(257);
    for name in [
        "",
        " Mara",
        "Ma\nra",
        "Ma\u{0}ra",
        "Ma\u{202e}ra",
        "Ma\u{2066}ra",
        "Ma\u{200b}ra",
        &long,
    ] {
        assert_eq!(
            store.set_account_name(Some(name)).err(),
            Some(VaultError::InvalidField),
            "{name:?}"
        );
        assert_eq!(store.account_name(), Some("Mara"));
        let vault = &store.vaults[&personal].vault;
        let planted = vault.unknown().with_text("account_name", Some(name));
        let planted = vault.clone().with_unknown(planted.unwrap());
        assert_eq!(planted.account_name(), None, "{name:?}");
    }
}

#[test]
fn an_icon_from_a_newer_version_falls_back_and_is_kept() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let id = store.create_vault("Work").unwrap();
    for value in [
        b"\xa1\x64icon\x66rocket".as_slice(),
        b"\xa1\x64icon\xa1\x61k\x01",
    ] {
        let newer = UnknownFields::from_cbor(value).unwrap();
        let vault = store.vaults[&id].vault.clone().with_unknown(newer.clone());
        store.apply(vec![Change::Vault(id, vault)]).unwrap();
        assert_eq!(store.vault_icon(id), VaultIcon::Vault);
        store.rename_vault(id, "Renamed").unwrap();
        let before = head(&store, id);
        store.edit_vault(id, Some("Work"), None).unwrap();
        assert_eq!(head(&store, id), before + 1);
        assert_eq!(store.vault(id).unwrap().unknown(), &newer);
    }
    let before = head(&store, id);
    store
        .edit_vault(id, Some("Trips"), Some(VaultIcon::Plane))
        .unwrap();
    assert_eq!(head(&store, id), before + 1);
    assert_eq!(store.vault(id).unwrap().name(), "Trips");
    assert_eq!(store.vault_icon(id), VaultIcon::Plane);
}

#[test]
fn an_organisation_vault_refuses_an_icon_like_a_rename() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let id = store.create_vault("Shared").unwrap();
    store.vaults.get_mut(&id).unwrap().vault =
        Vault::new(VaultKind::Organisation, "Shared".to_owned(), 1).unwrap();
    let before = meta(&store, id);
    assert_eq!(
        store.rename_vault(id, "Mine").err(),
        Some(VaultError::OrganisationVault)
    );
    assert_eq!(
        store
            .edit_vault(id, Some("Mine"), Some(VaultIcon::Plane))
            .err(),
        Some(VaultError::OrganisationVault)
    );
    assert_eq!(meta(&store, id), before);
}

#[test]
fn two_devices_change_the_icon_and_the_name_at_once() {
    for local_first in [true, false] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let id = ctx.id;
        let local = |store: &mut VaultStore| {
            store
                .edit_vault(id, Some("Local"), Some(VaultIcon::Plane))
                .unwrap();
        };
        if local_first {
            local(&mut synced.store);
            pause();
        }
        synced.remote.set_account_name(Some("Mara Demo")).unwrap();
        pause();
        if !local_first {
            local(&mut synced.store);
        }
        assert_eq!(pull(&mut synced, id, 0), Ok(()));
        assert_eq!(synced.store.vault(id).unwrap().name(), "Local");
        assert_eq!(synced.store.vault_icon(id), VaultIcon::Plane);
        assert_eq!(synced.store.account_name(), Some("Mara Demo"));
    }
    for local_last in [true, false] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let id = ctx.id;
        if !local_last {
            synced.store.set_account_name(Some("Local")).unwrap();
            pause();
        }
        synced.remote.set_account_name(Some("Remote")).unwrap();
        pause();
        if local_last {
            synced.store.set_account_name(Some("Local")).unwrap();
        }
        assert_eq!(pull(&mut synced, id, 0), Ok(()));
        let winner = if local_last { "Local" } else { "Remote" };
        assert_eq!(synced.store.account_name(), Some(winner));
    }
}

#[test]
fn a_backup_brings_the_account_name_and_icons_back() {
    let source = fixture();
    let mut store = create(&source.path);
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    store
        .edit_vault(personal, None, Some(VaultIcon::People))
        .unwrap();
    store
        .edit_vault(work, None, Some(VaultIcon::Briefcase))
        .unwrap();
    store.set_account_name(Some("Mara Demo")).unwrap();
    let bytes = store
        .create_backup(crate::BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = crate::BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap();

    let target = fixture();
    let mut fresh = create(&target.path);
    let preview = fresh.preview_restore(&contents).unwrap();
    let (next, _) = preview.next_vault(&fresh).unwrap().unwrap();
    assert_ne!(next, fresh.personal_vault());
    let report = fresh.apply_restore(preview).unwrap();
    assert_eq!(report.vaults_created, 1);
    assert_eq!(fresh.account_name(), Some("Mara Demo"));
    assert_eq!(fresh.vault_icon(fresh.personal_vault()), VaultIcon::People);
    let restored = fresh.vaults()[1].0;
    assert_eq!(fresh.vault(restored).unwrap().name(), "Work");
    assert_eq!(fresh.vault_icon(restored), VaultIcon::Briefcase);

    let other = fixture();
    let mut named = create(&other.path);
    named.set_account_name(Some("Ines Demo")).unwrap();
    named.restore_backup(&contents).unwrap();
    assert_eq!(named.account_name(), Some("Ines Demo"));
    assert_eq!(named.vault_icon(named.personal_vault()), VaultIcon::People);
    let again = named.preview_restore(&contents).unwrap();
    assert!(again.next_vault(&named).unwrap().is_none());
}
