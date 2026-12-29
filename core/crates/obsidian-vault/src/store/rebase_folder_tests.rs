use obsidian_crypto::SigningKey;
use obsidian_model::{Item, ItemKind};

use super::tests::fixture;
use super::*;
use crate::Receipt;

const PASSWORD: &[u8] = b"correct horse battery";
const URL: &str = "https://example.test";

pub(super) struct Synced {
    pub(super) store: VaultStore,
    pub(super) remote: VaultStore,
    pub(super) key: SigningKey,
    pub(super) now: u64,
}

pub(super) struct Folders {
    pub(super) id: VaultId,
    pub(super) entry: ItemId,
    pub(super) spare: ItemId,
    pub(super) work: ItemId,
    pub(super) play: ItemId,
    pub(super) solo: ItemId,
}

pub(super) fn receipt(
    key: &SigningKey,
    state: &SyncState,
    time: u64,
    vaults: &[VaultId],
) -> Vec<u8> {
    Receipt::sign(
        key,
        URL,
        state.account(),
        state.device(),
        [0; crate::JTI_LEN],
        time,
        state.registry_head(),
        vaults
            .iter()
            .map(|id| {
                let (seq, hash, counter) = state.vault_head(*id).unwrap();
                crate::ReceiptVault {
                    vault: *id,
                    seq,
                    hash,
                    counter,
                }
            })
            .collect(),
    )
    .unwrap()
    .to_cbor()
}

pub(super) fn synced(path: &std::path::Path) -> (Synced, Folders) {
    let mut store = VaultStore::create(
        path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let id = store.personal_vault();
    let entry = store
        .add_item(id, Item::new(ItemKind::Login, "One").unwrap())
        .unwrap();
    let spare = store
        .add_item(id, Item::new(ItemKind::Login, "Spare").unwrap())
        .unwrap();
    let work = store.create_folder(id, "Work", None).unwrap();
    let play = store.create_folder(id, "Play", None).unwrap();
    let solo = store.create_folder(id, "Solo", None).unwrap();
    let (peer, peer_key) = super::tests::paired_device(&mut store);
    let key = SigningKey::generate().unwrap();
    store.pin_server(URL, key.verifying_key()).unwrap();
    let mut state = store.sync_checkpoint().unwrap();
    let now = unix_now_ms().unwrap();
    let registered = receipt(&key, &state, now, &[]);
    store
        .persist_sync(&mut state, &registered, SyncScope::Registration)
        .unwrap();
    let uploaded = receipt(&key, &state, now + 1, &[id]);
    store
        .persist_sync(&mut state, &uploaded, SyncScope::Push(id))
        .unwrap();
    let peer_path = path.with_file_name("peer.sqlite");
    std::fs::copy(path, &peer_path).unwrap();
    let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(PASSWORD)).unwrap();
    remote.device = peer;
    remote.signer = peer_key;
    (
        Synced {
            store,
            remote,
            key,
            now: now + 10,
        },
        Folders {
            id,
            entry,
            spare,
            work,
            play,
            solo,
        },
    )
}

pub(super) fn pull(synced: &mut Synced, id: VaultId, bump: u64) -> Result<(), VaultError> {
    let mut candidate = synced.store.sync_checkpoint()?;
    let after = candidate.vault_head(id).unwrap().0;
    let view = synced.remote.sync_state().unwrap();
    let registry = &view.registry_entries()[candidate.registry_entries().len()..];
    if !registry.is_empty() {
        candidate.receive_registry(registry)?;
    }
    let (_, records) = view.vault_snapshot(id).unwrap();
    let commits = db::commits(&synced.remote.connection, id)
        .unwrap()
        .into_iter()
        .skip((after + 1) as usize)
        .collect::<Vec<_>>();
    if !commits.is_empty() {
        let changed: BTreeSet<ItemId> = commits
            .iter()
            .flat_map(|bytes| {
                Commit::from_cbor(bytes)
                    .unwrap()
                    .header()
                    .changes
                    .iter()
                    .map(|change| change.item)
                    .collect::<Vec<_>>()
            })
            .collect();
        let records = records
            .into_iter()
            .filter(|record| changed.contains(&record.item))
            .collect();
        candidate.receive_vault(id, &commits, records)?;
    }
    let pulled = receipt(&synced.key, &candidate, synced.now + bump, &[id]);
    synced
        .store
        .persist_sync(&mut candidate, &pulled, SyncScope::Pull)
}

pub(super) fn reopen(synced: &mut Synced, path: &std::path::Path) {
    synced.store = VaultStore::unlock(path, Unlock::Password(PASSWORD)).unwrap();
}

fn folder_names(store: &VaultStore, id: VaultId) -> BTreeSet<String> {
    store
        .folders(id)
        .unwrap()
        .into_iter()
        .map(|(_, folder)| folder.name().to_owned())
        .collect()
}

#[test]
fn an_offline_folder_delete_rebases_onto_a_peer_entry_edit() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.delete_folder(id, ctx.work).unwrap();
    synced
        .remote
        .edit_item(id, ctx.entry, RecordEdit::Tags(vec!["peer".into()]))
        .unwrap();
    for attempt in 0..3 {
        assert_eq!(pull(&mut synced, id, attempt), Ok(()));
        reopen(&mut synced, &fixture.path);
    }
    assert!(synced.store.folder(id, ctx.work).is_err());
    assert_eq!(synced.store.item(id, ctx.entry).unwrap().tags(), &["peer"]);
    assert_eq!(
        folder_names(&synced.store, id),
        BTreeSet::from(["Play".to_owned(), "Solo".to_owned()])
    );
}

#[test]
fn an_offline_folder_delete_with_a_second_local_edit_survives_a_pull_without_remote_changes() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.delete_folder(id, ctx.work).unwrap();
    synced
        .store
        .edit_item(id, ctx.entry, RecordEdit::Tags(vec!["offline".into()]))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert!(synced.store.folder(id, ctx.work).is_err());
    assert_eq!(
        synced.store.item(id, ctx.entry).unwrap().tags(),
        &["offline"]
    );
}

pub(super) fn pause() {
    std::thread::sleep(std::time::Duration::from_millis(3));
}

fn name_of(store: &VaultStore, id: VaultId, folder: ItemId) -> String {
    store.folder(id, folder).unwrap().name().to_owned()
}

#[test]
fn concurrent_renames_of_one_folder_keep_the_later_one_and_keep_syncing() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    pause();
    synced.remote.rename_folder(id, ctx.work, "Remote").unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert_eq!(name_of(&synced.store, id, ctx.work), "Remote");
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert_eq!(name_of(&synced.store, id, ctx.work), "Remote");
}

#[test]
fn a_later_local_rename_wins_over_an_earlier_remote_rename() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.remote.rename_folder(id, ctx.work, "Remote").unwrap();
    pause();
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert_eq!(name_of(&synced.store, id, ctx.work), "Local");
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert_eq!(name_of(&synced.store, id, ctx.work), "Local");
}

#[test]
fn reordering_one_folder_on_each_device_merges_without_going_stale() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.rename_folder(id, ctx.work, "Local").unwrap();
    synced.remote.reorder_folder(id, ctx.solo, 0).unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    reopen(&mut synced, &fixture.path);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert!(synced.store.folder(id, ctx.play).is_ok());
}

fn assert_two_level_tree(store: &VaultStore, id: VaultId) {
    let folders = store.folders(id).unwrap();
    for (_, folder) in &folders {
        if let Some(parent) = folder.parent() {
            let (_, parent) = folders
                .iter()
                .find(|(item, _)| *item == parent)
                .expect("a folder parent must exist");
            assert!(
                parent.parent().is_none(),
                "a folder sits below a nested one"
            );
        }
    }
}

fn assert_backup_restores(store: &VaultStore) {
    let bytes = store
        .create_backup(crate::BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = crate::BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap();
    let other = fixture();
    let mut fresh = VaultStore::create(
        &other.path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    fresh.restore_backup(&contents).unwrap();
}

fn merged_tree_case(
    local: impl FnOnce(&mut VaultStore, &Folders),
    remote: impl FnOnce(&mut VaultStore, &Folders),
) {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    local(&mut synced.store, &ctx);
    pause();
    remote(&mut synced.remote, &ctx);
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert_two_level_tree(&synced.store, id);
    reopen(&mut synced, &fixture.path);
    assert_two_level_tree(&synced.store, id);
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    assert_backup_restores(&synced.store);
}

#[test]
fn a_folder_created_under_a_folder_deleted_remotely_moves_to_the_top_level() {
    merged_tree_case(
        |store, ctx| {
            store.create_folder(ctx.id, "Kid", Some(ctx.play)).unwrap();
        },
        |remote, ctx| remote.delete_folder(ctx.id, ctx.play).unwrap(),
    );
}

#[test]
fn a_folder_moved_under_a_folder_deleted_remotely_moves_to_the_top_level() {
    merged_tree_case(
        |store, ctx| store.move_folder(ctx.id, ctx.solo, Some(ctx.play)).unwrap(),
        |remote, ctx| remote.delete_folder(ctx.id, ctx.play).unwrap(),
    );
}

#[test]
fn folders_moved_into_each_other_on_two_devices_do_not_form_a_loop() {
    merged_tree_case(
        |store, ctx| store.move_folder(ctx.id, ctx.solo, Some(ctx.play)).unwrap(),
        |remote, ctx| {
            remote
                .move_folder(ctx.id, ctx.play, Some(ctx.solo))
                .unwrap()
        },
    );
}

#[test]
fn a_folder_created_under_a_folder_nested_remotely_does_not_become_a_third_level() {
    merged_tree_case(
        |store, ctx| {
            store.create_folder(ctx.id, "Kid", Some(ctx.play)).unwrap();
        },
        |remote, ctx| {
            remote
                .move_folder(ctx.id, ctx.play, Some(ctx.solo))
                .unwrap()
        },
    );
}

#[test]
fn a_peer_favourite_toggle_that_changes_nothing_does_not_revive_an_item_deleted_offline() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.trash_item(id, ctx.spare).unwrap();
    synced.store.delete_forever(id, ctx.spare).unwrap();
    pause();
    synced.remote.set_favourite(id, ctx.spare, true).unwrap();
    synced.remote.set_favourite(id, ctx.spare, false).unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    assert!(synced.store.item(id, ctx.spare).is_err());
    reopen(&mut synced, &fixture.path);
    assert!(synced.store.item(id, ctx.spare).is_err());
}

#[test]
fn an_offline_trash_survives_a_later_peer_tag_edit_of_the_item() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.trash_item(id, ctx.entry).unwrap();
    pause();
    synced
        .remote
        .edit_item(id, ctx.entry, RecordEdit::Tags(vec!["peer".into()]))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let record = synced.store.item(id, ctx.entry).unwrap();
    assert_eq!(record.tags(), &["peer"]);
    assert!(record.trashed().is_some());
}

#[test]
fn an_offline_folder_move_and_favourite_survive_a_later_peer_tag_edit() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced
        .store
        .edit_item(id, ctx.entry, RecordEdit::Folder(Some(ctx.work)))
        .unwrap();
    synced.store.set_favourite(id, ctx.entry, true).unwrap();
    pause();
    synced
        .remote
        .edit_item(id, ctx.entry, RecordEdit::Tags(vec!["peer".into()]))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let record = synced.store.item(id, ctx.entry).unwrap();
    assert_eq!(record.tags(), &["peer"]);
    assert_eq!(record.folder(), Some(ctx.work));
    assert!(record.favourite().is_some());
}

fn titled(label: &str) -> RecordEdit {
    RecordEdit::Item(Item::new(ItemKind::Login, label).unwrap())
}

#[test]
fn a_peer_revert_after_a_rebase_without_a_push_is_not_undone_by_the_next_pull() {
    let fixture = fixture();
    let (mut synced, ctx) = synced(&fixture.path);
    let id = ctx.id;
    synced.store.set_favourite(id, ctx.entry, true).unwrap();
    pause();
    synced
        .remote
        .edit_item(id, ctx.entry, titled("Typo"))
        .unwrap();
    synced
        .remote
        .edit_item(id, ctx.entry, RecordEdit::Tags(vec!["x".into()]))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 0), Ok(()));
    let record = synced.store.item(id, ctx.entry).unwrap();
    assert_eq!(record.item().title(), "Typo");
    assert!(record.favourite().is_some());
    pause();
    synced
        .remote
        .edit_item(id, ctx.entry, titled("One"))
        .unwrap();
    synced
        .remote
        .edit_item(id, ctx.entry, RecordEdit::Tags(Vec::new()))
        .unwrap();
    assert_eq!(pull(&mut synced, id, 1), Ok(()));
    let record = synced.store.item(id, ctx.entry).unwrap();
    assert_eq!(record.item().title(), "One");
    assert!(record.tags().is_empty());
    assert!(record.favourite().is_some());
}

#[test]
fn an_item_that_returns_after_a_sent_removal_stays_when_another_clock_runs_ahead() {
    for confirmed_first in [false, true] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let (id, entry) = (ctx.id, ctx.entry);
        let ahead = Hlc::at(unix_now_ms().unwrap() + 240_000, synced.remote.device);
        synced.remote.clock.set(Some(ahead));
        let edit = RecordEdit::Tags(vec!["peer".into()]);
        synced.remote.edit_item(id, entry, edit).unwrap();
        pull(&mut synced, id, 0).unwrap();

        let record = synced.store.item(id, entry).unwrap().duplicate().unwrap();
        synced.store.apply(vec![Change::Delete(id, entry)]).unwrap();
        let path = fixture.path.with_file_name("landed.sqlite");
        std::fs::copy(&fixture.path, &path).unwrap();
        let mut peer = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
        peer.device = synced.remote.device;
        peer.identity = None;
        std::mem::swap(&mut peer.signer, &mut synced.remote.signer);
        synced.remote = peer;

        let back = Change::Item(id, entry, Box::new(record));
        synced.store.apply(vec![back]).unwrap();
        let more = Item::new(ItemKind::Login, "More").unwrap();
        synced.store.add_item(id, more).unwrap();
        if confirmed_first {
            pull(&mut synced, id, 1).unwrap();
        }
        let peer = Item::new(ItemKind::Login, "Peer").unwrap();
        synced.remote.add_item(id, peer).unwrap();
        pull(&mut synced, id, 2).unwrap();
        let kept = synced.store.item(id, entry);
        assert!(kept.is_ok(), "confirmed first {confirmed_first}");
    }
}
