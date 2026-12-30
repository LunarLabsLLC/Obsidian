use super::rebase_folder_tests::{Folders, Synced, pull, receipt, reopen, synced};
use super::tests::{Fixture, fixture};
use super::*;

const PASSWORD: &[u8] = b"correct horse battery";
const PENDING_IN_1_1_0: &[u8] = include_bytes!("../../tests/fixtures/pending-edit-1.1.0.sqlite");
const ITEM_IN_1_1_0: ItemId = ItemId([
    0xee, 0xd3, 0x26, 0x88, 0x70, 0xa2, 0x6f, 0x66, 0xe9, 0x7e, 0x0a, 0x1e, 0x94, 0xa5, 0x6a, 0xf8,
]);

fn tag(store: &mut VaultStore, folders: &Folders, tag: &str) {
    store
        .edit_item(
            folders.id,
            folders.entry,
            RecordEdit::Tags(vec![tag.into()]),
        )
        .unwrap();
}

fn tags(store: &VaultStore, folders: &Folders) -> Vec<String> {
    store
        .item(folders.id, folders.entry)
        .unwrap()
        .tags()
        .to_vec()
}

fn kept(store: &VaultStore) -> Vec<Vec<String>> {
    store
        .outbox
        .values()
        .flat_map(|outbox| outbox.items.values())
        .flat_map(|item| item.sent.copies())
        .map(|copy| copy.fields.tags.clone())
        .collect()
}

fn sent_and_changed_again(fixture: &Fixture) -> (Synced, Folders) {
    let (mut synced, folders) = synced(&fixture.path);
    tag(&mut synced.store, &folders, "sent");
    synced.store.mark_sent(folders.id, None, 0).unwrap();
    assert!(kept(&synced.store).is_empty());
    let peer_path = fixture.path.with_file_name("after-sent.sqlite");
    std::fs::copy(&fixture.path, &peer_path).unwrap();
    let mut peer = VaultStore::unlock(&peer_path, Unlock::Password(PASSWORD)).unwrap();
    peer.device = synced.remote.device;
    std::mem::swap(&mut peer.signer, &mut synced.remote.signer);
    synced.remote = peer;
    tag(&mut synced.store, &folders, "later");
    assert_eq!(kept(&synced.store), [["sent"]]);
    (synced, folders)
}

fn favour_elsewhere(synced: &mut Synced, folders: &Folders) {
    synced
        .remote
        .set_favourite(folders.id, folders.entry, true)
        .unwrap();
}

#[test]
fn only_a_confirmed_version_is_the_origin_of_a_moved_item() {
    for confirmed in [true, false] {
        let fixture = fixture();
        let (mut synced, folders) = synced(&fixture.path);
        let (id, entry) = (folders.id, folders.entry);
        let store = &mut synced.store;
        let state = store.sync_checkpoint().unwrap();
        tag(store, &folders, "later");
        let base = store.outbox[&id].items[&entry].base.clone();
        let remote = base.unwrap().fields;
        if !confirmed {
            let outbox = store.outbox.get_mut(&id).unwrap();
            outbox.items.get_mut(&entry).unwrap().base = None;
        }
        let origin = |store: &VaultStore| store.moved_from(&state, &state, entry, &remote);
        assert!(origin(store).is_none());
        store.trash_item(id, entry).unwrap();
        store.delete_forever(id, entry).unwrap();
        assert_eq!(origin(store).is_some(), confirmed);
    }
}

#[test]
fn the_last_upload_that_arrived_is_the_origin_of_a_moved_item() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    let (id, entry) = (folders.id, folders.entry);
    let store = &mut synced.store;
    store.mark_sent(id, None, 0).unwrap();
    let state = store.sync_checkpoint().unwrap();
    let mut next = state.clone();
    let commits = db::commits(&store.connection, id).unwrap();
    let commits = commits
        .iter()
        .map(|commit| Commit::from_cbor(commit).unwrap());
    next.received.insert(id, commits.collect());
    store.trash_item(id, entry).unwrap();
    store.delete_forever(id, entry).unwrap();
    let mut remote = store.outbox[&id].items[&entry].base.clone().unwrap().fields;
    remote.tags = vec!["elsewhere".into()];
    let origin = store.moved_from(&state, &next, entry, &remote).unwrap();
    assert_eq!(origin.fields.tags, ["later"]);
}

#[test]
fn the_oldest_known_version_is_the_origin_when_nothing_is_known_to_have_arrived() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    let (id, entry) = (folders.id, folders.entry);
    let store = &mut synced.store;
    store.mark_sent(id, None, 0).unwrap();
    let mut gone = store.sync_checkpoint().unwrap();
    gone.vaults.remove(&id);
    store.trash_item(id, entry).unwrap();
    store.delete_forever(id, entry).unwrap();
    assert_eq!(kept(store), [["sent"], ["later"]]);
    let known = store.outbox[&id].items[&entry].base.clone().unwrap();
    let mut remote = known.fields.clone();
    remote.tags = vec!["elsewhere".into()];
    let origin = store.moved_from(&gone, &gone, entry, &remote);
    assert_eq!(origin, Some(known));
}

#[test]
fn an_edit_that_was_never_sent_keeps_no_copy() {
    let fixture = fixture();
    let (mut synced, folders) = synced(&fixture.path);
    for name in ["one", "two"] {
        tag(&mut synced.store, &folders, name);
        assert!(kept(&synced.store).is_empty());
    }
}

#[test]
fn every_sent_copy_survives_a_lock() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    reopen(&mut synced, &fixture.path);
    assert_eq!(kept(&synced.store), [["sent"]]);
    synced.store.mark_sent(folders.id, None, 0).unwrap();
    reopen(&mut synced, &fixture.path);
    assert_eq!(kept(&synced.store), [["sent"]]);
    tag(&mut synced.store, &folders, "latest");
    assert_eq!(kept(&synced.store), [["sent"], ["later"]]);
    reopen(&mut synced, &fixture.path);
    assert_eq!(kept(&synced.store), [["sent"], ["later"]]);
    synced.store.trash_item(folders.id, folders.entry).unwrap();
    synced
        .store
        .delete_forever(folders.id, folders.entry)
        .unwrap();
    assert_eq!(kept(&synced.store), [["sent"], ["later"]]);
}

#[test]
fn a_pull_that_brings_only_sent_edits_removes_their_copies() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    synced.store.mark_sent(folders.id, None, u64::MAX).unwrap();
    tag(&mut synced.store, &folders, "latest");
    assert_eq!(kept(&synced.store), [["sent"], ["later"]]);
    pull(&mut synced, folders.id, 1).unwrap();
    for _ in 0..2 {
        assert_eq!(kept(&synced.store), [["later"]]);
        assert_eq!(synced.store.outbox[&folders.id].sent_until, None);
        assert_eq!(tags(&synced.store, &folders), ["latest"]);
        let edited = &synced.store.outbox[&folders.id].items[&folders.entry];
        assert_eq!(edited.base.as_ref().unwrap().fields.tags, ["sent"]);
        reopen(&mut synced, &fixture.path);
    }
}

#[test]
fn a_refused_upload_leaves_no_copy() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    let id = folders.id;
    for again in ["again", "and again"] {
        let marks = synced.store.mark_sent(id, None, 1).unwrap();
        synced.store.unmark_sent(id, marks).unwrap();
        tag(&mut synced.store, &folders, again);
        assert_eq!(kept(&synced.store), [["sent"]]);
    }
    synced.store.mark_sent(id, None, 1).unwrap();
    let marks = synced.store.mark_sent(id, None, 1).unwrap();
    synced.store.unmark_sent(id, marks).unwrap();
    tag(&mut synced.store, &folders, "last");
    assert_eq!(kept(&synced.store), [["sent"], ["and again"]]);
}

#[test]
fn uploads_wait_at_the_limit_of_copies_but_no_longer_than_asked() {
    let fixture = fixture();
    let (mut synced, folders) = synced(&fixture.path);
    let store = &mut synced.store;
    tag(store, &folders, "first");
    for n in 0..crate::merge::MAX_SENT_COPIES {
        assert_eq!(store.awaits_first_upload(folders.id, 50), Ok(false), "{n}");
        store.mark_sent(folders.id, None, 90).unwrap();
        tag(store, &folders, &format!("later{n}"));
    }
    assert_eq!(kept(store).len(), crate::merge::MAX_SENT_COPIES);
    for (latest, until) in [(100, 90), (50, 50), (70, 50)] {
        assert_eq!(store.awaits_first_upload(folders.id, latest), Ok(true));
        assert_eq!(store.outbox[&folders.id].sent_until, Some(until));
    }
}

#[test]
fn a_clock_set_back_does_not_shorten_the_wait_for_an_earlier_upload() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    for (until, longest) in [(90, 90), (5, 90), (100, 100)] {
        synced.store.mark_sent(folders.id, None, until).unwrap();
        assert_eq!(synced.store.outbox[&folders.id].sent_until, Some(longest));
        reopen(&mut synced, &fixture.path);
    }
}

#[test]
fn sending_the_same_changes_again_writes_nothing() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    synced.store.mark_sent(folders.id, None, 0).unwrap();
    let generation = synced.store.account.generation;
    synced.store.mark_sent(folders.id, None, 0).unwrap();
    assert_eq!(synced.store.account.generation, generation);
}

#[test]
fn an_edit_from_another_window_is_not_overwritten_when_marking_what_was_sent() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    let mut window = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    tag(&mut window, &folders, "window");
    assert_eq!(
        synced.store.mark_sent(folders.id, None, 0),
        Err(VaultError::Stale)
    );
    reopen(&mut synced, &fixture.path);
    assert_eq!(tags(&synced.store, &folders), ["window"]);
}

#[test]
fn a_confirmed_push_removes_the_sent_copy() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    let id = folders.id;
    let mut state = synced.store.sync_checkpoint().unwrap();
    let local = synced.store.sync_state().unwrap();
    state.vaults.insert(id, local.vaults[&id].clone());
    let pushed = receipt(&synced.key, &state, synced.now, &[id]);
    synced
        .store
        .persist_sync(&mut state, &pushed, SyncScope::Push(id))
        .unwrap();
    assert!(synced.store.outbox.is_empty());
    reopen(&mut synced, &fixture.path);
    assert!(synced.store.outbox.is_empty());
    assert_eq!(tags(&synced.store, &folders), ["later"]);
}

#[test]
fn a_pull_that_brings_the_sent_edit_uses_and_removes_the_copy() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    favour_elsewhere(&mut synced, &folders);
    pull(&mut synced, folders.id, 1).unwrap();
    for _ in 0..2 {
        assert!(kept(&synced.store).is_empty());
        assert_eq!(tags(&synced.store, &folders), ["later"]);
        let item = synced.store.item(folders.id, folders.entry).unwrap();
        assert!(item.favourite().is_some());
        reopen(&mut synced, &fixture.path);
    }
}

#[test]
fn a_pull_without_the_sent_edit_removes_the_copy_unused() {
    let fixture = fixture();
    let (mut synced, folders) = synced(&fixture.path);
    tag(&mut synced.store, &folders, "sent");
    synced.store.mark_sent(folders.id, None, 0).unwrap();
    tag(&mut synced.store, &folders, "later");
    favour_elsewhere(&mut synced, &folders);
    pull(&mut synced, folders.id, 1).unwrap();
    assert!(kept(&synced.store).is_empty());
    assert_eq!(tags(&synced.store, &folders), ["later"]);
    let item = synced.store.item(folders.id, folders.entry).unwrap();
    assert!(item.favourite().is_some());
}

#[test]
fn an_older_copy_of_the_file_still_merges_with_its_sent_edit() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_again(&fixture);
    let older = fixture.path.with_file_name("older.sqlite");
    std::fs::copy(&fixture.path, &older).unwrap();
    favour_elsewhere(&mut synced, &folders);
    pull(&mut synced, folders.id, 1).unwrap();
    reopen(&mut synced, &older);
    assert_eq!(kept(&synced.store), [["sent"]]);
    pull(&mut synced, folders.id, 2).unwrap();
    assert!(kept(&synced.store).is_empty());
    assert_eq!(tags(&synced.store, &folders), ["later"]);
}

#[test]
fn a_restored_backup_holds_no_sent_copy() {
    let fixture = fixture();
    let (synced, _) = sent_and_changed_again(&fixture);
    let bytes = synced
        .store
        .create_backup(crate::BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = crate::BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap();
    let path = fixture.path.with_file_name("restored.sqlite");
    let mut restored = VaultStore::create(
        &path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    let preview = restored.preview_restore(&contents).unwrap();
    restored.apply_restore(preview).unwrap();
    assert!(kept(&restored).is_empty());
    let found = restored
        .vaults()
        .into_iter()
        .flat_map(|(id, _)| restored.items(id).unwrap())
        .filter(|(_, record)| record.tags() == ["later"])
        .count();
    assert_eq!(found, 1);
}

#[test]
fn a_file_with_a_pending_edit_from_1_1_0_opens_and_starts_keeping_sent_copies() {
    let fixture = fixture();
    let empty = Protection::Password(PASSWORD, Argon2Profile::Constrained);
    drop(VaultStore::create(&fixture.path, empty).unwrap());
    std::fs::write(&fixture.path, PENDING_IN_1_1_0).unwrap();
    let unlocked = || VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    let mut store = unlocked();
    let id = store.personal_vault();
    let pending = &store.outbox[&id].items[&ITEM_IN_1_1_0];
    assert_eq!(pending.sent, crate::merge::Sent::default());
    let tags = |store: &VaultStore| store.item(id, ITEM_IN_1_1_0).unwrap().tags().to_vec();
    assert_eq!(tags(&store), ["later"]);
    store.mark_sent(id, None, 0).unwrap();
    let edit = RecordEdit::Tags(vec!["latest".into()]);
    store.edit_item(id, ITEM_IN_1_1_0, edit).unwrap();
    drop(store);
    let store = unlocked();
    assert_eq!(kept(&store), [["later"]]);
    assert_eq!(tags(&store), ["latest"]);
}
