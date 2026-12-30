use super::rebase_folder_tests::{Folders, Synced, pull, reopen, synced};
use super::tests::{Fixture, fixture};
use super::*;

fn tag(store: &mut VaultStore, folders: &Folders, tag: &str) {
    let edit = RecordEdit::Tags(vec![tag.into()]);
    store.edit_item(folders.id, folders.entry, edit).unwrap();
}

fn head(synced: &Synced, id: VaultId) -> (u64, Hash) {
    let (seq, hash, _) = synced.store.sync_state().unwrap().vault_head(id).unwrap();
    (seq, hash)
}

fn confirmed(synced: &Synced, id: VaultId) -> u64 {
    let state = synced.store.sync_checkpoint().unwrap();
    state.vault_head(id).unwrap().0
}

fn unanswered(synced: &Synced, id: VaultId) -> Option<UnansweredPush> {
    let base = confirmed(synced, id);
    synced.store.unanswered_push(id, base).unwrap()
}

fn send(synced: &mut Synced, id: VaultId, until: u64) {
    let (commit, records) = synced
        .store
        .sync_state()
        .unwrap()
        .vault_snapshot(id)
        .unwrap();
    synced
        .store
        .mark_sent(id, Some((&commit, &records)), until)
        .unwrap();
}

fn sent_and_changed_twice(fixture: &Fixture, until: impl Fn(u64) -> u64) -> (Synced, Folders) {
    let (mut synced, folders) = synced(&fixture.path);
    let until = until(synced.now / 1000);
    tag(&mut synced.store, &folders, "sent");
    send(&mut synced, folders.id, until);
    for name in ["later", "latest"] {
        tag(&mut synced.store, &folders, name);
    }
    (synced, folders)
}

#[test]
fn a_sent_push_is_kept_with_its_contents_until_it_can_no_longer_land() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_twice(&fixture, |now| now + 100);
    let id = folders.id;
    let sent = unanswered(&synced, id).unwrap();
    let before = head(&synced, id);
    let last = sent.until * 1000 + 999 - synced.now;
    for bump in [1, last] {
        pull(&mut synced, id, bump).unwrap();
        reopen(&mut synced, &fixture.path);
        assert_eq!(head(&synced, id), before);
        let kept = unanswered(&synced, id).unwrap();
        assert_eq!(kept.commit, sent.commit);
        assert_eq!(kept.records, sent.records);
        assert_eq!((kept.until, kept.refused), (sent.until, false));
    }
    pull(&mut synced, id, last + 1).unwrap();
    assert_eq!(head(&synced, id).0, confirmed(&synced, id) + 1);
    assert!(unanswered(&synced, id).is_none());
    let entry = synced.store.item(id, folders.entry).unwrap();
    assert_eq!(entry.tags(), ["latest"]);
}

#[test]
fn a_repeat_extends_the_wait_and_keeps_the_copy_of_the_sent_edit() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_twice(&fixture, |now| now + 100);
    let id = folders.id;
    let sent = unanswered(&synced, id).unwrap();
    let kept = synced.store.outbox[&id].items.clone();
    let push = (&sent.commit[..], &sent.records[..]);
    let until = sent.until + 30;
    synced.store.mark_sent(id, Some(push), until).unwrap();
    let repeated = unanswered(&synced, id).unwrap();
    assert_eq!(
        (repeated.since, repeated.until),
        (sent.until, sent.until + 30)
    );
    assert_eq!(synced.store.outbox[&id].items, kept);
}

#[test]
fn a_shorter_wait_never_replaces_a_longer_one() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_twice(&fixture, |now| now + 100);
    let id = folders.id;
    let sent = unanswered(&synced, id).unwrap();
    let push = (&sent.commit[..], &sent.records[..]);
    synced.store.mark_sent(id, Some(push), 1).unwrap();
    assert_eq!(unanswered(&synced, id).unwrap().until, sent.until);
}

#[test]
fn a_refusal_keeps_the_wait_for_an_earlier_send_or_ends_it() {
    let fixture = fixture();
    let (mut synced, folders) = sent_and_changed_twice(&fixture, |now| now + 100);
    let id = folders.id;
    let earlier = unanswered(&synced, id).unwrap().until - 20;
    synced.store.mark_refused(id, Some(earlier)).unwrap();
    reopen(&mut synced, &fixture.path);
    let refused = unanswered(&synced, id).unwrap();
    assert_eq!((refused.until, refused.refused), (earlier, true));
    synced.store.mark_refused(id, None).unwrap();
    reopen(&mut synced, &fixture.path);
    assert!(unanswered(&synced, id).is_none());
    pull(&mut synced, id, 1).unwrap();
    assert_eq!(head(&synced, id).0, confirmed(&synced, id) + 1);
}

#[test]
fn a_folder_change_alone_is_kept_as_sent() {
    let fixture = fixture();
    let (mut synced, folders) = synced(&fixture.path);
    let id = folders.id;
    let until = synced.now / 1000 + 100;
    synced
        .store
        .rename_folder(id, folders.work, "Sent")
        .unwrap();
    assert!(!synced.store.outbox.contains_key(&id));
    send(&mut synced, id, until);
    let sent = head(&synced, id);
    synced
        .store
        .rename_folder(id, folders.work, "Later")
        .unwrap();
    synced
        .store
        .rename_folder(id, folders.play, "Later too")
        .unwrap();
    pull(&mut synced, id, 1).unwrap();
    reopen(&mut synced, &fixture.path);
    let kept = unanswered(&synced, id).unwrap();
    assert_eq!(Commit::from_cbor(&kept.commit).unwrap().hash(), sent.1);
}
