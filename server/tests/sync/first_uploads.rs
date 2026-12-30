use std::cell::RefCell;
use std::rc::Rc;

use super::crossing_changes::{everything, second_vault};
use super::epochs::{reopen, rotate_keys};
use super::kept_originals::{
    ON_TOP, Same, Step, delete, favour, favourite, on_both, tag, tags, title,
};
use super::late_pushes::{
    answer_pushes, arrive, copied, hold_push, lose_all_after_one_push, refusal,
};
use super::lost_replies::push_without_reply;
use super::*;
use obsidian_vault::{Attachment, AttachmentId, CounterDrift};

const SECRET: &str = "JBSWY3DPEHPK3PXP";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Arrival {
    AtOnce,
    Late,
    Never,
}

type Sync = fn(&mut Session<Wire<'_>>, &mut Device) -> Result<(), SessionError>;

const WAYS: [(&str, Sync); 2] = [
    ("synced", sync),
    ("pushed first", |session, device| {
        session.push(&mut device.client, &mut device.store)
    }),
];

pub fn on_each<C: Copy>(cases: &[C], run: fn(&Harness, C)) {
    for case in cases {
        run(&Harness::sqlite(), *case);
        if let Some(h) = Harness::postgres() {
            run(&h, *case);
        }
    }
}

pub fn registered(h: &Harness, session: &mut Session<Wire<'_>>) -> Device {
    let owner = h.owner();
    registered_device(h, session, &owner, |_| {})
}

pub fn hold_first_upload(session: &mut Session<Wire<'_>>, device: &mut Device) -> HttpRequest {
    let pushes = answer_pushes(session, 504, &[]);
    let lost = session.push(&mut device.client, &mut device.store);
    assert_eq!(lost, refusal(504, &None));
    session.transport.intercept = None;
    let [held] = pushes.take().try_into().unwrap();
    held
}

pub fn assert_shared(session: &mut Session<Wire<'_>>, a: &mut Device, item: ItemId, context: &str) {
    reopen(a);
    sync(session, a).unwrap();
    let mut b = pair(session, a);
    b.vault = a.vault;
    assert_eq!(everything(a), everything(&b), "{context}");
    rename(&mut b, item, "peer");
    sync(session, &mut b).unwrap();
    sync(session, a).unwrap();
    assert_eq!(everything(a), everything(&b), "{context}");
    assert_eq!(title(a, item), "peer", "{context}");
}

fn edits_follow_a_lost_answer(h: &Harness, arrival: Arrival, edits: usize, reopened: bool) {
    for (way, sync_again) in WAYS {
        let context = format!("{arrival:?}, {edits} edits, reopened {reopened}, {way}");
        let mut session = h.session();
        let mut a = registered(h, &mut session);
        let item = add_entry(&mut a, "first", SECRET);
        let gone = add_entry(&mut a, "gone", SECRET);
        let held = hold_first_upload(&mut session, &mut a);
        if arrival == Arrival::AtOnce {
            assert_eq!(arrive(&mut session, &a, &held), 201, "{context}");
        }
        rename(&mut a, item, "later");
        if edits > 1 {
            delete(&mut a, gone);
            add_entry(&mut a, "more", SECRET);
            a.store.create_folder(a.vault, "Later", None).unwrap();
            a.store.rename_vault(a.vault, "Later").unwrap();
        }
        if reopened {
            reopen(&mut a);
        }
        if arrival == Arrival::Late {
            assert_eq!(arrive(&mut session, &a, &held), 201, "{context}");
        }
        let kept = everything(&a);
        assert_eq!(sync_again(&mut session, &mut a), Ok(()), "{context}");
        assert_eq!(everything(&a), kept, "{context}");
        assert!(![200, 201].contains(&arrive(&mut session, &a, &held)));
        assert_shared(&mut session, &mut a, item, &context);
        assert_eq!(a.store.items(a.vault).unwrap().len(), 2, "{context}");
    }
}

fn edits_follow(arrival: Arrival) {
    for (edits, reopened) in [(1, false), (1, true), (4, false), (4, true)] {
        edits_follow_a_lost_answer(&Harness::sqlite(), arrival, edits, reopened);
        if let Some(h) = Harness::postgres() {
            edits_follow_a_lost_answer(&h, arrival, edits, reopened);
        }
    }
}

#[test]
fn an_edit_after_a_lost_answer_to_the_first_upload_syncs() {
    edits_follow(Arrival::AtOnce);
}

#[test]
fn an_edit_before_the_first_upload_arrives_late_syncs() {
    edits_follow(Arrival::Late);
}

#[test]
fn an_edit_after_a_first_upload_that_never_arrives_syncs() {
    edits_follow(Arrival::Never);
}

#[test]
fn a_first_upload_that_arrives_twice_is_recognized() {
    on_both(|h| {
        for repeated in [false, true] {
            let mut session = h.session();
            let mut a = registered(h, &mut session);
            let item = add_entry(&mut a, "first", SECRET);
            let held = hold_first_upload(&mut session, &mut a);
            assert_eq!(arrive(&mut session, &a, &held), 201);
            assert!(![200, 201].contains(&arrive(&mut session, &a, &held)));
            if repeated {
                let again = hold_first_upload(&mut session, &mut a);
                assert_eq!(arrive(&mut session, &a, &again), 409);
            }
            session.push(&mut a.client, &mut a.store).unwrap();
            assert_shared(&mut session, &mut a, item, "twice");
        }
    });
}

#[test]
fn any_of_two_first_uploads_may_arrive() {
    on_each(
        &[[Some(0), None], [Some(1), None], [Some(1), Some(0)]],
        |h, arrivals| {
            let mut session = h.session();
            let mut a = registered(h, &mut session);
            let item = add_entry(&mut a, "first", SECRET);
            let first = hold_first_upload(&mut session, &mut a);
            rename(&mut a, item, "second");
            let second = hold_first_upload(&mut session, &mut a);
            rename(&mut a, item, "third");
            let held = [first, second];
            let statuses = arrivals.map(|n| n.map(|n: usize| arrive(&mut session, &a, &held[n])));
            assert_eq!(statuses[0], Some(201));
            assert_ne!(statuses[1], Some(201));
            sync(&mut session, &mut a).unwrap();
            assert_eq!(title(&a, item), "third");
            assert_shared(&mut session, &mut a, item, "two uploads");
        },
    );
}

#[test]
fn every_answer_may_be_lost_from_the_first_upload_on() {
    on_both(|h| {
        for reopened in [false, true] {
            let mut session = h.session();
            let mut a = registered(h, &mut session);
            let item = add_entry(&mut a, "first", SECRET);
            for round in 0..4 {
                push_without_reply(&mut session, &mut a);
                rename(&mut a, item, &format!("round {round}"));
                if reopened {
                    reopen(&mut a);
                }
            }
            sync(&mut session, &mut a).unwrap();
            assert_eq!(title(&a, item), "round 3");
            assert_shared(&mut session, &mut a, item, "every answer");
        }
    });
}

fn two_vaults_created_together(h: &Harness, (lost, arrives): (usize, bool)) {
    for reopened in [false, true] {
        let context = format!("upload {lost} lost, arrives {arrives}, reopened {reopened}");
        let mut session = h.session();
        let mut a = registered_device(h, &mut session, &h.owner(), |store| {
            store.create_vault("Work").unwrap();
        });
        let vaults: Vec<_> = a.store.vaults().into_iter().map(|(id, _)| id).collect();
        assert_eq!(vaults.len(), 2);
        let items = vaults.iter().map(|vault| {
            a.vault = *vault;
            add_entry(&mut a, "first", SECRET)
        });
        let items: Vec<_> = items.collect();
        let held = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&held);
        session.transport.intercept = Some(Box::new(move |request| {
            if request.method != HttpMethod::Post || !request.url.ends_with("/commits") {
                return None;
            }
            seen.borrow_mut().push(request.clone());
            (seen.borrow().len() > lost).then(|| HttpResponse {
                status: 504,
                body: Vec::new(),
            })
        }));
        let refused = session.push(&mut a.client, &mut a.store);
        assert_eq!(refused, refusal(504, &None), "{context}");
        session.transport.intercept = None;
        let held = held.borrow_mut().pop().unwrap();
        if arrives {
            assert_eq!(arrive(&mut session, &a, &held), 201, "{context}");
        }
        for (vault, item) in vaults.iter().zip(&items) {
            a.vault = *vault;
            rename(&mut a, *item, "later");
            add_entry(&mut a, "more", SECRET);
        }
        if reopened {
            reopen(&mut a);
        }
        let kept = everything(&a);
        assert_eq!(sync(&mut session, &mut a), Ok(()), "{context}");
        assert_eq!(everything(&a), kept, "{context}");
        assert_shared(&mut session, &mut a, items[1], &context);
    }
}

#[test]
fn two_vaults_created_together_survive_a_lost_answer() {
    on_each(
        &[(0, true), (0, false), (1, true), (1, false)],
        two_vaults_created_together,
    );
}

#[test]
fn an_empty_vault_survives_a_lost_answer_to_its_first_upload() {
    on_both(|h| {
        let mut session = h.session();
        let mut a = registered_device(h, &mut session, &h.owner(), |store| {
            store.create_vault("Work").unwrap();
        });
        let personal = a.vault;
        let mut vaults = a.store.vaults().into_iter().map(|(vault, _)| vault);
        a.vault = vaults.find(|vault| *vault != personal).unwrap();
        let pushes = answer_pushes(&mut session, 504, &[]);
        let lost = session.push_vault(&mut a.client, &mut a.store, a.vault);
        assert_eq!(lost.map(|_| ()), refusal(504, &None));
        session.transport.intercept = None;
        assert_eq!(arrive(&mut session, &a, &pushes.take()[0]), 201);
        let item = add_entry(&mut a, "later", SECRET);
        sync(&mut session, &mut a).unwrap();
        assert_shared(&mut session, &mut a, item, "empty vault");
    });
}

fn edits_on_top_of_a_first_upload_merge(h: &Harness, rotated: bool) {
    for (n, (name, sent, later, peer, check)) in ON_TOP.into_iter().enumerate() {
        let context = format!("{name}, keys changed {rotated}");
        let fresh = Harness::sqlite();
        let h = if n % 3 == 0 { h } else { &fresh };
        let mut session = h.session();
        let mut a = registered(h, &mut session);
        let item = add_entry(&mut a, "first", SECRET);
        sent(&mut a, item);
        let held = hold_first_upload(&mut session, &mut a);
        assert_eq!(arrive(&mut session, &a, &held), 201, "{context}");
        let mut informed = copied(&a);
        sync(&mut session, &mut informed).unwrap();
        let mut b = pair(&mut session, &mut informed);
        b.vault = a.vault;
        later(&mut a, item);
        add_entry(&mut a, "more", SECRET);
        peer(&mut b, item);
        sync(&mut session, &mut b).unwrap();
        if rotated {
            rotate_keys(&mut session, &mut b);
        }
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(everything(&a), everything(&b), "{context}");
        check(&a, item, &context);
    }
}

#[test]
fn an_edit_elsewhere_on_top_of_a_first_upload_merges_with_the_later_change() {
    on_both(|h| edits_on_top_of_a_first_upload_merge(h, false));
}

#[test]
fn a_key_change_elsewhere_on_top_of_a_first_upload_merges_with_the_later_change() {
    on_both(|h| edits_on_top_of_a_first_upload_merge(h, true));
}

#[test]
fn a_first_upload_from_a_copied_device_file_is_refused() {
    on_each(&[0, 1, 2], |h, edits| {
        for (way, sync_again) in WAYS {
            let mut session = h.session();
            let mut a = registered(h, &mut session);
            let item = add_entry(&mut a, "first", SECRET);
            let mut copy = copied(&a);
            rename(&mut copy, item, "copy");
            sync(&mut session, &mut copy).unwrap();
            for edit in 0..edits {
                rename(&mut a, item, &format!("original {edit}"));
            }
            let expected = SessionError::Sync(match edits {
                0 => SyncError::Counter(CounterDrift::RolledBack),
                _ => SyncError::Vault(VaultError::Fork),
            });
            for _ in 0..2 {
                let refused = sync_again(&mut session, &mut a);
                assert_eq!(refused, Err(expected.clone()), "{edits} edits, {way}");
                reopen(&mut a);
            }
        }
    });
}

fn work_deleted_elsewhere(h: &Harness, (empty, personal_confirmed, edited): (bool, bool, bool)) {
    let context = format!("empty {empty}, personal {personal_confirmed}, edited {edited}");
    let mut session = h.session();
    let mut a = registered_device(h, &mut session, &h.owner(), |store| {
        let work = store.create_vault("Work").unwrap();
        if !empty {
            let early = obsidian_model::Item::new(obsidian_model::ItemKind::Login, "early");
            store.add_item(work, early.unwrap()).unwrap();
        }
    });
    let personal = a.vault;
    let mut vaults = a.store.vaults().into_iter().map(|(vault, _)| vault);
    let work = vaults.find(|vault| *vault != personal).unwrap();
    a.vault = work;
    let item = (!empty).then(|| add_entry(&mut a, "sent", SECRET));
    for vault in [personal, work] {
        let (client, store) = (&mut a.client, &mut a.store);
        if vault == personal && personal_confirmed {
            session.push_vault(client, store, vault).unwrap();
            continue;
        }
        let pushes = answer_pushes(&mut session, 504, &[]);
        session.push_vault(client, store, vault).unwrap_err();
        session.transport.intercept = None;
        assert_eq!(arrive(&mut session, &a, &pushes.take()[0]), 201);
    }
    let mut informed = copied(&a);
    sync(&mut session, &mut informed).unwrap();
    let mut b = pair(&mut session, &mut informed);
    b.vault = personal;
    session
        .delete_vault(&mut b.client, &mut b.store, work, false)
        .unwrap();
    if edited {
        if let Some(item) = item {
            rename(&mut a, item, "later");
        }
        add_entry(&mut a, "unsent", SECRET);
    }
    if empty && edited && !personal_confirmed {
        let stale = SessionError::Sync(SyncError::Vault(VaultError::Stale));
        assert_eq!(sync(&mut session, &mut a), Err(stale), "{context}");
    }
    assert_eq!(sync(&mut session, &mut a), Ok(()), "{context}");
    assert!(a.store.vault(work).is_none(), "{context}");
    a.vault = personal;
    reopen(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b), "{context}");
    let items = a.store.items(personal).unwrap();
    let titles = items.iter().map(|(_, record)| record.item().title());
    let mut titles: Vec<_> = titles.collect();
    titles.sort_unstable();
    let expected: &[&str] = match (empty, edited) {
        (true, false) => &[],
        (true, true) => &["unsent"],
        (false, false) => &["early", "early", "sent", "sent"],
        (false, true) => &["early", "early", "later", "sent", "unsent"],
    };
    assert_eq!(titles, expected, "{context}");
}

#[test]
fn a_vault_deleted_elsewhere_before_its_first_upload_was_confirmed_is_let_go() {
    let cases = [
        (false, true, false),
        (false, true, true),
        (false, false, false),
        (false, false, true),
        (true, true, true),
        (true, false, false),
        (true, false, true),
    ];
    on_each(&cases, work_deleted_elsewhere);
}

fn moved_out_of_an_unconfirmed_vault(h: &Harness) {
    let mut session = h.session();
    let mut a = registered_device(h, &mut session, &h.owner(), |store| {
        store.create_vault("Work").unwrap();
    });
    let personal = a.vault;
    let mut vaults = a.store.vaults().into_iter().map(|(vault, _)| vault);
    let work = vaults.find(|vault| *vault != personal).unwrap();
    a.vault = work;
    let item = add_entry(&mut a, "sent", SECRET);
    session
        .push_vault(&mut a.client, &mut a.store, personal)
        .unwrap();
    let held = hold_first_upload(&mut session, &mut a);
    assert_eq!(arrive(&mut session, &a, &held), 201);
    let mut informed = copied(&a);
    sync(&mut session, &mut informed).unwrap();
    let mut b = pair(&mut session, &mut informed);
    rename(&mut a, item, "later");
    let store = &mut a.store;
    store
        .move_item_to_vault(work, item, personal, None)
        .unwrap();
    session
        .delete_vault(&mut b.client, &mut b.store, work, false)
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b));
    let record = a.store.item(personal, item).unwrap();
    let history = record.history().iter();
    let mut titles: Vec<_> = history
        .map(|revision| revision.item().unwrap().title().to_owned())
        .collect();
    titles.push(record.item().title().to_owned());
    assert!(titles.contains(&"later".to_owned()), "{titles:?}");
}

#[test]
fn an_edit_and_a_move_out_of_an_unconfirmed_vault_survive_its_deletion_elsewhere() {
    on_both(moved_out_of_an_unconfirmed_vault);
}

const EDITS: [(&str, Step, Same); 4] = [
    (
        "tags",
        |device, item| tag(device, item, &["new"]),
        |device, item| tags(device, item) == ["new"],
    ),
    (
        "favourite",
        |device, item| favour(device, item, true),
        favourite,
    ),
    (
        "folder",
        |device, item| {
            let edit = RecordEdit::Folder(Some(folder(device)));
            device.store.edit_item(device.vault, item, edit).unwrap();
        },
        |device, item| {
            let record = device.store.item(device.vault, item).unwrap();
            record.folder().is_some()
        },
    ),
    (
        "title",
        |device, item| rename(device, item, "new"),
        |device, item| title(device, item) == "new",
    ),
];

type Edits = (Step, Step, Step);

fn two_unanswered(h: &Harness, (sent, later, peer): Edits, lands: usize) -> (Device, ItemId) {
    let sent: [Edit<'_>; 2] = [&|_, _| {}, &sent];
    unanswered(h, &sent, (&later, &peer), (hold_first_upload, lands))
}

pub type Hold = fn(&mut Session<Wire<'_>>, &mut Device) -> HttpRequest;
pub type Edit<'a> = &'a dyn Fn(&mut Device, ItemId);

pub fn unanswered(
    h: &Harness,
    sent: &[Edit<'_>],
    (later, peer): (Edit<'_>, Edit<'_>),
    (hold, lands): (Hold, usize),
) -> (Device, ItemId) {
    let mut session = h.session();
    let mut a = registered(h, &mut session);
    let item = add_entry(&mut a, "first", SECRET);
    let mut held = Vec::new();
    for edit in sent {
        edit(&mut a, item);
        held.push(hold(&mut session, &mut a));
    }
    later(&mut a, item);
    assert_eq!(arrive(&mut session, &a, &held[lands]), 201);
    let mut informed = copied(&a);
    session
        .pull(&mut informed.client, &mut informed.store)
        .unwrap();
    let mut b = pair(&mut session, &mut informed);
    b.vault = a.vault;
    peer(&mut b, item);
    sync(&mut session, &mut b).unwrap();
    reopen(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b));
    (a, item)
}

fn every_edit_survives(lands: usize) {
    let survive = |h: &Harness, [sent, later, peer]: [usize; 3]| {
        let edits = [sent, later, peer].map(|n| EDITS[n]);
        let (a, item) = two_unanswered(h, (edits[0].1, edits[1].1, edits[2].1), lands);
        for (name, _, kept) in edits {
            let order = edits.map(|edit| edit.0);
            assert!(kept(&a, item), "{name} of {order:?}, upload {lands}");
        }
    };
    for x in 0..4 {
        for y in (0..4).filter(|y| *y != x) {
            let h = Harness::sqlite();
            for z in (0..4).filter(|z| ![x, y].contains(z)) {
                survive(&h, [x, y, z]);
            }
        }
    }
    if let Some(h) = Harness::postgres() {
        for x in 0..4 {
            survive(&h, [x, (x + 1) % 4, (x + 2) % 4]);
        }
    }
}

#[test]
fn every_edit_survives_when_the_first_of_two_unanswered_uploads_arrives() {
    every_edit_survives(0);
}

#[test]
fn every_edit_survives_when_the_second_of_two_unanswered_uploads_arrives() {
    every_edit_survives(1);
}

#[test]
fn a_title_changed_by_both_after_two_unanswered_uploads_is_kept_twice() {
    on_both(|h| {
        for lands in [0, 1] {
            let titled = |device: &mut Device, item| rename(device, item, "sent");
            let later = |device: &mut Device, item| rename(device, item, "later");
            let peer = |device: &mut Device, item| rename(device, item, "peer");
            let (a, item) = two_unanswered(h, (titled, later, peer), lands);
            let record = a.store.item(a.vault, item).unwrap();
            assert_eq!(record.item().title(), "peer", "{lands}");
            let history = record.history().iter();
            let mut titles = history.map(|kept| kept.item().unwrap().title().to_owned());
            assert!(titles.any(|title| title == "later"), "{lands}");
        }
    });
}

#[test]
fn the_place_the_trash_and_a_file_survive_two_unanswered_uploads() {
    on_both(|h| {
        for lands in [0, 1] {
            let more = |device: &mut Device, item| {
                add_entry(device, "more", SECRET);
                tag(device, item, &["sent"]);
            };
            let later = |device: &mut Device, item| {
                let (store, vault) = (&mut device.store, device.vault);
                let id = AttachmentId([7; 16]);
                let file = Attachment::new(id, "file.txt", 3, [9; 32], 11).unwrap();
                store
                    .edit_item(vault, item, RecordEdit::Attach(file))
                    .unwrap();
                store.reorder_item(vault, item, 1).unwrap();
                store.trash_item(vault, item).unwrap();
            };
            let peer = |device: &mut Device, item| favour(device, item, true);
            let (a, item) = two_unanswered(h, (more, later, peer), lands);
            let record = a.store.item(a.vault, item).unwrap();
            assert!(record.favourite().is_some(), "{lands}");
            assert!(record.trashed().is_some(), "{lands}");
            assert_eq!(record.attachments().len(), 1, "{lands}");
            let items = a.store.items(a.vault).unwrap();
            assert!(items[0].1.order() < record.order(), "{lands}");
        }
    });
}

#[test]
fn edits_after_two_unanswered_uploads_outlive_a_deletion_elsewhere() {
    on_both(|h| {
        for lands in [0, 1] {
            let tagged = |device: &mut Device, item| tag(device, item, &["sent"]);
            let later = |device: &mut Device, item| rename(device, item, "later");
            let (a, item) = two_unanswered(h, (tagged, later, delete), lands);
            assert_eq!(title(&a, item), "later", "{lands}");
            assert_eq!(tags(&a, item), ["sent"], "{lands}");
        }
    });
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Known {
    Answered,
    New,
    Changed,
    Pulled,
    Never,
    Moved,
    HalfMoved,
    HalfMovedUnanswered,
}

fn both_move(h: &Harness, (known, deleted, reversed): (Known, bool, bool)) {
    let case = format!("{known:?}, vault deleted {deleted}, reversed {reversed}");
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let mut vaults = [(); 2].map(|()| second_vault(&mut session, &mut a, &mut b));
    vaults.sort_unstable();
    if reversed {
        vaults.reverse();
    }
    let [between, work] = vaults;
    a.vault = work;
    let item = add_entry(&mut a, "first", SECRET);
    let move_to = |device: &mut Device, vault| {
        let from = std::mem::replace(&mut device.vault, vault);
        let moved = device.store.move_item_to_vault(from, item, vault, None);
        assert_eq!(moved, Ok(item), "{case}");
    };
    if known != Known::New {
        sync(&mut session, &mut a).unwrap();
        rename(&mut a, item, "sent");
        tag(&mut a, item, &["sent"]);
    }
    let half = matches!(known, Known::HalfMoved | Known::HalfMovedUnanswered);
    if half {
        move_to(&mut a, between);
    }
    match known {
        Known::Answered => sync(&mut session, &mut a).unwrap(),
        Known::Never => drop(hold_push(&mut session, &mut a)),
        Known::HalfMoved => {
            lose_all_after_one_push(&mut session);
            sync(&mut session, &mut a).unwrap_err();
            session.transport.intercept = None;
        }
        _ => push_without_reply(&mut session, &mut a),
    }
    rename(&mut a, item, "later");
    if known == Known::Pulled {
        session.pull(&mut a.client, &mut a.store).unwrap();
    }
    if known == Known::Moved {
        move_to(&mut a, between);
    }
    move_to(&mut a, personal);
    for (_, edit, _) in EDITS {
        edit(&mut a, item);
    }
    sync(&mut session, &mut b).unwrap();
    b.vault = if half { between } else { work };
    if known == Known::Never {
        favour(&mut b, item, true);
    }
    if deleted {
        session
            .delete_vault(&mut b.client, &mut b.store, b.vault, false)
            .unwrap();
    } else {
        move_to(&mut b, personal);
        sync(&mut session, &mut b).unwrap();
    }
    reopen(&mut a);
    for _ in 0..2 {
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
    }
    assert_eq!(everything(&a), everything(&b), "{case}");
    for (name, _, kept) in EDITS {
        assert!(kept(&a, item), "{case}, {name}");
    }
}

const KNOWN: [(Known, bool); 11] = [
    (Known::Answered, false),
    (Known::New, false),
    (Known::Changed, false),
    (Known::Pulled, false),
    (Known::Never, false),
    (Known::Moved, false),
    (Known::Moved, true),
    (Known::HalfMoved, false),
    (Known::HalfMoved, true),
    (Known::HalfMovedUnanswered, false),
    (Known::HalfMovedUnanswered, true),
];

#[test]
fn an_edit_survives_when_both_devices_move_the_item() {
    on_each(
        &KNOWN.map(|(known, reversed)| (known, false, reversed)),
        both_move,
    );
}

#[test]
fn an_edit_to_a_moved_item_survives_when_its_vault_is_deleted_elsewhere() {
    on_each(
        &KNOWN.map(|(known, reversed)| (known, true, reversed)),
        both_move,
    );
}

fn older_copy_moved(h: &Harness, (deleted, reversed): (bool, bool)) {
    let case = format!("vault deleted {deleted}, reversed {reversed}");
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let mut vaults = [(); 2].map(|()| second_vault(&mut session, &mut a, &mut b));
    vaults.sort_unstable();
    if reversed {
        vaults.reverse();
    }
    let [between, work] = vaults;
    a.vault = work;
    let item = add_entry(&mut a, "first", SECRET);
    sync(&mut session, &mut a).unwrap();
    rename(&mut a, item, "mine");
    let store = &mut a.store;
    store.move_item_to_vault(work, item, between, None).unwrap();
    lose_all_after_one_push(&mut session);
    sync(&mut session, &mut a).unwrap_err();
    session.transport.intercept = None;
    let store = &mut a.store;
    store
        .move_item_to_vault(between, item, personal, None)
        .unwrap();
    a.vault = personal;
    sync(&mut session, &mut b).unwrap();
    b.vault = work;
    rename(&mut b, item, "theirs");
    if deleted {
        session
            .delete_vault(&mut b.client, &mut b.store, work, false)
            .unwrap();
    } else {
        let store = &mut b.store;
        store
            .move_item_to_vault(work, item, personal, None)
            .unwrap();
        sync(&mut session, &mut b).unwrap();
    }
    reopen(&mut a);
    for _ in 0..2 {
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
    }
    assert_eq!(everything(&a), everything(&b), "{case}");
    assert_eq!(title(&a, item), "theirs", "{case}");
    let record = a.store.item(personal, item).unwrap();
    let older = record.history().iter();
    let mut titles = older.map(|older| older.item().unwrap().title().to_owned());
    assert!(titles.any(|title| title == "mine"), "{case}");
}

#[test]
fn a_title_stays_in_the_history_when_the_other_device_moves_the_older_copy() {
    let cases = [(false, false), (false, true), (true, false), (true, true)];
    on_each(&cases, older_copy_moved);
}

fn lose_replies_after(session: &mut Session<Wire<'_>>, answered: usize) {
    let mut pushes = 0;
    session.transport.tamper = Some(Box::new(move |request, response| {
        let push = request.method == HttpMethod::Post && request.url.ends_with("/commits");
        pushes += usize::from(push);
        if push && pushes > answered {
            return HttpResponse {
                status: 504,
                body: Vec::new(),
            };
        }
        response
    }));
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Taken {
    Older,
    Newer,
    NewerUnanswered,
    NewerNeverAnswered,
    OlderNothingArrived,
}

fn half_moved_on_both(
    h: &Harness,
    (taken, reversed): (Taken, bool),
    [mine, later, theirs]: [Edit<'_>; 3],
) -> (Device, ItemId) {
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let mut vaults = [(); 2].map(|()| second_vault(&mut session, &mut a, &mut b));
    vaults.sort_unstable();
    if reversed {
        vaults.reverse();
    }
    let [between, work] = vaults;
    a.vault = work;
    let item = add_entry(&mut a, "first", SECRET);
    sync(&mut session, &mut a).unwrap();
    mine(&mut a, item);
    let store = &mut a.store;
    store.move_item_to_vault(work, item, between, None).unwrap();
    match taken {
        Taken::Older | Taken::Newer => lose_all_after_one_push(&mut session),
        Taken::NewerUnanswered => lose_replies_after(&mut session, 1),
        Taken::NewerNeverAnswered => lose_replies_after(&mut session, 0),
        Taken::OlderNothingArrived => drop(answer_pushes(&mut session, 504, &[])),
    }
    sync(&mut session, &mut a).unwrap_err();
    session.transport.intercept = None;
    session.transport.tamper = None;
    let store = &mut a.store;
    store
        .move_item_to_vault(between, item, personal, None)
        .unwrap();
    a.vault = personal;
    later(&mut a, item);
    sync(&mut session, &mut b).unwrap();
    let older = matches!(taken, Taken::Older | Taken::OlderNothingArrived);
    b.vault = if older { work } else { between };
    theirs(&mut b, item);
    let from = std::mem::replace(&mut b.vault, personal);
    let store = &mut b.store;
    store
        .move_item_to_vault(from, item, personal, None)
        .unwrap();
    lose_all_after_one_push(&mut session);
    sync(&mut session, &mut b).unwrap_err();
    session.transport.intercept = None;
    for _ in 0..2 {
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
    }
    assert_eq!(everything(&a), everything(&b), "{taken:?}, {reversed}");
    (a, item)
}

#[test]
fn an_edit_survives_when_both_devices_only_moved_the_item_halfway() {
    let taken = [Taken::Older, Taken::Newer, Taken::NewerUnanswered];
    let both = [false, true];
    let cases =
        taken.map(|taken| both.map(|reversed| both.map(|renamed| (renamed, (taken, reversed)))));
    on_each(cases.as_flattened().as_flattened(), |h, case| {
        let (renamed, half) = case;
        let edits: [Edit<'_>; 3] = [
            &|a, item| {
                if renamed {
                    rename(a, item, "mine");
                    rename(a, item, "first");
                }
                tag(a, item, &["mine"]);
                favour(a, item, true);
            },
            &|a, item| tag(a, item, &["later"]),
            &|b, item| rename(b, item, "theirs"),
        ];
        let (a, item) = half_moved_on_both(h, half, edits);
        assert_eq!(title(&a, item), "theirs", "{case:?}");
        assert_eq!(tags(&a, item), ["later"], "{case:?}");
        assert!(favourite(&a, item), "{case:?}");
    });
}

#[test]
fn a_title_survives_when_the_older_copy_is_edited_and_moved_halfway() {
    let cases = [(Taken::Older, false), (Taken::Older, true)];
    on_each(&cases, |h, case| {
        let edits: [Edit<'_>; 3] = [
            &|a, item| {
                rename(a, item, "mine");
                tag(a, item, &["mine"]);
            },
            &|_, _| {},
            &|b, item| {
                rename(b, item, "theirs");
                tag(b, item, &["theirs"]);
            },
        ];
        let (a, item) = half_moved_on_both(h, case, edits);
        let record = a.store.item(a.vault, item).unwrap();
        let older = record.history().iter();
        let mut titles: Vec<_> = older
            .map(|older| older.item().unwrap().title().to_owned())
            .collect();
        titles.push(title(&a, item));
        for kept in ["mine", "theirs"] {
            assert!(titles.contains(&kept.to_owned()), "{case:?}, {titles:?}");
        }
    });
}

#[test]
fn values_removed_from_the_newer_copy_stay_removed_after_half_a_move() {
    let cases = [(Taken::Newer, false), (Taken::Newer, true)];
    on_each(&cases, |h, case| {
        let edits: [Edit<'_>; 3] = [
            &|a, item| {
                rename(a, item, "mine");
                tag(a, item, &["mine"]);
                favour(a, item, true);
            },
            &|_, _| {},
            &|b, item| {
                rename(b, item, "theirs");
                tag(b, item, &[]);
                favour(b, item, false);
            },
        ];
        let (a, item) = half_moved_on_both(h, case, edits);
        assert_eq!(title(&a, item), "theirs", "{case:?}");
        assert!(tags(&a, item).is_empty(), "{case:?}");
        assert!(!favourite(&a, item), "{case:?}");
    });
}

fn edits_outlive_half_a_move(h: &Harness, case: (Taken, bool)) {
    let edits: [Edit<'_>; 3] = [
        &|a, item| {
            favour(a, item, true);
            tag(a, item, &["mine"]);
            rename(a, item, "mine");
        },
        &|a, item| tag(a, item, &["later"]),
        &|b, item| rename(b, item, "theirs"),
    ];
    let (a, item) = half_moved_on_both(h, case, edits);
    assert_eq!(title(&a, item), "theirs", "{case:?}");
    assert_eq!(tags(&a, item), ["later"], "{case:?}");
    assert!(favourite(&a, item), "{case:?}");
    let record = a.store.item(a.vault, item).unwrap();
    let older = record.history().iter();
    let mut titles = older.map(|older| older.item().unwrap().title().to_owned());
    assert!(titles.any(|title| title == "mine"), "{case:?}");
}

#[test]
fn a_later_edit_survives_while_the_vault_the_item_left_still_holds_it() {
    let taken = Taken::NewerNeverAnswered;
    on_each(&[(taken, false), (taken, true)], edits_outlive_half_a_move);
}

#[test]
fn every_edit_survives_when_no_upload_of_the_first_move_arrived() {
    let taken = Taken::OlderNothingArrived;
    on_each(&[(taken, false), (taken, true)], edits_outlive_half_a_move);
}

fn edited_between_two_moves(h: &Harness, (left, halfway, reversed): (bool, bool, bool)) {
    let case = format!("left the first vault {left}, halfway {halfway}, reversed {reversed}");
    let theirs: &[&str] = if halfway { &["theirs"] } else { &[] };
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let mut vaults = [(); 2].map(|()| second_vault(&mut session, &mut a, &mut b));
    vaults.sort_unstable();
    if reversed {
        vaults.reverse();
    }
    let [between, work] = vaults;
    a.vault = work;
    let item = add_entry(&mut a, "first", SECRET);
    sync(&mut session, &mut a).unwrap();
    tag(&mut a, item, &["mine"]);
    let store = &mut a.store;
    store.move_item_to_vault(work, item, between, None).unwrap();
    if left {
        lose_replies_after(&mut session, 1);
    } else {
        lose_all_after_one_push(&mut session);
    }
    sync(&mut session, &mut a).unwrap_err();
    session.transport.intercept = None;
    session.transport.tamper = None;
    sync(&mut session, &mut b).unwrap();
    b.vault = between;
    tag(&mut b, item, theirs);
    for device in [&mut b, &mut a] {
        let store = &mut device.store;
        store
            .move_item_to_vault(between, item, personal, None)
            .unwrap();
        device.vault = personal;
    }
    if halfway {
        lose_all_after_one_push(&mut session);
    }
    assert_eq!(sync(&mut session, &mut b).is_err(), halfway, "{case}");
    session.transport.intercept = None;
    reopen(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b), "{case}");
    assert_eq!(tags(&a, item), theirs, "{case}");
}

#[test]
fn an_edit_elsewhere_survives_when_the_item_only_moved_on_here() {
    let states = [(false, false), (false, true), (true, false)];
    let cases =
        states.map(|(left, halfway)| [false, true].map(|reversed| (left, halfway, reversed)));
    on_each(cases.as_flattened(), edited_between_two_moves);
}

fn trash_state_of_a_moved_item(h: &Harness, (before, after, arrives): (bool, bool, bool)) {
    let case = format!("trashed before {before}, after {after}, arrives {arrives}");
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let work = second_vault(&mut session, &mut a, &mut b);
    a.vault = work;
    let item = add_entry(&mut a, "first", SECRET);
    let set_trashed = |device: &mut Device, trashed| {
        let (store, vault) = (&mut device.store, device.vault);
        if store.item(vault, item).unwrap().trashed().is_some() == trashed {
            return;
        }
        let changed = if trashed {
            store.trash_item(vault, item)
        } else {
            store.restore_item(vault, item)
        };
        changed.unwrap();
    };
    set_trashed(&mut a, before);
    sync(&mut session, &mut a).unwrap();
    set_trashed(&mut a, !before);
    if arrives {
        push_without_reply(&mut session, &mut a);
    } else {
        hold_push(&mut session, &mut a);
    }
    set_trashed(&mut a, false);
    let store = &mut a.store;
    store
        .move_item_to_vault(work, item, personal, None)
        .unwrap();
    a.vault = personal;
    set_trashed(&mut a, after);
    sync(&mut session, &mut b).unwrap();
    session
        .delete_vault(&mut b.client, &mut b.store, work, false)
        .unwrap();
    reopen(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b), "{case}");
    let record = a.store.item(personal, item).unwrap();
    assert_eq!(record.trashed().is_some(), after, "{case}");
}

#[test]
fn a_moved_item_keeps_its_trash_state_when_its_vault_is_deleted_elsewhere() {
    let both = [false, true];
    let states = both.map(|before| both.map(|after| both.map(|arrives| (before, after, arrives))));
    on_each(
        states.as_flattened().as_flattened(),
        trash_state_of_a_moved_item,
    );
}

#[test]
fn a_vault_is_pushed_while_another_one_landed_unnoticed() {
    on_both(|h| {
        for landed in [0, 1] {
            let mut session = h.session();
            let mut a = registered_device(h, &mut session, &h.owner(), |store| {
                store.create_vault("Work").unwrap();
            });
            let vaults: Vec<_> = a.store.vaults().into_iter().map(|(id, _)| id).collect();
            let pushes = answer_pushes(&mut session, 504, &[]);
            let (client, store) = (&mut a.client, &mut a.store);
            session
                .push_vault(client, store, vaults[landed])
                .unwrap_err();
            session.transport.intercept = None;
            assert_eq!(arrive(&mut session, &a, &pushes.take()[0]), 201);
            let (client, store) = (&mut a.client, &mut a.store);
            let pushed = session.push_vault(client, store, vaults[1 - landed]);
            assert_eq!(pushed, Ok(false));
            for vault in &vaults {
                assert!(a.client.latest_receipt(*vault).is_some());
            }
            a.vault = vaults[1 - landed];
            let item = add_entry(&mut a, "later", SECRET);
            assert_shared(&mut session, &mut a, item, "landed unnoticed");
        }
    });
}
