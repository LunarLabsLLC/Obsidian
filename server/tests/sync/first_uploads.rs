use std::cell::RefCell;
use std::rc::Rc;

use super::crossing_changes::everything;
use super::epochs::{reopen, rotate_keys};
use super::kept_originals::{
    ON_TOP, Same, Step, delete, favour, favourite, on_both, tag, tags, title,
};
use super::late_pushes::{answer_pushes, arrive, copied, refusal};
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
