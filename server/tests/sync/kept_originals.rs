use super::crossing_changes::{everything, second_vault};
use super::epochs::{reopen, rotate_keys};
use super::late_pushes::{arrive, hold_push};
use super::lost_replies::push_without_reply;
use super::*;

pub type Step = fn(&mut Device, ItemId);
pub type Check = fn(&Device, ItemId, &str);

pub fn on_both(run: fn(&Harness)) {
    run(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        run(&h);
    }
}

pub fn tag(device: &mut Device, item: ItemId, tags: &[&str]) {
    let edit = RecordEdit::Tags(tags.iter().map(|tag| (*tag).to_owned()).collect());
    device.store.edit_item(device.vault, item, edit).unwrap();
}

pub fn favour(device: &mut Device, item: ItemId, favourite: bool) {
    let vault = device.vault;
    device.store.set_favourite(vault, item, favourite).unwrap();
}

pub fn delete(device: &mut Device, item: ItemId) {
    device.store.trash_item(device.vault, item).unwrap();
    device.store.delete_forever(device.vault, item).unwrap();
}

fn rename_shared_folder(device: &mut Device, name: &str) {
    let shared = folder(device);
    device
        .store
        .rename_folder(device.vault, shared, name)
        .unwrap();
}

pub fn title(device: &Device, item: ItemId) -> String {
    let record = device.store.item(device.vault, item).unwrap();
    record.item().title().to_owned()
}

pub fn tags(device: &Device, item: ItemId) -> Vec<String> {
    let record = device.store.item(device.vault, item).unwrap();
    record.tags().to_vec()
}

pub fn favourite(device: &Device, item: ItemId) -> bool {
    let record = device.store.item(device.vault, item).unwrap();
    record.favourite().is_some()
}

pub const LATER: [(&str, Step, Step, Check); 8] = [
    (
        "deleted",
        |device, item| rename(device, item, "sent"),
        delete,
        |device, item, case| assert!(device.store.item(device.vault, item).is_err(), "{case}"),
    ),
    (
        "title changed back",
        |device, item| rename(device, item, "sent"),
        |device, item| rename(device, item, "first"),
        |device, item, case| assert_eq!(title(device, item), "first", "{case}"),
    ),
    (
        "tags changed back",
        |device, item| tag(device, item, &["sent"]),
        |device, item| tag(device, item, &[]),
        |device, item, case| assert!(tags(device, item).is_empty(), "{case}"),
    ),
    (
        "tags changed again",
        |device, item| tag(device, item, &["sent"]),
        |device, item| tag(device, item, &["later"]),
        |device, item, case| assert_eq!(tags(device, item), ["later"], "{case}"),
    ),
    (
        "favourite removed again",
        |device, item| favour(device, item, true),
        |device, item| favour(device, item, false),
        |device, item, case| assert!(!favourite(device, item), "{case}"),
    ),
    (
        "restored from the trash",
        |device, item| device.store.trash_item(device.vault, item).unwrap(),
        |device, item| device.store.restore_item(device.vault, item).unwrap(),
        |device, item, case| {
            let record = device.store.item(device.vault, item).unwrap();
            assert!(record.trashed().is_none(), "{case}");
        },
    ),
    (
        "vault name changed back",
        |device, _| device.store.rename_vault(device.vault, "Sent").unwrap(),
        |device, _| device.store.rename_vault(device.vault, "First").unwrap(),
        |device, _, case| {
            let vault = device.store.vault(device.vault).unwrap();
            assert_eq!(vault.name(), "First", "{case}");
        },
    ),
    (
        "folder name changed back",
        |device, _| rename_shared_folder(device, "Sent"),
        |device, _| rename_shared_folder(device, "First"),
        |device, _, case| {
            let folders = device.store.folders(device.vault).unwrap();
            assert_eq!(folders[0].1.name(), "First", "{case}");
        },
    ),
];

fn later_changes_survive(h: &Harness) {
    for (pulled, peer) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut session, mut a, mut b) = two_devices(h);
        a.store.rename_vault(a.vault, "First").unwrap();
        rename_shared_folder(&mut a, "First");
        for (name, sent, later, check) in LATER {
            let context = format!("{name}, pulled {pulled}, peer {peer}");
            let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
            sync(&mut session, &mut a).unwrap();
            sync(&mut session, &mut b).unwrap();
            sent(&mut a, item);
            push_without_reply(&mut session, &mut a);
            later(&mut a, item);
            add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
            if pulled {
                session.pull(&mut a.client, &mut a.store).unwrap();
            }
            if peer {
                sync(&mut session, &mut b).unwrap();
                add_entry(&mut b, "peer", "JBSWY3DPEHPK3PXP");
                sync(&mut session, &mut b).unwrap();
            }
            session.pull(&mut a.client, &mut a.store).unwrap();
            reopen(&mut a);
            sync(&mut session, &mut a).unwrap();
            sync(&mut session, &mut b).unwrap();
            assert_eq!(everything(&a), everything(&b), "{context}");
            check(&a, item, &context);
        }
    }
}

#[test]
fn a_change_made_after_a_lost_answer_is_not_undone() {
    on_both(later_changes_survive);
}

#[test]
fn a_folder_deleted_on_both_devices_stays_deleted() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    rename_shared_folder(&mut b, "Renamed");
    sync(&mut session, &mut b).unwrap();
    for device in [&mut b, &mut a] {
        let shared = folder(device);
        device.store.delete_folder(device.vault, shared).unwrap();
    }
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    assert!(a.store.folders(a.vault).unwrap().is_empty());
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b));
}

pub const ON_TOP: [(&str, Step, Step, Step, Check); 6] = [
    (
        "title changed back",
        |device, item| rename(device, item, "sent"),
        |device, item| rename(device, item, "first"),
        |device, item| favour(device, item, true),
        |device, item, case| {
            assert_eq!(title(device, item), "first", "{case}");
            assert!(favourite(device, item), "{case}");
        },
    ),
    (
        "tags changed again",
        |device, item| tag(device, item, &["sent"]),
        |device, item| tag(device, item, &["later"]),
        |device, item| rename(device, item, "peer"),
        |device, item, case| {
            assert_eq!(tags(device, item), ["later"], "{case}");
            assert_eq!(title(device, item), "peer", "{case}");
        },
    ),
    (
        "sent value undone by the other device",
        |device, item| favour(device, item, true),
        |device, item| tag(device, item, &["later"]),
        |device, item| favour(device, item, false),
        |device, item, case| {
            assert_eq!(tags(device, item), ["later"], "{case}");
            assert!(!favourite(device, item), "{case}");
        },
    ),
    (
        "same field changed by both",
        |device, item| rename(device, item, "sent"),
        |device, item| rename(device, item, "later"),
        |device, item| rename(device, item, "peer"),
        |device, item, case| assert_eq!(title(device, item), "peer", "{case}"),
    ),
    (
        "deleted here and edited there",
        |device, item| rename(device, item, "sent"),
        delete,
        |device, item| favour(device, item, true),
        |device, item, case| {
            assert_eq!(title(device, item), "sent", "{case}");
            assert!(favourite(device, item), "{case}");
        },
    ),
    (
        "deleted here and changed back there",
        |device, item| rename(device, item, "sent"),
        delete,
        |device, item| {
            favour(device, item, true);
            favour(device, item, false);
        },
        |device, item, case| assert!(device.store.item(device.vault, item).is_err(), "{case}"),
    ),
];

type Ending = fn(&mut Session<Wire<'_>>, &mut Device, &mut Device);

const ENDINGS: [(&str, Ending); 4] = [
    ("synced", |_, _, _| {}),
    ("reopened", |_, a, _| reopen(a)),
    ("keys changed there", |session, _, b| {
        rotate_keys(session, b)
    }),
    ("keys changed here", |session, a, _| rotate_keys(session, a)),
];

#[derive(Clone, Copy, Debug)]
enum Arrival {
    AtOnce,
    Late,
}

fn send_unanswered(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    arrival: Arrival,
) -> Option<HttpRequest> {
    match arrival {
        Arrival::AtOnce => push_without_reply(session, device),
        Arrival::Late => return Some(hold_push(session, device)),
    }
    None
}

fn edits_on_top_merge(h: &Harness, arrival: Arrival, pulled: bool, new: bool) {
    let (mut session, mut a, mut b) = two_devices(h);
    for (ending, end) in ENDINGS {
        for (name, sent, later, peer, check) in ON_TOP {
            let context = format!("{name}, {ending}, {arrival:?}, pulled {pulled}, new {new}");
            let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
            if !new {
                sync(&mut session, &mut a).unwrap();
            }
            sent(&mut a, item);
            let held = send_unanswered(&mut session, &mut a, arrival);
            later(&mut a, item);
            add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
            if pulled {
                session.pull(&mut a.client, &mut a.store).unwrap();
            }
            if let Some(held) = held {
                assert_eq!(arrive(&mut session, &a, &held), 200, "{context}");
            }
            sync(&mut session, &mut b).unwrap();
            peer(&mut b, item);
            sync(&mut session, &mut b).unwrap();
            end(&mut session, &mut a, &mut b);
            sync(&mut session, &mut a).unwrap();
            sync(&mut session, &mut b).unwrap();
            assert_eq!(everything(&a), everything(&b), "{context}");
            check(&a, item, &context);
        }
    }
}

#[test]
fn an_edit_elsewhere_on_top_of_a_sent_one_merges_with_the_later_change() {
    on_both(|h| edits_on_top_merge(h, Arrival::AtOnce, true, false));
}

#[test]
fn an_edit_elsewhere_that_arrives_with_the_sent_one_merges_with_the_later_change() {
    on_both(|h| edits_on_top_merge(h, Arrival::AtOnce, false, false));
}

#[test]
fn an_edit_elsewhere_of_an_item_never_confirmed_merges_with_the_later_change() {
    on_both(|h| edits_on_top_merge(h, Arrival::AtOnce, false, true));
}

#[test]
fn an_edit_elsewhere_on_top_of_a_push_that_arrives_late_merges_with_the_later_change() {
    on_both(|h| edits_on_top_merge(h, Arrival::Late, true, false));
}

#[test]
fn an_edit_elsewhere_on_top_of_a_late_new_item_merges_with_the_later_change() {
    on_both(|h| edits_on_top_merge(h, Arrival::Late, true, true));
}

pub type Same = fn(&Device, ItemId) -> bool;

const UNDONE_THERE: [(&str, Step, Step, Same); 4] = [
    (
        "favourite removed there",
        |device, item| favour(device, item, true),
        |device, item| favour(device, item, false),
        |device, item| !favourite(device, item),
    ),
    (
        "title changed back there",
        |device, item| rename(device, item, "sent"),
        |device, item| rename(device, item, "first"),
        |device, item| title(device, item) == "first",
    ),
    (
        "restored there",
        |device, item| device.store.trash_item(device.vault, item).unwrap(),
        |device, item| device.store.restore_item(device.vault, item).unwrap(),
        |device, item| {
            let record = device.store.item(device.vault, item).unwrap();
            record.trashed().is_none()
        },
    ),
    (
        "deleted there",
        |device, item| rename(device, item, "sent"),
        delete,
        |device, item| device.store.item(device.vault, item).is_err(),
    ),
];

fn undone_there_stays_undone(h: &Harness, arrival: Arrival) {
    let (mut session, mut a, mut b) = two_devices(h);
    for (name, sent, undone, check) in UNDONE_THERE {
        let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut a).unwrap();
        sent(&mut a, item);
        let held = send_unanswered(&mut session, &mut a, arrival);
        add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
        if let Some(held) = held {
            session.pull(&mut a.client, &mut a.store).unwrap();
            assert_eq!(arrive(&mut session, &a, &held), 200, "{name}");
        }
        sync(&mut session, &mut b).unwrap();
        undone(&mut b, item);
        sync(&mut session, &mut b).unwrap();
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(everything(&a), everything(&b), "{name}");
        assert!(check(&a, item), "{name}");
    }
}

#[test]
fn a_sent_edit_undone_elsewhere_stays_undone_while_other_items_wait() {
    on_both(|h| undone_there_stays_undone(h, Arrival::AtOnce));
}

#[test]
fn a_late_edit_undone_elsewhere_stays_undone_while_other_items_wait() {
    on_both(|h| undone_there_stays_undone(h, Arrival::Late));
}

fn items_moved_back_stay(h: &Harness) {
    let (mut session, mut a, mut b) = two_devices(h);
    let work = second_vault(&mut session, &mut a, &mut b);
    let vault = a.vault;
    for peer in [false, true] {
        let first = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
        let second = add_entry(&mut a, "second", "JBSWY3DPEHPK3PXP");
        let store = &mut a.store;
        store.move_item_to_vault(vault, second, work, None).unwrap();
        sync(&mut session, &mut a).unwrap();
        let homes = [(first, vault, work), (second, work, vault)];
        for (item, home, away) in homes {
            a.store.move_item_to_vault(home, item, away, None).unwrap();
        }
        push_without_reply(&mut session, &mut a);
        for (item, home, away) in homes {
            a.store.move_item_to_vault(away, item, home, None).unwrap();
        }
        for home in [vault, work] {
            a.vault = home;
            add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
        }
        a.vault = vault;
        session.pull(&mut a.client, &mut a.store).unwrap();
        for (item, home, _) in homes {
            a.store
                .show_finding(home, item, obsidian_vault::Check::Weak)
                .unwrap();
        }
        if peer {
            sync(&mut session, &mut b).unwrap();
            for home in [vault, work] {
                b.vault = home;
                add_entry(&mut b, "peer", "JBSWY3DPEHPK3PXP");
            }
            b.vault = vault;
            sync(&mut session, &mut b).unwrap();
        }
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(everything(&a), everything(&b), "peer {peer}");
        for (item, home, away) in homes {
            assert!(a.store.item(home, item).is_ok(), "peer {peer}");
            assert!(a.store.item(away, item).is_err(), "peer {peer}");
        }
    }
}

#[test]
fn an_item_moved_back_after_a_lost_answer_stays() {
    on_both(items_moved_back_stay);
}

fn moved_out_of_a_deleted_vault(h: &Harness, moved_first: bool, into_trash: bool) {
    let case = format!("moved first {moved_first}, into trash {into_trash}");
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let work = second_vault(&mut session, &mut a, &mut b);
    (a.vault, b.vault) = (work, work);
    let item = add_entry(&mut a, "old", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    for step in [moved_first, !moved_first] {
        if step {
            let store = &mut a.store;
            store
                .move_item_to_vault(work, item, personal, None)
                .unwrap();
            a.vault = personal;
        } else {
            rename(&mut a, item, "new");
            tag(&mut a, item, &["mine"]);
        }
    }
    favour(&mut b, item, true);
    session
        .delete_vault(&mut b.client, &mut b.store, work, into_trash)
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b), "{case}");
    let shown = a.store.items(personal).unwrap().len();
    assert_eq!(shown, usize::from(!into_trash), "{case}");
    assert_eq!(title(&a, item), "new", "{case}");
    assert_eq!(tags(&a, item), ["mine"], "{case}");
    let record = a.store.item(personal, item).unwrap();
    assert!(record.favourite().is_some(), "{case}");
    assert_eq!(record.trashed().is_some(), into_trash, "{case}");
}

#[test]
fn an_edit_to_an_item_moved_out_of_a_vault_survives_its_deletion_elsewhere() {
    on_both(|h| {
        for moved_first in [false, true] {
            for into_trash in [false, true] {
                moved_out_of_a_deleted_vault(h, moved_first, into_trash);
            }
        }
    });
}

fn moved_back_elsewhere_stays(h: &Harness) {
    let (mut session, mut a, mut b) = two_devices(h);
    let work = second_vault(&mut session, &mut a, &mut b);
    let (home, away) = (a.vault.max(work), a.vault.min(work));
    (a.vault, b.vault) = (home, home);
    let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    a.store.move_item_to_vault(home, item, away, None).unwrap();
    for _ in [away, home] {
        push_without_reply(&mut session, &mut a);
    }
    add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut b).unwrap();
    b.store.move_item_to_vault(away, item, home, None).unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b));
    assert!(a.store.item(home, item).is_ok());
    assert!(a.store.item(away, item).is_err());
}

#[test]
fn an_item_moved_back_elsewhere_after_a_lost_answer_stays() {
    on_both(moved_back_elsewhere_stays);
}
