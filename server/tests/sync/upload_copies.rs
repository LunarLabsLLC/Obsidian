use std::cell::RefCell;
use std::rc::Rc;

use super::epochs::reopen;
use super::first_uploads::{
    Edit, Hold, assert_shared, hold_first_upload, on_each, registered, unanswered,
};
use super::kept_originals::{favour, favourite, on_both, tag, tags, title};
use super::late_pushes::{answer_pushes, arrive, copied, error_body, refusal};
use super::*;
use obsidian_model::{Item, ItemKind};

const SECRET: &str = "JBSWY3DPEHPK3PXP";
const LIMIT: usize = 8;

type Field = (
    fn(&mut Device, ItemId, usize),
    fn(&Device, ItemId) -> String,
);

const TAGS: Field = (
    |device, item, n| tag(device, item, &[&n.to_string()]),
    |device, item| tags(device, item).concat(),
);
const FAVOURITE: Field = (
    |device, item, n| favour(device, item, n % 2 == 1),
    |device, item| favourite(device, item).to_string(),
);
const FOLDER: Field = (
    |device, item, n| {
        let folders = device.store.folders(device.vault).unwrap();
        let named =
            |(_, folder): &&(ItemId, &obsidian_vault::Folder)| folder.name() == n.to_string();
        let chosen = folders.iter().find(named).unwrap().0;
        let edit = RecordEdit::Folder(Some(chosen));
        device.store.edit_item(device.vault, item, edit).unwrap();
    },
    |device, item| {
        let record = device.store.item(device.vault, item).unwrap();
        let folders = device.store.folders(device.vault).unwrap();
        let chosen = folders.iter().find(|(id, _)| record.folder() == Some(*id));
        chosen.unwrap().1.name().to_owned()
    },
);
const POSITION: Field = (
    |device, item, n| device.store.reorder_item(device.vault, item, n).unwrap(),
    |device, item| {
        let record = device.store.item(device.vault, item).unwrap();
        record.order().to_string()
    },
);
const TRASH: Field = (
    |device, item, n| {
        let (store, vault) = (&mut device.store, device.vault);
        let trashed = store.item(vault, item).unwrap().trashed().is_some();
        match (trashed, n % 2 == 1) {
            (false, true) => store.trash_item(vault, item).unwrap(),
            (true, false) => store.restore_item(vault, item).unwrap(),
            _ => {}
        }
    },
    |device, item| {
        let record = device.store.item(device.vault, item).unwrap();
        record.trashed().is_some().to_string()
    },
);

fn the_newer_change_wins(h: &Harness, (set, read): Field, hold: Hold) {
    for lands in 0..3 {
        let first = |device: &mut Device, item| {
            for n in 0..8 {
                let name = n.to_string();
                device
                    .store
                    .create_folder(device.vault, &name, None)
                    .unwrap();
                add_entry(device, &name, SECRET);
            }
            set(device, item, 0);
        };
        let second = |device: &mut Device, item| set(device, item, 1);
        let third = |device: &mut Device, item| set(device, item, 2);
        let later = |device: &mut Device, item| {
            rename(device, item, "later");
            set(device, item, lands + 4);
        };
        let chosen = RefCell::new(String::new());
        let peer = |device: &mut Device, item| {
            let before = read(device, item);
            set(device, item, lands + 3);
            chosen.replace(read(device, item));
            assert_ne!(*chosen.borrow(), before, "{lands}");
        };
        let sent: [Edit<'_>; 3] = [&first, &second, &third];
        let (a, item) = unanswered(h, &sent, (&later, &peer), (hold, lands));
        assert_eq!(read(&a, item), *chosen.borrow(), "{lands}");
        assert_eq!(title(&a, item), "later", "{lands}");
    }
}

#[test]
fn newer_tags_win_after_three_unanswered_uploads() {
    on_both(|h| the_newer_change_wins(h, TAGS, hold_first_upload));
}

#[test]
fn a_newer_favourite_wins_after_three_unanswered_uploads() {
    on_both(|h| the_newer_change_wins(h, FAVOURITE, hold_first_upload));
}

#[test]
fn a_newer_folder_wins_after_three_unanswered_uploads() {
    on_both(|h| the_newer_change_wins(h, FOLDER, hold_first_upload));
}

#[test]
fn a_newer_position_wins_after_three_unanswered_uploads() {
    on_both(|h| the_newer_change_wins(h, POSITION, hold_first_upload));
}

#[test]
fn a_newer_trash_state_wins_after_three_unanswered_uploads() {
    on_both(|h| the_newer_change_wins(h, TRASH, hold_first_upload));
}

fn stop_while_sending(session: &mut Session<Wire<'_>>, device: &mut Device) -> HttpRequest {
    let left = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&left);
    let files = device._dir.0.clone();
    session.transport.intercept = Some(Box::new(move |request| {
        if request.method != HttpMethod::Post || !request.url.ends_with("/commits") {
            return None;
        }
        let dir = Dir(temp_dir());
        for file in std::fs::read_dir(&files).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), dir.0.join(file.file_name())).unwrap();
        }
        kept.replace(Some((dir, request.clone())));
        Some(HttpResponse {
            status: 504,
            body: Vec::new(),
        })
    }));
    let lost = session.push(&mut device.client, &mut device.store);
    assert_eq!(lost, refusal(504, &None));
    session.transport.intercept = None;
    let (dir, request) = left.take().unwrap();
    let path = dir.0.join("vault.sqlite");
    device.store = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    device.client = Client::open(&device.store).unwrap();
    device._dir = dir;
    request
}

#[test]
fn a_crash_between_storing_and_sending_keeps_every_copy() {
    on_each(&[TAGS, FAVOURITE, FOLDER, POSITION, TRASH], |h, field| {
        the_newer_change_wins(h, field, stop_while_sending)
    });
}

fn unanswered_until_the_limit(
    session: &mut Session<Wire<'_>>,
    a: &mut Device,
    item: ItemId,
) -> Vec<HttpRequest> {
    let mut held = Vec::new();
    for n in 0..LIMIT {
        held.push(hold_first_upload(session, a));
        tag(a, item, &[&n.to_string()]);
    }
    let pushes = answer_pushes(session, 504, &[]);
    for n in 0..3 {
        let waits = session.push(&mut a.client, &mut a.store);
        assert_eq!(waits, Err(SessionError::Contended));
        assert_eq!(sync(session, a), Err(SessionError::Contended));
        tag(a, item, &[&format!("waiting{n}")]);
    }
    assert_eq!(pushes.borrow().len(), 0);
    session.transport.intercept = None;
    held
}

#[test]
fn at_the_limit_nothing_is_sent_until_one_upload_arrives() {
    on_both(|h| {
        for lands in [0, 3, LIMIT - 1] {
            let mut session = h.session();
            let mut a = registered(h, &mut session);
            let item = add_entry(&mut a, "first", SECRET);
            let held = unanswered_until_the_limit(&mut session, &mut a, item);
            assert_eq!(arrive(&mut session, &a, &held[lands]), 201);
            let mut informed = copied(&a);
            let (client, store) = (&mut informed.client, &mut informed.store);
            session.pull(client, store).unwrap();
            let mut b = pair(&mut session, &mut informed);
            b.vault = a.vault;
            tag(&mut b, item, &["peer"]);
            sync(&mut session, &mut b).unwrap();
            rename(&mut a, item, "later");
            sync(&mut session, &mut a).unwrap();
            assert_eq!(tags(&a, item), ["peer"], "{lands}");
            assert_eq!(title(&a, item), "later", "{lands}");
        }
    });
}

#[test]
fn the_first_arrival_removes_every_copy() {
    on_both(|h| {
        let mut session = h.session();
        let mut a = registered(h, &mut session);
        let item = add_entry(&mut a, "first", SECRET);
        let held = unanswered_until_the_limit(&mut session, &mut a, item);
        assert_eq!(arrive(&mut session, &a, &held[0]), 201);
        let pushes = answer_pushes(&mut session, 504, &[]);
        for n in 1..4 {
            assert_eq!(sync(&mut session, &mut a), refusal(504, &None), "{n}");
            assert_eq!(pushes.borrow().len(), n);
            tag(&mut a, item, &[&format!("again{n}")]);
        }
        session.transport.intercept = None;
        sync(&mut session, &mut a).unwrap();
        assert_shared(&mut session, &mut a, item, "first arrival");
    });
}

#[test]
fn at_the_limit_uploads_go_on_once_nothing_sent_can_arrive() {
    on_both(|h| {
        let mut session = h.session();
        let mut a = registered(h, &mut session);
        let item = add_entry(&mut a, "first", SECRET);
        unanswered_until_the_limit(&mut session, &mut a, item);
        assert_eq!(a.store.awaits_first_upload(a.vault, 0), Ok(true));
        tag(&mut a, item, &["last"]);
        sync(&mut session, &mut a).unwrap();
        assert_eq!(tags(&a, item), ["last"]);
        assert_shared(&mut session, &mut a, item, "limit");
    });
}

#[test]
fn refused_uploads_never_reach_the_limit() {
    on_both(|h| {
        let full = Some(SyncErrorCode::QuotaExceeded);
        let mut session = h.session();
        let mut a = registered(h, &mut session);
        let item = add_entry(&mut a, "first", SECRET);
        let held = hold_first_upload(&mut session, &mut a);
        for n in 0..=LIMIT {
            tag(&mut a, item, &[&n.to_string()]);
            answer_pushes(&mut session, 413, &error_body(&full));
            assert_eq!(sync(&mut session, &mut a), refusal(413, &full), "{n}");
            session.transport.intercept = None;
        }
        assert_eq!(arrive(&mut session, &a, &held), 201);
        sync(&mut session, &mut a).unwrap();
        assert_eq!(tags(&a, item), [LIMIT.to_string()]);
        assert_shared(&mut session, &mut a, item, "refused");
    });
}

#[test]
fn an_item_from_before_sync_keeps_the_newer_tag() {
    on_both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let mut early = None;
        let mut a = registered_device(h, &mut session, &owner, |store| {
            let item = Item::new(ItemKind::Login, "early").unwrap();
            early = Some(store.add_item(store.personal_vault(), item).unwrap());
        });
        let item = early.unwrap();
        let held = hold_first_upload(&mut session, &mut a);
        assert_eq!(arrive(&mut session, &a, &held), 201);
        newer_tag_elsewhere(&mut session, &mut a, item);
    });
}

fn newer_tag_elsewhere(session: &mut Session<Wire<'_>>, a: &mut Device, item: ItemId) {
    let mut informed = copied(a);
    let (client, store) = (&mut informed.client, &mut informed.store);
    session.pull(client, store).unwrap();
    let mut b = pair(session, &mut informed);
    b.vault = a.vault;
    tag(a, item, &["older"]);
    rename(a, item, "later");
    tag(&mut b, item, &["newer"]);
    sync(session, &mut b).unwrap();
    sync(session, a).unwrap();
    assert_eq!(tags(a, item), ["newer"]);
    assert_eq!(title(a, item), "later");
}

#[test]
fn a_refusal_from_a_proxy_keeps_the_copy_of_a_stored_upload() {
    on_each(&[403, 404, 413], |h, status| {
        let mut session = h.session();
        let mut a = registered(h, &mut session);
        let item = add_entry(&mut a, "first", SECRET);
        tag(&mut a, item, &["sent"]);
        session.transport.tamper = Some(Box::new(move |request, response| {
            if request.method != HttpMethod::Post || !request.url.ends_with("/commits") {
                return response;
            }
            assert_eq!(response.status, 201);
            HttpResponse {
                status,
                body: b"<html>refused</html>".to_vec(),
            }
        }));
        let refused = session.push(&mut a.client, &mut a.store);
        assert_eq!(refused, refusal(status, &None));
        session.transport.tamper = None;
        newer_tag_elsewhere(&mut session, &mut a, item);
    });
}

#[test]
fn a_login_from_a_vault_deleted_elsewhere_stays_in_the_trash() {
    on_each(&[false, true], |h, reopened| {
        let mut session = h.session();
        let owner = h.owner();
        let mut work = None;
        let mut a = registered_device(h, &mut session, &owner, |store| {
            work = Some(store.create_vault("Work").unwrap());
        });
        let personal = a.vault;
        a.vault = work.unwrap();
        let item = add_entry(&mut a, "first", SECRET);
        let push = |session: &mut Session<Wire<'_>>, a: &mut Device, vault| {
            session.push_vault(&mut a.client, &mut a.store, vault)
        };
        push(&mut session, &mut a, personal).unwrap();
        hold_first_upload(&mut session, &mut a);
        tag(&mut a, item, &["last"]);
        let last = hold_first_upload(&mut session, &mut a);
        assert_eq!(arrive(&mut session, &a, &last), 201);
        sync(&mut session, &mut a).unwrap();
        let mut b = pair(&mut session, &mut copied(&a));
        if reopened {
            reopen(&mut a);
        }
        session
            .delete_vault(&mut b.client, &mut b.store, a.vault, true)
            .unwrap();
        for _ in 0..2 {
            for device in [&mut a, &mut b] {
                sync(&mut session, device).unwrap();
                assert!(device.store.items(personal).unwrap().is_empty());
                let trash = device.store.trash();
                assert!(matches!(trash[..], [(vault, _)] if vault == personal));
            }
        }
    });
}
