use std::cell::RefCell;
use std::rc::Rc;

use super::crossing_changes::everything;
use super::devices::three_devices;
use super::epochs::reopen;
use super::first_uploads::on_each;
use super::full_accounts::{change_keys, full, set_room};
use super::kept_originals::on_both;
use super::late_pushes::{arrive, refusal};
use super::*;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;

const SECRET: &str = "JBSWY3DPEHPK3PXP";
const PLENTY: i64 = 1_000_000;

fn create(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    name: &str,
) -> Result<VaultId, SessionError> {
    session.create_vault(&mut device.client, &mut device.store, name)
}

fn is_create(request: &HttpRequest) -> bool {
    request.method == HttpMethod::Post && request.url.contains("/vaults/")
}

fn is_key_change(request: &HttpRequest) -> bool {
    request.method == HttpMethod::Post && request.url.ends_with("/epochs")
}

fn hold(
    session: &mut Session<Wire<'_>>,
    wanted: fn(&HttpRequest) -> bool,
    act: impl FnOnce(&mut Session<Wire<'_>>) -> Result<(), SessionError>,
) -> HttpRequest {
    let held = Rc::new(RefCell::new(None));
    let seen = Rc::clone(&held);
    session.transport.intercept = Some(Box::new(move |request| {
        wanted(request).then(|| {
            seen.replace(Some(request.clone()));
            HttpResponse {
                status: 504,
                body: Vec::new(),
            }
        })
    }));
    assert_eq!(act(session), refusal(504, &None));
    session.transport.intercept = None;
    held.take().unwrap()
}

pub fn hold_create(
    session: &mut Session<Wire<'_>>,
    act: impl FnOnce(&mut Session<Wire<'_>>) -> Result<(), SessionError>,
) -> HttpRequest {
    hold(session, is_create, act)
}

fn hold_vault(session: &mut Session<Wire<'_>>, device: &mut Device, name: &str) -> HttpRequest {
    hold_create(session, |session| create(session, device, name).map(drop))
}

fn names(device: &Device) -> Vec<String> {
    let vaults = device.store.vaults().into_iter().skip(1);
    vaults.map(|(_, vault)| vault.name().to_owned()).collect()
}

fn assert_usable(session: &mut Session<Wire<'_>>, a: &mut Device, peer: &mut Device, name: &str) {
    let vaults: Vec<VaultId> = a.store.vaults().iter().map(|(vault, _)| *vault).collect();
    for vault in vaults {
        a.vault = vault;
        add_entry(a, "written", SECRET);
    }
    sync(session, a).unwrap();
    sync(session, peer).unwrap();
    assert_eq!(everything(a), everything(peer), "{name}");
}

#[test]
fn a_refused_vault_blocks_neither_key_changes_nor_device_removals() {
    on_each(
        &[(false, false), (false, true), (true, false), (true, true)],
        |h, (removal, reopened)| {
            let (mut session, mut a, mut b, c) = three_devices(h);
            let removed = removal.then_some(c.store.device_id());
            set_room(h, 0);
            for _ in 0..2 {
                assert_eq!(create(&mut session, &mut a, "Work").map(drop), full());
                assert_eq!(a.store.pending_vault(), Ok(None));
            }
            if reopened {
                reopen(&mut a);
            }
            if !removal {
                set_room(h, PLENTY);
            }
            assert_eq!(change_keys(&mut session, &mut a, removed), Ok(()));
            set_room(h, PLENTY);
            create(&mut session, &mut a, "Work").unwrap();
            assert_eq!(names(&a), ["Work"]);
            assert_usable(&mut session, &mut a, &mut b, "refused");
        },
    );
}

#[test]
fn a_key_change_refused_once_as_full_leaves_the_device_usable() {
    on_each(&[false, true], |h, removal| {
        let (mut session, mut a, mut b, c) = three_devices(h);
        let removed = removal.then_some(c.store.device_id());
        let work = create(&mut session, &mut a, "Work").unwrap();
        set_room(h, -i64::try_from(MAX_KEY_CHANGE_REQUEST_LEN).unwrap());
        for _ in 0..2 {
            assert_eq!(change_keys(&mut session, &mut a, removed), full());
            assert!(a.store.pending_linked_epoch().unwrap().is_none());
            reopen(&mut a);
        }
        sync(&mut session, &mut a).unwrap();
        let (client, store) = (&mut a.client, &mut a.store);
        session.delete_vault(client, store, work, false).unwrap();
        set_room(h, PLENTY);
        assert_eq!(change_keys(&mut session, &mut a, removed), Ok(()));
        assert_usable(&mut session, &mut a, &mut b, "full");
    });
}

#[test]
fn a_key_change_that_may_still_arrive_is_kept_when_refused_as_full() {
    on_each(&[false, true], |h, arrives| {
        let (mut session, mut a, mut b, _c) = three_devices(h);
        let held = hold(&mut session, is_key_change, |session| {
            change_keys(session, &mut a, None)
        });
        set_room(h, 0);
        assert_eq!(change_keys(&mut session, &mut a, None), full());
        assert!(a.store.pending_linked_epoch().unwrap().is_some());
        reopen(&mut a);
        set_room(h, PLENTY);
        if arrives {
            assert_eq!(arrive(&mut session, &a, &held), 200);
        }
        assert_eq!(change_keys(&mut session, &mut a, None), Ok(()));
        assert_usable(&mut session, &mut a, &mut b, "kept");
    });
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arrival {
    BeforeTheKeyChange,
    DuringTheKeyChange,
    AfterTheKeyChange,
    Never,
}

#[test]
fn an_unanswered_vault_is_neither_lost_nor_made_twice_by_a_key_change() {
    let arrivals = [
        Arrival::BeforeTheKeyChange,
        Arrival::DuringTheKeyChange,
        Arrival::AfterTheKeyChange,
        Arrival::Never,
    ];
    on_each(&arrivals, |h, arrival| {
        for removal in [false, true] {
            let context = format!("{arrival:?}, removal {removal}");
            let (mut session, mut a, mut b, c) = three_devices(h);
            let removed = removal.then_some(c.store.device_id());
            let held = hold_vault(&mut session, &mut a, "Work");
            reopen(&mut a);
            let mut arrived = false;
            match arrival {
                Arrival::BeforeTheKeyChange => {
                    assert_eq!(arrive(&mut session, &a, &held), 201, "{context}");
                    arrived = true;
                }
                Arrival::DuringTheKeyChange => {
                    let first = hold(&mut session, is_key_change, |session| {
                        change_keys(session, &mut a, removed)
                    });
                    assert_eq!(arrive(&mut session, &a, &held), 201, "{context}");
                    assert_eq!(arrive(&mut session, &a, &first), 409, "{context}");
                    reopen(&mut a);
                    arrived = true;
                }
                _ => {}
            }
            assert_eq!(
                change_keys(&mut session, &mut a, removed),
                Ok(()),
                "{context}"
            );
            assert_eq!(a.store.pending_vault(), Ok(None), "{context}");
            reopen(&mut a);
            if arrival == Arrival::AfterTheKeyChange {
                assert!(arrive(&mut session, &a, &held) >= 400, "{context}");
            }
            sync(&mut session, &mut a).unwrap();
            if !arrived {
                assert!(names(&a).is_empty(), "{context}");
                create(&mut session, &mut a, "Work").unwrap();
            }
            assert_eq!(names(&a), ["Work"], "{context}");
            assert_usable(&mut session, &mut a, &mut b, &context);
        }
    });
}

#[test]
fn an_unanswered_vault_may_arrive_after_a_second_one_was_refused() {
    on_each(&[false, true], |h, reopened| {
        for moved in [false, true] {
            let (mut session, mut a, mut b, _c) = three_devices(h);
            let held = hold_vault(&mut session, &mut a, "First");
            let first = a.store.pending_vault().unwrap();
            assert!(first.is_some());
            if moved {
                let mut late = Some(signed_again(&a.store, &held));
                let rt = session.transport.rt;
                let app = session.transport.app.clone();
                session.transport.intercept = Some(Box::new(move |request| {
                    if is_create(request)
                        && let Some(late) = late.take()
                    {
                        let landed = rt.block_on(send_over_http(&app, &late)).unwrap();
                        assert_eq!(landed.status, 201);
                    }
                    None
                }));
                create(&mut session, &mut a, "Second").unwrap();
                session.transport.intercept = None;
                assert_eq!(names(&a), ["First", "Second"]);
            } else {
                set_room(h, 0);
                assert_eq!(create(&mut session, &mut a, "Second").map(drop), full());
                assert_eq!(a.store.pending_vault().unwrap(), first);
                if reopened {
                    reopen(&mut a);
                }
                set_room(h, PLENTY);
                assert_eq!(arrive(&mut session, &a, &held), 201);
                sync(&mut session, &mut a).unwrap();
                assert_eq!(names(&a), ["First"]);
            }
            assert_eq!(a.store.pending_vault(), Ok(None));
            assert_usable(&mut session, &mut a, &mut b, "late");
        }
    });
}

#[test]
fn a_refusal_from_a_proxy_keeps_a_stored_vault_known() {
    on_both(|h| {
        let (mut session, mut a, mut b, _c) = three_devices(h);
        session.transport.tamper = Some(Box::new(|request, response| {
            if !is_create(request) {
                return response;
            }
            assert_eq!(response.status, 201);
            HttpResponse {
                status: 413,
                body: b"<html>too large</html>".to_vec(),
            }
        }));
        let refused = create(&mut session, &mut a, "Work").map(drop);
        assert_eq!(refused, refusal(413, &None));
        session.transport.tamper = None;
        assert_eq!(change_keys(&mut session, &mut a, None), Ok(()));
        assert_eq!(names(&a), ["Work"]);
        assert_usable(&mut session, &mut a, &mut b, "proxy");
    });
}

fn copy_when(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    (step, reached): (usize, bool),
) -> Rc<RefCell<Option<Dir>>> {
    let copy = Rc::new(RefCell::new(None));
    let files = device._dir.0.clone();
    let kept = Rc::clone(&copy);
    let mut count = 0;
    let mut closes = move || {
        count += 1;
        if count - 1 != step {
            return false;
        }
        let dir = Dir(temp_dir());
        for file in std::fs::read_dir(&files).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), dir.0.join(file.file_name())).unwrap();
        }
        kept.replace(Some(dir));
        true
    };
    let lost = || HttpResponse {
        status: 504,
        body: Vec::new(),
    };
    let closed = Rc::clone(&copy);
    if reached {
        session.transport.tamper = Some(Box::new(move |_, response| match closes() {
            true => lost(),
            false => response,
        }));
        session.transport.intercept = Some(Box::new(move |_| closed.borrow().is_some().then(lost)));
    } else {
        session.transport.intercept = Some(Box::new(move |_| {
            (closed.borrow().is_some() || closes()).then(lost)
        }));
    }
    copy
}

fn reopened_from(device: &mut Device, dir: Dir) {
    let path = dir.0.join("vault.sqlite");
    device.store = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    device.client = Client::open(&device.store).unwrap();
    device._dir = dir;
}

fn finished_after(h: &Harness, step: usize, (has_room, reached): (bool, bool)) -> bool {
    let context = format!("step {step}, room {has_room}, reached {reached}");
    let (mut session, mut a, mut b, c) = three_devices(h);
    let removed = c.store.device_id();
    set_room(h, if has_room { PLENTY } else { 0 });
    let copy = copy_when(&mut session, &a, (step, reached));
    let created = create(&mut session, &mut a, "Work");
    let changed = change_keys(&mut session, &mut a, Some(removed));
    session.transport.intercept = None;
    session.transport.tamper = None;
    let stopped = copy.take();
    let finished = stopped.is_none();
    if let Some(dir) = stopped {
        reopened_from(&mut a, dir);
    } else {
        assert_eq!(created.is_ok(), has_room, "{context}");
        assert_eq!(changed, Ok(()), "{context}");
    }
    if a.store.active_devices().contains(&removed) {
        let changed = change_keys(&mut session, &mut a, Some(removed));
        assert_eq!(changed, Ok(()), "{context}");
    }
    set_room(h, PLENTY);
    sync(&mut session, &mut a).unwrap();
    if names(&a).is_empty() {
        create(&mut session, &mut a, "Work").unwrap();
    }
    assert_eq!(names(&a), ["Work"], "{context}");
    assert!(!a.store.active_devices().contains(&removed), "{context}");
    assert_usable(&mut session, &mut a, &mut b, &context);
    finished
}

fn closed_at_every_step(open: fn() -> Option<Harness>) {
    std::thread::scope(|scope| {
        for case in [(false, false), (false, true), (true, false), (true, true)] {
            scope.spawn(move || {
                for step in 0.. {
                    let Some(h) = open() else { return };
                    if finished_after(&h, step, case) {
                        assert!(step > 8, "{case:?}");
                        return;
                    }
                }
            });
        }
    });
}

#[test]
fn the_app_may_close_at_every_step_of_a_new_vault_and_a_device_removal() {
    closed_at_every_step(|| Some(Harness::sqlite()));
}

#[test]
fn the_app_may_close_at_every_step_of_a_new_vault_and_a_device_removal_on_postgres() {
    closed_at_every_step(Harness::postgres);
}
