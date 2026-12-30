use std::cell::RefCell;
use std::rc::Rc;

use super::crossing_changes::{everything, second_vault};
use super::devices::{revoke, three_devices};
use super::epochs::{reopen, rotate_keys};
use super::first_uploads::on_each;
use super::kept_originals::{Check, LATER, Step, delete, on_both, title};
use super::*;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_sync::session::MAX_SYNC_ATTEMPTS;
use obsidian_sync::{
    CommitWriteRequest, MAX_COMMIT_REQUEST_LEN, UploadCreateResponse, latest_landing_secs,
};
use obsidian_vault::{CounterDrift, UnansweredPush};

pub type Pushes = Rc<RefCell<Vec<HttpRequest>>>;

fn is_push(request: &HttpRequest) -> bool {
    request.method == HttpMethod::Post && request.url.ends_with("/commits")
}

fn commit(request: &HttpRequest) -> Vec<u8> {
    let body = CommitWriteRequest::from_cbor(&request.body).unwrap();
    body.commit
}

pub fn answer_pushes(session: &mut Session<Wire<'_>>, status: u16, body: &[u8]) -> Pushes {
    let pushes = Pushes::default();
    let seen = Rc::clone(&pushes);
    let body = body.to_vec();
    session.transport.intercept = Some(Box::new(move |request| {
        is_push(request).then(|| {
            seen.borrow_mut().push(request.clone());
            HttpResponse {
                status,
                body: body.clone(),
            }
        })
    }));
    pushes
}

pub fn refusal(status: u16, code: &Option<SyncErrorCode>) -> Result<(), SessionError> {
    let code = code.clone();
    Err(SessionError::Refused { status, code })
}

pub fn hold_push(session: &mut Session<Wire<'_>>, device: &mut Device) -> HttpRequest {
    let pushes = answer_pushes(session, 504, &[]);
    assert_eq!(sync(session, device), refusal(504, &None));
    session.transport.intercept = None;
    let [held] = pushes.take().try_into().unwrap();
    held
}

pub fn arrive(session: &mut Session<Wire<'_>>, device: &Device, held: &HttpRequest) -> u16 {
    let (_, header) = held
        .headers
        .iter()
        .find(|(n, _)| *n == PROOF_HEADER)
        .unwrap();
    let signed_by = RequestProof::from_header(header).unwrap().device();
    if signed_by != device.store.device_id() {
        let status = session.send(held.clone()).unwrap().status;
        assert_eq!(status, 401);
        return status;
    }
    session
        .send(signed_again(&device.store, held))
        .unwrap()
        .status
}

fn titled(device: &Device, title: &str) -> Option<ItemId> {
    let items = device.store.items(device.vault).unwrap();
    let mut items = items.iter();
    items
        .find(|(_, record)| record.item().title() == title)
        .map(|(item, _)| *item)
}

fn folder_named(device: &Device, name: &str) -> Option<ItemId> {
    let folders = device.store.folders(device.vault).unwrap();
    let mut folders = folders.iter();
    folders
        .find(|(_, folder)| folder.name() == name)
        .map(|(folder, _)| *folder)
}

const OTHERS: [(&str, Step, Step, Check); 4] = [
    (
        "only another item changed later",
        |device, item| rename(device, item, "sent"),
        |device, _| {
            add_entry(device, "another", "JBSWY3DPEHPK3PXP");
        },
        |device, item, case| {
            assert_eq!(title(device, item), "sent", "{case}");
            assert!(titled(device, "another").is_some(), "{case}");
        },
    ),
    (
        "new item deleted again",
        |device, _| {
            add_entry(device, "brief", "JBSWY3DPEHPK3PXP");
        },
        |device, _| delete(device, titled(device, "brief").unwrap()),
        |device, _, case| assert_eq!(titled(device, "brief"), None, "{case}"),
    ),
    (
        "a deletion",
        |device, item| delete(device, item),
        |device, _| {
            add_entry(device, "another", "JBSWY3DPEHPK3PXP");
        },
        |device, item, case| assert!(device.store.item(device.vault, item).is_err(), "{case}"),
    ),
    (
        "new folder deleted again",
        |device, _| {
            let vault = device.vault;
            device.store.create_folder(vault, "Brief", None).unwrap();
        },
        |device, _| {
            let brief = folder_named(device, "Brief").unwrap();
            device.store.delete_folder(device.vault, brief).unwrap();
        },
        |device, _, case| assert_eq!(folder_named(device, "Brief"), None, "{case}"),
    ),
];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Arrives {
    BeforeThePull,
    AfterThePull,
    AfterALostRepeat,
    AfterTheRepeat,
}

fn late_pushes_merge(h: &Harness, arrives: Arrives) {
    for (reopened, peer) in [(true, false), (false, true)] {
        let (mut session, mut a, mut b) = two_devices(h);
        let shared = folder(&a);
        a.store.rename_vault(a.vault, "First").unwrap();
        a.store.rename_folder(a.vault, shared, "First").unwrap();
        let step = |device: &mut Device| {
            if reopened {
                reopen(device);
            }
        };
        for (name, sent, later, check) in LATER.into_iter().chain(OTHERS) {
            let context = format!("{name}, {arrives:?}, reopened {reopened}, peer {peer}");
            let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
            sync(&mut session, &mut a).unwrap();
            sync(&mut session, &mut b).unwrap();
            sent(&mut a, item);
            step(&mut a);
            let held = hold_push(&mut session, &mut a);
            step(&mut a);
            later(&mut a, item);
            step(&mut a);
            if peer {
                add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
            }
            if arrives != Arrives::BeforeThePull {
                session.pull(&mut a.client, &mut a.store).unwrap();
                step(&mut a);
            }
            match arrives {
                Arrives::BeforeThePull | Arrives::AfterThePull => {
                    assert_eq!(arrive(&mut session, &a, &held), 200, "{context}");
                }
                Arrives::AfterALostRepeat => {
                    let repeat = hold_push(&mut session, &mut a);
                    step(&mut a);
                    assert_eq!(commit(&repeat), commit(&held), "{context}");
                    assert_eq!(arrive(&mut session, &a, &repeat), 200, "{context}");
                    assert_ne!(arrive(&mut session, &a, &held), 200, "{context}");
                }
                Arrives::AfterTheRepeat => {}
            }
            if peer {
                sync(&mut session, &mut b).unwrap();
                add_entry(&mut b, "peer", "JBSWY3DPEHPK3PXP");
                sync(&mut session, &mut b).unwrap();
            }
            assert_eq!(sync(&mut session, &mut a), Ok(()), "{context}");
            if arrives == Arrives::AfterTheRepeat {
                assert_ne!(arrive(&mut session, &a, &held), 200, "{context}");
            }
            step(&mut a);
            assert_eq!(sync(&mut session, &mut a), Ok(()), "{context}");
            sync(&mut session, &mut b).unwrap();
            assert_eq!(everything(&a), everything(&b), "{context}");
            check(&a, item, &context);
        }
    }
}

#[test]
fn a_push_that_lands_before_the_next_pull_is_recognized() {
    on_both(|h| late_pushes_merge(h, Arrives::BeforeThePull));
}

#[test]
fn a_push_that_lands_after_a_pull_is_recognized() {
    on_both(|h| late_pushes_merge(h, Arrives::AfterThePull));
}

#[test]
fn a_push_that_lands_after_a_lost_repeat_is_recognized() {
    on_both(|h| late_pushes_merge(h, Arrives::AfterALostRepeat));
}

#[test]
fn a_push_that_arrives_after_its_repeat_changes_nothing() {
    on_both(|h| late_pushes_merge(h, Arrives::AfterTheRepeat));
}

#[test]
fn many_edits_without_a_connection_wait_behind_the_first_push() {
    on_both(|h| {
        let (mut session, mut a, mut b) = two_devices(h);
        let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
        let mut pushes = vec![hold_push(&mut session, &mut a)];
        for round in 0..6 {
            rename(&mut a, item, &format!("offline{round}"));
            add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
            if round % 2 == 0 {
                pushes.push(hold_push(&mut session, &mut a));
                reopen(&mut a);
            }
        }
        for repeat in &pushes {
            assert_eq!(commit(repeat), commit(&pushes[0]));
        }
        assert_eq!(arrive(&mut session, &a, &pushes[2]), 200);
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(everything(&a), everything(&b));
        assert_eq!(title(&b, item), "offline5");
        assert_eq!(b.store.items(b.vault).unwrap().len(), 7);
    });
}

fn long_notes(device: &mut Device, count: usize) -> Vec<ItemId> {
    let vault = device.vault;
    let add = |n| {
        let mut item = Item::new(ItemKind::Login, &format!("note{n}")).unwrap();
        let text = Field::text("Text", FieldKind::Multiline, &"x".repeat(32_000)).unwrap();
        item.set_fields(vec![text]).unwrap();
        device.store.add_item(vault, item).unwrap()
    };
    (0..count).map(add).collect()
}

fn answer_uploads(session: &mut Session<Wire<'_>>, start: u16, body: &[u8]) -> Pushes {
    let requests = Pushes::default();
    let seen = Rc::clone(&requests);
    let body = body.to_vec();
    session.transport.intercept = Some(Box::new(move |request| {
        let push = is_push(request);
        (push || request.url.contains("/uploads")).then(|| {
            seen.borrow_mut().push(request.clone());
            HttpResponse {
                status: if push { 504 } else { start },
                body: body.clone(),
            }
        })
    }));
    requests
}

#[test]
fn a_push_sent_in_parts_is_repeated_in_parts() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b) = two_devices(&h);
    let notes = long_notes(&mut a, 75);
    let created = UploadCreateResponse {
        id: [7; 16],
        expires_at: None,
    };
    let mut sent = Vec::new();
    for note in &notes[..3] {
        let requests = answer_uploads(&mut session, 201, &created.to_cbor());
        assert_eq!(sync(&mut session, &mut a), refusal(504, &None));
        let bodies = requests.take().into_iter().map(|request| request.body);
        sent.push(bodies.collect::<Vec<_>>());
        rename(&mut a, *note, "later");
        reopen(&mut a);
    }
    assert!(sent[0].len() > 3);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(sent[0], sent[2]);
    let full = Some(SyncErrorCode::QuotaExceeded);
    let requests = answer_uploads(&mut session, 413, &error_body(&full));
    for again in 1..3 {
        assert_eq!(sync(&mut session, &mut a), refusal(413, &full));
        assert_eq!(requests.borrow().len(), again);
    }
    let requests = answer_uploads(&mut session, 413, &[]);
    assert_eq!(sync(&mut session, &mut a), refusal(413, &None));
    assert_eq!(sync(&mut session, &mut a), Err(SessionError::Contended));
    assert_eq!(requests.borrow().len(), 1);
}

pub fn error_body(code: &Option<SyncErrorCode>) -> Vec<u8> {
    let Some(error) = code.clone() else {
        return Vec::new();
    };
    let body = SyncErrorBody {
        error,
        head: None,
        retry_after: None,
    };
    body.to_cbor().unwrap()
}

fn sent_and_changed(h: &Harness) -> (Session<Wire<'_>>, [Device; 2], ItemId, HttpRequest) {
    let (mut session, mut a, mut b) = two_devices(h);
    let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    rename(&mut a, item, "sent");
    let held = hold_push(&mut session, &mut a);
    rename(&mut a, item, "later");
    add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
    (session, [a, b], item, held)
}

fn assert_later(session: &mut Session<Wire<'_>>, [a, b]: &mut [Device; 2], item: ItemId) {
    sync(session, a).unwrap();
    sync(session, b).unwrap();
    assert_eq!(everything(a), everything(b));
    assert_eq!(title(b, item), "later");
    assert!(titled(b, "more").is_some());
}

#[test]
fn an_answer_that_settles_nothing_leads_to_the_same_push_again() {
    for (status, code) in [
        (401, Some(SyncErrorCode::Proof)),
        (408, None),
        (425, None),
        (429, Some(SyncErrorCode::RateLimited)),
        (500, None),
        (502, None),
        (503, Some(SyncErrorCode::Other("busy".to_owned()))),
        (504, None),
    ] {
        let h = Harness::sqlite();
        let (mut session, mut devices, item, held) = sent_and_changed(&h);
        for _ in 0..2 {
            let pushes = answer_pushes(&mut session, status, &error_body(&code));
            let refused = sync(&mut session, &mut devices[0]);
            assert_eq!(refused, refusal(status, &code));
            assert_eq!(pushes.borrow().len(), 1, "{status}");
            assert_eq!(commit(&pushes.borrow()[0]), commit(&held), "{status}");
            reopen(&mut devices[0]);
        }
        session.transport.intercept = None;
        assert_eq!(arrive(&mut session, &devices[0], &held), 200, "{status}");
        assert_later(&mut session, &mut devices, item);
    }
}

fn refusals() -> [(u16, Option<SyncErrorCode>); 6] {
    [
        (400, Some(SyncErrorCode::InvalidRequest)),
        (403, Some(SyncErrorCode::Unsupported)),
        (404, Some(SyncErrorCode::NotFound)),
        (405, None),
        (409, Some(SyncErrorCode::Conflict)),
        (413, Some(SyncErrorCode::QuotaExceeded)),
    ]
}

fn refuse_the_repeat(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    held: &HttpRequest,
    (status, code): (u16, Option<SyncErrorCode>),
) {
    let pushes = answer_pushes(session, status, &error_body(&code));
    assert_eq!(sync(session, device), refusal(status, &code));
    assert_eq!(commit(&pushes.borrow()[0]), commit(held), "{status}");
    reopen(device);
    let full = code == Some(SyncErrorCode::QuotaExceeded);
    for again in 2..4 {
        let (refused, sent) = match full {
            true => (refusal(status, &code), again),
            false => (Err(SessionError::Contended), 1),
        };
        assert_eq!(sync(session, device), refused);
        assert_eq!(pushes.borrow().len(), sent, "{status}");
    }
    session.transport.intercept = None;
}

#[test]
fn a_push_whose_repeat_was_refused_is_still_recognized_when_it_arrives() {
    for answer in refusals() {
        let h = Harness::sqlite();
        let (mut session, mut devices, item, held) = sent_and_changed(&h);
        refuse_the_repeat(&mut session, &mut devices[0], &held, answer);
        assert_eq!(arrive(&mut session, &devices[0], &held), 200);
        assert_later(&mut session, &mut devices, item);
    }
}

fn unanswered(device: &Device) -> UnansweredPush {
    let base = head(device).0;
    let sent = device.store.unanswered_push(device.vault, base).unwrap();
    sent.unwrap()
}

fn sent_at(device: &mut Device, sent: &UnansweredPush, times: &[u64]) {
    device.store.mark_refused(device.vault, None).unwrap();
    for until in times {
        let push = (&sent.commit[..], &sent.records[..]);
        let store = &mut device.store;
        store.mark_sent(device.vault, Some(push), *until).unwrap();
    }
}

#[test]
fn a_large_push_is_awaited_as_long_as_the_server_may_still_accept_it() {
    let landing = latest_landing_secs(MAX_COMMIT_REQUEST_LEN);
    for ago in [125, landing - 30] {
        let h = Harness::sqlite();
        let (mut session, mut devices, item, held) = sent_and_changed(&h);
        let device = &mut devices[0];
        let sent = unanswered(device);
        sent_at(device, &sent, &[sent.until - ago]);
        let answer = (400, Some(SyncErrorCode::InvalidRequest));
        refuse_the_repeat(&mut session, device, &held, answer);
        assert_eq!(arrive(&mut session, device, &held), 200, "{ago}");
        assert_later(&mut session, &mut devices, item);
    }
}

#[test]
fn a_clock_that_was_ahead_does_not_lengthen_the_wait() {
    let h = Harness::sqlite();
    let (mut session, mut devices, _, held) = sent_and_changed(&h);
    let device = &mut devices[0];
    let sent = unanswered(device);
    sent_at(device, &sent, &[sent.until + 1_000_000]);
    let answer = (400, Some(SyncErrorCode::InvalidRequest));
    refuse_the_repeat(&mut session, device, &held, answer);
    assert!(unanswered(device).until <= sent.until + 60);
}

#[test]
fn a_refused_repeat_blocks_later_edits_only_until_the_push_has_expired() {
    for answer in refusals() {
        let h = Harness::sqlite();
        let (mut session, mut devices, item, held) = sent_and_changed(&h);
        refuse_the_repeat(&mut session, &mut devices[0], &held, answer);
        let device = &mut devices[0];
        device.store.mark_refused(device.vault, Some(0)).unwrap();
        assert_later(&mut session, &mut devices, item);
        assert_ne!(arrive(&mut session, &devices[0], &held), 200);
        assert_later(&mut session, &mut devices, item);
    }
}

#[test]
fn a_push_that_is_never_answered_is_not_repeated_for_ever() {
    let h = Harness::sqlite();
    let (mut session, mut devices, item, held) = sent_and_changed(&h);
    let device = &mut devices[0];
    let sent = unanswered(device);
    for (ago, repeats) in [(590, 1), (605, 0)] {
        sent_at(device, &sent, &[sent.until - ago, sent.until]);
        let pushes = answer_pushes(&mut session, 504, &[]);
        assert!(sync(&mut session, device).is_err());
        assert_eq!(pushes.borrow().len(), repeats, "{ago}");
    }
    session.transport.intercept = None;
    assert_eq!(sync(&mut session, device), Err(SessionError::Contended));
    device.store.mark_refused(device.vault, Some(0)).unwrap();
    assert_later(&mut session, &mut devices, item);
    assert_ne!(arrive(&mut session, &devices[0], &held), 200);
}

#[test]
fn a_first_push_that_was_refused_delays_nothing() {
    for (status, code) in refusals() {
        let h = Harness::sqlite();
        let (mut session, mut a, b) = two_devices(&h);
        let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
        answer_pushes(&mut session, status, &error_body(&code));
        assert_eq!(sync(&mut session, &mut a), refusal(status, &code));
        session.transport.intercept = None;
        rename(&mut a, item, "later");
        add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
        assert_later(&mut session, &mut [a, b], item);
    }
}

fn set_quota(h: &Harness, query: &'static str) {
    let update = sqlx::query(query).execute(&h.server.state.db);
    h.rt.block_on(update).unwrap();
}

#[test]
fn a_full_account_is_reported_on_every_sync_until_there_is_room() {
    on_both(|h| {
        for expired in [false, true] {
            let full = refusal(413, &Some(SyncErrorCode::QuotaExceeded));
            let (mut session, mut devices, item, held) = sent_and_changed(h);
            let until = unanswered(&devices[0]).until;
            set_quota(h, "UPDATE sync_accounts SET quota_bytes = used_bytes");
            for _ in 0..3 {
                assert_eq!(sync(&mut session, &mut devices[0]), full);
                assert_eq!(unanswered(&devices[0]).until, until);
                reopen(&mut devices[0]);
            }
            if expired {
                let device = &mut devices[0];
                device.store.mark_full(device.vault, Some(0)).unwrap();
                assert_eq!(sync(&mut session, device), full);
                assert_eq!(sync(&mut session, device), full);
            }
            set_quota(h, "UPDATE sync_accounts SET quota_bytes = 1000000000");
            assert_later(&mut session, &mut devices, item);
            assert_ne!(arrive(&mut session, &devices[0], &held), 200);
        }
    });
}

#[test]
fn a_vault_deleted_elsewhere_ends_the_wait_for_its_push() {
    on_both(|h| {
        let (mut session, mut a, mut b) = two_devices(h);
        let personal = a.vault;
        let work = second_vault(&mut session, &mut a, &mut b);
        a.vault = work;
        let item = add_entry(&mut a, "sent", "JBSWY3DPEHPK3PXP");
        let held = hold_push(&mut session, &mut a);
        rename(&mut a, item, "later");
        session
            .delete_vault(&mut b.client, &mut b.store, work, false)
            .unwrap();
        sync(&mut session, &mut a).unwrap();
        assert_ne!(arrive(&mut session, &a, &held), 200);
        a.vault = personal;
        assert!(titled(&a, "later").is_some());
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(everything(&a), everything(&b));
    });
}

#[test]
fn other_vaults_sync_while_one_waits_for_its_push() {
    on_both(|h| {
        let (mut session, mut a, mut b) = two_devices(h);
        let personal = a.vault;
        let work = second_vault(&mut session, &mut a, &mut b);
        for (waiting, other) in [(personal, work), (work, personal)] {
            a.vault = other;
            let unwanted = add_entry(&mut a, "unwanted", "JBSWY3DPEHPK3PXP");
            sync(&mut session, &mut a).unwrap();
            a.vault = waiting;
            let item = add_entry(&mut a, "sent", "JBSWY3DPEHPK3PXP");
            let held = hold_push(&mut session, &mut a);
            rename(&mut a, item, "later");
            let answer = (400, Some(SyncErrorCode::InvalidRequest));
            refuse_the_repeat(&mut session, &mut a, &held, answer);
            a.vault = other;
            add_entry(&mut a, "elsewhere", "JBSWY3DPEHPK3PXP");
            delete(&mut a, unwanted);
            assert_eq!(sync(&mut session, &mut a), Err(SessionError::Contended));
            sync(&mut session, &mut b).unwrap();
            b.vault = other;
            assert!(titled(&b, "elsewhere").is_some());
            assert!(titled(&b, "unwanted").is_none());
            a.vault = waiting;
            a.store.mark_refused(waiting, Some(0)).unwrap();
            sync(&mut session, &mut a).unwrap();
            sync(&mut session, &mut b).unwrap();
            assert_eq!(everything(&a), everything(&b));
        }
    });
}

fn homes(device: &Device, item: ItemId) -> Vec<VaultId> {
    let vaults = device.store.vaults().into_iter().map(|(vault, _)| vault);
    vaults
        .filter(|vault| device.store.item(*vault, item).is_ok())
        .collect()
}

fn leave_unanswered(session: &mut Session<Wire<'_>>, device: &mut Device) -> ItemId {
    let item = add_entry(device, "sent", "JBSWY3DPEHPK3PXP");
    answer_pushes(session, 504, &[]);
    let pushed = session.push_vault(&mut device.client, &mut device.store, device.vault);
    assert_eq!(pushed.map(|_| ()), refusal(504, &None));
    session.transport.intercept = None;
    item
}

fn leave_waiting(session: &mut Session<Wire<'_>>, device: &mut Device) {
    let item = leave_unanswered(session, device);
    let until = stamp().now_secs + 60;
    device
        .store
        .mark_refused(device.vault, Some(until))
        .unwrap();
    rename(device, item, "later");
}

fn move_into_a_waiting_vault(h: &Harness, case: Moves) {
    let (waiting_first, swapped, removed) = case;
    let (mut session, mut a, mut b, _) = three_devices(h);
    let work = second_vault(&mut session, &mut a, &mut b);
    let mut vaults = [a.vault, work];
    vaults.sort_unstable();
    if !waiting_first {
        vaults.reverse();
    }
    let [waiting, other] = vaults;
    a.vault = other;
    let moved = add_entry(&mut a, "moved", "JBSWY3DPEHPK3PXP");
    a.vault = waiting;
    let back = add_entry(&mut a, "back", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    let sent = add_entry(&mut a, "sent", "JBSWY3DPEHPK3PXP");
    let held = hold_push(&mut session, &mut a);
    rename(&mut a, sent, "later");
    let answer = (400, Some(SyncErrorCode::InvalidRequest));
    refuse_the_repeat(&mut session, &mut a, &held, answer);
    if swapped {
        a.vault = other;
        leave_unanswered(&mut session, &mut a);
    }
    let store = &mut a.store;
    store
        .move_item_to_vault(other, moved, waiting, None)
        .unwrap();
    if swapped {
        store
            .move_item_to_vault(waiting, back, other, None)
            .unwrap();
    }
    assert_eq!(sync(&mut session, &mut a), Err(SessionError::Contended));
    sync(&mut session, &mut b).unwrap();
    assert_eq!(homes(&b, moved), [other], "{case:?}");
    assert_eq!(homes(&b, back), [waiting], "{case:?}");
    if removed {
        revoke(&mut session, &mut b, a.store.device_id());
        sync(&mut session, &mut a).unwrap_err();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(homes(&b, moved), [other], "{case:?}");
        assert_eq!(homes(&b, back), [waiting], "{case:?}");
        return;
    }
    a.store.mark_refused(waiting, Some(0)).unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b), "{case:?}");
    assert_eq!(homes(&b, moved), [waiting], "{case:?}");
    assert_eq!(homes(&b, back), [vaults[usize::from(swapped)]], "{case:?}");
}

type Moves = (bool, bool, bool);

#[test]
fn an_item_moved_into_a_waiting_vault_stays_on_the_other_devices() {
    let cases = [
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (false, true, true),
    ];
    on_each(&cases, move_into_a_waiting_vault);
}

const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

pub fn lose_all_after_one_push(session: &mut Session<Wire<'_>>) {
    let mut pushes = 0;
    session.transport.intercept = Some(Box::new(move |request| {
        pushes += usize::from(is_push(request));
        (pushes > 1).then_some(HttpResponse {
            status: 504,
            body: Vec::new(),
        })
    }));
}

fn chain_of_moves(h: &Harness, order: [usize; 3]) {
    let (mut session, mut a, mut b) = two_devices(h);
    for _ in 0..2 {
        second_vault(&mut session, &mut a, &mut b);
    }
    let vaults: Vec<_> = a.store.sync_state().unwrap().vault_ids().collect();
    let [first, middle, last] = order.map(|place| vaults[place]);
    let items = [first, middle].map(|vault| {
        a.vault = vault;
        add_entry(&mut a, "moved", "JBSWY3DPEHPK3PXP")
    });
    sync(&mut session, &mut a).unwrap();
    for (item, from, to) in [(items[0], first, middle), (items[1], middle, last)] {
        a.store.move_item_to_vault(from, item, to, None).unwrap();
    }
    for sent in 0..=3 {
        sync(&mut session, &mut b).unwrap();
        for item in items {
            assert!(!homes(&b, item).is_empty(), "{order:?} after {sent}");
        }
        lose_all_after_one_push(&mut session);
        assert_eq!(sync(&mut session, &mut a).is_ok(), sent >= 2, "{order:?}");
        session.transport.intercept = None;
    }
    assert_eq!(homes(&b, items[0]), [middle], "{order:?}");
    assert_eq!(homes(&b, items[1]), [last], "{order:?}");
}

#[test]
fn moves_across_several_vaults_never_leave_an_item_without_a_home() {
    on_each(&ORDERS, chain_of_moves);
}

fn swap_with_an_unanswered_vault(h: &Harness, unanswered: usize) {
    let (mut session, mut a, mut b) = two_devices(h);
    let mut vaults = [a.vault, second_vault(&mut session, &mut a, &mut b)];
    vaults.sort_unstable();
    let items = vaults.map(|vault| {
        a.vault = vault;
        add_entry(&mut a, "moved", "JBSWY3DPEHPK3PXP")
    });
    sync(&mut session, &mut a).unwrap();
    a.vault = vaults[unanswered];
    leave_unanswered(&mut session, &mut a);
    for (item, from, to) in [(items[0], 0, 1), (items[1], 1, 0)] {
        a.store
            .move_item_to_vault(vaults[from], item, vaults[to], None)
            .unwrap();
    }
    lose_all_after_one_push(&mut session);
    sync(&mut session, &mut a).unwrap_err();
    session.transport.intercept = None;
    sync(&mut session, &mut b).unwrap();
    for item in items {
        assert!(!homes(&b, item).is_empty(), "{unanswered}");
    }
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(everything(&a), everything(&b), "{unanswered}");
}

#[test]
fn a_swap_begins_with_the_vault_whose_push_was_not_answered() {
    on_each(&[0, 1], swap_with_an_unanswered_vault);
}

fn moved_into_a_third_vault(h: &Harness) -> (Session<Wire<'_>>, [Device; 2], [VaultId; 3], ItemId) {
    let (mut session, mut a, mut b) = two_devices(h);
    let mut vaults = [(); 3].map(|()| second_vault(&mut session, &mut a, &mut b));
    vaults.sort_unstable();
    let [first, work, third] = vaults;
    let personal = std::mem::replace(&mut a.vault, work);
    let item = add_entry(&mut a, "moved", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    a.store.move_item_to_vault(work, item, third, None).unwrap();
    b.vault = third;
    (session, [a, b], [personal, first, work], item)
}

#[test]
fn an_item_moved_into_a_deleted_vault_stays_on_the_other_devices_while_personal_waits() {
    on_both(|h| {
        let (mut session, [mut a, mut b], [personal, _, work], item) = moved_into_a_third_vault(h);
        a.vault = personal;
        leave_waiting(&mut session, &mut a);
        session
            .delete_vault(&mut b.client, &mut b.store, b.vault, false)
            .unwrap();
        assert_eq!(sync(&mut session, &mut a), Err(SessionError::Contended));
        sync(&mut session, &mut b).unwrap();
        assert_eq!(homes(&b, item), [work]);
        a.store.mark_refused(personal, Some(0)).unwrap();
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(homes(&b, item), [personal]);
        assert_eq!(everything(&a), everything(&b));
    });
}

#[test]
fn an_item_moved_into_a_vault_deleted_during_another_push_stays_on_the_other_devices() {
    on_both(|h| {
        let (mut session, [mut a, b], [personal, first, _], item) = moved_into_a_third_vault(h);
        a.vault = first;
        add_entry(&mut a, "mine", "JBSWY3DPEHPK3PXP");
        let mut others = h.session();
        let mut deleted = false;
        let peer = Rc::new(RefCell::new(b));
        let deleting = Rc::clone(&peer);
        session.transport.intercept = Some(Box::new(move |request| {
            if is_push(request) && !std::mem::replace(&mut deleted, true) {
                let b = &mut *deleting.borrow_mut();
                let third = std::mem::replace(&mut b.vault, first);
                add_entry(b, "theirs", "JBSWY3DPEHPK3PXP");
                others
                    .delete_vault(&mut b.client, &mut b.store, third, false)
                    .unwrap();
            }
            None
        }));
        sync(&mut session, &mut a).unwrap();
        session.transport.intercept = None;
        let b = &mut *peer.borrow_mut();
        sync(&mut session, b).unwrap();
        assert_eq!(homes(b, item), [personal]);
        assert_eq!(everything(&a), everything(b));
    });
}

fn vaults_deleted_while_others_are_pushed(h: &Harness, deletions: usize) {
    let (mut session, mut a, mut b) = two_devices(h);
    let personal = a.vault;
    let mut vaults: Vec<_> = (0..2 * deletions + 1)
        .map(|_| second_vault(&mut session, &mut a, &mut b))
        .collect();
    vaults.sort_unstable();
    let early: Vec<_> = vaults
        .iter()
        .map(|vault| {
            a.vault = *vault;
            add_entry(&mut a, "early", "JBSWY3DPEHPK3PXP")
        })
        .collect();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let (work, item, last) = (vaults[deletions], early[deletions], vaults[2 * deletions]);
    for (vault, early) in vaults.iter().zip(early) {
        let target = if early == item { last } else { personal };
        a.store
            .move_item_to_vault(*vault, early, target, None)
            .unwrap();
    }
    for vault in &vaults[deletions + 1..] {
        a.vault = *vault;
        add_entry(&mut a, "unsent", "JBSWY3DPEHPK3PXP");
    }
    let mut left: Vec<_> = (0..deletions)
        .map(|n| (vaults[n], vaults[deletions + 1 + n]))
        .collect();
    let mut others = h.session();
    let peer = Rc::new(RefCell::new(b));
    let deleting = Rc::clone(&peer);
    session.transport.intercept = Some(Box::new(move |request| {
        let pushed = left.iter().position(|(vault, _)| {
            let vault = data_encoding::HEXLOWER.encode(&vault.0);
            is_push(request) && request.url.contains(&vault)
        });
        if let Some(pushed) = pushed {
            let (vault, gone) = left.remove(pushed);
            let b = &mut *deleting.borrow_mut();
            b.vault = vault;
            add_entry(b, "theirs", "JBSWY3DPEHPK3PXP");
            others
                .delete_vault(&mut b.client, &mut b.store, gone, false)
                .unwrap();
        }
        None
    }));
    let (synced, home) = match deletions <= MAX_SYNC_ATTEMPTS {
        true => (Ok(()), personal),
        false => (Err(SessionError::Contended), work),
    };
    assert_eq!(sync(&mut session, &mut a), synced, "{deletions}");
    session.transport.intercept = None;
    let b = &mut *peer.borrow_mut();
    sync(&mut session, b).unwrap();
    assert_eq!(homes(b, item), [home], "{deletions}");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, b).unwrap();
    assert_eq!(homes(b, item), [personal], "{deletions}");
    assert_eq!(everything(&a), everything(b), "{deletions}");
}

#[test]
fn an_item_rescued_after_personal_was_sent_stays_on_the_other_devices() {
    on_each(&[1, 2], vaults_deleted_while_others_are_pushed);
}

#[test]
fn a_push_that_keeps_being_interrupted_ends_and_deletes_nothing_too_early() {
    on_each(
        &[MAX_SYNC_ATTEMPTS + 2],
        vaults_deleted_while_others_are_pushed,
    );
}

fn a_full_account(h: &Harness, order: [usize; 3]) {
    let (mut session, mut a, mut b) = two_devices(h);
    for _ in 0..2 {
        second_vault(&mut session, &mut a, &mut b);
    }
    let vaults: Vec<_> = a.store.sync_state().unwrap().vault_ids().collect();
    let [source, target, third] = order.map(|place| vaults[place]);
    let [moved, large] = [(source, 100), (third, 8000)].map(|(vault, len)| {
        let mut item = Item::new(ItemKind::Note, "note").unwrap();
        let text = Field::text("Text", FieldKind::Multiline, &"x".repeat(len));
        item.set_fields(vec![text.unwrap()]).unwrap();
        a.store.add_item(vault, item).unwrap()
    });
    sync(&mut session, &mut a).unwrap();
    set_quota(h, "UPDATE sync_accounts SET quota_bytes = used_bytes");
    a.store
        .move_item_to_vault(source, moved, target, None)
        .unwrap();
    a.vault = third;
    delete(&mut a, large);
    let full = refusal(413, &Some(SyncErrorCode::QuotaExceeded));
    let (synced, home) = match target < third {
        true => (full, source),
        false => (Ok(()), target),
    };
    assert_eq!(sync(&mut session, &mut a), synced, "{order:?}");
    sync(&mut session, &mut b).unwrap();
    assert!(homes(&b, large).is_empty(), "{order:?}");
    assert_eq!(homes(&b, moved), [home], "{order:?}");
    a.store.mark_refused(target, Some(0)).unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(homes(&b, moved), [target], "{order:?}");
    assert_eq!(everything(&a), everything(&b), "{order:?}");
}

#[test]
fn a_full_account_still_uploads_the_deletions_that_free_space() {
    on_each(&ORDERS, a_full_account);
}

#[test]
fn a_full_account_is_reported_while_another_vault_waits() {
    on_both(|h| {
        let (mut session, mut a, mut b) = two_devices(h);
        let mut vaults = [a.vault, second_vault(&mut session, &mut a, &mut b)];
        vaults.sort_unstable();
        for (waiting, full) in [(vaults[0], vaults[1]), (vaults[1], vaults[0])] {
            a.vault = waiting;
            leave_waiting(&mut session, &mut a);
            a.vault = full;
            add_entry(&mut a, "more", "JBSWY3DPEHPK3PXP");
            set_quota(h, "UPDATE sync_accounts SET quota_bytes = used_bytes");
            let refused = refusal(413, &Some(SyncErrorCode::QuotaExceeded));
            assert_eq!(sync(&mut session, &mut a), refused);
            set_quota(h, "UPDATE sync_accounts SET quota_bytes = 1000000000");
            for vault in vaults {
                a.store.mark_refused(vault, Some(0)).unwrap();
            }
            sync(&mut session, &mut a).unwrap();
        }
    });
}

#[test]
fn a_vault_deleted_while_another_one_is_pushed_is_not_pushed() {
    on_both(|h| {
        let (mut session, mut a, mut b) = two_devices(h);
        let personal = a.vault;
        for _ in 0..2 {
            second_vault(&mut session, &mut a, &mut b);
        }
        let vaults: Vec<_> = a.store.sync_state().unwrap().vault_ids().collect();
        for vault in &vaults {
            a.vault = *vault;
            add_entry(&mut a, "unsent", "JBSWY3DPEHPK3PXP");
        }
        let last = *vaults.iter().rfind(|vault| **vault != personal).unwrap();
        b.vault = vaults[0];
        add_entry(&mut b, "theirs", "JBSWY3DPEHPK3PXP");
        let mut others = h.session();
        let peer = Rc::new(RefCell::new(b));
        let deleting = Rc::clone(&peer);
        let mut deleted = false;
        session.transport.intercept = Some(Box::new(move |request| {
            if is_push(request) && !std::mem::replace(&mut deleted, true) {
                let b = &mut *deleting.borrow_mut();
                sync(&mut others, b).unwrap();
                others
                    .delete_vault(&mut b.client, &mut b.store, last, false)
                    .unwrap();
            }
            None
        }));
        sync(&mut session, &mut a).unwrap();
        session.transport.intercept = None;
        a.vault = personal;
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut peer.borrow_mut()).unwrap();
        assert_eq!(everything(&a), everything(&peer.borrow()));
        let items = a.store.items(personal).unwrap();
        let rescued = items.iter().filter(|(_, r)| r.item().title() == "unsent");
        assert_eq!(rescued.count(), 2);
    });
}

pub fn copied(device: &Device) -> Device {
    let dir = Dir(temp_dir());
    for file in std::fs::read_dir(&device._dir.0).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), dir.0.join(file.file_name())).unwrap();
    }
    let path = dir.0.join("vault.sqlite");
    let store = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    Device {
        client: Client::open(&store).unwrap(),
        vault: device.vault,
        store,
        _dir: dir,
    }
}

#[test]
fn a_copied_device_file_is_still_refused() {
    on_both(|h| {
        let rolled_back = SessionError::Sync(SyncError::Counter(CounterDrift::RolledBack));
        let forked = SessionError::Sync(SyncError::Vault(VaultError::Fork));
        for (sent, edited) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut session, mut a, _b) = two_devices(h);
            let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
            sync(&mut session, &mut a).unwrap();
            if sent {
                rename(&mut a, item, "sent");
                hold_push(&mut session, &mut a);
            }
            let mut copy = copied(&a);
            if edited {
                rename(&mut copy, item, "copy");
            }
            rename(&mut a, item, "original");
            sync(&mut session, &mut a).unwrap();
            let expected = if edited { &forked } else { &rolled_back };
            for _ in 0..2 {
                let refused = sync(&mut session, &mut copy);
                assert_eq!(refused.as_ref(), Err(expected), "{sent} {edited}");
                reopen(&mut copy);
            }
        }
    });
}

#[test]
fn an_own_key_change_waits_for_the_sent_push() {
    on_both(|h| {
        let (mut session, mut devices, item, held) = sent_and_changed(h);
        rotate_keys(&mut session, &mut devices[0]);
        assert_ne!(arrive(&mut session, &devices[0], &held), 200);
        assert_later(&mut session, &mut devices, item);
    });
}
