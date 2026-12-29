use super::common::hex;
use super::devices::{revoke, three_devices};
use super::epochs::{rotate_keys, rotation};
use super::held_requests::signed;
use super::orgs::refusal;
use super::*;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Bytes, HttpBody};
use http_body::{Frame, SizeHint};
use obsidian_account::AccountId;
use obsidian_crypto::random_bytes;
use obsidian_server::api::cbor::MAX_BODY_LEN;
use obsidian_server::auth::pending::Rejected;
use obsidian_server::serve::slow_body::{MIN_BYTES_PER_SEC, RATE_GRACE};
use obsidian_server::serve::uploads::{
    Held, OPEN_UPLOAD_BYTES_PER_SOURCE, UPLOAD_BYTES_PER_DEVICE, Uploads, own_share,
};
use obsidian_server::state::NEW_DEVICES_PER_HOUR;
use obsidian_sync::attachment::{
    AttachmentCreateRequest, AttachmentStatus, PART_LEN, part_to_cbor,
};
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{MAX_COMMIT_REQUEST_LEN, MAX_DEVICES_PER_ACCOUNT};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const MAILBOXES: &str = "/v1/mailboxes";
const EPOCHS: &str = "/v1/epochs";

enum Piece {
    Data(Vec<u8>),
    End,
    Panic,
}

struct Fed {
    pieces: mpsc::UnboundedReceiver<Piece>,
    declared: Option<usize>,
    reached: Option<oneshot::Sender<()>>,
}

impl HttpBody for Fed {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(reached) = self.reached.take() {
            reached.send(()).unwrap();
        }
        self.pieces.poll_recv(context).map(|piece| match piece? {
            Piece::Data(data) => Some(Ok(Frame::data(data.into()))),
            Piece::End => None,
            Piece::Panic => panic!("the upload broke"),
        })
    }

    fn size_hint(&self) -> SizeHint {
        self.declared.map_or_else(SizeHint::default, |bytes| {
            SizeHint::with_exact(bytes as u64)
        })
    }
}

#[derive(Debug)]
struct Upload {
    feed: mpsc::UnboundedSender<Piece>,
    answer: JoinHandle<HttpResponse>,
}

impl Upload {
    fn send(&self, data: Vec<u8>) {
        assert!(self.feed.send(Piece::Data(data)).is_ok());
    }

    fn finish(self, h: &Harness) -> u16 {
        drop(self.feed);
        h.rt.block_on(self.answer).unwrap().status
    }

    fn cancel(self, h: &Harness) {
        self.answer.abort();
        assert!(h.rt.block_on(self.answer).unwrap_err().is_cancelled());
    }
}

fn begin(
    h: &Harness,
    request: Request<Body>,
    declared: Option<usize>,
) -> Result<Upload, HttpResponse> {
    let (feed, pieces) = mpsc::unbounded_channel();
    let (reached, reading) = oneshot::channel();
    let body = Fed {
        pieces,
        declared,
        reached: Some(reached),
    };
    let request = request.map(|_| Body::new(body));
    let app = h.server.app.clone();
    let answer = h.rt.spawn(async move {
        let response = app.oneshot(request).await.unwrap();
        HttpResponse {
            status: response.status().as_u16(),
            body: response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        }
    });
    match h.rt.block_on(reading) {
        Ok(()) => Ok(Upload { feed, answer }),
        Err(_) => Err(h.rt.block_on(answer).unwrap()),
    }
}

fn upload(
    h: &Harness,
    device: &Device,
    path: &str,
    declared: Option<usize>,
    sent: &[u8],
) -> Result<Upload, HttpResponse> {
    let request = signed(device, HttpMethod::Post, path, sent.to_vec());
    begin(h, over_http(&request, Body::empty()).unwrap(), declared)
}

fn full_uploads(h: &Harness, device: &Device, count: usize) -> Vec<Upload> {
    (0..count)
        .map(|_| upload(h, device, MAILBOXES, Some(MAX_COMMIT_REQUEST_LEN), &[]).unwrap())
        .collect()
}

fn fill(h: &Harness, device: &Device) -> Vec<Upload> {
    let mut held = full_uploads(h, device, 2);
    held.push(upload(h, device, EPOCHS, None, &[]).unwrap());
    held
}

struct Signer {
    key: SigningKey,
    account: AccountId,
    device: [u8; 16],
}

impl Signer {
    fn upload(&self, h: &Harness, path: &str, declared: usize) -> Result<Upload, HttpResponse> {
        let now = common::now_secs();
        let post = HttpMethod::Post;
        let proof = common::proof(&self.key, self.account, self.device, post, path, b"", now);
        let request = Request::post(path)
            .header("x-forwarded-for", CLIENT_IP)
            .header("content-type", "application/cbor")
            .header(PROOF_HEADER, proof)
            .body(Body::empty())
            .unwrap();
        begin(h, request, Some(declared))
    }

    fn fill(&self, h: &Harness) -> Vec<Upload> {
        let mut held = Vec::new();
        for (path, size) in [
            (EPOCHS, MAX_KEY_CHANGE_REQUEST_LEN),
            (MAILBOXES, MAX_COMMIT_REQUEST_LEN),
        ] {
            while let Ok(upload) = self.upload(h, path, size) {
                held.push(upload);
            }
        }
        held
    }
}

fn more_devices(h: &Harness, beside: &Device, count: usize) -> Vec<Signer> {
    let account = AccountId(beside.client.state().account().0);
    let new = |_| {
        let key = SigningKey::generate().unwrap();
        let device = random_bytes().unwrap();
        let insert = "INSERT INTO sync_devices (account_id, device_id, signing_key, active) \
                      VALUES ($1, $2, $3, 1)";
        let query = sqlx::query(insert)
            .bind(account.0.to_vec())
            .bind(device.to_vec())
            .bind(key.verifying_key().to_bytes().to_vec())
            .execute(&h.server.state.db);
        h.rt.block_on(query).unwrap();
        Signer {
            key,
            account,
            device,
        }
    };
    (0..count).map(new).collect()
}

fn assert_busy(refused: Result<Upload, HttpResponse>) {
    let refused = refused.unwrap_err();
    assert_eq!(refused.status, 503);
    let body = SyncErrorBody::from_cbor(&refused.body).unwrap();
    assert_eq!(body.error, SyncErrorCode::Other("busy".to_owned()));
}

fn busy() -> SessionError {
    SessionError::Refused {
        status: 503,
        code: Some(SyncErrorCode::Other("busy".to_owned())),
    }
}

fn all_free(h: &Harness, owner: &Owner, device: &Device) -> bool {
    matches!(hold_everything(h, owner, device), Ok(Some(_)))
}

fn unsized_body() -> Body {
    Body::new(Fed {
        pieces: mpsc::unbounded_channel().1,
        declared: None,
        reached: None,
    })
}

fn hold_the_rest(uploads: &Uploads, most: usize) -> Vec<Held> {
    let mut size = most;
    let mut held = Vec::new();
    for person in 0u32.. {
        let sender = (person.to_be_bytes().to_vec(), Vec::new());
        match uploads.hold(sender, most, &unsized_body(), size) {
            Ok(one) => held.extend(one),
            Err(_) if size > 1 => size /= 2,
            Err(_) => break,
        }
    }
    held
}

fn hold_everything(h: &Harness, owner: &Owner, device: &Device) -> Result<Option<Held>, Rejected> {
    let state = device.client.state();
    let sender = [state.account().0, state.device().0].concat();
    h.server.state.uploads.hold(
        (owner.account.id.0.to_vec(), sender),
        own_share(1),
        &unsized_body(),
        UPLOAD_BYTES_PER_DEVICE,
    )
}

fn both(check: impl Fn(Harness)) {
    check(Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(h);
    }
}

fn on_one_thread() -> Vec<Harness> {
    let new = |url: &dyn Fn(&std::path::Path) -> Option<String>| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = temp_dir();
        let url = url(&dir)?;
        let server = rt.block_on(start(config(&dir, url, SignupMode::Open)));
        Some(Harness { rt, server })
    };
    let postgres = Runtime::new().unwrap().block_on(postgres_url());
    [
        new(&|dir| Some(sqlite_url(dir))),
        new(&|_| postgres.clone()),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[test]
fn unfinished_uploads_of_one_device_are_bounded_and_leave_room_for_others() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(&h, &mut session, &owner);
        let mut held = fill(&h, &device);
        assert_busy(upload(&h, &device, MAILBOXES, Some(1), &[]));
        assert_busy(upload(&h, &device, MAILBOXES, None, &[]));

        let other = h.owner();
        let mut other = first_device(&h, &mut session, &other);
        add_entry(&mut other, "other", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut other).unwrap();

        held.remove(0).cancel(&h);
        let unsized_upload = upload(&h, &device, MAILBOXES, None, &[]).unwrap();
        assert_busy(upload(&h, &device, MAILBOXES, Some(1), &[]));
        unsized_upload.cancel(&h);
        let oversized = MAX_COMMIT_REQUEST_LEN * 100;
        upload(&h, &device, MAILBOXES, Some(oversized), &[])
            .unwrap()
            .cancel(&h);
        for upload in held {
            upload.cancel(&h);
        }
        assert!(all_free(&h, &owner, &device));
    });
}

#[test]
fn every_end_of_an_upload_frees_its_room() {
    for h in on_one_thread() {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(&h, &mut session, &owner);
        let size = obsidian_vault::SEALED_CHUNK_LEN as u64;
        let stored = AttachmentCreateRequest { size }.to_cbor();
        for (sent, signed, status) in [
            (stored.clone(), stored.clone(), 201),
            (vec![7; 100], vec![7; 100], 400),
            (vec![7; 100], vec![8; 100], 401),
            (vec![7; MAX_COMMIT_REQUEST_LEN + 1], vec![], 413),
        ] {
            let upload = upload(&h, &device, "/v1/attachments", None, &signed).unwrap();
            upload.send(sent);
            assert_eq!(upload.finish(&h), status);
            assert!(all_free(&h, &owner, &device), "{status}");
        }

        let stopped = upload(&h, &device, MAILBOXES, None, &[]).unwrap();
        stopped.cancel(&h);
        assert!(all_free(&h, &owner, &device), "a dropped connection");

        let broken = upload(&h, &device, MAILBOXES, None, &[]).unwrap();
        assert!(broken.feed.send(Piece::Panic).is_ok());
        assert!(h.rt.block_on(broken.answer).unwrap_err().is_panic());
        assert!(all_free(&h, &owner, &device), "a panic");

        let stalled = upload(&h, &device, MAILBOXES, None, &[]).unwrap();
        let status = h.rt.block_on(async {
            tokio::time::pause();
            let status = stalled.answer.await.unwrap().status;
            tokio::time::resume();
            status
        });
        assert_eq!(status, 408);
        assert!(all_free(&h, &owner, &device), "a timeout");
    }
}

#[test]
fn a_finished_upload_keeps_its_room_until_it_is_answered() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let device = first_device(&h, &mut session, &owner);
    let whole = upload(&h, &device, "/v1/attachments", None, &[7; 100]).unwrap();
    let writing = h.rt.block_on(h.server.state.writing());
    whole.send(vec![7; 100]);
    assert!(whole.feed.send(Piece::End).is_ok());
    h.rt.block_on(whole.feed.closed());
    std::thread::sleep(Duration::from_millis(300));
    assert!(!all_free(&h, &owner, &device));
    drop(writing);
    assert_eq!(whole.finish(&h), 400);
    assert!(all_free(&h, &owner, &device));
}

#[test]
fn the_slowest_allowed_uploads_finish_while_the_device_is_full() {
    for h in on_one_thread() {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(&h, &mut session, &owner);
        let commits = format!("/v1/vaults/{}/commits", hex(&device.vault.0));
        for (path, size) in [
            (commits.as_str(), MAX_COMMIT_REQUEST_LEN),
            ("/v1/key-changes", MAX_KEY_CHANGE_REQUEST_LEN),
        ] {
            let body = vec![7; size];
            let slow = upload(&h, &device, path, Some(size), &body).unwrap();
            let rest = UPLOAD_BYTES_PER_DEVICE - size;
            let others = full_uploads(&h, &device, rest / MAX_COMMIT_REQUEST_LEN);
            assert_busy(upload(&h, &device, MAILBOXES, None, &[]));
            h.rt.block_on(async {
                tokio::time::pause();
                let began = tokio::time::Instant::now();
                for second in body.chunks(MIN_BYTES_PER_SEC as usize) {
                    slow.send(second.to_vec());
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                let least = size as u64 / MIN_BYTES_PER_SEC;
                assert!(began.elapsed() >= Duration::from_secs(least));
                assert!(began.elapsed() < Duration::from_secs(least) + RATE_GRACE);
                tokio::time::resume();
            });
            assert!(others.iter().all(|upload| upload.answer.is_finished()));
            assert_busy_for(&h, &device, size);
            assert_eq!(slow.finish(&h), 400);
            assert!(all_free(&h, &owner, &device), "{path}");
        }
    }
}

fn assert_busy_for(h: &Harness, device: &Device, size: usize) {
    let rest = UPLOAD_BYTES_PER_DEVICE - size;
    let others = full_uploads(h, device, rest / MAX_COMMIT_REQUEST_LEN);
    assert_busy(upload(h, device, MAILBOXES, None, &[]));
    for upload in others {
        upload.cancel(h);
    }
}

#[test]
fn every_device_of_an_account_can_upload_at_once_during_a_key_change() {
    both(|h| {
        let (mut session, mut a, mut b) = two_devices(&h);
        let mut held = full_uploads(&h, &a, 1);
        for other in more_devices(&h, &a, MAX_DEVICES_PER_ACCOUNT - 2) {
            held.push(other.upload(&h, MAILBOXES, MAX_COMMIT_REQUEST_LEN).unwrap());
        }
        held.push(upload(&h, &a, EPOCHS, None, &[]).unwrap());
        add_entry(&mut b, "beside", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut b).unwrap();
        for upload in held {
            upload.cancel(&h);
        }
        sync(&mut session, &mut a).unwrap();
        assert_eq!(snapshot(&a), snapshot(&b));
    });
}

#[test]
fn a_device_can_be_removed_while_the_others_hold_all_they_can() {
    for (devices, full) in [(3, 1), (3, 2), (6, 5), (MAX_DEVICES_PER_ACCOUNT, 49)] {
        both(|h| {
            let (mut session, mut a, b, lost) = three_devices(&h);
            let mut held = fill(&h, &lost);
            assert_busy(upload(&h, &lost, MAILBOXES, Some(1), &[]));
            let others = more_devices(&h, &a, devices - 3);
            if full > 1 {
                held.extend(others.iter().flat_map(|other| other.fill(&h)));
                held.extend(std::iter::from_fn(|| {
                    upload(&h, &b, MAILBOXES, None, &[]).ok()
                }));
            }
            let mine = upload(&h, &a, EPOCHS, Some(own_share(devices)), &[]);
            mine.unwrap().cancel(&h);
            let target = lost.client.state().device();
            revoke(&mut session, &mut a, obsidian_vault::DeviceId(target.0));
            assert_eq!(sync(&mut session, &mut a), Ok(()));
            for upload in held {
                upload.cancel(&h);
            }
        });
    }
}

#[test]
fn many_new_devices_leave_room_for_a_large_key_change() {
    both(|h| {
        let (mut session, mut a, b, lost) = three_devices(&h);
        let reset = |scope: &str| {
            let reset = "UPDATE rate_windows SET expires_at = 0 WHERE scope = $1";
            let query = sqlx::query(reset).bind(scope.to_owned());
            h.rt.block_on(query.execute(&h.server.state.db)).unwrap();
        };
        let new: Vec<_> = (2..NEW_DEVICES_PER_HOUR)
            .map(|_| {
                reset("pairing");
                reset("mailbox");
                pair(&mut session, &mut a)
            })
            .collect();
        reset("pairing");
        let refused = try_pairing(&mut session, &mut a).err().unwrap();
        assert_eq!(refusal(&refused), (429, "rate-limited".to_owned()));

        let mut held = Vec::new();
        for device in [&lost, &b].into_iter().chain(&new) {
            for path in [EPOCHS, MAILBOXES] {
                held.extend(std::iter::from_fn(|| {
                    upload(&h, device, path, None, &[]).ok()
                }));
            }
        }
        let large = 6 * 1024 * 1024;
        upload(&h, &a, EPOCHS, Some(large), &[]).unwrap().cancel(&h);
        let target = lost.client.state().device();
        revoke(&mut session, &mut a, obsidian_vault::DeviceId(target.0));
        for upload in held {
            upload.cancel(&h);
        }

        let device_id = |device: &Device| device.client.state().device().0;
        let ids: Vec<_> = new.iter().map(device_id).collect();
        for unknown in &ids[1..4] {
            let forget = "UPDATE sync_devices SET active = 0 WHERE device_id = $1";
            let query = sqlx::query(forget).bind(unknown.to_vec());
            h.rt.block_on(query.execute(&h.server.state.db)).unwrap();
        }
        let one_left = "UPDATE rate_windows SET hits = hits - 1 WHERE scope = 'device'";
        let query = sqlx::query(one_left);
        h.rt.block_on(query.execute(&h.server.state.db)).unwrap();
        let mut change = || {
            let rotation = super::devices::rotation();
            let target = Some(obsidian_vault::DeviceId(ids[0]));
            session.rotate_keys(&mut a.client, &mut a.store, rotation, None, target)
        };
        let refused = SessionError::Refused {
            status: 429,
            code: Some(SyncErrorCode::RateLimited),
        };
        assert_eq!(change(), Err(refused));
        reset("device");
        reset("pairing");
        assert_eq!(change(), Ok(()));
        pair(&mut session, &mut a);
    });
}

#[test]
fn a_small_removal_finds_room_while_the_server_is_full() {
    both(|h| {
        let (mut session, mut a, b, lost) = three_devices(&h);
        let state = &h.server.state;
        let everything = hold_the_rest(&state.uploads, MAX_KEY_CHANGE_REQUEST_LEN);
        assert_busy(upload(&h, &a, EPOCHS, None, &[]));
        assert_busy(upload(&h, &a, MAILBOXES, Some(MAX_BODY_LEN + 1), &[]));
        let held = [&b, &lost].map(|device| {
            let small = upload(&h, device, MAILBOXES, Some(MAX_BODY_LEN), &[]);
            assert_busy(upload(&h, device, MAILBOXES, Some(1), &[]));
            small.unwrap()
        });
        let target = lost.client.state().device();
        revoke(&mut session, &mut a, obsidian_vault::DeviceId(target.0));
        assert_eq!(sync(&mut session, &mut a), Ok(()));

        let small = hold_the_rest(&state.small_uploads, MAX_BODY_LEN);
        let room = (held.len() + small.len()) * MAX_BODY_LEN;
        assert_eq!(room, 16 * 1024 * 1024);
        assert_busy(upload(&h, &a, MAILBOXES, Some(1), &[]));
        drop((everything, small));
        for upload in held {
            upload.cancel(&h);
        }
        upload(&h, &a, EPOCHS, None, &[]).unwrap().cancel(&h);
    });
}

#[test]
fn a_sign_in_key_gets_no_room_beyond_the_shared_one() {
    both(|h| {
        let owner = h.owner();
        let login = Signer {
            key: owner.key,
            account: owner.account.id,
            device: owner.device,
        };
        login.upload(&h, "/v1/accounts", 1).unwrap().cancel(&h);
        let everything = hold_the_rest(&h.server.state.uploads, MAX_KEY_CHANGE_REQUEST_LEN);
        let refused = login.upload(&h, "/v1/accounts", 1).unwrap_err();
        assert_eq!(refused.status, 503);
        drop(everything);
    });
}

#[test]
fn both_keys_of_a_person_share_one_room() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(&h, &mut session, &owner);
        let login = Signer {
            key: owner.key,
            account: owner.account.id,
            device: owner.device,
        };
        let shared = MAX_KEY_CHANGE_REQUEST_LEN / MAX_COMMIT_REQUEST_LEN;
        let held: Vec<_> = (0..shared)
            .map(|_| login.upload(&h, "/v1/accounts", MAX_COMMIT_REQUEST_LEN))
            .collect::<Result<_, _>>()
            .unwrap();
        let whole = upload(&h, &device, EPOCHS, None, &[]).unwrap();
        assert_busy(upload(&h, &device, MAILBOXES, None, &[]));
        for upload in held {
            upload.cancel(&h);
        }
        upload(&h, &device, MAILBOXES, None, &[])
            .unwrap()
            .cancel(&h);
        whole.cancel(&h);
    });
}

#[test]
fn a_deleted_account_never_shares_the_room_of_a_person() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(&h, &mut session, &owner);
        let key = SigningKey::generate().unwrap();
        let deleted = Signer {
            account: owner.account.id,
            device: random_bytes().unwrap(),
            key,
        };
        let insert = "INSERT INTO account_deletion_devices (account_id, device_id, signing_key) \
                      VALUES ($1, $2, $3)";
        let query = sqlx::query(insert)
            .bind(deleted.account.0.to_vec())
            .bind(deleted.device.to_vec())
            .bind(deleted.key.verifying_key().to_bytes().to_vec())
            .execute(&h.server.state.db);
        h.rt.block_on(query).unwrap();
        let held = deleted.fill(&h);
        assert!(!held.is_empty());
        for upload in fill(&h, &device).into_iter().chain(held) {
            upload.cancel(&h);
        }
    });
}

fn titles(device: &Device) -> BTreeMap<String, usize> {
    let mut titles = BTreeMap::new();
    for (_, title) in snapshot(device).0 {
        *titles.entry(title).or_default() += 1;
    }
    titles
}

#[test]
fn changes_refused_while_the_device_is_full_land_once() {
    both(|h| {
        let (mut session, mut a, mut b) = two_devices(&h);
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        let before = head(&a).0;

        let held = fill(&h, &a);
        add_entry(&mut a, "refused", "JBSWY3DPEHPK3PXP");
        assert_eq!(sync(&mut session, &mut a), Err(busy()));
        assert_eq!(sync(&mut session, &mut a), Err(busy()));
        add_entry(&mut a, "later", "KRSXG5CTMVRXEZLU");
        assert_eq!(sync(&mut session, &mut a), Err(busy()));
        a.client = Client::open(&a.store).unwrap();
        for upload in held {
            upload.cancel(&h);
        }
        add_entry(&mut b, "peer", "MFRGGZDFMZTWQ2LK");
        sync(&mut session, &mut b).unwrap();
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        let expected = ["later", "peer", "refused"].map(|title| (title.to_owned(), 1));
        assert_eq!(titles(&a), BTreeMap::from(expected));
        assert_eq!(snapshot(&a), snapshot(&b));
        assert_eq!((head(&a).0, head(&a).1), (head(&b).0, head(&b).1));
        assert!(head(&a).0 > before);

        let held = fill(&h, &a);
        let epoch = a.client.state().registry_head();
        assert_eq!(
            session.rotate_keys(&mut a.client, &mut a.store, rotation(), None, None),
            Err(busy())
        );
        for upload in held {
            upload.cancel(&h);
        }
        rotate_keys(&mut session, &mut a);
        assert!(a.client.state().registry_head().0 > epoch.0);
        sync(&mut session, &mut b).unwrap();
        add_entry(&mut b, "after-keys", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut b).unwrap();
        sync(&mut session, &mut a).unwrap();
        assert_eq!(snapshot(&a), snapshot(&b));
        assert!(titles(&a).values().all(|count| *count == 1));
        assert_eq!(titles(&a).len(), 4);
    });
}

#[test]
fn an_attachment_part_refused_while_the_device_is_full_can_be_sent_again() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(&h, &mut session, &owner);
        let created = session
            .send(signed(
                &device,
                HttpMethod::Post,
                "/v1/attachments",
                AttachmentCreateRequest { size: PART_LEN }.to_cbor(),
            ))
            .unwrap();
        let id = AttachmentStatus::from_cbor(&created.body).unwrap().id;
        let path = format!("/v1/attachments/{}", hex(&id.0));
        let part = part_to_cbor(&vec![7; PART_LEN as usize]);
        let mut send = |method, path: &str, body| {
            let answer = session.send(signed(&device, method, path, body)).unwrap();
            let status = AttachmentStatus::from_cbor(&answer.body);
            (answer.status, status.map(|status| status.received).ok())
        };
        let first = format!("{path}/parts/0");
        let held = fill(&h, &device);
        assert_eq!(send(HttpMethod::Post, &first, part.clone()), (503, None));
        assert_eq!(
            send(HttpMethod::Get, &path, Vec::new()),
            (200, Some(Vec::new()))
        );
        for upload in held {
            upload.cancel(&h);
        }
        assert_eq!(send(HttpMethod::Post, &first, part), (200, Some(vec![0])));
    });
}

#[test]
fn unfinished_uploads_without_sign_in_are_bounded_per_source() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let mut device = first_device(&h, &mut session, &owner);
        let send = |path: &str, from: &str, declared| {
            let request = Request::post(path)
                .header("content-type", "application/cbor")
                .header("x-forwarded-for", from)
                .body(Body::empty())
                .unwrap();
            begin(&h, request, declared)
        };
        let log_in = "/v1/auth/opaque/login/start";
        let reveal = format!("/v1/pairing/reveals/{}", "01".repeat(16));
        for (from, neighbour, elsewhere) in [
            (CLIENT_IP, CLIENT_IP, "198.51.100.77"),
            ("2001:db8:1:1::1", "2001:db8:1:2::1", "2001:db8:2:1::1"),
        ] {
            let held: Vec<_> = (0..OPEN_UPLOAD_BYTES_PER_SOURCE / MAX_BODY_LEN)
                .map(|n| send([log_in, &reveal][n % 2], from, None).unwrap())
                .collect();
            assert_eq!(send(log_in, neighbour, Some(1)).unwrap_err().status, 503);
            assert_busy(send(&reveal, neighbour, Some(1)));
            send(log_in, elsewhere, Some(1)).unwrap().cancel(&h);
            add_entry(&mut device, "signed-in", "JBSWY3DPEHPK3PXP");
            sync(&mut session, &mut device).unwrap();
            for upload in held {
                upload.cancel(&h);
            }
            send(log_in, neighbour, None).unwrap().cancel(&h);
        }
    });
}
