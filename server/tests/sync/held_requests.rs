use super::devices::{revoke, rotation, three_devices};
use super::*;
use axum::body::Bytes;
use http_body_util::Full;
use obsidian_sync::attachment::{
    AttachmentCreateRequest, AttachmentStatus, PART_LEN, part_to_cbor,
};
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{
    EpochRotation, MAX_COMMIT_REQUEST_LEN, MAX_EPOCH_REQUEST_LEN, MailboxCreateRequest,
    MailboxKind, SignInSetup,
};
use obsidian_vault::SEALED_CHUNK_LEN;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Held {
    name: String,
    finish: oneshot::Sender<()>,
    status: JoinHandle<u16>,
}

fn hold(h: &Harness, request: &HttpRequest) -> Held {
    let (reading, reached) = oneshot::channel();
    let (finish, finished) = oneshot::channel();
    let body = Full::new(Bytes::from(request.body.clone())).with_trailers(async move {
        reading.send(()).unwrap();
        finished.await.unwrap();
        None
    });
    let http = over_http(request, Body::new(body)).unwrap();
    let name = format!("{} {}", http.method(), http.uri());
    let app = h.server.app.clone();
    let status =
        h.rt.spawn(async move { app.oneshot(http).await.unwrap().status().as_u16() });
    h.rt.block_on(reached).unwrap();
    Held {
        name,
        finish,
        status,
    }
}

fn finish(h: &Harness, held: Held) -> (String, u16) {
    held.finish.send(()).unwrap();
    (held.name, h.rt.block_on(held.status).unwrap())
}

pub fn signed(device: &Device, method: HttpMethod, path: &str, body: Vec<u8>) -> HttpRequest {
    let proof = signed_proof(device, method, path, &body);
    HttpRequest {
        method,
        url: format!("{PUBLIC_URL}{path}"),
        headers: vec![
            ("content-type", "application/cbor".to_owned()),
            ("obsidian-proof", proof.to_header()),
        ],
        body,
    }
}

fn attachment(session: &mut Session<Wire<'_>>, device: &Device, size: u64) -> String {
    let body = AttachmentCreateRequest { size }.to_cbor();
    let created = session
        .send(signed(device, HttpMethod::Post, "/v1/attachments", body))
        .unwrap();
    assert_eq!(created.status, 201);
    let id = AttachmentStatus::from_cbor(&created.body).unwrap().id;
    format!("/v1/attachments/{}", data_encoding::HEXLOWER.encode(&id.0))
}

fn mailbox(id: u8) -> Vec<u8> {
    MailboxCreateRequest {
        kind: MailboxKind::Pairing {
            id: [id; 16],
            read_secret_hash: [id; 32],
        },
        blob: vec![id; 64],
    }
    .to_cbor()
    .unwrap()
}

fn requests(session: &mut Session<Wire<'_>>, device: &Device) -> Vec<HttpRequest> {
    let chunk = SEALED_CHUNK_LEN as u64;
    let kept = attachment(session, device, chunk);
    let removed = attachment(session, device, chunk);
    let part = part_to_cbor(&[7; SEALED_CHUNK_LEN]);
    let vault = data_encoding::HEXLOWER.encode(&device.vault.0);
    let posted = session
        .send(signed(
            device,
            HttpMethod::Post,
            "/v1/mailboxes",
            mailbox(1),
        ))
        .unwrap();
    assert_eq!(posted.status, 201);
    let mut requests = vec![
        signed(device, HttpMethod::Get, "/v1/heads", Vec::new()),
        signed(device, HttpMethod::Get, "/v1/registry", Vec::new()),
        signed(
            device,
            HttpMethod::Get,
            &format!("/v1/vaults/{vault}/commits?after=0"),
            Vec::new(),
        ),
        signed(
            device,
            HttpMethod::Get,
            &format!("/v1/vaults/{vault}/snapshot"),
            Vec::new(),
        ),
        signed(device, HttpMethod::Get, "/v1/epochs/1", Vec::new()),
        signed(device, HttpMethod::Get, "/v1/epochs/2", Vec::new()),
        signed(device, HttpMethod::Post, "/v1/mailboxes", mailbox(2)),
        signed(
            device,
            HttpMethod::Get,
            &format!("/v1/pairing/reveals/{}", "01".repeat(16)),
            Vec::new(),
        ),
        signed(
            device,
            HttpMethod::Delete,
            &format!("/v1/mailboxes/{}", "01".repeat(16)),
            Vec::new(),
        ),
        signed(
            device,
            HttpMethod::Post,
            "/v1/attachments",
            AttachmentCreateRequest { size: chunk }.to_cbor(),
        ),
        signed(device, HttpMethod::Get, "/v1/attachments", Vec::new()),
        signed(device, HttpMethod::Get, &kept, Vec::new()),
        signed(device, HttpMethod::Post, &format!("{kept}/parts/0"), part),
        signed(
            device,
            HttpMethod::Get,
            &format!("{kept}/parts/0"),
            Vec::new(),
        ),
        signed(device, HttpMethod::Delete, &removed, Vec::new()),
        signed(device, HttpMethod::Get, "/v1/links", Vec::new()),
        signed(device, HttpMethod::Post, "/v1/links", vec![0xa0]),
        signed(
            device,
            HttpMethod::Delete,
            &format!("/v1/links/{}", "01".repeat(16)),
            Vec::new(),
        ),
        signed(device, HttpMethod::Get, "/v1/recovery/claims", Vec::new()),
        signed(
            device,
            HttpMethod::Delete,
            &format!("/v1/recovery/claims/{}", "01".repeat(16)),
            Vec::new(),
        ),
        signed(device, HttpMethod::Post, "/v1/sign-in", vec![0xa0]),
        signed(
            device,
            HttpMethod::Put,
            "/v1/account/email",
            wanted_email(Some("removed@example.com")),
        ),
    ];
    let setup = SignInSetup::prepare(
        &device.client,
        &device.store,
        Unlock::Account(credential()),
        stamp(),
    )
    .unwrap();
    requests.push(HttpRequest::from_client(setup.request()));
    requests
}

#[test]
fn a_removed_device_cannot_finish_a_request_it_already_opened() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b, mut c) = three_devices(&h);
    add_entry(&mut c, "before-removal@example.com", "JBSWY3DPEHPK3PXP");
    let signer = c.store.sync_signer().unwrap();
    let local = c.store.sync_state().unwrap();
    let push = c
        .client
        .push_vault(&signer, &local, c.vault, stamp())
        .unwrap();
    let mut opened = requests(&mut session, &c);
    opened.push(HttpRequest::from_client(push.request().unwrap()));
    let held: Vec<Held> = opened
        .iter()
        .map(|request| hold(&h, &signed_again(&c.store, request)))
        .collect();

    revoke(&mut session, &mut a, c.store.device_id());

    let accepted: Vec<_> = held
        .into_iter()
        .map(|held| finish(&h, held))
        .filter(|(_, status)| *status != 401)
        .collect();
    assert_eq!(accepted, []);
}

#[test]
fn a_removed_device_cannot_finish_a_key_rotation_it_already_opened() {
    let h = Harness::sqlite();
    let (mut session, mut a, b, mut c) = three_devices(&h);
    let prepared = EpochRotation::prepare(
        &c.client,
        &mut c.store,
        rotation(),
        None,
        Some(b.store.device_id()),
        stamp(),
    )
    .unwrap();
    let held = hold(&h, &HttpRequest::from_client(prepared.request()));

    revoke(&mut session, &mut a, c.store.device_id());

    assert_eq!(finish(&h, held).1, 401);
}

#[test]
fn a_slow_upload_of_the_largest_part_finishes_while_another_device_is_removed() {
    let h = Harness::sqlite();
    let (mut session, mut a, b, c) = three_devices(&h);
    let path = attachment(&mut session, &b, PART_LEN);
    let part = part_to_cbor(&vec![7; PART_LEN as usize]);
    let upload = signed(&b, HttpMethod::Post, &format!("{path}/parts/0"), part);
    let held = hold(&h, &upload);

    revoke(&mut session, &mut a, c.store.device_id());

    assert_eq!(finish(&h, held).1, 200);
}

#[test]
fn a_write_longer_than_its_landing_time_covers_is_refused() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let device = first_device(&h, &mut session, &h.owner());
    let commits = format!("/v1/vaults/{}/commits", common::hex(&device.vault.0));
    for (path, largest) in [
        (commits.as_str(), MAX_COMMIT_REQUEST_LEN),
        ("/v1/epochs", MAX_EPOCH_REQUEST_LEN),
        ("/v1/key-changes", MAX_KEY_CHANGE_REQUEST_LEN),
    ] {
        for (len, status) in [(largest, 400), (largest + 1, 413)] {
            let request = signed(&device, HttpMethod::Post, path, vec![0; len]);
            assert_eq!(session.send(request).unwrap().status, status, "{path}");
        }
    }
}

#[test]
fn maintenance_refuses_sync_writes_and_keeps_signed_pulls_available() {
    let check = |h: &Harness| {
        let mut session = h.session();
        let owner = h.owner();
        let mut device = first_device(h, &mut session, &owner);
        let mailbox_id = [5; 16];
        let mailbox_secret = [6; 32];
        let create = MailboxCreateRequest {
            kind: MailboxKind::Pairing {
                id: mailbox_id,
                read_secret_hash: obsidian_crypto::sha256(&mailbox_secret),
            },
            blob: vec![7; 64],
        }
        .to_cbor()
        .unwrap();
        assert_eq!(
            session
                .send(signed(&device, HttpMethod::Post, "/v1/mailboxes", create))
                .unwrap()
                .status,
            201,
        );
        let mailbox_path = format!("/v1/mailboxes/{}", common::hex(&mailbox_id));
        let read = |method, secret: [u8; 32]| {
            h.rt.block_on(h.server.send(
                method,
                &mailbox_path,
                CLIENT_IP,
                &[(
                    "authorization",
                    format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&secret)),
                )],
                Vec::new(),
            ))
        };
        let held = hold(
            h,
            &signed(&device, HttpMethod::Post, "/v1/mailboxes", mailbox(9)),
        );
        let set = |enabled: i64| {
            h.rt.block_on(
                sqlx::query("UPDATE instance_maintenance SET enabled = $1")
                    .bind(enabled)
                    .execute(&h.server.state.db),
            )
            .unwrap();
        };
        let audit = || h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        let before = audit();
        set(1);
        assert_eq!(finish(h, held).1, 503);
        let head = get(
            &mut session,
            &signed_proof(&device, HttpMethod::Get, "/v1/heads", &[]),
        );
        session.pull(&mut device.client, &mut device.store).unwrap();
        device
            .store
            .create_folder(device.vault, "During maintenance", None)
            .unwrap();
        assert_eq!(
            session.push(&mut device.client, &mut device.store),
            Err(SessionError::Refused {
                status: 503,
                code: Some(SyncErrorCode::Maintenance)
            }),
        );
        session.sync(&mut device.client, &mut device.store).unwrap();
        let head_after = get(
            &mut session,
            &signed_proof(&device, HttpMethod::Get, "/v1/heads", &[]),
        );
        assert_eq!(
            HeadsResponse::from_cbor(&head.body).unwrap().vaults,
            HeadsResponse::from_cbor(&head_after.body).unwrap().vaults
        );
        let refused = read(Method::GET, mailbox_secret);
        assert_eq!(refused.status.as_u16(), 503);
        assert_eq!(
            SyncErrorBody::from_cbor(&refused.body).unwrap().error,
            SyncErrorCode::Maintenance
        );
        let refused_head = read(Method::HEAD, mailbox_secret);
        assert_eq!(refused_head.status.as_u16(), 503);
        assert!(refused_head.body.is_empty());
        assert_eq!(read(Method::GET, [0; 32]).status.as_u16(), 404);
        let limited: i64 =
            h.rt.block_on(
                sqlx::query_scalar("SELECT hits FROM rate_windows WHERE scope = 'mailbox'")
                    .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(limited, 3);

        let request = signed(&device, HttpMethod::Delete, &mailbox_path, Vec::new());
        assert_eq!(session.send(request.clone()).unwrap().status, 503);
        assert_eq!(session.send(request).unwrap().status, 401);
        assert_eq!(audit(), before);
        let count: i64 =
            h.rt.block_on(
                sqlx::query_scalar("SELECT COUNT(*) FROM sync_mailboxes")
                    .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(count, 1);
        set(0);
        let reply = read(Method::GET, mailbox_secret);
        assert_eq!(reply.status.as_u16(), 200);
        assert_eq!(
            MailboxReadResponse::from_cbor(&reply.body).unwrap().blob,
            vec![7; 64]
        );
        assert_eq!(read(Method::GET, mailbox_secret).status.as_u16(), 404);
        session.sync(&mut device.client, &mut device.store).unwrap();
        let resumed = get(
            &mut session,
            &signed_proof(&device, HttpMethod::Get, "/v1/heads", &[]),
        );
        assert_ne!(
            HeadsResponse::from_cbor(&head.body).unwrap().vaults,
            HeadsResponse::from_cbor(&resumed.body).unwrap().vaults
        );
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

#[test]
fn maintenance_enabled_before_the_write_transaction_refuses_queued_sync_writes() {
    let Some(h) = Harness::postgres() else {
        return;
    };
    for operation in ["commit", "epoch", "email"] {
        let mut session = h.session();
        let mut device = first_device(&h, &mut session, &h.owner());
        let request = if operation == "email" {
            signed(
                &device,
                HttpMethod::Put,
                "/v1/account/email",
                wanted_email(Some("maintenance@example.com")),
            )
        } else if operation == "epoch" {
            let rotation = EpochRotation::prepare(
                &device.client,
                &mut device.store,
                rotation(),
                None,
                None,
                stamp(),
            )
            .unwrap();
            HttpRequest::from_client(rotation.request())
        } else {
            device
                .store
                .create_folder(device.vault, "Queued change", None)
                .unwrap();
            let local = device.store.sync_state().unwrap();
            let signer = device.store.sync_signer().unwrap();
            let push = device
                .client
                .push_vault(&signer, &local, device.vault, stamp())
                .unwrap();
            HttpRequest::from_client(push.request().unwrap())
        };
        let db = &h.server.state.db;
        let before = h.rt.block_on(verify_chain(db)).unwrap();
        let held = hold(&h, &request);
        let status = h.rt.block_on(async {
            let mut operator = obsidian_server::audit::Ledger::operator(db).await.unwrap();
            held.finish.send(()).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while h.server.state.ledger.try_lock().is_ok() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the sync write must reach the transaction boundary");
            sqlx::query("UPDATE instance_maintenance SET enabled = 1 WHERE id = 1")
                .execute(&mut *operator.tx)
                .await
                .unwrap();
            operator.commit().await.unwrap();
            held.status.await.unwrap()
        });
        assert_eq!(status, 503, "{}", held.name);
        assert_eq!(h.rt.block_on(verify_chain(db)).unwrap(), before);
        h.rt.block_on(obsidian_server::instance::set_maintenance(db, false, ""))
            .unwrap();
    }
}

fn finish_after_maintenance(h: &Harness, request: &HttpRequest) -> u16 {
    let held = hold(h, request);
    let db = &h.server.state.db;
    h.rt.block_on(async {
        let mut operator = obsidian_server::audit::Ledger::operator(db).await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *operator.tx)
            .await
            .unwrap();
        sqlx::query("UPDATE instance_maintenance SET enabled = 1 WHERE id = 1")
            .execute(&mut *operator.tx)
            .await
            .unwrap();
        held.finish.send(()).unwrap();
        let mut response = held.status;
        let early = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::select! {
                result = &mut response => Some(result.unwrap()),
                () = async {
                    loop {
                        let waiting: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM pg_stat_activity
                             WHERE wait_event_type = 'Lock'
                             AND query LIKE 'SELECT enabled FROM instance_maintenance%FOR SHARE'
                             AND $1 = ANY(pg_blocking_pids(pid))",
                        )
                        .bind(pid)
                        .fetch_one(db)
                        .await
                        .unwrap();
                        if waiting != 0 {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                } => None,
            }
        })
        .await
        .expect("the queued write must respond or reach the maintenance row");
        operator.commit().await.unwrap();
        match early {
            Some(status) => status,
            None => response.await.unwrap(),
        }
    })
}

#[test]
fn a_mailbox_cannot_be_created_while_the_operator_is_enabling_maintenance() {
    let Some(h) = Harness::postgres() else {
        return;
    };
    let mut session = h.session();
    let device = first_device(&h, &mut session, &h.owner());
    let id = 19;
    let request = signed(&device, HttpMethod::Post, "/v1/mailboxes", mailbox(id));
    let status = finish_after_maintenance(&h, &request);
    let db = &h.server.state.db;
    assert_eq!(status, 503);
    let count: i64 =
        h.rt.block_on(
            sqlx::query_scalar("SELECT COUNT(*) FROM sync_mailboxes WHERE id = $1")
                .bind(vec![id; 16])
                .fetch_one(db),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn queued_attachment_writes_leave_the_blob_and_attachment_list_unchanged_in_maintenance() {
    let Some(h) = Harness::postgres() else {
        return;
    };
    let mut session = h.session();
    let device = first_device(&h, &mut session, &h.owner());
    let complete = attachment(&mut session, &device, SEALED_CHUNK_LEN as u64);
    let incomplete = attachment(&mut session, &device, SEALED_CHUNK_LEN as u64);
    let part = part_to_cbor(&[73; SEALED_CHUNK_LEN]);
    let complete_part = format!("{complete}/parts/0");
    let upload = signed(&device, HttpMethod::Post, &complete_part, part.clone());
    assert_eq!(session.send(upload).unwrap().status, 200);
    let db = &h.server.state.db;
    let list = |session: &mut Session<Wire<'_>>| {
        let reply = session
            .send(signed(
                &device,
                HttpMethod::Get,
                "/v1/attachments",
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(reply.status, 200);
        reply.body
    };
    let before = list(&mut session);
    for request in [
        signed(
            &device,
            HttpMethod::Post,
            "/v1/attachments",
            AttachmentCreateRequest {
                size: SEALED_CHUNK_LEN as u64,
            }
            .to_cbor(),
        ),
        signed(
            &device,
            HttpMethod::Post,
            &format!("{incomplete}/parts/0"),
            part.clone(),
        ),
        signed(&device, HttpMethod::Delete, &complete, Vec::new()),
    ] {
        let audit = h.rt.block_on(verify_chain(db)).unwrap();
        assert_eq!(finish_after_maintenance(&h, &request), 503);
        assert_eq!(h.rt.block_on(verify_chain(db)).unwrap(), audit);
        assert_eq!(list(&mut session), before);
        let downloaded = session
            .send(signed(&device, HttpMethod::Get, &complete_part, Vec::new()))
            .unwrap();
        assert_eq!(downloaded.status, 200);
        assert_eq!(downloaded.body, part);
        h.rt.block_on(obsidian_server::instance::set_maintenance(db, false, ""))
            .unwrap();
    }
}
