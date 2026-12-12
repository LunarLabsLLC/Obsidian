use super::devices::{revoke, rotation, three_devices};
use super::*;
use axum::body::Bytes;
use http_body_util::Full;
use obsidian_sync::attachment::{
    AttachmentCreateRequest, AttachmentStatus, PART_LEN, part_to_cbor,
};
use obsidian_sync::{EpochRotation, MailboxCreateRequest, MailboxKind, SignInSetup};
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
    let held: Vec<Held> = opened.iter().map(|request| hold(&h, request)).collect();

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
