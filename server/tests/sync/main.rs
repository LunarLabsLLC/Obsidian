mod account_block;
mod account_deletion;
mod aliases;
#[path = "../common/mod.rs"]
mod common;
mod crossing_changes;
mod deleted_vaults;
mod deletion_operations;
mod device_labels;
mod devices;
mod emergency;
mod entitlements;
mod epochs;
mod first_uploads;
mod full_accounts;
mod grants;
mod held_requests;
mod hosted;
mod kept_originals;
mod late_pushes;
mod linked;
mod links;
mod long_sign_ups;
mod lost_replies;
mod membership;
mod org_owner;
mod org_recovery;
mod orgs;
mod refused_vaults;
mod registry_changes;
mod restore;
mod service_accounts;
mod snapshot_limit;
mod upload_copies;
mod upload_room;

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request};
use common::{
    Account, CLIENT_IP, PUBLIC_URL, TestServer, config, enrol, log_in, postgres_url, sign_up_as,
    sqlite_url, start, temp_dir,
};
use http_body_util::BodyExt;
use obsidian_crypto::{Argon2Profile, SigningKey, SymmetricKey};
use obsidian_otp::OtpUri;
use obsidian_server::SignupMode;
use obsidian_server::audit::verify_chain;
use obsidian_sync::auth::{AccountEmailRequest, account_email_request};
use obsidian_sync::session::{
    HttpRequest, HttpResponse, PROOF_HEADER, Session, SessionError, Transport,
};
use obsidian_sync::{
    BreachSource, Client, CommitsReadResponse, HeadsResponse, HttpMethod, MailboxReadResponse,
    PairingOffer, PairingScan, ReceiptVault, RegistryResponse, RequestProof, ServerInfo,
    ServerReceipt, SnapshotPageResponse, SyncError, SyncErrorBody, SyncErrorCode, VaultHead,
    VerifiedPairing, WireRecordState,
};
use obsidian_vault::{
    AccountCredential, ItemId, Protection, RecordEdit, Unlock, VaultError, VaultId, VaultStore,
    Via, otp_item,
};
use tokio::runtime::Runtime;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery";
static SECRET_KEY: std::sync::LazyLock<obsidian_account::SecretKey> =
    std::sync::LazyLock::new(|| obsidian_account::SecretKey::from_bytes([0x5c; 16]));

fn credential() -> AccountCredential<'static> {
    AccountCredential {
        secret_key: &SECRET_KEY,
        password: PASSWORD,
    }
}
const CANARY: &str = "canary-7f3a9c1e";

type Tamper<'a> = Box<dyn FnMut(&HttpRequest, HttpResponse) -> HttpResponse + 'a>;
type Intercept<'a> = Box<dyn FnMut(&HttpRequest) -> Option<HttpResponse> + 'a>;

struct Wire<'a> {
    rt: &'a Runtime,
    app: Router,
    intercept: Option<Intercept<'a>>,
    tamper: Option<Tamper<'a>>,
    log: Vec<(String, u16)>,
}

fn over_http(request: &HttpRequest, body: Body) -> Result<Request<Body>, SessionError> {
    let path = request
        .url
        .strip_prefix(PUBLIC_URL)
        .ok_or(SessionError::Unreachable)?;
    let mut builder = Request::builder()
        .method(request.method.as_str())
        .uri(path)
        .header("x-forwarded-for", CLIENT_IP);
    for (name, value) in &request.headers {
        builder = builder.header(*name, value);
    }
    builder.body(body).map_err(|_| SessionError::Unreachable)
}

async fn send_over_http(app: &Router, request: &HttpRequest) -> Result<HttpResponse, SessionError> {
    let http = over_http(request, Body::from(request.body.clone()))?;
    let response = app.clone().oneshot(http).await.unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Ok(HttpResponse {
        status,
        body: body.to_vec(),
    })
}

impl Transport for Wire<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        let path = request
            .url
            .strip_prefix(PUBLIC_URL)
            .ok_or(SessionError::Unreachable)?
            .to_owned();
        if let Some(answer) = self
            .intercept
            .as_mut()
            .and_then(|intercept| intercept(&request))
        {
            return Ok(answer);
        }
        let response = self.rt.block_on(send_over_http(&self.app, &request))?;
        self.log.push((
            format!("{} {path}", request.method.as_str()),
            response.status,
        ));
        Ok(match self.tamper.as_mut() {
            Some(tamper) => tamper(&request, response),
            None => response,
        })
    }
}

struct Harness {
    rt: Runtime,
    server: TestServer,
}

impl Harness {
    fn sqlite() -> Self {
        let rt = Runtime::new().unwrap();
        let dir = temp_dir();
        let server = rt.block_on(start(config(&dir, sqlite_url(&dir), SignupMode::Open)));
        Self { rt, server }
    }

    fn postgres() -> Option<Self> {
        let rt = Runtime::new().unwrap();
        let url = rt.block_on(postgres_url())?;
        let dir = temp_dir();
        let server = rt.block_on(start(config(&dir, url, SignupMode::Open)));
        Some(Self { rt, server })
    }

    fn session(&self) -> Session<Wire<'_>> {
        Session::new(Wire {
            rt: &self.rt,
            app: self.server.app.clone(),
            intercept: None,
            tamper: None,
            log: Vec::new(),
        })
    }

    fn receipt_key(&self) -> SigningKey {
        let seed = std::fs::read(&self.server.config.receipt_key_file).unwrap();
        SigningKey::from_seed(SymmetricKey::from_bytes(seed.try_into().unwrap()))
    }

    fn owner(&self) -> Owner {
        self.owner_as(None)
    }

    fn owner_as(&self, wanted: Option<obsidian_account::AccountId>) -> Owner {
        let account = self
            .rt
            .block_on(sign_up_as(&self.server, CLIENT_IP, wanted));
        let login = self.rt.block_on(log_in(&self.server, &account, CLIENT_IP));
        let key = SigningKey::from_seed(SymmetricKey::generate().unwrap());
        let device = self
            .rt
            .block_on(enrol(&self.server, &account, &login, &key));
        Owner {
            account,
            key,
            device,
        }
    }
}

struct Owner {
    account: Account,
    key: SigningKey,
    device: [u8; 16],
}

struct Device {
    store: VaultStore,
    client: Client,
    vault: VaultId,
    _dir: Dir,
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn first_device(h: &Harness, session: &mut Session<Wire<'_>>, owner: &Owner) -> Device {
    let mut device = registered_device(h, session, owner, |_| {});
    session.push(&mut device.client, &mut device.store).unwrap();
    assert!(device.client.latest_receipt(device.vault).is_some());
    device
}

fn registered_device(
    h: &Harness,
    session: &mut Session<Wire<'_>>,
    owner: &Owner,
    prepare: impl FnOnce(&mut VaultStore),
) -> Device {
    let dir = Dir(temp_dir());
    let mut store = VaultStore::create(
        &dir.0.join("vault.sqlite"),
        Protection::Account(credential(), Argon2Profile::Constrained),
    )
    .unwrap();
    let vault = store.personal_vault();
    store.create_folder(vault, "Shared folder", None).unwrap();
    prepare(&mut store);
    register_store(h, session, owner, store, vault, dir)
}

fn register_store(
    h: &Harness,
    session: &mut Session<Wire<'_>>,
    owner: &Owner,
    mut store: VaultStore,
    vault: VaultId,
    dir: Dir,
) -> Device {
    let info = session
        .send(HttpRequest {
            method: HttpMethod::Get,
            url: format!("{PUBLIC_URL}/v1/info"),
            headers: Vec::new(),
            body: Vec::new(),
        })
        .unwrap();
    assert_eq!(info.status, 200);
    let info = ServerInfo::from_cbor(&info.body).unwrap();
    assert_eq!(info.receipt_key, h.receipt_key().verifying_key());
    let mut client = Client::turn_on_sync(&mut store, PUBLIC_URL, info.receipt_key).unwrap();
    session
        .register(&mut client, &mut store, |http| {
            Ok(common::proof(
                &owner.key,
                owner.account.id,
                owner.device,
                http.method,
                http.url.strip_prefix(PUBLIC_URL).unwrap(),
                &http.body,
                common::now_secs(),
            ))
        })
        .unwrap();
    Device {
        store,
        client,
        vault,
        _dir: dir,
    }
}

fn get(session: &mut Session<Wire<'_>>, proof: &RequestProof) -> HttpResponse {
    let response = session.send(HttpRequest::from_proof(proof)).unwrap();
    assert_eq!(response.status, 200, "GET {}", proof.htu());
    response
}

fn post_commits(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    url: String,
    body: &obsidian_sync::CommitWriteRequest,
) -> u16 {
    let stamp = stamp();
    let bytes = body.to_cbor().unwrap();
    let proof = RequestProof::sign_with(
        HttpMethod::Post,
        &url,
        stamp.now_secs,
        stamp.jti,
        &bytes,
        device.client.state().account(),
        device.store.device_id(),
        |signed| {
            Ok(device.store.sync_signer()?.sign_proof(
                PUBLIC_URL,
                device.client.state().account(),
                device.store.device_id(),
                signed,
            )?)
        },
    )
    .unwrap();
    session
        .send(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("obsidian-proof", proof.to_header()),
            ],
            body: bytes,
        })
        .unwrap()
        .status
}

fn now_ms() -> u64 {
    obsidian_server::state::now_ms()
}

fn stamp() -> obsidian_sync::RequestStamp {
    obsidian_sync::session::stamp().unwrap()
}

fn bearer(method: HttpMethod, read: &obsidian_sync::PairingRead<'_>, body: Vec<u8>) -> HttpRequest {
    HttpRequest {
        method,
        url: read.url.clone(),
        headers: vec![(
            "authorization",
            format!(
                "Bearer {}",
                data_encoding::BASE64URL_NOPAD.encode(read.secret)
            ),
        )],
        body,
    }
}

fn verified_pairing(session: &mut Session<Wire<'_>>, a: &mut Device) -> VerifiedPairing {
    try_pairing(session, a).unwrap_or_else(|refused| panic!("{}", refused.status))
}

fn try_pairing(
    session: &mut Session<Wire<'_>>,
    a: &mut Device,
) -> Result<VerifiedPairing, HttpResponse> {
    let now = now_ms();
    let info = ServerInfo::from_cbor(
        &session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}/v1/info"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap()
            .body,
    )
    .unwrap();
    assert!(info.pairing_commit_reveal);
    let mut offer = PairingOffer::new(PUBLIC_URL.to_owned(), now, &info).unwrap();
    let qr = offer.qr().to_cbor().unwrap();
    let mut scan = PairingScan::new(&a.client, &qr, now, &info).unwrap();
    let challenge = scan.challenge(&a.client, &a.store, stamp()).unwrap();
    let created = session.send(HttpRequest::from_client(&challenge)).unwrap();
    assert_eq!(created.status, 201);
    scan.accept_challenge(&created.body, now).unwrap();
    let challenge_read = offer.challenge_read(now).unwrap();
    let answered = session
        .send(bearer(HttpMethod::Get, &challenge_read, Vec::new()))
        .unwrap();
    assert_eq!(answered.status, 200);
    let (target, reveal, code) = offer.reveal(&answered.body, now).unwrap();
    let posted = session
        .send(bearer(HttpMethod::Post, &target, reveal))
        .unwrap();
    assert_eq!(posted.status, 204);
    offer.accept_reveal(posted.status, code).unwrap();
    let revealed = scan.reveal_read(&a.client, &a.store, now, stamp()).unwrap();
    let revealed = session.send(HttpRequest::from_client(&revealed)).unwrap();
    assert_eq!(revealed.status, 200);
    scan.accept_reveal(&revealed.body, now).unwrap();
    assert_eq!(scan.code().unwrap(), code);
    let append = scan
        .confirm(
            &a.client,
            &a.store,
            Unlock::Account(credential()),
            code,
            now,
            stamp(),
        )
        .unwrap();
    let appended = session
        .send(HttpRequest::from_client(append.request()))
        .unwrap();
    if appended.status != 200 {
        return Err(appended);
    }
    let mailbox = append
        .accept(&mut a.client, &mut a.store, &appended.body, now, stamp())
        .unwrap();
    let created = session
        .send(HttpRequest::from_client(mailbox.request(now).unwrap()))
        .unwrap();
    assert_eq!(created.status, 201);
    mailbox.accept(&created.body, now_ms()).unwrap();

    let read = offer.read(code, now).unwrap();
    let blob = session
        .send(HttpRequest {
            method: HttpMethod::Get,
            url: read.url.clone(),
            headers: vec![(
                "authorization",
                format!(
                    "Bearer {}",
                    data_encoding::BASE64URL_NOPAD.encode(read.secret)
                ),
            )],
            body: Vec::new(),
        })
        .unwrap();
    assert_eq!(blob.status, 200);
    MailboxReadResponse::from_cbor(&blob.body).unwrap();
    let pending = offer.accept(code, &blob.body, now).unwrap();
    let registry = get(
        session,
        &pending.registry_request(None, now, stamp()).unwrap(),
    );
    let entries = RegistryResponse::from_cbor(&registry.body).unwrap().entries;
    let mut bootstrap = pending.verify_registry(entries, now).unwrap();
    let pins: Vec<_> = bootstrap.vault_pins().to_vec();
    for pin in pins {
        let proof = bootstrap
            .snapshot_request(pin.vault, None, now, stamp())
            .unwrap();
        let page = SnapshotPageResponse::from_cbor(&get(session, &proof).body).unwrap();
        assert!(page.next_page.is_none());
        let receipt = ServerReceipt::from_cbor(&page.receipt).unwrap();
        bootstrap.verify_snapshot_receipt(&proof, &receipt).unwrap();
        let mut history: Vec<Vec<u8>> = Vec::new();
        while history.last() != Some(&page.commit) {
            let after = history.len().checked_sub(1).map(|last| last as u64);
            let proof = bootstrap
                .history_request(pin.vault, after, now, stamp())
                .unwrap();
            history.extend(
                CommitsReadResponse::from_cbor(&get(session, &proof).body)
                    .unwrap()
                    .commits,
            );
        }
        bootstrap
            .receive_snapshot(pin.vault, &history, page.records, receipt)
            .unwrap();
    }
    Ok(bootstrap.finish(now).unwrap())
}

fn pair(session: &mut Session<Wire<'_>>, a: &mut Device) -> Device {
    let protection = Protection::Account(credential(), Argon2Profile::Constrained);
    pair_with(session, a, protection)
}

fn pair_with(
    session: &mut Session<Wire<'_>>,
    a: &mut Device,
    protection: Protection<'_>,
) -> Device {
    let dir = Dir(temp_dir());
    let store = verified_pairing(session, a)
        .install(&dir.0.join("vault.sqlite"), protection, None)
        .unwrap();
    let client = Client::open(&store).unwrap();
    Device {
        vault: store.personal_vault(),
        store,
        client,
        _dir: dir,
    }
}

#[test]
fn a_paired_device_refuses_a_weak_password() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b) = two_devices(&h);
    let dir = Dir(temp_dir());
    let weak = AccountCredential {
        secret_key: &SECRET_KEY,
        password: "7 chars",
    };
    for protection in [
        Protection::Password(weak.password.as_bytes(), Argon2Profile::Constrained),
        Protection::Account(weak, Argon2Profile::Constrained),
    ] {
        assert_eq!(
            verified_pairing(&mut session, &mut a)
                .install(&dir.0.join("vault.sqlite"), protection, None)
                .err(),
            Some(VaultError::WeakPassword)
        );
    }
}

fn add_entry(device: &mut Device, account: &str, secret: &str) -> ItemId {
    let otp = OtpUri::parse(&format!(
        "otpauth://totp/Example:{account}?secret={secret}&issuer=Example"
    ))
    .unwrap();
    let mut item = otp_item(&otp).unwrap();
    item.set_title(account).unwrap();
    device.store.add_item(device.vault, item).unwrap()
}

fn rename(device: &mut Device, id: ItemId, title: &str) {
    let stored = device
        .store
        .item(device.vault, id)
        .unwrap()
        .item()
        .to_cbor()
        .unwrap();
    let mut item = obsidian_model::Item::from_cbor(&stored).unwrap();
    item.set_title(title).unwrap();
    device
        .store
        .edit_item(device.vault, id, RecordEdit::Item(item))
        .unwrap();
}

fn folder(device: &Device) -> ItemId {
    device.store.folders(device.vault).unwrap()[0].0
}

type Named = Vec<(ItemId, String)>;

fn snapshot(device: &Device) -> (Named, Named) {
    let mut entries: Vec<_> = device
        .store
        .items(device.vault)
        .unwrap()
        .into_iter()
        .map(|(id, record)| (id, record.item().title().to_owned()))
        .collect();
    entries.sort();
    let mut folders: Vec<_> = device
        .store
        .folders(device.vault)
        .unwrap()
        .into_iter()
        .map(|(id, folder)| (id, folder.name().to_owned()))
        .collect();
    folders.sort();
    (entries, folders)
}

fn head(device: &Device) -> (u64, [u8; 32], u64) {
    device.client.state().vault_head(device.vault).unwrap()
}

fn two_devices(h: &Harness) -> (Session<Wire<'_>>, Device, Device) {
    let mut session = h.session();
    let owner = h.owner();
    let mut a = first_device(h, &mut session, &owner);
    let b = pair(&mut session, &mut a);
    (session, a, b)
}

fn sync(session: &mut Session<Wire<'_>>, device: &mut Device) -> Result<(), SessionError> {
    session.sync(&mut device.client, &mut device.store)
}

fn converge(h: &Harness) {
    let (mut session, mut a, mut b) = two_devices(h);
    let shared = folder(&a);
    let contested = add_entry(&mut a, &format!("{CANARY}-shared"), "MFRGGZDFMZTWQ2LK");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));

    let from_a = add_entry(&mut a, &format!("{CANARY}-a"), "JBSWY3DPEHPK3PXP");
    rename(&mut a, contested, &format!("{CANARY}-on-a"));
    rename(&mut b, contested, &format!("{CANARY}-on-b"));
    sync(&mut session, &mut a).unwrap();

    session.transport.log.clear();
    session.push(&mut b.client, &mut b.store).unwrap();
    let statuses: Vec<_> = session
        .transport
        .log
        .iter()
        .map(|(_, status)| *status)
        .collect();
    assert_eq!(statuses.first(), Some(&409), "{:?}", session.transport.log);
    assert_eq!(statuses.last(), Some(&200), "{:?}", session.transport.log);

    let from_b = add_entry(&mut b, &format!("{CANARY}-b"), "KRSXG5CTMVRXEZLU");
    b.store
        .rename_folder(b.vault, shared, &format!("{CANARY} renamed on B"))
        .unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();

    let (entries, folders) = snapshot(&a);
    assert_eq!((entries.clone(), folders.clone()), snapshot(&b));
    assert!(entries.iter().any(|(id, _)| *id == from_a));
    assert!(entries.iter().any(|(id, _)| *id == from_b));
    let winner = &entries.iter().find(|(id, _)| *id == contested).unwrap().1;
    assert!(
        *winner == format!("{CANARY}-on-a") || *winner == format!("{CANARY}-on-b"),
        "{winner}"
    );
    assert_eq!(folders, vec![(shared, format!("{CANARY} renamed on B"))]);
    assert_eq!(head(&a).0, head(&b).0);
    assert_eq!(head(&a).1, head(&b).1);

    assert_no_plaintext(
        h,
        &[
            CANARY,
            "JBSWY3DPEHPK3PXP",
            "KRSXG5CTMVRXEZLU",
            "MFRGGZDFMZTWQ2LK",
            "Shared folder",
        ],
    );
    let audited = h.rt.block_on(async {
        verify_chain(&h.server.state.db).await.unwrap();
        sqlx::query_scalar::<_, String>("SELECT event FROM audit_log ORDER BY seq")
            .fetch_all(&h.server.state.db)
            .await
            .unwrap()
    });
    for event in [
        "sync.account.created",
        "sync.registry.appended",
        "sync.commit.accepted",
    ] {
        assert!(audited.iter().any(|logged| logged == event), "{event}");
    }
}

fn assert_no_plaintext(h: &Harness, needles: &[&str]) {
    let blobs: Vec<Vec<u8>> = h.rt.block_on(async {
        let db = &h.server.state.db;
        let mut blobs = Vec::new();
        for query in [
            "SELECT entry FROM sync_registry_entries",
            "SELECT body FROM sync_commits",
            "SELECT envelope FROM sync_records WHERE envelope IS NOT NULL",
            "SELECT wrapped_key FROM sync_records WHERE wrapped_key IS NOT NULL",
            "SELECT read_secret_hash FROM sync_mailboxes",
        ] {
            blobs.extend(
                sqlx::query_scalar::<_, Vec<u8>>(query)
                    .fetch_all(db)
                    .await
                    .unwrap(),
            );
        }
        blobs
    });
    assert!(blobs.len() > 4);
    let mut files = Vec::new();
    if let Some(path) = h
        .server
        .config
        .database_url
        .strip_prefix("sqlite://")
        .and_then(|rest| rest.split('?').next())
    {
        for suffix in ["", "-wal"] {
            if let Ok(bytes) = std::fs::read(format!("{path}{suffix}")) {
                files.push(bytes);
            }
        }
        assert!(!files.is_empty());
    }
    for needle in needles {
        for haystack in blobs.iter().chain(&files) {
            assert!(
                !haystack
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes()),
                "{needle} reached the server database"
            );
        }
    }
}

#[test]
fn two_devices_converge_on_sqlite() {
    converge(&Harness::sqlite());
}

#[test]
fn two_devices_converge_on_postgres() {
    if let Some(h) = Harness::postgres() {
        converge(&h);
    }
}

#[test]
fn concurrent_folder_renames_merge() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut b).unwrap();
    let shared = folder(&a);
    a.store
        .rename_folder(a.vault, shared, "Renamed on A")
        .unwrap();
    b.store
        .rename_folder(b.vault, shared, "Renamed on B")
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    let (_, folders) = snapshot(&a);
    assert_eq!(snapshot(&a), snapshot(&b));
    assert_eq!(folders.len(), 1);
    assert!(
        ["Renamed on A", "Renamed on B"].contains(&folders[0].1.as_str()),
        "{folders:?}"
    );
    assert_eq!(head(&a).0, head(&b).0);
    assert_eq!(head(&a).1, head(&b).1);
}

fn proof_jti(request: &HttpRequest) -> [u8; 16] {
    let (_, header) = request
        .headers
        .iter()
        .find(|(name, _)| *name == "obsidian-proof")
        .unwrap();
    *RequestProof::from_header(header).unwrap().jti()
}

fn is(request: &HttpRequest, method: HttpMethod, path: &str) -> bool {
    request.method == method
        && request
            .url
            .strip_prefix(PUBLIC_URL)
            .is_some_and(|rest| rest.starts_with(path))
}

fn rolled_back(h: &Harness) {
    let (mut session, mut a, _b) = two_devices(h);
    sync(&mut session, &mut a).unwrap();
    let old = head(&a);
    add_entry(&mut a, "rollback", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    let pinned = head(&a);
    assert!(pinned.0 > old.0);

    let key = h.receipt_key();
    let (account, device, vault) = (
        a.client.state().account(),
        a.client.state().device(),
        a.vault,
    );
    session.transport.tamper = Some(Box::new(move |request, response| {
        if !is(request, HttpMethod::Get, "/v1/heads") {
            return response;
        }
        let honest = HeadsResponse::from_cbor(&response.body).unwrap();
        let stale = ReceiptVault {
            vault,
            seq: old.0,
            hash: old.1,
            counter: old.2,
        };
        let receipt = ServerReceipt::sign(
            &key,
            PUBLIC_URL,
            account,
            device,
            proof_jti(request),
            now_ms() + 1000,
            (honest.registry.seq, honest.registry.hash),
            vec![stale.clone()],
        )
        .unwrap();
        HttpResponse {
            status: 200,
            body: HeadsResponse {
                registry: honest.registry,
                vaults: vec![VaultHead {
                    vault,
                    seq: stale.seq,
                    hash: stale.hash,
                    counter: stale.counter,
                }],
                receipt: receipt.to_cbor(),
            }
            .to_cbor()
            .unwrap(),
        }
    }));
    assert_eq!(
        sync(&mut session, &mut a),
        Err(SessionError::Sync(SyncError::Vault(VaultError::Rollback)))
    );
    assert_eq!(head(&a), pinned);
    session.transport.tamper = None;
    sync(&mut session, &mut a).unwrap();
    assert_eq!(head(&a), pinned);
}

#[test]
fn a_rolled_back_head_is_refused() {
    rolled_back(&Harness::sqlite());
}

#[test]
fn a_rolled_back_head_is_refused_on_postgres() {
    if let Some(h) = Harness::postgres() {
        rolled_back(&h);
    }
}

#[test]
fn a_replayed_receipt_is_refused() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b) = two_devices(&h);
    let recorded = std::rc::Rc::new(std::cell::RefCell::new(None::<HttpResponse>));
    let record = recorded.clone();
    session.transport.tamper = Some(Box::new(move |request, response| {
        if is(request, HttpMethod::Get, "/v1/heads") {
            record.borrow_mut().get_or_insert(response.clone());
        }
        response
    }));
    sync(&mut session, &mut a).unwrap();
    let pinned = head(&a);
    let replay = recorded.borrow().clone().unwrap();
    session.transport.tamper = Some(Box::new(move |request, response| {
        if is(request, HttpMethod::Get, "/v1/heads") {
            replay.clone()
        } else {
            response
        }
    }));
    assert_eq!(
        sync(&mut session, &mut a),
        Err(SessionError::Sync(SyncError::Tampered))
    );
    assert_eq!(head(&a), pinned);
}

fn behind_by_two(h: &Harness) -> (Session<Wire<'_>>, Device, Device) {
    let (mut session, mut a, mut b) = two_devices(h);
    sync(&mut session, &mut b).unwrap();
    add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    add_entry(&mut a, "second", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut a).unwrap();
    (session, a, b)
}

fn tamper_commits(edit: impl Fn(&mut CommitsReadResponse) + 'static) -> Tamper<'static> {
    Box::new(move |request, response| {
        if !is(request, HttpMethod::Get, "/v1/vaults/") || response.status != 200 {
            return response;
        }
        let mut read = CommitsReadResponse::from_cbor(&response.body).unwrap();
        edit(&mut read);
        HttpResponse {
            status: 200,
            body: read.to_cbor().unwrap(),
        }
    })
}

#[test]
fn a_dropped_commit_is_refused() {
    let h = Harness::sqlite();
    let (mut session, a, mut b) = behind_by_two(&h);
    let before = head(&b);
    let entries_before = snapshot(&b);
    session.transport.tamper = Some(tamper_commits(|read| {
        assert_eq!(read.commits.len(), 2);
        read.commits.remove(0);
    }));
    assert_eq!(
        sync(&mut session, &mut b),
        Err(SessionError::Sync(SyncError::Vault(VaultError::Tampered)))
    );
    assert_eq!(head(&b), before);
    assert_eq!(snapshot(&b), entries_before);
    session.transport.tamper = None;
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn a_forged_record_is_refused() {
    let h = Harness::sqlite();
    let (mut session, a, mut b) = behind_by_two(&h);
    let before = head(&b);
    let entries_before = snapshot(&b);
    session.transport.tamper = Some(tamper_commits(|read| {
        let WireRecordState::Live { envelope, .. } = &mut read.records[0].state else {
            panic!("expected a live record");
        };
        let last = envelope.len() - 1;
        envelope[last] ^= 1;
    }));
    assert_eq!(
        sync(&mut session, &mut b),
        Err(SessionError::Sync(SyncError::Vault(VaultError::Tampered)))
    );
    assert_eq!(head(&b), before);
    assert_eq!(snapshot(&b), entries_before);
    session.transport.tamper = None;
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

fn scoped_and_limited(h: &Harness) {
    let (mut session, mut a, _b) = two_devices(h);
    let other_owner = h.owner();
    let mut other = first_device(h, &mut session, &other_owner);
    let path = format!(
        "/v1/vaults/{}/commits",
        data_encoding::HEXLOWER.encode(&a.vault.0)
    );
    let signer = other.store.sync_signer().unwrap();
    let foreign = RequestProof::sign_with(
        HttpMethod::Get,
        &format!("{PUBLIC_URL}{path}"),
        common::now_secs(),
        stamp().jti,
        &[],
        other.client.state().account(),
        other.client.state().device(),
        |body| {
            Ok(signer.sign_proof(
                PUBLIC_URL,
                other.client.state().account(),
                other.client.state().device(),
                body,
            )?)
        },
    )
    .unwrap();
    let response = session.send(HttpRequest::from_proof(&foreign)).unwrap();
    assert_eq!(response.status, 404);

    let reused = session.send(HttpRequest::from_proof(&foreign)).unwrap();
    assert_eq!(reused.status, 401);

    h.rt.block_on(
        sqlx::query("UPDATE sync_accounts SET quota_bytes = used_bytes")
            .execute(&h.server.state.db),
    )
    .unwrap();
    add_entry(&mut a, "over-quota", "JBSWY3DPEHPK3PXP");
    assert_eq!(
        sync(&mut session, &mut a),
        Err(SessionError::Refused {
            status: 413,
            code: Some(SyncErrorCode::QuotaExceeded)
        })
    );
    add_entry(&mut other, "other", "KRSXG5CTMVRXEZLU");
    assert!(sync(&mut session, &mut other).is_err());
}

#[test]
fn vaults_are_scoped_to_their_account_and_quota_is_enforced() {
    scoped_and_limited(&Harness::sqlite());
}

#[test]
fn vaults_are_scoped_to_their_account_and_quota_is_enforced_on_postgres() {
    if let Some(h) = Harness::postgres() {
        scoped_and_limited(&h);
    }
}

fn push_forged(
    session: &mut Session<Wire<'_>>,
    a: &mut Device,
    edit: impl Fn(&mut obsidian_sync::CommitWriteRequest),
) -> HttpResponse {
    let local = a.store.sync_state().unwrap();
    let signer = a.store.sync_signer().unwrap();
    let push = a
        .client
        .push_vault(&signer, &local, a.vault, stamp())
        .unwrap();
    let honest = push.request().unwrap();
    let mut body = obsidian_sync::CommitWriteRequest::from_cbor(honest.body()).unwrap();
    edit(&mut body);
    let bytes = body.to_cbor().unwrap();
    let account = a.client.state().account();
    let device = a.client.state().device();
    let forged = RequestProof::sign_with(
        HttpMethod::Post,
        honest.url(),
        common::now_secs(),
        stamp().jti,
        &bytes,
        account,
        device,
        |message| Ok(signer.sign_proof(PUBLIC_URL, account, device, message)?),
    )
    .unwrap();
    session
        .send(HttpRequest {
            method: HttpMethod::Post,
            url: honest.url().to_owned(),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("obsidian-proof", forged.to_header()),
            ],
            body: bytes,
        })
        .unwrap()
}

#[test]
fn the_server_refuses_commits_that_do_not_verify() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b) = two_devices(&h);
    add_entry(&mut a, "forged", "JBSWY3DPEHPK3PXP");
    let response = push_forged(&mut session, &mut a, |body| {
        let WireRecordState::Live { envelope, .. } = &mut body.records[0].state else {
            panic!("expected a live record");
        };
        let last = envelope.len() - 1;
        envelope[last] ^= 1;
    });
    assert_eq!(response.status, 400);
    let before = head(&a).0;
    sync(&mut session, &mut a).unwrap();
    assert_eq!(head(&a).0, before + 1);
}

#[test]
fn the_server_refuses_an_item_key_wrapped_for_another_item() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b) = two_devices(&h);
    add_entry(&mut a, "rebound", "JBSWY3DPEHPK3PXP");
    let other = folder(&a).0;
    let response = push_forged(&mut session, &mut a, |body| {
        let record = &mut body.records[0];
        let WireRecordState::Live { wrapped_key, .. } = &mut record.state else {
            panic!("expected a live record");
        };
        let at = wrapped_key
            .windows(16)
            .position(|window| window == record.item.0)
            .unwrap();
        wrapped_key[at..at + 16].copy_from_slice(&other);
    });
    assert_eq!(response.status, 400);
    let before = head(&a).0;
    sync(&mut session, &mut a).unwrap();
    assert_eq!(head(&a).0, before + 1);
}

fn signed_proof(device: &Device, method: HttpMethod, path: &str, body: &[u8]) -> RequestProof {
    let signer = device.store.sync_signer().unwrap();
    let account = device.client.state().account();
    let id = device.client.state().device();
    RequestProof::sign_with(
        method,
        &format!("{PUBLIC_URL}{path}"),
        common::now_secs(),
        stamp().jti,
        body,
        account,
        id,
        |message| Ok(signer.sign_proof(PUBLIC_URL, account, id, message)?),
    )
    .unwrap()
}

fn signed_now(store: &VaultStore, held: &RequestProof, jti: [u8; 16], body: &[u8]) -> String {
    let (account, device) = (held.account(), held.device());
    let state = store.sync_state().unwrap();
    let (server, _) = state.server_pin().unwrap();
    let signer = store.sync_signer().unwrap();
    RequestProof::sign_with(
        held.htm(),
        held.htu(),
        common::now_secs(),
        jti,
        body,
        account,
        device,
        |message| Ok(signer.sign_proof(server, account, device, message)?),
    )
    .unwrap()
    .to_header()
}

fn signed_again(store: &VaultStore, request: &HttpRequest) -> HttpRequest {
    let mut request = request.clone();
    let proof = request.headers.iter_mut();
    let proof = proof.filter(|(name, _)| *name == PROOF_HEADER);
    for (_, proof) in proof {
        let held = RequestProof::from_header(proof).unwrap();
        *proof = signed_now(store, &held, stamp().jti, &request.body);
    }
    request
}

fn signed_get(device: &Device, path: &str) -> RequestProof {
    signed_proof(device, HttpMethod::Get, path, &[])
}

#[test]
fn malformed_routes_and_queries_are_refused() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let a = first_device(&h, &mut session, &owner);
    let vault = data_encoding::HEXLOWER.encode(&a.vault.0);
    let upper = vault.to_uppercase();
    for path in [
        format!("/v1/vaults/{upper}/commits"),
        format!("/v1/vaults/{}/commits", &vault[1..]),
        format!("/v1/vaults/{vault}/commits?after=01"),
        format!("/v1/vaults/{vault}/commits?after=-1"),
        format!("/v1/vaults/{vault}/commits?after=18446744073709551616"),
        format!("/v1/vaults/{vault}/commits?after=1&after=2"),
        format!("/v1/vaults/{vault}/commits?since=1"),
        format!("/v1/vaults/{vault}/snapshot?page=00"),
        format!(
            "/v1/vaults/{vault}/snapshot?page={}.{}",
            "0".repeat(64),
            "0".repeat(31)
        ),
        "/v1/registry?after=x".to_owned(),
    ] {
        let response = session
            .send(HttpRequest::from_proof(&signed_get(&a, &path)))
            .unwrap();
        assert_eq!(response.status, 400, "GET {path}");
        assert_eq!(
            SyncErrorBody::from_cbor(&response.body).unwrap().error,
            SyncErrorCode::InvalidRequest,
            "GET {path}"
        );
    }
    let response = session
        .send(HttpRequest::from_proof(&signed_get(
            &a,
            &format!("/v1/vaults/{vault}/commits?after=0"),
        )))
        .unwrap();
    assert_eq!(response.status, 200);
}

fn email_request(device: &Device, body: Vec<u8>, signed: bool) -> HttpRequest {
    let url = format!("{PUBLIC_URL}/v1/account/email");
    let mut headers = vec![("content-type", "application/cbor".to_owned())];
    if signed {
        let proof = signed_proof(device, HttpMethod::Put, "/v1/account/email", &body);
        headers.push(("obsidian-proof", proof.to_header()));
    }
    HttpRequest {
        method: HttpMethod::Put,
        url,
        headers,
        body,
    }
}

fn wanted_email(email: Option<&str>) -> Vec<u8> {
    obsidian_sync::cbor::encode(&AccountEmailRequest {
        email: email.map(str::to_owned),
    })
}

fn contact_address(h: &Harness) {
    let mut session = h.session();
    let owner = h.owner();
    let device = first_device(h, &mut session, &owner);
    let stored = || {
        h.rt.block_on(obsidian_server::store::accounts::email(
            &h.server.state.db,
            owner.account.id,
        ))
        .unwrap()
    };
    let set = |session: &mut Session<Wire<'_>>, address: Option<&str>| {
        let request =
            account_email_request(&device.client, &device.store, address, stamp()).unwrap();
        session.send(HttpRequest::from_client(&request)).unwrap()
    };
    assert_eq!(stored(), None);

    assert_eq!(set(&mut session, Some("  Owner@Example.COM ")).status, 204);
    assert_eq!(stored().as_deref(), Some("owner@example.com"));

    assert_eq!(set(&mut session, Some("second@example.com")).status, 204);
    assert_eq!(stored().as_deref(), Some("second@example.com"));

    let refused = session
        .send(email_request(
            &device,
            wanted_email(Some("owner@exa mple.com")),
            true,
        ))
        .unwrap();
    assert_eq!(refused.status, 400);
    assert_eq!(
        SyncErrorBody::from_cbor(&refused.body).unwrap().error,
        SyncErrorCode::InvalidRequest
    );
    assert_eq!(stored().as_deref(), Some("second@example.com"));

    let unsigned = session
        .send(email_request(
            &device,
            wanted_email(Some("intruder@example.com")),
            false,
        ))
        .unwrap();
    assert_eq!(unsigned.status, 401);
    assert_eq!(stored().as_deref(), Some("second@example.com"));

    assert_eq!(set(&mut session, None).status, 204);
    assert_eq!(stored(), None);

    assert_eq!(set(&mut session, Some("third@example.com")).status, 204);
    assert_eq!(stored().as_deref(), Some("third@example.com"));

    assert!(
        account_email_request(
            &device.client,
            &device.store,
            Some("not an address"),
            stamp()
        )
        .is_err()
    );

    let events: Vec<String> =
        h.rt.block_on(
            sqlx::query_scalar("SELECT event FROM audit_log ORDER BY seq")
                .fetch_all(&h.server.state.db),
        )
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| *event == "account.contact-email.changed")
            .count(),
        4
    );
    for event in &events {
        assert!(!event.contains('@'), "{event} names an address");
    }
    assert_eq!(
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap(),
        events.len() as u64
    );
}

#[test]
fn a_contact_address_is_set_corrected_and_cleared_on_sqlite() {
    contact_address(&Harness::sqlite());
}

#[test]
fn a_contact_address_is_set_corrected_and_cleared_on_postgres() {
    if let Some(h) = Harness::postgres() {
        contact_address(&h);
    }
}

#[test]
fn server_info_carries_the_pinned_breach_source_only_when_the_environment_pins_one() {
    for pinned in [
        None,
        Some(BreachSource::Off),
        Some(BreachSource::HaveIBeenPwned),
        Some(BreachSource::Mirror(
            "https://breach.example.com".to_owned(),
        )),
    ] {
        let rt = Runtime::new().unwrap();
        let dir = temp_dir();
        let mut settings = config(&dir, sqlite_url(&dir), SignupMode::Open);
        settings.pinned_breach_source = pinned.clone();
        let server = rt.block_on(start(settings));
        let mut session = Session::new(Wire {
            rt: &rt,
            app: server.app.clone(),
            intercept: None,
            tamper: None,
            log: Vec::new(),
        });
        let response = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}/v1/info"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(response.status, 200);
        let info = ServerInfo::from_cbor(&response.body).unwrap();
        assert_eq!(info.breach_source, pinned);
    }
}
