use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use axum::Router;
use obsidian_account::{AccountDeletion, AccountId};
use obsidian_crypto::{Argon2Profile, RecoveryKey, SigningKey, SymmetricKey, random_bytes};
use obsidian_ffi::{
    AccountDeletionStatusView, Credential, ObsidianError, ObsidianStore, PasswordProfile,
    SecretBytes, SyncMethod, SyncRequest, SyncResponse, SyncTransport, SyncTransportError,
};
use obsidian_keys::OrgId;
use obsidian_server::account::deletion::{erase_account, remove_pending_files};
use obsidian_server::api::cbor::CBOR_MEDIA_TYPE;
use obsidian_server::audit::Event;
use obsidian_server::store::Dialect;
use obsidian_server::store::blobs::BlobStore;
use obsidian_server::store::deletion::{self as store, Cancelled, DELETION_GRACE_SECS, Erased};
use obsidian_sync::auth::{AccountDeletionRequest, AccountDeletionStatus};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{HttpRequest, HttpResponse, PROOF_HEADER, Session};
use obsidian_sync::{HttpMethod, RequestProof};
use obsidian_vault::{
    Protection, Rotation, RotationPassword, RotationRecovery, Unlock, VaultStore,
};
use serde_bytes::ByteArray;
use sqlx::{AnyPool, Row};
use tokio::runtime::Handle;

use super::common::{CLIENT_IP, PUBLIC_URL, log_in, temp_dir};
use super::emergency::{SmtpMode, both_with_smtp, owner_with_email};
use super::{
    Device, Dir, Harness, Owner, Wire, credential, first_device, registered_device, send_over_http,
    signed_proof, sync,
};

const PATH: &str = "/v1/account/deletion";
const LOGIN_FINISH_PATH: &str = "/v1/auth/opaque/login/finish";

pub(super) struct Person {
    pub(super) owner: Owner,
    pub(super) device: Device,
}

impl Person {
    pub(super) fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let owner = h.owner();
        let device = first_device(h, session, &owner);
        Self { owner, device }
    }

    pub(super) fn id(&self) -> AccountId {
        self.owner.account.id
    }

    pub(super) fn sync_account(&self) -> [u8; 16] {
        self.device.client.state().account().0
    }

    pub(super) fn sync_device(&self) -> [u8; 16] {
        self.device.client.state().device().0
    }
}

pub(super) fn send(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    method: HttpMethod,
    body: Vec<u8>,
) -> HttpResponse {
    let proof = signed_proof(device, method, PATH, &body);
    let mut headers = vec![("obsidian-proof", proof.to_header())];
    if !body.is_empty() {
        headers.push(("content-type", "application/cbor".to_owned()));
    }
    session
        .send(HttpRequest {
            method,
            url: format!("{PUBLIC_URL}{PATH}"),
            headers,
            body,
        })
        .unwrap()
}

pub(super) fn deletion_body(h: &Harness, login_as: &Owner, device: [u8; 16]) -> Vec<u8> {
    let login =
        h.rt.block_on(log_in(&h.server, &login_as.account, CLIENT_IP));
    let mac = AccountDeletion {
        account: login_as.account.id,
        login: login.login,
        device,
    }
    .authenticate(&login.session_key);
    encode(&AccountDeletionRequest {
        login: ByteArray::new(login.login),
        mac: ByteArray::new(mac),
    })
}

pub(super) fn request_deletion(
    h: &Harness,
    session: &mut Session<Wire<'_>>,
    person: &Person,
) -> HttpResponse {
    let body = deletion_body(h, &person.owner, person.sync_device());
    send(session, &person.device, HttpMethod::Post, body)
}

pub(super) fn status(response: &HttpResponse) -> AccountDeletionStatus {
    decode_canonical(&response.body, 1024).unwrap()
}

pub(super) fn read_status(
    session: &mut Session<Wire<'_>>,
    person: &Person,
) -> AccountDeletionStatus {
    let response = send(session, &person.device, HttpMethod::Get, Vec::new());
    assert_eq!(response.status, 200);
    status(&response)
}

struct FfiWire<F> {
    rt: Handle,
    app: Router,
    after_response: F,
}

impl<F> SyncTransport for FfiWire<F>
where
    F: Fn(HttpMethod, &str, &mut HttpResponse) + Send + Sync,
{
    fn send(&self, request: SyncRequest) -> Result<SyncResponse, SyncTransportError> {
        assert!(request.mailbox_read_secret.is_none());
        let method = match request.method {
            SyncMethod::Get => HttpMethod::Get,
            SyncMethod::Post => HttpMethod::Post,
            SyncMethod::Put => HttpMethod::Put,
            SyncMethod::Delete => HttpMethod::Delete,
        };
        let mut headers = Vec::new();
        if !request.body.is_empty() {
            headers.push(("content-type", CBOR_MEDIA_TYPE.to_owned()));
        }
        if let Some(proof) = request.proof {
            headers.push((PROOF_HEADER, proof));
        }
        let request = HttpRequest {
            method,
            url: request.url,
            headers,
            body: request.body,
        };
        let mut response = self
            .rt
            .block_on(send_over_http(&self.app, &request))
            .map_err(|_| SyncTransportError::Failed)?;
        let path = request.url.strip_prefix(PUBLIC_URL).unwrap();
        (self.after_response)(method, path, &mut response);
        Ok(SyncResponse {
            status: response.status,
            body: response.body,
        })
    }
}

pub(super) fn ffi_transport(
    h: &Harness,
    after_response: impl Fn(HttpMethod, &str, &mut HttpResponse) + Send + Sync + 'static,
) -> Arc<dyn SyncTransport> {
    Arc::new(FfiWire {
        rt: h.rt.handle().clone(),
        app: h.server.app.clone(),
        after_response,
    })
}

pub(super) struct FfiAccount {
    pub(super) store: Arc<ObsidianStore>,
    pub(super) id: AccountId,
    dir: Dir,
}

impl FfiAccount {
    fn new() -> Arc<Self> {
        let dir = Dir(temp_dir());
        let path = dir.0.join("vault.sqlite");
        let mut vault = VaultStore::create(
            &path,
            Protection::Account(credential(), Argon2Profile::Constrained),
        )
        .unwrap();
        vault
            .install_recovery_key(&RecoveryKey::generate().unwrap(), true)
            .unwrap();
        drop(vault);

        let account = Arc::new(Self {
            store: ObsidianStore::new(path.to_str().unwrap().to_owned()),
            id: VaultStore::account_id(&path).unwrap().unwrap(),
            dir,
        });
        account.unlock();
        account
    }

    pub(super) fn sign_up(transport: Arc<dyn SyncTransport>) -> Arc<Self> {
        let account = Self::new();
        let (secret_key, password) = account.credentials();
        account
            .store
            .sign_up_server(PUBLIC_URL.to_owned(), None, secret_key, password, transport)
            .unwrap();
        assert!(account.store.sync_status().unwrap().registered);
        account
    }

    fn credentials(&self) -> (SecretBytes, SecretBytes) {
        let credential = credential();
        (
            credential
                .secret_key
                .encode(self.id)
                .as_bytes()
                .to_vec()
                .into(),
            credential.password.as_bytes().to_vec().into(),
        )
    }

    fn unlock(&self) {
        let (secret_key, password) = self.credentials();
        self.store
            .unlock(Credential::Account {
                secret_key,
                password,
            })
            .unwrap();
    }

    fn schedule(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<AccountDeletionStatusView, ObsidianError> {
        let (secret_key, password) = self.credentials();
        self.store
            .schedule_account_deletion(secret_key, password, transport)
    }
}

fn ffi_signup_refuses_stale_recovery_registration(h: Harness) {
    let account = FfiAccount::new();
    let interrupted = ffi_transport(&h, |method, path, response| {
        if (method, path) == (HttpMethod::Post, "/v1/auth/opaque/register/finish") {
            assert_eq!(response.status, 201);
            response.status = 503;
            response.body.clear();
        }
    });
    let (secret_key, password) = account.credentials();
    assert!(
        account
            .store
            .sign_up_server(
                PUBLIC_URL.to_owned(),
                None,
                secret_key,
                password,
                interrupted
            )
            .is_err()
    );

    account.store.lock();
    {
        let credential = credential();
        let mut vault = VaultStore::unlock(
            &account.dir.0.join("vault.sqlite"),
            Unlock::Account(credential),
        )
        .unwrap();
        let key = RecoveryKey::generate().unwrap();
        vault
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Replace(&key),
                device_key: None,
                password: Some(RotationPassword::Account(credential)),
            })
            .unwrap();
        vault.require_confirmed_recovery_key().unwrap();
    }
    account.unlock();
    let retry = ffi_transport(&h, |_, path, _| {
        assert!(
            path == "/v1/info" || path.starts_with("/v1/auth/opaque/"),
            "request after refusal: {path}"
        );
    });
    let (secret_key, password) = account.credentials();
    assert!(matches!(
        account
            .store
            .sign_up_server(PUBLIC_URL.to_owned(), None, secret_key, password, retry),
        Err(ObsidianError::SignupKeyMismatch)
    ));
    assert!(!account.store.sync_status().unwrap().registered);
}

#[test]
fn ffi_signup_refuses_stale_recovery_registration_on_sqlite() {
    ffi_signup_refuses_stale_recovery_registration(Harness::sqlite());
}

#[test]
fn ffi_signup_refuses_stale_recovery_registration_on_postgres() {
    if let Some(h) = Harness::postgres() {
        ffi_signup_refuses_stale_recovery_registration(h);
    }
}

fn change_lock_state(change: impl FnOnce() + Send + 'static) {
    let (completed, waiting) = mpsc::channel();
    std::thread::spawn(move || {
        change();
        let _ = completed.send(());
    });
    waiting
        .recv_timeout(Duration::from_secs(10))
        .expect("changing the vault lock waited for the account deletion response");
}

fn ffi_auth_stops_after_lock_before_a_successful_reply_is_delivered(h: Harness) {
    let account = FfiAccount::new();
    let (secret_key, password) = account.credentials();
    let transport = ffi_transport(&h, {
        let store = account.store.clone();
        move |method, path, response| {
            if path == "/v1/info" {
                return;
            }
            assert_eq!(method, HttpMethod::Post);
            assert_eq!(path, "/v1/auth/opaque/register/start");
            assert_eq!(response.status, 200);
            let store = store.clone();
            change_lock_state(move || store.lock());
        }
    });
    assert_eq!(
        account
            .store
            .sign_up_server(PUBLIC_URL.to_owned(), None, secret_key, password, transport),
        Err(ObsidianError::Locked)
    );
    assert!(account.store.is_locked());

    let account = FfiAccount::sign_up(ffi_transport(&h, |_, _, _| {}));
    let dir = Dir(temp_dir());
    let path = dir.0.join("peer.sqlite");
    let peer = ObsidianStore::new(path.to_str().unwrap().to_owned());
    let (secret_key, password) = account.credentials();
    let transport = ffi_transport(&h, {
        let peer = peer.clone();
        move |method, path, response| {
            if path == "/v1/info" {
                return;
            }
            assert_eq!(method, HttpMethod::Post);
            assert_eq!(path, "/v1/auth/opaque/login/start");
            assert_eq!(response.status, 200);
            let peer = peer.clone();
            change_lock_state(move || peer.lock());
        }
    });
    assert_eq!(
        peer.sign_in_server(
            PUBLIC_URL.to_owned(),
            data_encoding::HEXLOWER.encode(&account.id.0),
            secret_key,
            password,
            PasswordProfile::Constrained,
            transport,
        ),
        Err(ObsidianError::Locked)
    );
    assert!(!path.exists());

    let registry_count = || {
        h.rt.block_on(
            sqlx::query_scalar::<_, i64>(
                "SELECT CAST(COUNT(*) AS BIGINT) FROM sync_registry_entries",
            )
            .fetch_one(&h.server.state.db),
        )
        .unwrap()
    };
    let before = registry_count();
    let (secret_key, password) = account.credentials();
    let transport = ffi_transport(&h, {
        let peer = peer.clone();
        let appended = std::sync::atomic::AtomicBool::new(false);
        move |method, path, response| {
            use std::sync::atomic::Ordering;
            assert!(!appended.load(Ordering::Relaxed), "request after lock");
            if method == HttpMethod::Post && path == "/v1/registry" {
                assert_eq!(response.status, 200);
                appended.store(true, Ordering::Relaxed);
                let peer = peer.clone();
                change_lock_state(move || peer.lock());
            }
        }
    });
    assert_eq!(
        peer.sign_in_server(
            PUBLIC_URL.to_owned(),
            data_encoding::HEXLOWER.encode(&account.id.0),
            secret_key,
            password,
            PasswordProfile::Constrained,
            transport,
        ),
        Err(ObsidianError::Locked)
    );
    assert!(!path.exists());
    assert_eq!(registry_count(), before + 1);
}

#[test]
fn ffi_auth_stops_after_lock_on_sqlite() {
    ffi_auth_stops_after_lock_before_a_successful_reply_is_delivered(Harness::sqlite());
}

#[test]
fn ffi_auth_stops_after_lock_on_postgres() {
    if let Some(h) = Harness::postgres() {
        ffi_auth_stops_after_lock_before_a_successful_reply_is_delivered(h);
    }
}

#[test]
fn ffi_account_deletion_suppresses_schedule_after_lock_and_reunlock_at_login_finish() {
    let h = Harness::sqlite();
    let transport = ffi_transport(&h, |_, _, _| {});
    let account = FfiAccount::sign_up(transport.clone());
    let (reunlocked, observed) = mpsc::channel();
    let racing_transport = ffi_transport(&h, {
        let account = account.clone();
        move |method, path, response| match (method, path) {
            (HttpMethod::Post, LOGIN_FINISH_PATH) => {
                assert_eq!(response.status, 200);
                let account = account.clone();
                change_lock_state(move || {
                    account.store.lock();
                    account.unlock();
                });
                reunlocked.send(()).unwrap();
            }
            (HttpMethod::Post, PATH) => panic!("a stale unlock dispatched an account deletion"),
            _ => {}
        }
    });

    assert_eq!(
        account.schedule(racing_transport),
        Err(ObsidianError::Locked)
    );
    observed.try_recv().unwrap();
    assert!(!account.store.is_locked());
    let view = account.store.account_deletion_status(transport).unwrap();
    assert_eq!(view.due_at_unix_seconds, None);
}

#[test]
fn ffi_account_deletion_preserves_the_accepted_due_date_after_lock() {
    let h = Harness::sqlite();
    let transport = ffi_transport(&h, |_, _, _| {});
    let account = FfiAccount::sign_up(transport.clone());
    let (accepted, observed) = mpsc::channel();
    let racing_transport = ffi_transport(&h, {
        let account = account.clone();
        move |method, path, response| {
            if (method, path) == (HttpMethod::Post, PATH) {
                assert_eq!(response.status, 200);
                let due = status(response).due_at.unwrap();
                let account = account.clone();
                change_lock_state(move || account.store.lock());
                accepted.send(due).unwrap();
            }
        }
    });

    let scheduled = account.schedule(racing_transport).unwrap();
    assert_eq!(
        scheduled.due_at_unix_seconds,
        Some(observed.try_recv().unwrap())
    );
    assert!(account.store.is_locked());
    account.unlock();
    assert_eq!(
        account
            .store
            .account_deletion_status(transport.clone())
            .unwrap(),
        scheduled,
    );
    account
        .store
        .cancel_account_deletion(transport.clone())
        .unwrap();
    let cancelled = account.store.account_deletion_status(transport).unwrap();
    assert_eq!(cancelled.due_at_unix_seconds, None);
}

#[test]
fn ffi_account_deletion_rejects_unexpected_schedule_success_responses() {
    for (intercepted_status, with_blocker) in [(202, false), (200, true), (409, true), (409, false)]
    {
        let h = Harness::sqlite();
        let account = FfiAccount::sign_up(ffi_transport(&h, |_, _, _| {}));
        let (intercepted, observed) = mpsc::channel();
        let transport = ffi_transport(&h, move |method, path, response| {
            if (method, path) == (HttpMethod::Post, PATH) {
                assert_eq!(response.status, 200);
                let mut scheduled = status(response);
                assert!(scheduled.due_at.is_some());
                assert!(scheduled.blocking_orgs.is_empty());
                response.status = intercepted_status;
                if with_blocker {
                    scheduled.blocking_orgs.push(ByteArray::new([0xab; 16]));
                    response.body = encode(&scheduled);
                }
                intercepted.send(()).unwrap();
            }
        });

        assert_eq!(
            account.schedule(transport),
            Err(ObsidianError::AccountDeletionOutcomeUnknown),
            "intercepted HTTP {intercepted_status}",
        );
        observed.try_recv().unwrap();
    }
}

pub(super) fn now() -> u64 {
    obsidian_server::state::now_secs()
}

pub(super) fn delete_due(h: &Harness, at: u64) -> usize {
    h.rt.block_on(obsidian_server::account::deletion::delete_due(
        &h.server.state,
        at,
    ))
    .unwrap()
}

pub(super) async fn exec(db: &AnyPool, sql: &'static str, binds: Vec<Bind>) {
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = match bind {
            Bind::Bytes(bytes) => query.bind(bytes),
            Bind::Int(value) => query.bind(value),
            Bind::Text(value) => query.bind(value),
        };
    }
    query.execute(db).await.unwrap();
}

pub(super) enum Bind {
    Bytes(Vec<u8>),
    Int(i64),
    Text(String),
}

pub(super) fn bin(bytes: &[u8]) -> Bind {
    Bind::Bytes(bytes.to_vec())
}

pub(super) fn id() -> [u8; 16] {
    random_bytes().unwrap()
}

fn cbor_of(ids: &[&[u8]]) -> Bind {
    Bind::Bytes(encode(
        &ids.iter()
            .map(|id| serde_bytes::Bytes::new(id))
            .collect::<Vec<_>>(),
    ))
}

pub(super) fn hash() -> Bind {
    Bind::Bytes(random_bytes::<32>().unwrap().to_vec())
}

struct Bystander {
    account: [u8; 16],
    sync: [u8; 16],
    vault: [u8; 16],
    org: [u8; 16],
    group: [u8; 16],
}

async fn seed_bystander(db: &AnyPool) -> Bystander {
    let c = Bystander {
        account: id(),
        sync: id(),
        vault: id(),
        org: id(),
        group: id(),
    };
    exec(
        db,
        "INSERT INTO accounts (id, opaque_record, stretching_profile, server_slot, recovery_slot, \
         created_at) VALUES ($1, $2, 'standard', $3, $4, 0)",
        vec![bin(&c.account), bin(&[1; 8]), bin(&[2; 8]), bin(&[3; 8])],
    )
    .await;
    exec(
        db,
        "INSERT INTO sync_accounts (id, owner_id, registry_seq, registry_hash, used_bytes, \
         quota_bytes, created_at) VALUES ($1, $2, 0, $3, 0, 1000, 0)",
        vec![bin(&c.sync), bin(&c.account), hash()],
    )
    .await;
    exec(
        db,
        "INSERT INTO sync_vaults (account_id, vault_id, head_seq, head_hash, created_at) \
         VALUES ($1, $2, 0, $3, 0)",
        vec![bin(&c.sync), bin(&c.vault), hash()],
    )
    .await;
    exec(
        db,
        "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
         policy_seq, created_at) VALUES ($1, $2, $3, $4, $5, 1, 0)",
        vec![
            bin(&c.org),
            bin(&c.sync),
            hash(),
            cbor_of(&[&c.sync, &c.account]),
            cbor_of(&[&c.account]),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_groups (id, org_id, name, created_at) VALUES ($1, $2, 'Team', 0)",
        vec![bin(&c.group), bin(&c.org)],
    )
    .await;
    exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 0, $2, $3, $4, $5, 0)",
        vec![
            bin(&c.vault),
            hash(),
            hash(),
            cbor_of(&[&c.vault, &c.account]),
            bin(&c.account),
        ],
    )
    .await;
    c
}

struct Seeded {
    attachment: [u8; 16],
    org: [u8; 16],
    link: [u8; 16],
}

async fn seed_everything(h: &Harness, a: &Person, c: &Bystander) -> Seeded {
    let db = &h.server.state.db;
    let owner = a.id().0;
    let sync = a.sync_account();
    let vault = a.device.vault.0;
    let device = a.sync_device();
    let s = Seeded {
        attachment: id(),
        org: id(),
        link: id(),
    };
    let group = id();
    h.server
        .state
        .blobs
        .put(sync, s.attachment, 0, b"ciphertext".to_vec())
        .await
        .unwrap();
    exec(
        db,
        "INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, 0, 10)",
        vec![bin(&s.attachment), bin(&sync)],
    )
    .await;
    exec(
        db,
        "INSERT INTO attachment_parts (attachment_id, part) VALUES ($1, 0)",
        vec![bin(&s.attachment)],
    )
    .await;
    exec(
        db,
        "INSERT INTO share_links (id, account_id, request_hash, status_hash, open_hash, passcode, \
         size, created_at, expires_at, sealed) VALUES ($1, $2, $3, $4, $5, 0, 35, 0, $6, $7)",
        vec![
            bin(&s.link),
            bin(&sync),
            hash(),
            hash(),
            hash(),
            Bind::Int(i64::MAX),
            cbor_of(&[&owner, &sync]),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO share_link_files (attachment_id, link_id) VALUES ($1, $2)",
        vec![bin(&s.attachment), bin(&s.link)],
    )
    .await;
    exec(
        db,
        "INSERT INTO share_link_views (link_id, view_hash, opened_at) VALUES ($1, $2, 0)",
        vec![bin(&s.link), hash()],
    )
    .await;
    exec(
        db,
        "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
         policy_seq, created_at) VALUES ($1, $2, $3, $4, $5, 1, 0)",
        vec![
            bin(&s.org),
            bin(&sync),
            hash(),
            cbor_of(&[&sync, &owner]),
            cbor_of(&[&owner]),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_groups (id, org_id, name, created_at) VALUES ($1, $2, 'Own', 0)",
        vec![bin(&group), bin(&s.org)],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
         VALUES ($1, $2, $3, 0)",
        vec![bin(&s.org), bin(&group), bin(&owner)],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_group_vaults (org_id, group_id, vault_id, bound_at) VALUES ($1, $2, $3, 0)",
        vec![bin(&s.org), bin(&group), bin(&vault)],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_admin_permissions (org_id, account_id, permission, granted_at) \
         VALUES ($1, $2, 'members', 0)",
        vec![bin(&s.org), bin(&owner)],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_recovery_enrolments (enrolment_id, org_id, member_account, \
         enrolment_cbor, request_hash, created_at) VALUES ($1, $2, $3, $4, $5, 0)",
        vec![
            bin(&id()),
            bin(&s.org),
            bin(&owner),
            cbor_of(&[&owner]),
            hash(),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
         VALUES ($1, $2, $3, 0)",
        vec![bin(&c.org), bin(&c.group), bin(&owner)],
    )
    .await;
    exec(
        db,
        "INSERT INTO org_recovery_enrolments (enrolment_id, org_id, member_account, \
         enrolment_cbor, request_hash, created_at) VALUES ($1, $2, $3, $4, $5, 0)",
        vec![
            bin(&id()),
            bin(&c.org),
            bin(&owner),
            cbor_of(&[&owner]),
            hash(),
        ],
    )
    .await;
    let mut ledger = h.server.state.ledger().await.unwrap();
    ledger
        .append_for_org(
            Event::OrgGroupMemberAdded,
            OrgId(s.org),
            Some(a.id()),
            None,
            Some(a.id()),
        )
        .await
        .unwrap();
    ledger.commit().await.unwrap();
    exec(
        db,
        "INSERT INTO recovery_claims (id, account_id, recovery_id, started_at, ready_at, state) \
         VALUES ($1, $2, $3, 0, 0, 'held')",
        vec![bin(&id()), bin(&sync), hash()],
    )
    .await;
    exec(
        db,
        "INSERT INTO sync_mailboxes (id, account_id, device_id, read_secret_hash, blob, \
         expires_at) VALUES ($1, $2, $3, $4, $5, $6)",
        vec![
            bin(&id()),
            bin(&sync),
            bin(&device),
            hash(),
            cbor_of(&[&sync, &device]),
            Bind::Int(i64::MAX),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO sync_epochs (account_id, epoch) VALUES ($1, 1) ON CONFLICT (account_id) DO NOTHING",
        vec![bin(&sync)],
    )
    .await;
    exec(
        db,
        "INSERT INTO sync_epoch_blobs (account_id, device_id, blob) VALUES ($1, $2, $3) \
         ON CONFLICT (account_id, device_id) DO NOTHING",
        vec![bin(&sync), bin(&device), cbor_of(&[&sync, &device])],
    )
    .await;
    for (owner_account, contact) in [(owner, c.account), (c.account, owner)] {
        exec(
            db,
            "INSERT INTO emergency_grants (grant_id, owner_account, contact_account, \
             waiting_period_secs, grant_cbor, request_hash, created_at) \
             VALUES ($1, $2, $3, 86400, $4, $5, 0)",
            vec![
                bin(&id()),
                bin(&owner_account),
                bin(&contact),
                cbor_of(&[&owner_account, &contact]),
                hash(),
            ],
        )
        .await;
    }
    for (vault, recipient, sender) in [
        (c.vault, owner, c.account),
        (vault, c.account, owner),
        (c.vault, c.account, owner),
    ] {
        exec(
            db,
            "INSERT INTO vault_grants (vault_id, recipient_account, sender_account, epoch, \
             grant_cbor, stored_at) VALUES ($1, $2, $3, 0, $4, 0)",
            vec![
                bin(&vault),
                bin(&recipient),
                bin(&sender),
                cbor_of(&[&vault, &recipient, &sender]),
            ],
        )
        .await;
    }
    exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 0, $2, $3, $4, $5, 0)",
        vec![
            bin(&vault),
            hash(),
            hash(),
            cbor_of(&[&vault, &owner]),
            bin(&owner),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 1, $2, $3, $4, $5, 0)",
        vec![
            bin(&c.vault),
            hash(),
            hash(),
            cbor_of(&[&c.vault, &owner]),
            bin(&owner),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 2, $2, $3, $4, $5, 0)",
        vec![
            bin(&c.vault),
            hash(),
            hash(),
            cbor_of(&[&c.vault, &c.account, &owner]),
            bin(&c.account),
        ],
    )
    .await;
    let token = id();
    exec(
        db,
        "INSERT INTO service_account_grants (token_id, issuer_account, service_account, \
         grant_cbor, request_hash, issued_at, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, 0, 1, 0)",
        vec![
            bin(&token),
            bin(&owner),
            bin(&id()),
            cbor_of(&[&owner]),
            hash(),
        ],
    )
    .await;
    exec(
        db,
        "INSERT INTO service_account_writes (id, token_id, write_cbor, seq) \
         VALUES ($1, $2, $3, 1)",
        vec![bin(&id()), bin(&token), cbor_of(&[&owner])],
    )
    .await;
    let sign_in_device: Vec<u8> =
        sqlx::query_scalar("SELECT id FROM devices WHERE account_id = $1")
            .bind(owner.to_vec())
            .fetch_one(db)
            .await
            .unwrap();
    exec(
        db,
        "INSERT INTO instance_admins (account_id, totp_secret, totp_last_step, granted_at) \
         VALUES ($1, $2, 0, 0)",
        vec![bin(&owner), bin(b"totp")],
    )
    .await;
    exec(
        db,
        "INSERT INTO instance_admin_recovery_codes (account_id, code_hash) VALUES ($1, $2)",
        vec![bin(&owner), hash()],
    )
    .await;
    exec(
        db,
        "INSERT INTO instance_admin_sessions (account_id, device_id, started_at, seen_at) \
         VALUES ($1, $2, 0, 0)",
        vec![bin(&owner), Bind::Bytes(sign_in_device)],
    )
    .await;
    exec(
        db,
        "INSERT INTO proof_replays (account_id, device_id, jti, expires_at) VALUES ($1, $2, $3, $4)",
        vec![bin(&sync), bin(&device), bin(&id()), Bind::Int(i64::MAX)],
    )
    .await;
    exec(
        db,
        "UPDATE accounts SET email = $1 WHERE id = $2",
        vec![Bind::Text("deleted@example.test".to_owned()), bin(&owner)],
    )
    .await;
    exec(
        db,
        "INSERT INTO email_aliases (id, account_id, address, created_at) VALUES ($1, $2, $3, 0)",
        vec![
            bin(&id()),
            bin(&owner),
            Bind::Text("gone@alias.test".to_owned()),
        ],
    )
    .await;
    s
}

async fn byte_columns(db: &AnyPool) -> Vec<(String, String)> {
    let sql = match Dialect::of(db).unwrap() {
        Dialect::Sqlite => {
            "SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c \
             WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' \
             AND m.name <> '_sqlx_migrations' AND upper(c.type) = 'BLOB'"
        }
        Dialect::Postgres => {
            "SELECT CAST(table_name AS TEXT), CAST(column_name AS TEXT) \
             FROM information_schema.columns \
             WHERE table_schema = current_schema() AND data_type = 'bytea' \
             AND table_name <> '_sqlx_migrations'"
        }
    };
    sqlx::query(sql)
        .fetch_all(db)
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

async fn mentions(db: &AnyPool, needles: &[&[u8]]) -> BTreeMap<String, i64> {
    let dialect = Dialect::of(db).unwrap();
    let mut found = BTreeMap::new();
    for (table, column) in byte_columns(db).await {
        let holds = match dialect {
            Dialect::Sqlite => format!("instr({column}, $1) > 0"),
            Dialect::Postgres => format!("position($1 in {column}) > 0"),
        };
        for needle in needles {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM {table} WHERE {holds}"
            )))
            .bind(needle.to_vec())
            .fetch_one(db)
            .await
            .unwrap();
            if count > 0 {
                *found.entry(format!("{table}.{column}")).or_default() += count;
            }
        }
    }
    found
}

async fn row_count(db: &AnyPool, sql: &'static str, key: &[u8]) -> i64 {
    sqlx::query_scalar(sql)
        .bind(key.to_vec())
        .fetch_one(db)
        .await
        .unwrap()
}

fn erases_everything(h: &Harness) {
    let mut session = h.session();
    let mut a = Person::new(h, &mut session);
    let mut b = Person::new(h, &mut session);
    let db = &h.server.state.db;
    let c = h.rt.block_on(seed_bystander(db));
    let seeded = h.rt.block_on(seed_everything(h, &a, &c));
    let sign_in_devices: Vec<Vec<u8>> =
        h.rt.block_on(
            sqlx::query_scalar("SELECT id FROM devices WHERE account_id = $1")
                .bind(a.id().0.to_vec())
                .fetch_all(db),
        )
        .unwrap();
    let b_devices: Vec<Vec<u8>> =
        h.rt.block_on(
            sqlx::query_scalar("SELECT id FROM devices WHERE account_id = $1")
                .bind(b.id().0.to_vec())
                .fetch_all(db),
        )
        .unwrap();
    let b_needles: Vec<Vec<u8>> = [
        b.id().0.to_vec(),
        b.sync_account().to_vec(),
        b.sync_device().to_vec(),
        b.device.vault.0.to_vec(),
    ]
    .into_iter()
    .chain(b_devices)
    .collect();
    let b_needles: Vec<&[u8]> = b_needles.iter().map(Vec::as_slice).collect();
    let b_before = h.rt.block_on(mentions(db, &b_needles));

    let scheduled = request_deletion(h, &mut session, &a);
    assert_eq!(scheduled.status, 200);
    let due = status(&scheduled).due_at.unwrap();
    assert!(due >= now() + DELETION_GRACE_SECS - 5);
    assert_eq!(delete_due(h, due - 1), 0);
    assert_eq!(read_status(&mut session, &a).due_at, Some(due));
    sync(&mut session, &mut a.device).unwrap();

    assert_eq!(delete_due(h, due), 1);
    assert_eq!(delete_due(h, due + 1), 0);

    let a_needles: Vec<Vec<u8>> = [
        a.id().0.to_vec(),
        a.sync_account().to_vec(),
        a.sync_device().to_vec(),
        a.device.vault.0.to_vec(),
        seeded.attachment.to_vec(),
        seeded.org.to_vec(),
        seeded.link.to_vec(),
    ]
    .into_iter()
    .chain(sign_in_devices)
    .collect();
    let a_needles: Vec<&[u8]> = a_needles.iter().map(Vec::as_slice).collect();
    let left = h.rt.block_on(mentions(db, &a_needles));
    let allowed = [
        "audit_log.account_id",
        "audit_log.device_id",
        "account_deletions.account_id",
        "account_deletions.sync_account_id",
        "account_deletion_devices.account_id",
        "account_deletion_devices.device_id",
        "vault_membership.issuer_account",
        "vault_membership.entry_cbor",
        "vault_grants.sender_account",
        "vault_grants.grant_cbor",
        "org_audit_entries.org_id",
        "org_audit_entries.subject_account_id",
    ];
    for key in left.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{key} still holds the account: {left:?}"
        );
    }
    assert_eq!(left.get("account_deletions.account_id"), Some(&1));
    assert_eq!(left.get("vault_membership.issuer_account"), Some(&1));
    assert_eq!(left.get("vault_membership.entry_cbor"), Some(&2));
    assert_eq!(left.get("vault_grants.sender_account"), Some(&1));
    assert_eq!(left.get("vault_grants.grant_cbor"), Some(&1));
    assert_eq!(left.get("org_audit_entries.org_id"), Some(&1));
    assert_eq!(left.get("org_audit_entries.subject_account_id"), Some(&1));
    for (sql, count) in [
        (
            "SELECT COUNT(*) FROM vault_membership WHERE vault_id = $1",
            3,
        ),
        ("SELECT COUNT(*) FROM vault_grants WHERE vault_id = $1", 1),
    ] {
        assert_eq!(h.rt.block_on(row_count(db, sql, &c.vault)), count, "{sql}");
    }
    let emails: i64 =
        h.rt.block_on(
            sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE email = $1")
                .bind("deleted@example.test".to_owned())
                .fetch_one(db),
        )
        .unwrap();
    assert_eq!(emails, 0);
    let aliases: i64 =
        h.rt.block_on(
            sqlx::query_scalar("SELECT COUNT(*) FROM email_aliases WHERE account_id = $1")
                .bind(a.id().0.to_vec())
                .fetch_one(db),
        )
        .unwrap();
    assert_eq!(aliases, 0);
    let tombstones: i64 =
        h.rt.block_on(
            sqlx::query_scalar("SELECT COUNT(*) FROM email_alias_tombstones WHERE address = $1")
                .bind("gone@alias.test".to_owned())
                .fetch_one(db),
        )
        .unwrap();
    assert_eq!(tombstones, 1);
    assert!(
        h.rt.block_on(
            h.server
                .state
                .blobs
                .get(a.sync_account(), seeded.attachment, 0)
        )
        .unwrap()
        .is_none()
    );

    for (sql, key) in [
        ("SELECT COUNT(*) FROM accounts WHERE id = $1", &c.account),
        ("SELECT COUNT(*) FROM sync_accounts WHERE id = $1", &c.sync),
        (
            "SELECT COUNT(*) FROM sync_vaults WHERE vault_id = $1",
            &c.vault,
        ),
        ("SELECT COUNT(*) FROM organizations WHERE id = $1", &c.org),
        ("SELECT COUNT(*) FROM org_groups WHERE id = $1", &c.group),
    ] {
        assert_eq!(h.rt.block_on(row_count(db, sql, key)), 1, "{sql}");
    }
    assert_eq!(h.rt.block_on(mentions(db, &b_needles)), b_before);
    sync(&mut session, &mut b.device).unwrap();

    let gone = send(&mut session, &a.device, HttpMethod::Get, Vec::new());
    assert_eq!(gone.status, 410);
    assert_eq!(
        obsidian_sync::SyncErrorBody::from_cbor(&gone.body)
            .unwrap()
            .error,
        obsidian_sync::SyncErrorCode::AccountGone
    );
    assert!(sync(&mut session, &mut a.device).is_err());
    assert!(
        h.rt.block_on(obsidian_server::audit::verify_chain(db))
            .is_ok()
    );
}

#[test]
fn a_deleted_account_leaves_nothing_but_audit_rows_on_sqlite() {
    erases_everything(&Harness::sqlite());
}

#[test]
fn a_deleted_account_leaves_nothing_but_audit_rows_on_postgres() {
    if let Some(h) = Harness::postgres() {
        erases_everything(&h);
    }
}

#[test]
fn an_upload_racing_the_erase_still_leaves_a_cleanup_entry_on_postgres() {
    let Some(h) = Harness::postgres() else {
        return;
    };
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let due = status(&request_deletion(&h, &mut session, &a))
        .due_at
        .unwrap();
    let attachment = id();
    let state = h.server.state.clone();
    let erased = h.rt.block_on(async {
        let db = &state.db;
        let mut upload = db.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *upload)
            .await
            .unwrap();
        sqlx::query("UPDATE sync_accounts SET used_bytes = used_bytes + 10 WHERE id = $1")
            .bind(a.sync_account().to_vec())
            .execute(&mut *upload)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, 0, 10)",
        )
        .bind(attachment.to_vec())
        .bind(a.sync_account().to_vec())
        .execute(&mut *upload)
        .await
        .unwrap();
        let erasing = tokio::spawn({
            let state = state.clone();
            let owner = a.id();
            async move { erase_account(&state, owner, due).await }
        });
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(pid)
            .fetch_one(db)
            .await
            .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        upload.commit().await.unwrap();
        erasing.await.unwrap()
    });
    assert_eq!(erased.unwrap(), Erased::Deleted);
    let pending = h.rt.block_on(store::pending_files(&state.db)).unwrap();
    assert!(
        pending
            .iter()
            .any(|file| file.owner == a.sync_account() && file.id.0 == attachment)
    );
}

#[test]
fn deletion_needs_a_fresh_password_proof_bound_to_the_device() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let other = h.owner();
    let without_login = encode(&AccountDeletionRequest {
        login: ByteArray::new(id()),
        mac: ByteArray::new([0; 32]),
    });
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Post, without_login).status,
        401
    );
    let someone_else = deletion_body(&h, &other, a.sync_device());
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Post, someone_else).status,
        401
    );
    let other_device = deletion_body(&h, &a.owner, id());
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Post, other_device).status,
        401
    );
    let good = deletion_body(&h, &a.owner, a.sync_device());
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Post, good.clone()).status,
        200
    );
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Post, good).status,
        401
    );
    let unsigned = session
        .send(HttpRequest {
            method: HttpMethod::Delete,
            url: format!("{PUBLIC_URL}{PATH}"),
            headers: Vec::new(),
            body: Vec::new(),
        })
        .unwrap();
    assert_eq!(unsigned.status, 401);
    assert!(read_status(&mut session, &a).due_at.is_some());
}

#[test]
fn any_signed_in_device_stops_a_deletion_and_a_retry_keeps_the_date() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let first = request_deletion(&h, &mut session, &a);
    assert_eq!(first.status, 200);
    let due = status(&first).due_at.unwrap();
    let again = request_deletion(&h, &mut session, &a);
    assert_eq!(again.status, 200);
    assert_eq!(status(&again).due_at, Some(due));
    for _ in 0..2 {
        assert_eq!(
            send(&mut session, &a.device, HttpMethod::Delete, Vec::new()).status,
            204
        );
    }
    assert_eq!(read_status(&mut session, &a).due_at, None);
    assert_eq!(delete_due(&h, due + 1), 0);
    let db = &h.server.state.db;
    assert_eq!(
        h.rt.block_on(row_count(
            db,
            "SELECT COUNT(*) FROM accounts WHERE id = $1",
            &a.id().0
        )),
        1
    );
    let events: Vec<String> = h
        .rt
        .block_on(
            sqlx::query_scalar(
                "SELECT event FROM audit_log WHERE account_id = $1 AND event LIKE 'account.deletion.%' \
                 ORDER BY seq",
            )
            .bind(a.id().0.to_vec())
            .fetch_all(db),
        )
        .unwrap();
    assert_eq!(
        events,
        ["account.deletion.scheduled", "account.deletion.cancelled"]
    );
}

#[test]
fn the_only_owner_of_an_organization_with_members_is_refused() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let member = h.owner();
    let db = &h.server.state.db;
    let org = id();
    let group = id();
    h.rt.block_on(async {
        exec(
            db,
            "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
             policy_seq, created_at) VALUES ($1, $2, $3, $4, $5, 1, 0)",
            vec![
                bin(&org),
                bin(&a.sync_account()),
                hash(),
                bin(b"roster"),
                bin(b"policy"),
            ],
        )
        .await;
        exec(
            db,
            "INSERT INTO org_groups (id, org_id, name, created_at) VALUES ($1, $2, 'Team', 0)",
            vec![bin(&group), bin(&org)],
        )
        .await;
        exec(
            db,
            "INSERT INTO org_recovery_enrolments (enrolment_id, org_id, member_account, \
             enrolment_cbor, request_hash, created_at) VALUES ($1, $2, $3, $4, $5, 0)",
            vec![
                bin(&id()),
                bin(&org),
                bin(&member.account.id.0),
                bin(b"enrolment"),
                hash(),
            ],
        )
        .await;
    });
    assert!(read_status(&mut session, &a).blocking_orgs.is_empty());
    let add_member = || {
        h.rt.block_on(exec(
            db,
            "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
             VALUES ($1, $2, $3, 0)",
            vec![bin(&org), bin(&group), bin(&member.account.id.0)],
        ))
    };
    let remove_member = || {
        h.rt.block_on(exec(
            db,
            "DELETE FROM org_group_members WHERE account_id = $1",
            vec![bin(&member.account.id.0)],
        ))
    };
    add_member();
    let refused = request_deletion(&h, &mut session, &a);
    assert_eq!(refused.status, 409);
    assert_eq!(status(&refused).blocking_orgs, vec![ByteArray::new(org)]);
    assert_eq!(read_status(&mut session, &a).due_at, None);

    remove_member();
    let scheduled = request_deletion(&h, &mut session, &a);
    assert_eq!(scheduled.status, 200);
    let due = status(&scheduled).due_at.unwrap();
    add_member();
    let blocked = "SELECT COUNT(*) FROM account_deletions WHERE account_id = $1 \
                   AND blocked_at IS NOT NULL";
    let state = &h.server.state;
    assert_eq!(
        h.rt.block_on(erase_account(state, a.id(), due)).unwrap(),
        Erased::Blocked { first: true }
    );
    assert_eq!(
        h.rt.block_on(erase_account(state, a.id(), due + 1))
            .unwrap(),
        Erased::Blocked { first: false }
    );
    assert_eq!(delete_due(&h, due + 2), 0);
    assert_eq!(h.rt.block_on(row_count(db, blocked, &a.id().0)), 1);
    assert_eq!(
        h.rt.block_on(row_count(
            db,
            "SELECT COUNT(*) FROM organizations WHERE id = $1",
            &org
        )),
        1
    );
    assert_eq!(read_status(&mut session, &a).due_at, Some(due));

    remove_member();
    assert_eq!(delete_due(&h, due + 3), 1);
    assert_eq!(h.rt.block_on(row_count(db, blocked, &a.id().0)), 0);
    assert_eq!(
        h.rt.block_on(row_count(
            db,
            "SELECT COUNT(*) FROM organizations WHERE id = $1",
            &org
        )),
        0
    );
}

#[test]
fn a_deleted_account_id_cannot_be_registered_again() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let scheduled = request_deletion(&h, &mut session, &a);
    let due = status(&scheduled).due_at.unwrap();
    assert_eq!(delete_due(&h, due), 1);
    let again = h.rt.block_on(obsidian_server::store::accounts::insert(
        &h.server.state.db,
        &obsidian_server::store::accounts::NewAccount {
            id: a.id(),
            opaque_record: b"record",
            stretching_profile: "standard",
            server_slot: b"slot",
            recovery_slot: b"slot",
            email: None,
            created_at: 0,
        },
    ));
    assert!(!again.unwrap());
}

fn vault_rows(h: &Harness, vault: &[u8]) -> [i64; 3] {
    let db = &h.server.state.db;
    [
        "SELECT COUNT(*) FROM vault_membership WHERE vault_id = $1",
        "SELECT COUNT(*) FROM vault_grants WHERE vault_id = $1",
        "SELECT COUNT(*) FROM org_group_vaults WHERE vault_id = $1",
    ]
    .map(|sql| h.rt.block_on(row_count(db, sql, vault)))
}

#[test]
fn deleting_an_account_never_reaches_a_vault_id_another_account_holds() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let db = &h.server.state.db;
    let c = h.rt.block_on(seed_bystander(db));
    let own = a.device.vault.0;
    h.rt.block_on(async {
        exec(
            db,
            "INSERT INTO sync_vaults (account_id, vault_id, head_seq, head_hash, created_at) \
             VALUES ($1, $2, 0, $3, 0)",
            vec![bin(&a.sync_account()), bin(&c.vault), hash()],
        )
        .await;
        exec(
            db,
            "INSERT INTO sync_vaults (account_id, vault_id, head_seq, head_hash, created_at) \
             VALUES ($1, $2, 0, $3, 0)",
            vec![bin(&c.sync), bin(&own), hash()],
        )
        .await;
        exec(
            db,
            "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
             issuer_account, created_at) VALUES ($1, 0, $2, $3, $4, $5, 0)",
            vec![bin(&own), hash(), hash(), bin(b"entry"), bin(&a.id().0)],
        )
        .await;
        for vault in [c.vault, own] {
            exec(
                db,
                "INSERT INTO vault_grants (vault_id, recipient_account, sender_account, epoch, \
                 grant_cbor, stored_at) VALUES ($1, $2, $2, 0, $3, 0)",
                vec![bin(&vault), bin(&c.account), bin(b"grant")],
            )
            .await;
            exec(
                db,
                "INSERT INTO org_group_vaults (org_id, group_id, vault_id, bound_at) \
                 VALUES ($1, $2, $3, 0)",
                vec![bin(&c.org), bin(&c.group), bin(&vault)],
            )
            .await;
        }
    });
    let before = [vault_rows(&h, &c.vault), vault_rows(&h, &own)];
    assert_eq!(before, [[1, 1, 1], [1, 1, 1]]);
    let due = status(&request_deletion(&h, &mut session, &a))
        .due_at
        .unwrap();
    assert_eq!(delete_due(&h, due), 1);
    assert_eq!([vault_rows(&h, &c.vault), vault_rows(&h, &own)], before);
    for vault in [c.vault, own] {
        assert_eq!(
            h.rt.block_on(row_count(
                db,
                "SELECT COUNT(*) FROM sync_vaults WHERE vault_id = $1",
                &vault
            )),
            1
        );
    }
}

#[test]
fn a_vault_id_whose_membership_log_belongs_to_another_account_is_refused() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let db = &h.server.state.db;
    let c = h.rt.block_on(seed_bystander(db));
    let owner = h.owner();
    let mut device = registered_device(&h, &mut session, &owner, |_| {});
    h.rt.block_on(exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 0, $2, $3, $4, $5, 0)",
        vec![
            bin(&device.vault.0),
            hash(),
            hash(),
            bin(b"entry"),
            bin(&c.account),
        ],
    ));
    assert!(session.push(&mut device.client, &mut device.store).is_err());
    assert_eq!(
        h.rt.block_on(row_count(
            db,
            "SELECT COUNT(*) FROM sync_vaults WHERE vault_id = $1",
            &device.vault.0
        )),
        0
    );
}

#[test]
fn a_cancel_that_answered_before_the_sweep_keeps_the_account() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let mut a = Person::new(&h, &mut session);
    let due = status(&request_deletion(&h, &mut session, &a))
        .due_at
        .unwrap();
    let state = &h.server.state;
    let listed = h.rt.block_on(store::due(&state.db, due)).unwrap();
    assert_eq!(listed, vec![a.id()]);
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Delete, Vec::new()).status,
        204
    );
    assert_eq!(
        h.rt.block_on(erase_account(state, a.id(), due)).unwrap(),
        Erased::NotDue
    );
    sync(&mut session, &mut a.device).unwrap();
    assert_eq!(read_status(&mut session, &a).due_at, None);
}

#[test]
fn files_of_a_deleted_account_are_removed_by_a_later_sweep() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let a = Person::new(&h, &mut session);
    let state = &h.server.state;
    let db = &state.db;
    let sync_id = a.sync_account();
    let attachment = id();
    h.rt.block_on(async {
        state
            .blobs
            .put(sync_id, attachment, 0, b"ciphertext".to_vec())
            .await
            .unwrap();
        exec(
            db,
            "INSERT INTO attachments (id, owner_id, created_at, size) VALUES ($1, $2, 0, 10)",
            vec![bin(&attachment), bin(&sync_id)],
        )
        .await;
    });
    let due = status(&request_deletion(&h, &mut session, &a))
        .due_at
        .unwrap();
    assert_eq!(
        h.rt.block_on(erase_account(state, a.id(), due)).unwrap(),
        Erased::Deleted
    );
    let pending = "SELECT COUNT(*) FROM account_deletion_files WHERE owner_id = $1";
    assert_eq!(h.rt.block_on(row_count(db, pending, &sync_id)), 1);
    assert!(
        h.rt.block_on(state.blobs.get(sync_id, attachment, 0))
            .unwrap()
            .is_some()
    );
    let cancelled = h.rt.block_on(async {
        let mut conn = db.acquire().await.unwrap();
        store::cancel(&mut conn, a.id()).await.unwrap()
    });
    assert_eq!(cancelled, Cancelled::AlreadyDeleted);
    assert_eq!(
        send(&mut session, &a.device, HttpMethod::Delete, Vec::new()).status,
        410
    );

    assert_eq!(h.rt.block_on(remove_pending_files(state)), 1);
    assert_eq!(h.rt.block_on(row_count(db, pending, &sync_id)), 0);
    assert!(
        h.rt.block_on(state.blobs.get(sync_id, attachment, 0))
            .unwrap()
            .is_none()
    );
}

#[test]
fn one_account_that_cannot_be_deleted_does_not_stop_the_others() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let stuck = Person::new(&h, &mut session);
    let next = Person::new(&h, &mut session);
    let db = &h.server.state.db;
    h.rt.block_on(async {
        exec(
            db,
            "CREATE TABLE deletion_hold (account_id BLOB NOT NULL REFERENCES accounts (id))",
            Vec::new(),
        )
        .await;
        exec(
            db,
            "INSERT INTO deletion_hold (account_id) VALUES ($1)",
            vec![bin(&stuck.id().0)],
        )
        .await;
    });
    let mut due = 0;
    for person in [&stuck, &next] {
        due = status(&request_deletion(&h, &mut session, person))
            .due_at
            .unwrap();
    }
    assert_eq!(delete_due(&h, due), 1);
    let accounts = "SELECT COUNT(*) FROM accounts WHERE id = $1";
    assert_eq!(h.rt.block_on(row_count(db, accounts, &stuck.id().0)), 1);
    assert_eq!(h.rt.block_on(row_count(db, accounts, &next.id().0)), 0);
    assert!(read_status(&mut session, &stuck).due_at.is_some());
}

#[test]
fn the_owner_is_mailed_when_a_deletion_is_scheduled() {
    both_with_smtp(SmtpMode::Accept, None, false, |h, smtp| {
        let mut session = h.session();
        let owner = owner_with_email(h, Some("owner@example.test"));
        let device = first_device(h, &mut session, &owner);
        let a = Person { owner, device };
        let due = status(&request_deletion(h, &mut session, &a))
            .due_at
            .unwrap();
        let mail = smtp.recv();
        let expected = obsidian_server::mail::deletion_notice(PUBLIC_URL, due);
        assert_eq!(mail.rcpt_to, ["<owner@example.test>"]);
        assert_eq!(mail.header("subject").as_deref(), Some(expected.subject));
        let body = mail.body();
        assert_eq!(body, expected.body);
        for id in [
            a.id().0,
            a.sync_account(),
            a.sync_device(),
            a.device.vault.0,
        ] {
            assert!(!body.contains(&data_encoding::HEXLOWER.encode(&id)));
        }
        let db = &h.server.state.db;
        let sent = "SELECT COUNT(*) FROM audit_log WHERE account_id = $1 \
                    AND event = 'account.deletion.notice.sent'";
        let mut recorded = 0;
        for _ in 0..50 {
            recorded = h.rt.block_on(row_count(db, sent, &a.id().0));
            if recorded > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(recorded, 1);
        assert_eq!(request_deletion(h, &mut session, &a).status, 200);
        smtp.assert_empty();
    });
}

#[test]
fn a_deleted_account_device_receives_account_gone_on_sync() {
    let check = |h: &Harness| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let key = SigningKey::from_seed(SymmetricKey::generate().unwrap());
        let revoked = id();
        h.rt.block_on(
            sqlx::query(
                "INSERT INTO sync_devices (account_id, device_id, signing_key, active) \
                 VALUES ($1, $2, $3, 0)",
            )
            .bind(a.sync_account().to_vec())
            .bind(revoked.to_vec())
            .bind(key.verifying_key().to_bytes().to_vec())
            .execute(&h.server.state.db),
        )
        .unwrap();
        let due = status(&request_deletion(h, &mut session, &a))
            .due_at
            .unwrap();
        assert_eq!(
            h.rt.block_on(erase_account(&h.server.state, a.id(), due))
                .unwrap(),
            Erased::Deleted
        );

        let response = send(&mut session, &a.device, HttpMethod::Get, Vec::new());
        assert_eq!(response.status, 410);
        let body = obsidian_sync::SyncErrorBody::from_cbor(&response.body).unwrap();
        assert_eq!(body.error, obsidian_sync::SyncErrorCode::AccountGone);

        for (account, device) in [
            (a.sync_account(), a.sync_device()),
            (a.sync_account(), revoked),
            (a.sync_account(), id()),
            (id(), id()),
        ] {
            let url = format!("{PUBLIC_URL}{PATH}");
            let proof = RequestProof::sign(
                &key,
                HttpMethod::Get,
                &url,
                now(),
                random_bytes().unwrap(),
                &[],
                obsidian_vault::AccountId(account),
                obsidian_vault::DeviceId(device),
            )
            .unwrap();
            let refused = session
                .send(HttpRequest {
                    method: HttpMethod::Get,
                    url,
                    headers: vec![(PROOF_HEADER, proof.to_header())],
                    body: Vec::new(),
                })
                .unwrap();
            assert_eq!(refused.status, 401);
            let body = obsidian_sync::SyncErrorBody::from_cbor(&refused.body).unwrap();
            assert_eq!(body.error, obsidian_sync::SyncErrorCode::Proof);
        }
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

#[test]
fn ffi_sync_reports_account_gone_and_preserves_the_local_vault() {
    let check = |h: &Harness| {
        let transport = ffi_transport(h, |_, _, _| {});
        let account = FfiAccount::sign_up(transport.clone());
        let vault_count = account.store.vaults().unwrap().len();
        assert_ne!(vault_count, 0);
        let due = account
            .schedule(transport.clone())
            .unwrap()
            .due_at_unix_seconds
            .unwrap();
        assert_eq!(
            h.rt.block_on(erase_account(&h.server.state, account.id, due))
                .unwrap(),
            Erased::Deleted
        );

        let error = account.store.sync_now(transport).unwrap_err();
        assert_eq!(error, ObsidianError::AccountGone);

        let generic = ffi_transport(h, |_, _, response| {
            if response.status == 410 {
                response.body.clear();
            }
        });
        let error = account.store.sync_now(generic).unwrap_err();
        assert_eq!(error, ObsidianError::SyncHttp { status: 410 });
        assert_eq!(account.store.vaults().unwrap().len(), vault_count);
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}
