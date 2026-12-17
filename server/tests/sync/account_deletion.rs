use std::collections::BTreeMap;

use obsidian_account::{AccountDeletion, AccountId};
use obsidian_crypto::random_bytes;
use obsidian_server::store::Dialect;
use obsidian_server::store::blobs::BlobStore;
use obsidian_server::store::deletion::DELETION_GRACE_SECS;
use obsidian_sync::HttpMethod;
use obsidian_sync::auth::{AccountDeletionRequest, AccountDeletionStatus};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{HttpRequest, HttpResponse, Session};
use serde_bytes::ByteArray;
use sqlx::{AnyPool, Row};

use super::common::{CLIENT_IP, PUBLIC_URL, log_in};
use super::{Device, Harness, Owner, Wire, first_device, signed_proof, sync};

const PATH: &str = "/v1/account/deletion";

struct Person {
    owner: Owner,
    device: Device,
}

impl Person {
    fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let owner = h.owner();
        let device = first_device(h, session, &owner);
        Self { owner, device }
    }

    fn id(&self) -> AccountId {
        self.owner.account.id
    }

    fn sync_account(&self) -> [u8; 16] {
        self.device.client.state().account().0
    }

    fn sync_device(&self) -> [u8; 16] {
        self.device.client.state().device().0
    }
}

fn send(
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

fn deletion_body(h: &Harness, login_as: &Owner, device: [u8; 16]) -> Vec<u8> {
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

fn request_deletion(h: &Harness, session: &mut Session<Wire<'_>>, person: &Person) -> HttpResponse {
    let body = deletion_body(h, &person.owner, person.sync_device());
    send(session, &person.device, HttpMethod::Post, body)
}

fn status(response: &HttpResponse) -> AccountDeletionStatus {
    decode_canonical(&response.body, 1024).unwrap()
}

fn read_status(session: &mut Session<Wire<'_>>, person: &Person) -> AccountDeletionStatus {
    let response = send(session, &person.device, HttpMethod::Get, Vec::new());
    assert_eq!(response.status, 200);
    status(&response)
}

fn now() -> u64 {
    obsidian_server::state::now_secs()
}

fn delete_due(h: &Harness, at: u64) -> usize {
    h.rt.block_on(obsidian_server::account::deletion::delete_due(
        &h.server.state,
        at,
    ))
    .unwrap()
}

async fn exec(db: &AnyPool, sql: &'static str, binds: Vec<Bind>) {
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

enum Bind {
    Bytes(Vec<u8>),
    Int(i64),
    Text(String),
}

fn bin(bytes: &[u8]) -> Bind {
    Bind::Bytes(bytes.to_vec())
}

fn id() -> [u8; 16] {
    random_bytes().unwrap()
}

fn hash() -> Bind {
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
            bin(b"roster"),
            bin(b"policy"),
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
            bin(b"entry"),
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
         size, created_at, expires_at, sealed) VALUES ($1, $2, $3, $4, $5, 0, 4, 0, $6, $7)",
        vec![
            bin(&s.link),
            bin(&sync),
            hash(),
            hash(),
            hash(),
            Bind::Int(i64::MAX),
            bin(b"seal"),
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
            bin(b"roster"),
            bin(b"policy"),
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
            bin(b"enrolment"),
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
            bin(b"enrolment"),
            hash(),
        ],
    )
    .await;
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
            bin(b"sealed"),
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
        vec![bin(&sync), bin(&device), bin(b"wrapped")],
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
                bin(b"grant"),
                hash(),
            ],
        )
        .await;
    }
    for (vault, recipient, sender) in [(c.vault, owner, c.account), (vault, c.account, owner)] {
        exec(
            db,
            "INSERT INTO vault_grants (vault_id, recipient_account, sender_account, epoch, \
             grant_cbor, stored_at) VALUES ($1, $2, $3, 0, $4, 0)",
            vec![bin(&vault), bin(&recipient), bin(&sender), bin(b"grant")],
        )
        .await;
    }
    exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 0, $2, $3, $4, $5, 0)",
        vec![bin(&vault), hash(), hash(), bin(b"entry"), bin(&owner)],
    )
    .await;
    exec(
        db,
        "INSERT INTO vault_membership (vault_id, seq, prev_hash, entry_hash, entry_cbor, \
         issuer_account, created_at) VALUES ($1, 1, $2, $3, $4, $5, 0)",
        vec![bin(&c.vault), hash(), hash(), bin(b"entry"), bin(&owner)],
    )
    .await;
    exec(
        db,
        "INSERT INTO service_account_grants (token_id, issuer_account, service_account, \
         grant_cbor, request_hash, issued_at, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, 0, 1, 0)",
        vec![bin(&id()), bin(&owner), bin(&id()), bin(b"grant"), hash()],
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
    let mut found = BTreeMap::new();
    for (table, column) in byte_columns(db).await {
        for needle in needles {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM {table} WHERE {column} = $1"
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
        "vault_membership.issuer_account",
    ];
    for key in left.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{key} still holds the account: {left:?}"
        );
    }
    assert_eq!(left.get("account_deletions.account_id"), Some(&1));
    assert_eq!(left.get("vault_membership.issuer_account"), Some(&1));
    assert_eq!(
        h.rt.block_on(row_count(
            db,
            "SELECT COUNT(*) FROM vault_membership WHERE vault_id = $1",
            &c.vault,
        )),
        2
    );
    let emails: i64 =
        h.rt.block_on(
            sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE email = $1")
                .bind("deleted@example.test".to_owned())
                .fetch_one(db),
        )
        .unwrap();
    assert_eq!(emails, 0);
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
    assert_eq!(gone.status, 401);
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
    });
    assert!(read_status(&mut session, &a).blocking_orgs.is_empty());
    h.rt.block_on(exec(
        db,
        "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
         VALUES ($1, $2, $3, 0)",
        vec![bin(&org), bin(&group), bin(&member.account.id.0)],
    ));
    let refused = request_deletion(&h, &mut session, &a);
    assert_eq!(refused.status, 409);
    assert_eq!(status(&refused).blocking_orgs, vec![ByteArray::new(org)]);
    assert_eq!(read_status(&mut session, &a).due_at, None);

    h.rt.block_on(exec(
        db,
        "DELETE FROM org_group_members WHERE account_id = $1",
        vec![bin(&member.account.id.0)],
    ));
    let scheduled = request_deletion(&h, &mut session, &a);
    assert_eq!(scheduled.status, 200);
    let due = status(&scheduled).due_at.unwrap();
    h.rt.block_on(exec(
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
    ));
    assert_eq!(delete_due(&h, due), 0);
    for sql in [
        "SELECT COUNT(*) FROM organizations WHERE id = $1",
        "SELECT COUNT(*) FROM org_recovery_enrolments WHERE org_id = $1",
    ] {
        assert_eq!(h.rt.block_on(row_count(db, sql, &org)), 1);
    }
    assert_eq!(read_status(&mut session, &a).due_at, Some(due));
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
