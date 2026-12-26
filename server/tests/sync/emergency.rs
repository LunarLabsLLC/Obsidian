use super::held_requests::signed;
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use obsidian_account::AccountId;
use obsidian_keys::{
    DEFAULT_WAITING_PERIOD_SECS, DirectoryEntry, EmergencyGrant, EmergencyGrantId, IdentityKeys,
    IssuerHead, ItemKey, MIN_WAITING_PERIOD_SECS, Pin, VaultKey, VerifiedIdentity,
};
use obsidian_model::{
    Field, FieldKind, Item, ItemId as ModelItemId, ItemKind, VaultId as ModelVaultId,
};
use obsidian_server::audit::export_json_lines;
use obsidian_server::config::SmtpConfig;
use obsidian_server::mail::EmergencyNotice;
use obsidian_sync::emergency;
use sqlx::{Column, Row};

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

pub(super) struct Identity {
    keys: IdentityKeys,
    verified: VerifiedIdentity,
}

impl Identity {
    pub(super) fn of(account: AccountId) -> Self {
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        let (_, verified, _) = Pin::trust_on_first_use(&entry).unwrap();
        Self { keys, verified }
    }

    pub(super) fn seal(
        &self,
        id: EmergencyGrantId,
        vaults: &[&VaultKey],
        waiting_period_secs: u64,
        contact: &Identity,
    ) -> EmergencyGrant {
        EmergencyGrant::seal(
            id,
            vaults.iter().copied(),
            waiting_period_secs,
            IssuerHead {
                seq: 0,
                hash: [0; 32],
            },
            (&self.keys, &self.verified),
            &contact.verified,
        )
        .unwrap()
    }
}

pub(super) fn create(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    grant: &EmergencyGrant,
) -> HttpResponse {
    let request = emergency::create_grant(&device.client, &device.store, grant, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn request_access(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: EmergencyGrantId,
) -> HttpResponse {
    let request = emergency::request_access(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn deny_access(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: EmergencyGrantId,
) -> HttpResponse {
    let request = emergency::deny_access(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn release_grant(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: EmergencyGrantId,
) -> HttpResponse {
    let request = emergency::release_grant(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn revoke(session: &mut Session<Wire<'_>>, device: &Device, id: EmergencyGrantId) -> HttpResponse {
    let request = emergency::revoke_grant(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read_registry(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: EmergencyGrantId,
    after: Option<u64>,
) -> HttpResponse {
    let request =
        emergency::read_registry(&device.client, &device.store, id, after, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read_snapshot(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: EmergencyGrantId,
    vault: VaultId,
) -> HttpResponse {
    let request =
        emergency::read_snapshot(&device.client, &device.store, id, vault, None, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn refusal(response: &HttpResponse) -> (u16, String) {
    let body = SyncErrorBody::from_cbor(&response.body).unwrap();
    (response.status, body.error.as_str().to_owned())
}

fn set_maintenance(h: &Harness, enabled: i64) {
    h.rt.block_on(
        sqlx::query("UPDATE instance_maintenance SET enabled = $1")
            .bind(enabled)
            .execute(&h.server.state.db),
    )
    .unwrap();
}

fn stored_grants(h: &Harness) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM emergency_grants").fetch_one(&h.server.state.db),
    )
    .unwrap()
}

fn emergency_events(h: &Harness) -> Vec<String> {
    h.rt.block_on(
        sqlx::query_scalar(
            "SELECT event FROM audit_log WHERE event LIKE 'emergency.%' ORDER BY seq",
        )
        .fetch_all(&h.server.state.db),
    )
    .unwrap()
}

pub(super) fn rewind_requested_at(h: &Harness, id: EmergencyGrantId, delta_secs: i64) {
    h.rt.block_on(
        sqlx::query(
            "UPDATE emergency_grants SET requested_at = requested_at - $1 WHERE grant_id = $2",
        )
        .bind(delta_secs)
        .bind(id.0.to_vec())
        .execute(&h.server.state.db),
    )
    .unwrap();
}

fn requested_at_of(h: &Harness, id: EmergencyGrantId) -> Option<i64> {
    h.rt.block_on(
        sqlx::query_scalar("SELECT requested_at FROM emergency_grants WHERE grant_id = $1")
            .bind(id.0.to_vec())
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

fn released_at_of(h: &Harness, id: EmergencyGrantId) -> Option<i64> {
    h.rt.block_on(
        sqlx::query_scalar("SELECT released_at FROM emergency_grants WHERE grant_id = $1")
            .bind(id.0.to_vec())
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

fn owner_registry(h: &Harness, owner: AccountId) -> Vec<(i64, Vec<u8>)> {
    h.rt.block_on(
        sqlx::query(
            "SELECT seq, entry FROM sync_registry_entries WHERE account_id = \
             (SELECT id FROM sync_accounts WHERE owner_id = $1) ORDER BY seq",
        )
        .bind(owner.0.to_vec())
        .fetch_all(&h.server.state.db),
    )
    .unwrap()
    .iter()
    .map(|row| (row.get(0), row.get(1)))
    .collect()
}

fn mark_revoked(h: &Harness, id: EmergencyGrantId) {
    h.rt.block_on(
        sqlx::query("UPDATE emergency_grants SET revoked_at = created_at WHERE grant_id = $1")
            .bind(id.0.to_vec())
            .execute(&h.server.state.db),
    )
    .unwrap();
}

#[test]
fn contact_requests_waits_and_opens_released_grant_to_recover_vault_keys() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let mut owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);

        let vault_a = VaultKey::generate(owner_dev.vault, 2).unwrap();
        let second = session
            .create_vault(&mut owner_dev.client, &mut owner_dev.store, "Second")
            .unwrap();
        let vault_b = VaultKey::generate(second, 5).unwrap();
        let secret_title = "emergency-recovery-canary-9a4e";
        let mut item_a = Item::new(ItemKind::Login, secret_title).unwrap();
        item_a
            .push(Field::text("password", FieldKind::Hidden, "bank-safe-code-7731").unwrap())
            .unwrap();
        let item_key_a = ItemKey::generate().unwrap();
        let wrapped_a = vault_a
            .wrap_item_key(ModelItemId([0x01; 16]), &item_key_a)
            .unwrap();
        let record_a = item_key_a
            .seal_item(vault_a.vault(), ModelItemId([0x01; 16]), 1, &item_a)
            .unwrap();

        let item_b = Item::new(ItemKind::Note, "second-vault-secret").unwrap();
        let item_key_b = ItemKey::generate().unwrap();
        let wrapped_b = vault_b
            .wrap_item_key(ModelItemId([0x02; 16]), &item_key_b)
            .unwrap();
        let record_b = item_key_b
            .seal_item(vault_b.vault(), ModelItemId([0x02; 16]), 3, &item_b)
            .unwrap();

        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(
            id,
            &[&vault_b, &vault_a],
            DEFAULT_WAITING_PERIOD_SECS,
            &contact_id,
        );

        let created = create(&mut session, &owner_dev, &grant);
        assert_eq!(created.status, 201);
        assert_eq!(created.body, grant.to_cbor());

        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, id)),
            (409, "conflict".to_owned())
        );

        let requested = request_access(&mut session, &contact_dev, id);
        assert_eq!(requested.status, 204);
        let first_requested_at = requested_at_of(h, id).unwrap();

        let retry_request = request_access(&mut session, &contact_dev, id);
        assert_eq!(retry_request.status, 204);
        assert_eq!(requested_at_of(h, id), Some(first_requested_at));

        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, id)),
            (409, "conflict".to_owned())
        );

        rewind_requested_at(h, id, (DEFAULT_WAITING_PERIOD_SECS - 60) as i64);
        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, id)),
            (409, "conflict".to_owned())
        );

        rewind_requested_at(h, id, 61);
        let released = release_grant(&mut session, &contact_dev, id);
        assert_eq!(released.status, 200);
        assert_eq!(released.body, grant.to_cbor());

        let decoded = EmergencyGrant::from_cbor(&released.body).unwrap();
        let recovered = decoded
            .open((&contact_id.keys, &contact_id.verified), &owner_id.verified)
            .unwrap();
        assert_eq!(recovered.len(), 2);
        let recovered_of = |vault: &VaultKey| {
            let key = recovered
                .iter()
                .find(|key| key.vault() == vault.vault())
                .unwrap();
            assert_eq!(key.epoch(), vault.epoch());
            key
        };

        let unwrapped_a = recovered_of(&vault_a)
            .open_item_key(&wrapped_a, ModelItemId([0x01; 16]))
            .unwrap();
        let opened_a = unwrapped_a
            .open_item(&record_a, vault_a.vault(), ModelItemId([0x01; 16]), 1)
            .unwrap();
        assert_eq!(
            opened_a.to_cbor().unwrap().as_slice(),
            item_a.to_cbor().unwrap().as_slice()
        );

        let unwrapped_b = recovered_of(&vault_b)
            .open_item_key(&wrapped_b, ModelItemId([0x02; 16]))
            .unwrap();
        let opened_b = unwrapped_b
            .open_item(&record_b, vault_b.vault(), ModelItemId([0x02; 16]), 3)
            .unwrap();
        assert_eq!(
            opened_b.to_cbor().unwrap().as_slice(),
            item_b.to_cbor().unwrap().as_slice()
        );

        let rows =
            h.rt.block_on(
                sqlx::query("SELECT * FROM audit_log WHERE event LIKE 'emergency.%' ORDER BY seq")
                    .fetch_all(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(rows.len(), 3);
        let owner_device_id = owner_dev.client.state().device().0.to_vec();
        let contact_device_id = contact_dev.client.state().device().0.to_vec();
        for (row, (event, account, device)) in rows.iter().zip([
            (
                "emergency.grant.created",
                owner.account.id.0.to_vec(),
                owner_device_id,
            ),
            (
                "emergency.access.requested",
                contact.account.id.0.to_vec(),
                contact_device_id.clone(),
            ),
            (
                "emergency.access.released",
                contact.account.id.0.to_vec(),
                contact_device_id,
            ),
        ]) {
            assert_eq!(
                row.columns().iter().map(Column::name).collect::<Vec<_>>(),
                [
                    "seq",
                    "at",
                    "event",
                    "account_id",
                    "device_id",
                    "prev_hash",
                    "hash",
                    "hash_format"
                ]
            );
            assert_eq!(row.get::<String, _>("event"), event);
            assert_eq!(row.get::<Option<Vec<u8>>, _>("account_id"), Some(account));
            assert_eq!(row.get::<Option<Vec<u8>>, _>("device_id"), Some(device));
        }

        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        assert!(!json.contains(secret_title));
        assert!(!json.contains("bank-safe-code-7731"));
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&grant.to_cbor())));
    });
}

#[test]
fn creation_validates_proof_owner_cbor_and_waiting_period() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);

        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: format!("{PUBLIC_URL}/v1/emergency/grants"),
                headers: vec![("content-type", "application/cbor".to_owned())],
                body: grant.to_cbor(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);

        let valid_req =
            emergency::create_grant(&owner_dev.client, &owner_dev.store, &grant, stamp()).unwrap();
        let mut swapped = HttpRequest::from_client(&valid_req);
        swapped.body = owner_id
            .seal(
                EmergencyGrantId::generate().unwrap(),
                &[&key],
                MIN_WAITING_PERIOD_SECS,
                &contact_id,
            )
            .to_cbor();
        assert_eq!(session.send(swapped).unwrap().status, 401);

        let mut wrong_ct = HttpRequest::from_client(
            &emergency::create_grant(&owner_dev.client, &owner_dev.store, &grant, stamp()).unwrap(),
        );
        wrong_ct.headers.retain(|(name, _)| *name != "content-type");
        assert_eq!(session.send(wrong_ct).unwrap().status, 415);

        let with_query = signed(
            &owner_dev,
            HttpMethod::Post,
            "/v1/emergency/grants?extra=1",
            grant.to_cbor(),
        );
        assert_eq!(session.send(with_query).unwrap().status, 400);

        let someone_else = Identity::of(AccountId([0x77; 16])).seal(
            id,
            &[&key],
            MIN_WAITING_PERIOD_SECS,
            &contact_id,
        );
        assert_eq!(
            refusal(&create(&mut session, &owner_dev, &someone_else)),
            (403, "forbidden".to_owned())
        );

        let garbage = signed(
            &owner_dev,
            HttpMethod::Post,
            "/v1/emergency/grants",
            vec![0xa0],
        );
        assert_eq!(session.send(garbage).unwrap().status, 400);

        let mut short_wait_bytes = grant.to_cbor();
        let pattern = b"iwait_secs\x1a\x00\x01\x51\x80";
        let at = short_wait_bytes
            .windows(pattern.len())
            .position(|window| window == pattern)
            .unwrap();
        short_wait_bytes[at + pattern.len() - 1] = 0x7f;
        let short_req = signed(
            &owner_dev,
            HttpMethod::Post,
            "/v1/emergency/grants",
            short_wait_bytes,
        );
        assert_eq!(session.send(short_req).unwrap().status, 400);

        assert_eq!(stored_grants(h), 0);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(stored_grants(h), 1);
    });
}

#[test]
fn repeated_creation_is_idempotent_and_conflicting_duplicate_is_refused() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);

        let first = create(&mut session, &owner_dev, &grant);
        assert_eq!(first.status, 201);
        let again = create(&mut session, &owner_dev, &grant);
        assert_eq!((again.status, &again.body), (200, &first.body));
        assert_eq!(emergency_events(h), ["emergency.grant.created"]);

        let different = owner_id.seal(id, &[&key], DEFAULT_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(
            refusal(&create(&mut session, &owner_dev, &different)),
            (409, "conflict".to_owned())
        );

        let rival_owner = h.owner();
        let rival_dev = first_device(h, &mut session, &rival_owner);
        let rival_grant = Identity::of(rival_owner.account.id).seal(
            id,
            &[&key],
            MIN_WAITING_PERIOD_SECS,
            &contact_id,
        );
        assert_eq!(
            refusal(&create(&mut session, &rival_dev, &rival_grant)),
            (409, "conflict".to_owned())
        );

        assert_eq!(stored_grants(h), 1);
        assert_eq!(emergency_events(h), ["emergency.grant.created"]);
    });
}

#[test]
fn owner_cannot_exceed_active_grant_quota() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let owner_dev = first_device(&h, &mut session, &owner);
    let contact = h.owner();
    let owner_id = Identity::of(owner.account.id);
    let contact_id = Identity::of(contact.account.id);
    let key = VaultKey::generate(owner_dev.vault, 1).unwrap();

    let mut ids = Vec::new();
    for _ in 0..16 {
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        ids.push(id);
    }

    let overflow = owner_id.seal(
        EmergencyGrantId::generate().unwrap(),
        &[&key],
        MIN_WAITING_PERIOD_SECS,
        &contact_id,
    );
    assert_eq!(
        refusal(&create(&mut session, &owner_dev, &overflow)),
        (413, "quota-exceeded".to_owned())
    );

    assert_eq!(revoke(&mut session, &owner_dev, ids[0]).status, 204);
    assert_eq!(create(&mut session, &owner_dev, &overflow).status, 201);
    assert_eq!(revoke(&mut session, &owner_dev, ids[0]).status, 204);
    assert_eq!(
        refusal(&create(
            &mut session,
            &owner_dev,
            &owner_id.seal(
                EmergencyGrantId::generate().unwrap(),
                &[&key],
                MIN_WAITING_PERIOD_SECS,
                &contact_id,
            ),
        )),
        (413, "quota-exceeded".to_owned())
    );
}

#[test]
fn non_contact_cannot_request_or_release_and_non_owner_cannot_deny() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);
        let outsider = h.owner();
        let outsider_dev = first_device(h, &mut session, &outsider);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);

        let missing = EmergencyGrantId::generate().unwrap();

        assert_eq!(
            refusal(&request_access(&mut session, &owner_dev, id)).0,
            404
        );
        assert_eq!(
            refusal(&request_access(&mut session, &outsider_dev, id)).0,
            404
        );
        assert_eq!(
            refusal(&request_access(&mut session, &contact_dev, missing)).0,
            404
        );

        assert_eq!(refusal(&release_grant(&mut session, &owner_dev, id)).0, 404);
        assert_eq!(
            refusal(&release_grant(&mut session, &outsider_dev, id)).0,
            404
        );
        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, missing)).0,
            404
        );

        assert_eq!(refusal(&deny_access(&mut session, &contact_dev, id)).0, 404);
        assert_eq!(
            refusal(&deny_access(&mut session, &outsider_dev, id)).0,
            404
        );
        assert_eq!(
            refusal(&deny_access(&mut session, &owner_dev, missing)).0,
            404
        );

        assert_eq!(
            session
                .send(signed(
                    &contact_dev,
                    HttpMethod::Post,
                    "/v1/emergency/grants/not-hex/request",
                    Vec::new(),
                ))
                .unwrap()
                .status,
            400
        );

        let hex_id = data_encoding::HEXLOWER.encode(&id.0);
        for (device, method, suffix) in [
            (&contact_dev, HttpMethod::Post, "request"),
            (&owner_dev, HttpMethod::Post, "deny"),
            (&contact_dev, HttpMethod::Get, "release"),
        ] {
            let non_empty = signed(
                device,
                method,
                &format!("/v1/emergency/grants/{hex_id}/{suffix}"),
                vec![0xa0],
            );
            assert_eq!(session.send(non_empty).unwrap().status, 400);
        }
    });
}

#[test]
fn owner_deny_blocks_release_permanently_and_refuses_new_requests() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);

        assert_eq!(
            refusal(&deny_access(&mut session, &owner_dev, id)),
            (409, "conflict".to_owned())
        );

        assert_eq!(request_access(&mut session, &contact_dev, id).status, 204);
        assert_eq!(deny_access(&mut session, &owner_dev, id).status, 204);
        assert_eq!(deny_access(&mut session, &owner_dev, id).status, 204);

        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, id)),
            (403, "forbidden".to_owned())
        );

        rewind_requested_at(h, id, (MIN_WAITING_PERIOD_SECS + 60) as i64);
        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, id)),
            (403, "forbidden".to_owned())
        );

        assert_eq!(
            refusal(&request_access(&mut session, &contact_dev, id)),
            (409, "conflict".to_owned())
        );

        assert_eq!(
            emergency_events(h),
            [
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.access.denied",
            ]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();

        let revoked_id = EmergencyGrantId::generate().unwrap();
        let revoked_grant =
            owner_id.seal(revoked_id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &revoked_grant).status, 201);
        mark_revoked(h, revoked_id);
        assert_eq!(
            refusal(&request_access(&mut session, &contact_dev, revoked_id)),
            (409, "conflict".to_owned())
        );
        assert_eq!(
            refusal(&deny_access(&mut session, &owner_dev, revoked_id)),
            (409, "conflict".to_owned())
        );
        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, revoked_id)),
            (403, "forbidden".to_owned())
        );
    });
}

#[test]
fn maintenance_mode_refuses_writes_and_keeps_release_available() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let ready_id = EmergencyGrantId::generate().unwrap();
        let ready_grant = owner_id.seal(ready_id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &ready_grant).status, 201);
        assert_eq!(
            request_access(&mut session, &contact_dev, ready_id).status,
            204
        );
        rewind_requested_at(h, ready_id, (MIN_WAITING_PERIOD_SECS + 60) as i64);

        let pending_id = EmergencyGrantId::generate().unwrap();
        let pending_grant =
            owner_id.seal(pending_id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &pending_grant).status, 201);

        let fresh_grant = owner_id.seal(
            EmergencyGrantId::generate().unwrap(),
            &[&key],
            MIN_WAITING_PERIOD_SECS,
            &contact_id,
        );

        set_maintenance(h, 1);
        assert_eq!(
            refusal(&create(&mut session, &owner_dev, &fresh_grant)),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&request_access(&mut session, &contact_dev, pending_id)),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&deny_access(&mut session, &owner_dev, ready_id)),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&revoke(&mut session, &owner_dev, pending_id)),
            (503, "maintenance".to_owned())
        );

        let released = release_grant(&mut session, &contact_dev, ready_id);
        assert_eq!(released.status, 200);
        assert_eq!(released.body, ready_grant.to_cbor());

        set_maintenance(h, 0);
        assert_eq!(create(&mut session, &owner_dev, &fresh_grant).status, 201);
        assert_eq!(
            request_access(&mut session, &contact_dev, pending_id).status,
            204
        );
        assert_eq!(
            deny_access(&mut session, &owner_dev, pending_id).status,
            204
        );
    });
}

#[test]
fn owner_revocation_blocks_request_and_release_and_is_idempotent() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);
        let outsider = h.owner();
        let outsider_dev = first_device(h, &mut session, &outsider);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let requested_id = EmergencyGrantId::generate().unwrap();
        let requested_grant =
            owner_id.seal(requested_id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        let idle_id = EmergencyGrantId::generate().unwrap();
        let idle_grant = owner_id.seal(idle_id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(
            create(&mut session, &owner_dev, &requested_grant).status,
            201
        );
        assert_eq!(create(&mut session, &owner_dev, &idle_grant).status, 201);
        assert_eq!(
            request_access(&mut session, &contact_dev, requested_id).status,
            204
        );
        rewind_requested_at(h, requested_id, (MIN_WAITING_PERIOD_SECS + 60) as i64);

        assert_eq!(
            refusal(&revoke(&mut session, &contact_dev, requested_id)).0,
            404
        );
        assert_eq!(
            refusal(&revoke(&mut session, &outsider_dev, requested_id)).0,
            404
        );
        assert_eq!(
            refusal(&revoke(
                &mut session,
                &owner_dev,
                EmergencyGrantId::generate().unwrap()
            ))
            .0,
            404
        );

        for id in [requested_id, idle_id] {
            assert_eq!(revoke(&mut session, &owner_dev, id).status, 204);
            assert_eq!(revoke(&mut session, &owner_dev, id).status, 204);
            assert_eq!(
                refusal(&request_access(&mut session, &contact_dev, id)),
                (409, "conflict".to_owned())
            );
            assert_eq!(
                refusal(&release_grant(&mut session, &contact_dev, id)),
                (403, "forbidden".to_owned())
            );
            assert_eq!(
                refusal(&deny_access(&mut session, &owner_dev, id)),
                (409, "conflict".to_owned())
            );
        }

        assert_eq!(
            emergency_events(h),
            [
                "emergency.grant.created",
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.grant.revoked",
                "emergency.grant.revoked",
            ]
        );
        type AuditActor = (Option<Vec<u8>>, Option<Vec<u8>>);
        let revoked_rows: Vec<AuditActor> =
            h.rt.block_on(
                sqlx::query_as(
                    "SELECT account_id, device_id FROM audit_log \
                     WHERE event = 'emergency.grant.revoked' ORDER BY seq",
                )
                .fetch_all(&h.server.state.db),
            )
            .unwrap();
        let owner_entry = (
            Some(owner.account.id.0.to_vec()),
            Some(owner_dev.client.state().device().0.to_vec()),
        );
        assert_eq!(revoked_rows, [owner_entry.clone(), owner_entry]);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        for grant in [&requested_grant, &idle_grant] {
            assert!(!json.contains(&data_encoding::HEXLOWER.encode(&grant.to_cbor())));
        }
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&requested_id.0)));
    });
}

#[derive(Clone, Copy)]
pub(super) enum SmtpMode {
    Accept,
    RejectAuth,
}

pub(super) struct CapturedMail {
    mail_from: String,
    pub(super) rcpt_to: Vec<String>,
    raw: String,
}

impl CapturedMail {
    fn split(&self) -> (&str, &str) {
        self.raw
            .split_once("\r\n\r\n")
            .or_else(|| self.raw.split_once("\n\n"))
            .expect("email headers and body separated by blank line")
    }

    pub(super) fn header(&self, wanted: &str) -> Option<String> {
        let (head, _) = self.split();
        let mut unfolded: Vec<String> = Vec::new();
        for line in head.lines() {
            let line = line.trim_end_matches('\r');
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some(last) = unfolded.last_mut() {
                    last.push(' ');
                    last.push_str(line.trim());
                }
            } else {
                unfolded.push(line.to_owned());
            }
        }
        unfolded.into_iter().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(wanted)
                .then(|| value.trim().to_owned())
        })
    }

    pub(super) fn body(&self) -> String {
        let (_, body) = self.split();
        let normalized = body.replace("\r\n", "\n");
        if self
            .header("content-transfer-encoding")
            .is_some_and(|enc| enc.eq_ignore_ascii_case("quoted-printable"))
        {
            decode_quoted_printable(&normalized)
        } else {
            normalized
        }
    }
}

fn decode_quoted_printable(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if bytes.get(i + 1..i + 3) == Some(b"\r\n") {
                i += 3;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let Some(pair) = bytes.get(i + 1..i + 3)
                && let Ok(text) = std::str::from_utf8(pair)
                && let Ok(value) = u8::from_str_radix(text, 16)
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

pub(super) struct MockSmtp {
    port: u16,
    stop: Arc<AtomicBool>,
    rejections: Arc<AtomicUsize>,
    rx: mpsc::Receiver<CapturedMail>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MockSmtp {
    pub(super) fn start(mode: SmtpMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let rejections = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel();
        let thread_stop = stop.clone();
        let thread_rejections = rejections.clone();
        let thread = std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = incoming else {
                    break;
                };
                let conn_stop = thread_stop.clone();
                let conn_tx = tx.clone();
                let conn_rejections = thread_rejections.clone();
                std::thread::spawn(move || {
                    handle_smtp_connection(stream, mode, conn_stop, conn_tx, conn_rejections);
                });
            }
        });
        Self {
            port,
            stop,
            rejections,
            rx,
            thread: Some(thread),
        }
    }

    pub(super) fn smtp_config(&self, credentials: Option<(&str, &str)>) -> SmtpConfig {
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: self.port,
            credentials: credentials.map(|(user, pass)| (user.to_owned(), pass.to_owned())),
            from: "Obsidian <vault@example.com>".to_owned(),
            require_tls: false,
        }
    }

    pub(super) fn recv(&self) -> CapturedMail {
        self.rx
            .recv_timeout(Duration::from_secs(10))
            .expect("expected emergency notice email")
    }

    pub(super) fn assert_empty(&self) {
        std::thread::sleep(Duration::from_millis(150));
        if let Ok(extra) = self.rx.try_recv() {
            panic!(
                "unexpected extra email to {:?}: {:?}",
                extra.rcpt_to,
                extra.header("subject")
            );
        }
    }

    fn rejections(&self) -> usize {
        self.rejections.load(Ordering::SeqCst)
    }
}

impl Drop for MockSmtp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_smtp_line(
    reader: &mut BufReader<TcpStream>,
    stop: &AtomicBool,
    line: &mut String,
) -> Option<usize> {
    loop {
        line.clear();
        match reader.read_line(line) {
            Ok(0) => return None,
            Ok(read) => return Some(read),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if stop.load(Ordering::Relaxed) {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

fn handle_smtp_connection(
    mut writer: TcpStream,
    mode: SmtpMode,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<CapturedMail>,
    rejections: Arc<AtomicUsize>,
) {
    let _ = writer.set_read_timeout(Some(Duration::from_millis(200)));
    let Ok(read_stream) = writer.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_stream);
    if writer
        .write_all(b"220 mock.obsidian.test ESMTP\r\n")
        .is_err()
    {
        return;
    }
    let mut mail_from = String::new();
    let mut rcpt_to = Vec::new();
    let mut line = String::new();
    while read_smtp_line(&mut reader, &stop, &mut line).is_some() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
            let greeting: &[u8] = match mode {
                SmtpMode::Accept => b"250 mock.obsidian.test\r\n",
                SmtpMode::RejectAuth => b"250-mock.obsidian.test\r\n250 AUTH PLAIN LOGIN\r\n",
            };
            if writer.write_all(greeting).is_err() {
                break;
            }
        } else if upper.starts_with("AUTH") {
            let reply: &[u8] = match mode {
                SmtpMode::Accept => b"235 Authentication successful\r\n",
                SmtpMode::RejectAuth => {
                    rejections.fetch_add(1, Ordering::SeqCst);
                    b"535 5.7.8 Authentication credentials invalid\r\n"
                }
            };
            if writer.write_all(reply).is_err() {
                break;
            }
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = trimmed[10..].trim().to_owned();
            rcpt_to.clear();
            if writer.write_all(b"250 OK\r\n").is_err() {
                break;
            }
        } else if upper.starts_with("RCPT TO:") {
            rcpt_to.push(trimmed[8..].trim().to_owned());
            if writer.write_all(b"250 OK\r\n").is_err() {
                break;
            }
        } else if upper == "DATA" {
            if writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .is_err()
            {
                break;
            }
            let mut raw = String::new();
            let mut data_line = String::new();
            let mut completed = false;
            while read_smtp_line(&mut reader, &stop, &mut data_line).is_some() {
                if data_line == ".\r\n" || data_line == ".\n" || data_line == "." {
                    completed = true;
                    break;
                }
                if let Some(unstuffed) = data_line.strip_prefix("..") {
                    raw.push('.');
                    raw.push_str(unstuffed);
                } else {
                    raw.push_str(&data_line);
                }
            }
            if !completed {
                break;
            }
            let _ = tx.send(CapturedMail {
                mail_from: std::mem::take(&mut mail_from),
                rcpt_to: std::mem::take(&mut rcpt_to),
                raw,
            });
            if writer.write_all(b"250 OK\r\n").is_err() {
                break;
            }
        } else if upper == "NOOP" {
            if writer.write_all(b"250 OK\r\n").is_err() {
                break;
            }
        } else if upper == "RSET" {
            mail_from.clear();
            rcpt_to.clear();
            if writer.write_all(b"250 OK\r\n").is_err() {
                break;
            }
        } else if upper == "QUIT" {
            let _ = writer.write_all(b"221 Bye\r\n");
            break;
        } else if writer
            .write_all(b"502 Command not implemented\r\n")
            .is_err()
        {
            break;
        }
    }
}

fn harness_with_smtp(url: String, smtp: Option<SmtpConfig>, current_thread: bool) -> Harness {
    let rt = if current_thread {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    } else {
        Runtime::new().unwrap()
    };
    let dir = temp_dir();
    let mut cfg = config(&dir, url, SignupMode::Open);
    cfg.smtp = smtp;
    let server = rt.block_on(start(cfg));
    Harness { rt, server }
}

fn postgres_test_url() -> Option<String> {
    Runtime::new().unwrap().block_on(postgres_url())
}

pub(super) fn both_with_smtp(
    mode: SmtpMode,
    credentials: Option<(&str, &str)>,
    current_thread: bool,
    check: impl Fn(&Harness, &MockSmtp),
) {
    let sqlite_smtp = MockSmtp::start(mode);
    let sqlite_dir = temp_dir();
    let sqlite = harness_with_smtp(
        sqlite_url(&sqlite_dir),
        Some(sqlite_smtp.smtp_config(credentials)),
        current_thread,
    );
    check(&sqlite, &sqlite_smtp);
    drop(sqlite);
    drop(sqlite_smtp);

    if let Some(pg_url) = postgres_test_url() {
        let pg_smtp = MockSmtp::start(mode);
        let pg = harness_with_smtp(
            pg_url,
            Some(pg_smtp.smtp_config(credentials)),
            current_thread,
        );
        check(&pg, &pg_smtp);
    }
}

pub(super) fn owner_with_email(h: &Harness, email: Option<&str>) -> Owner {
    let account =
        h.rt.block_on(common::sign_up_with(&h.server, CLIENT_IP, None, email));
    let login = h.rt.block_on(log_in(&h.server, &account, CLIENT_IP));
    let key = SigningKey::from_seed(SymmetricKey::generate().unwrap());
    let device = h.rt.block_on(enrol(&h.server, &account, &login, &key));
    Owner {
        account,
        key,
        device,
    }
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    fn count(&self, needle: &str) -> usize {
        self.text().matches(needle).count()
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

fn drive_until(rt: &Runtime, mut ready: impl FnMut() -> bool) {
    rt.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for notice task"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

fn assert_mail_contains_no_secrets(
    mail: &CapturedMail,
    grant: &EmergencyGrant,
    vault_id: ModelVaultId,
    contact: AccountId,
    extra: &[&str],
) {
    let grant_cbor = grant.to_cbor();
    let grant_hex_lower = data_encoding::HEXLOWER.encode(&grant_cbor);
    let grant_hex_upper = data_encoding::HEXUPPER.encode(&grant_cbor);
    let grant_b64 = data_encoding::BASE64.encode(&grant_cbor);
    let grant_b64url = data_encoding::BASE64URL_NOPAD.encode(&grant_cbor);
    let vault_hex = data_encoding::HEXLOWER.encode(&vault_id.0);
    let contact_hex = data_encoding::HEXLOWER.encode(&contact.0);
    for forbidden in [
        grant_hex_lower.as_str(),
        grant_hex_upper.as_str(),
        grant_b64.as_str(),
        grant_b64url.as_str(),
        vault_hex.as_str(),
        contact_hex.as_str(),
    ]
    .into_iter()
    .chain(extra.iter().copied())
    {
        assert!(
            !mail.raw.contains(forbidden),
            "email leaked forbidden value {forbidden}: {}",
            mail.raw
        );
    }
}

#[test]
fn emergency_notices_sent_on_request_deny_and_revoke_without_duplicates_or_secrets() {
    both_with_smtp(SmtpMode::Accept, None, false, |h, smtp| {
        let mut session = h.session();
        let owner_email = "owner@example.com";
        let contact_email = "contact@example.com";
        let owner = owner_with_email(h, Some(owner_email));
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = owner_with_email(h, Some(contact_email));
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let vault_id = owner_dev.vault;
        let vault_key = VaultKey::generate(vault_id, 3).unwrap();
        let secret_title = "emergency-notice-canary-title";
        let secret_password = "emergency-notice-canary-password-8821";
        let mut item = Item::new(ItemKind::Login, secret_title).unwrap();
        item.push(Field::text("password", FieldKind::Hidden, secret_password).unwrap())
            .unwrap();

        let id_a = EmergencyGrantId::generate().unwrap();
        let grant_a = owner_id.seal(
            id_a,
            &[&vault_key],
            DEFAULT_WAITING_PERIOD_SECS,
            &contact_id,
        );
        let wait_b = MIN_WAITING_PERIOD_SECS + 3_600;
        let id_b = EmergencyGrantId::generate().unwrap();
        let grant_b = owner_id.seal(id_b, &[&vault_key], wait_b, &contact_id);

        assert_eq!(create(&mut session, &owner_dev, &grant_a).status, 201);
        assert_eq!(create(&mut session, &owner_dev, &grant_b).status, 201);
        assert_eq!(
            refusal(&deny_access(&mut session, &owner_dev, id_a)),
            (409, "conflict".to_owned())
        );
        assert_eq!(
            refusal(&request_access(&mut session, &owner_dev, id_a)).0,
            404
        );

        assert_eq!(request_access(&mut session, &contact_dev, id_a).status, 204);
        let requested_at_a = requested_at_of(h, id_a).unwrap() as u64;
        let expected_request_a = EmergencyNotice::Requested {
            grant_id: id_a,
            waiting_period_secs: DEFAULT_WAITING_PERIOD_SECS,
            release_at: requested_at_a.saturating_add(DEFAULT_WAITING_PERIOD_SECS),
        }
        .render(PUBLIC_URL);
        let mail_req_a = smtp.recv();
        assert_eq!(mail_req_a.mail_from, "<vault@example.com>");
        assert_eq!(mail_req_a.rcpt_to, [format!("<{owner_email}>")]);
        assert_eq!(
            mail_req_a.header("subject").as_deref(),
            Some(expected_request_a.subject)
        );
        let body_req_a = mail_req_a.body();
        assert_eq!(body_req_a, expected_request_a.body);
        assert!(body_req_a.contains(&data_encoding::HEXLOWER.encode(&id_a.0)));
        assert!(body_req_a.contains("7 days"));
        assert!(body_req_a.contains("deny"));
        assert_mail_contains_no_secrets(
            &mail_req_a,
            &grant_a,
            vault_id,
            contact.account.id,
            &[secret_title, secret_password, contact_email],
        );

        assert_eq!(request_access(&mut session, &contact_dev, id_a).status, 204);

        assert_eq!(deny_access(&mut session, &owner_dev, id_a).status, 204);
        let expected_deny_a = EmergencyNotice::Denied { grant_id: id_a }.render(PUBLIC_URL);
        let mail_deny_a = smtp.recv();
        assert_eq!(mail_deny_a.rcpt_to, [format!("<{owner_email}>")]);
        assert_eq!(
            mail_deny_a.header("subject").as_deref(),
            Some(expected_deny_a.subject)
        );
        assert_eq!(mail_deny_a.body(), expected_deny_a.body);
        assert_mail_contains_no_secrets(
            &mail_deny_a,
            &grant_a,
            vault_id,
            contact.account.id,
            &[secret_title, secret_password, contact_email],
        );

        assert_eq!(deny_access(&mut session, &owner_dev, id_a).status, 204);

        assert_eq!(revoke(&mut session, &owner_dev, id_a).status, 204);
        let expected_revoke_a = EmergencyNotice::Revoked { grant_id: id_a }.render(PUBLIC_URL);
        let mail_revoke_a = smtp.recv();
        assert_eq!(mail_revoke_a.rcpt_to, [format!("<{owner_email}>")]);
        assert_eq!(
            mail_revoke_a.header("subject").as_deref(),
            Some(expected_revoke_a.subject)
        );
        assert_eq!(mail_revoke_a.body(), expected_revoke_a.body);
        assert_mail_contains_no_secrets(
            &mail_revoke_a,
            &grant_a,
            vault_id,
            contact.account.id,
            &[secret_title, secret_password, contact_email],
        );

        assert_eq!(revoke(&mut session, &owner_dev, id_a).status, 204);

        assert_eq!(request_access(&mut session, &contact_dev, id_b).status, 204);
        let requested_at_b = requested_at_of(h, id_b).unwrap() as u64;
        let expected_request_b = EmergencyNotice::Requested {
            grant_id: id_b,
            waiting_period_secs: wait_b,
            release_at: requested_at_b.saturating_add(wait_b),
        }
        .render(PUBLIC_URL);
        let mail_req_b = smtp.recv();
        assert_eq!(mail_req_b.rcpt_to, [format!("<{owner_email}>")]);
        assert_eq!(
            mail_req_b.header("subject").as_deref(),
            Some(expected_request_b.subject)
        );
        let body_req_b = mail_req_b.body();
        assert_eq!(body_req_b, expected_request_b.body);
        assert!(body_req_b.contains("1 day, 1 hour"));
        assert_mail_contains_no_secrets(
            &mail_req_b,
            &grant_b,
            vault_id,
            contact.account.id,
            &[secret_title, secret_password, contact_email],
        );

        rewind_requested_at(h, id_b, (wait_b + 60) as i64);
        assert_eq!(release_grant(&mut session, &contact_dev, id_b).status, 200);
        let expected_release_b = EmergencyNotice::Released { grant_id: id_b }.render(PUBLIC_URL);
        let mail_release_b = smtp.recv();
        assert_eq!(mail_release_b.rcpt_to, [format!("<{owner_email}>")]);
        assert_eq!(
            mail_release_b.header("subject").as_deref(),
            Some(expected_release_b.subject)
        );
        assert_eq!(mail_release_b.body(), expected_release_b.body);
        assert_mail_contains_no_secrets(
            &mail_release_b,
            &grant_b,
            vault_id,
            contact.account.id,
            &[secret_title, secret_password, contact_email],
        );
        assert_eq!(release_grant(&mut session, &contact_dev, id_b).status, 200);
        assert_eq!(
            read_snapshot(&mut session, &contact_dev, id_b, vault_id).status,
            200
        );
        assert_eq!(
            read_registry(&mut session, &contact_dev, id_b, None).status,
            200
        );

        assert_eq!(revoke(&mut session, &owner_dev, id_b).status, 204);
        let expected_revoke_b = EmergencyNotice::Revoked { grant_id: id_b }.render(PUBLIC_URL);
        let mail_revoke_b = smtp.recv();
        assert_eq!(mail_revoke_b.rcpt_to, [format!("<{owner_email}>")]);
        assert_eq!(
            mail_revoke_b.header("subject").as_deref(),
            Some(expected_revoke_b.subject)
        );
        assert_eq!(mail_revoke_b.body(), expected_revoke_b.body);
        assert_eq!(revoke(&mut session, &owner_dev, id_b).status, 204);
        smtp.assert_empty();
    });
}

#[test]
fn emergency_actions_succeed_without_owner_email_or_with_smtp_disabled() {
    both_with_smtp(SmtpMode::Accept, None, false, |h, smtp| {
        let mut session = h.session();
        let owner = owner_with_email(h, None);
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = owner_with_email(h, Some("contact@example.com"));
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);

        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(request_access(&mut session, &contact_dev, id).status, 204);
        assert_eq!(deny_access(&mut session, &owner_dev, id).status, 204);
        assert_eq!(revoke(&mut session, &owner_dev, id).status, 204);

        let sentinel_owner = owner_with_email(h, Some("sentinel@example.com"));
        let sentinel_dev = first_device(h, &mut session, &sentinel_owner);
        let sentinel_id = EmergencyGrantId::generate().unwrap();
        let sentinel_key = VaultKey::generate(sentinel_dev.vault, 1).unwrap();
        let sentinel_grant = Identity::of(sentinel_owner.account.id).seal(
            sentinel_id,
            &[&sentinel_key],
            MIN_WAITING_PERIOD_SECS,
            &contact_id,
        );
        assert_eq!(
            create(&mut session, &sentinel_dev, &sentinel_grant).status,
            201
        );
        assert_eq!(
            request_access(&mut session, &contact_dev, sentinel_id).status,
            204
        );
        let received = smtp.recv();
        assert_eq!(received.rcpt_to, ["<sentinel@example.com>"]);
        assert!(
            received
                .body()
                .contains(&data_encoding::HEXLOWER.encode(&sentinel_id.0))
        );
        smtp.assert_empty();
    });

    both(|h| {
        assert!(h.server.state.mailer.is_none());
        let mut session = h.session();
        let owner = owner_with_email(h, Some("owner@example.com"));
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = owner_with_email(h, None);
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);

        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(request_access(&mut session, &contact_dev, id).status, 204);
        assert!(requested_at_of(h, id).is_some());
        assert_eq!(deny_access(&mut session, &owner_dev, id).status, 204);
        assert_eq!(revoke(&mut session, &owner_dev, id).status, 204);
        assert_eq!(
            emergency_events(h),
            [
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.access.denied",
                "emergency.grant.revoked",
            ]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn smtp_failure_preserves_state_and_omits_credentials_from_logs() {
    let smtp_user = "smtp-user-canary-4412";
    let smtp_pass = "smtp-pass-canary-9981";
    let auth_plain = data_encoding::BASE64.encode(format!("\0{smtp_user}\0{smtp_pass}").as_bytes());
    let owner_email = "owner-fail@example.com";

    both_with_smtp(
        SmtpMode::RejectAuth,
        Some((smtp_user, smtp_pass)),
        true,
        |h, smtp| {
            let mut session = h.session();
            let owner = owner_with_email(h, Some(owner_email));
            let owner_dev = first_device(h, &mut session, &owner);
            let contact = owner_with_email(h, None);
            let contact_dev = first_device(h, &mut session, &contact);

            let owner_id = Identity::of(owner.account.id);
            let contact_id = Identity::of(contact.account.id);
            let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
            let id = EmergencyGrantId::generate().unwrap();
            let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
            assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);

            let logs = LogBuffer::default();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_env_filter("trace,sqlx=warn")
                .with_writer(logs.clone())
                .finish();

            tracing::subscriber::with_default(subscriber, || {
                let requested = request_access(&mut session, &contact_dev, id);
                assert_eq!(
                    (requested.status, requested.body.as_slice()),
                    (204, &[][..])
                );
                drive_until(&h.rt, || {
                    smtp.rejections() >= 1 && logs.count("emergency access notice not sent") >= 1
                });
                assert!(requested_at_of(h, id).is_some());

                let denied = deny_access(&mut session, &owner_dev, id);
                assert_eq!((denied.status, denied.body.as_slice()), (204, &[][..]));
                drive_until(&h.rt, || {
                    smtp.rejections() >= 2 && logs.count("emergency access notice not sent") >= 2
                });
                assert_eq!(
                    refusal(&release_grant(&mut session, &contact_dev, id)),
                    (403, "forbidden".to_owned())
                );

                let revoked = revoke(&mut session, &owner_dev, id);
                assert_eq!((revoked.status, revoked.body.as_slice()), (204, &[][..]));
                drive_until(&h.rt, || {
                    smtp.rejections() >= 3 && logs.count("emergency access notice not sent") >= 3
                });
            });

            assert_eq!(
                emergency_events(h),
                [
                    "emergency.grant.created",
                    "emergency.access.requested",
                    "emergency.access.denied",
                    "emergency.grant.revoked",
                ]
            );
            h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();

            let captured_logs = logs.text();
            assert_eq!(
                captured_logs
                    .matches("emergency access notice not sent")
                    .count(),
                3,
                "{captured_logs}"
            );
            let grant_hex = data_encoding::HEXLOWER.encode(&grant.to_cbor());
            let id_hex = data_encoding::HEXLOWER.encode(&id.0);
            for forbidden in [
                smtp_user,
                smtp_pass,
                auth_plain.as_str(),
                owner_email,
                grant_hex.as_str(),
                id_hex.as_str(),
            ] {
                assert!(
                    !captured_logs.contains(forbidden),
                    "log leaked {forbidden}: {captured_logs}"
                );
            }
        },
    );

    let unreachable = SmtpConfig {
        host: "127.0.0.1".to_owned(),
        port: common::free_port(),
        credentials: Some((smtp_user.to_owned(), smtp_pass.to_owned())),
        from: "Obsidian <vault@example.com>".to_owned(),
        require_tls: false,
    };
    let dir = temp_dir();
    let h = harness_with_smtp(sqlite_url(&dir), Some(unreachable), true);
    let mut session = h.session();
    let owner = owner_with_email(&h, Some(owner_email));
    let owner_dev = first_device(&h, &mut session, &owner);
    let contact = owner_with_email(&h, None);
    let contact_dev = first_device(&h, &mut session, &contact);

    let owner_id = Identity::of(owner.account.id);
    let contact_id = Identity::of(contact.account.id);
    let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
    let id = EmergencyGrantId::generate().unwrap();
    let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
    assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);

    let logs = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter("trace,sqlx=warn")
        .with_writer(logs.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let requested = request_access(&mut session, &contact_dev, id);
        assert_eq!(
            (requested.status, requested.body.as_slice()),
            (204, &[][..])
        );
        drive_until(&h.rt, || {
            logs.count("emergency access notice not sent") >= 1
        });
    });
    assert!(requested_at_of(&h, id).is_some());
    assert_eq!(
        emergency_events(&h),
        ["emergency.grant.created", "emergency.access.requested"]
    );
    h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    let captured_logs = logs.text();
    let grant_hex = data_encoding::HEXLOWER.encode(&grant.to_cbor());
    let id_hex = data_encoding::HEXLOWER.encode(&id.0);
    for forbidden in [
        smtp_user,
        smtp_pass,
        auth_plain.as_str(),
        owner_email,
        grant_hex.as_str(),
        id_hex.as_str(),
    ] {
        assert!(
            !captured_logs.contains(forbidden),
            "log leaked {forbidden}: {captured_logs}"
        );
    }
}

#[test]
fn released_contact_reads_only_the_granted_vault_and_the_owner_registry() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let mut owner_dev = first_device(h, &mut session, &owner);
        add_entry(&mut owner_dev, "bank", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut owner_dev).unwrap();
        let other = session
            .create_vault(&mut owner_dev.client, &mut owner_dev.store, "Other")
            .unwrap();
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);
        let outsider = h.owner();
        let outsider_dev = first_device(h, &mut session, &outsider);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let id = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(request_access(&mut session, &contact_dev, id).status, 204);
        rewind_requested_at(h, id, (MIN_WAITING_PERIOD_SECS + 60) as i64);

        assert_eq!(released_at_of(h, id), None);
        assert_eq!(release_grant(&mut session, &contact_dev, id).status, 200);
        let released_at = released_at_of(h, id);
        assert!(released_at.is_some());
        assert_eq!(release_grant(&mut session, &contact_dev, id).status, 200);
        assert_eq!(released_at_of(h, id), released_at);
        assert_eq!(
            emergency_events(h),
            [
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.access.released",
            ]
        );

        let page = read_snapshot(&mut session, &contact_dev, id, owner_dev.vault);
        assert_eq!(page.status, 200);
        let page = SnapshotPageResponse::from_cbor(&page.body).unwrap();
        assert_eq!(page.records.len(), 2);
        assert_eq!(page.next_page, None);

        let expected = owner_registry(h, owner.account.id);
        assert!(expected.len() > 1);
        let registry = read_registry(&mut session, &contact_dev, id, None);
        assert_eq!(registry.status, 200);
        let registry = RegistryResponse::from_cbor(&registry.body).unwrap();
        assert_eq!(
            registry.entries,
            expected
                .iter()
                .map(|(_, entry)| entry.clone())
                .collect::<Vec<_>>()
        );
        let after = read_registry(&mut session, &contact_dev, id, Some(expected[0].0 as u64));
        assert_eq!(after.status, 200);
        assert_eq!(
            RegistryResponse::from_cbor(&after.body).unwrap().entries,
            expected[1..]
                .iter()
                .map(|(_, entry)| entry.clone())
                .collect::<Vec<_>>()
        );

        for vault in [other, contact_dev.vault, ModelVaultId([0x46; 16])] {
            assert_eq!(
                refusal(&read_snapshot(&mut session, &contact_dev, id, vault)),
                (404, "not-found".to_owned())
            );
        }
        let missing = EmergencyGrantId::generate().unwrap();
        for (device, grant_id) in [
            (&owner_dev, id),
            (&outsider_dev, id),
            (&contact_dev, missing),
        ] {
            assert_eq!(
                refusal(&read_snapshot(
                    &mut session,
                    device,
                    grant_id,
                    owner_dev.vault
                )),
                (404, "not-found".to_owned())
            );
            assert_eq!(
                refusal(&read_registry(&mut session, device, grant_id, None)),
                (404, "not-found".to_owned())
            );
        }

        assert_eq!(
            emergency_events(h),
            [
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.access.released",
                "emergency.vault.read",
                "emergency.registry.read",
                "emergency.registry.read",
            ]
        );
        let rows =
            h.rt.block_on(
                sqlx::query(
                    "SELECT account_id, device_id FROM audit_log \
                     WHERE event IN ('emergency.vault.read', 'emergency.registry.read')",
                )
                .fetch_all(&h.server.state.db),
            )
            .unwrap();
        for row in &rows {
            assert_eq!(
                row.get::<Option<Vec<u8>>, _>(0),
                Some(contact.account.id.0.to_vec())
            );
            assert_eq!(
                row.get::<Option<Vec<u8>>, _>(1),
                Some(contact_dev.client.state().device().0.to_vec())
            );
        }
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&owner_dev.vault.0)));
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&id.0)));
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&grant.to_cbor())));
    });
}

#[test]
fn emergency_reads_wait_for_release_and_stop_after_deny_or_revoke() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);
        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let reads = |session: &mut Session<Wire<'_>>, id: EmergencyGrantId| {
            [
                refusal(&read_snapshot(session, &contact_dev, id, owner_dev.vault)),
                refusal(&read_registry(session, &contact_dev, id, None)),
            ]
        };
        let refused =
            |status: u16, code: &str| [(status, code.to_owned()), (status, code.to_owned())];

        let denied = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(denied, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(reads(&mut session, denied), refused(409, "conflict"));
        assert_eq!(
            request_access(&mut session, &contact_dev, denied).status,
            204
        );
        assert_eq!(reads(&mut session, denied), refused(409, "conflict"));
        rewind_requested_at(h, denied, (MIN_WAITING_PERIOD_SECS - 60) as i64);
        assert_eq!(reads(&mut session, denied), refused(409, "conflict"));
        assert_eq!(released_at_of(h, denied), None);

        rewind_requested_at(h, denied, 120);
        assert_eq!(
            read_snapshot(&mut session, &contact_dev, denied, owner_dev.vault).status,
            200
        );
        assert!(released_at_of(h, denied).is_some());
        assert_eq!(deny_access(&mut session, &owner_dev, denied).status, 204);
        assert_eq!(reads(&mut session, denied), refused(403, "forbidden"));
        assert_eq!(
            refusal(&release_grant(&mut session, &contact_dev, denied)),
            (403, "forbidden".to_owned())
        );

        let revoked = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(revoked, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(
            request_access(&mut session, &contact_dev, revoked).status,
            204
        );
        rewind_requested_at(h, revoked, (MIN_WAITING_PERIOD_SECS + 60) as i64);
        assert_eq!(
            release_grant(&mut session, &contact_dev, revoked).status,
            200
        );
        assert_eq!(revoke(&mut session, &owner_dev, revoked).status, 204);
        assert_eq!(reads(&mut session, revoked), refused(403, "forbidden"));

        let early = EmergencyGrantId::generate().unwrap();
        let grant = owner_id.seal(early, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
        assert_eq!(
            request_access(&mut session, &contact_dev, early).status,
            204
        );
        assert_eq!(revoke(&mut session, &owner_dev, early).status, 204);
        assert_eq!(reads(&mut session, early), refused(403, "forbidden"));

        assert_eq!(
            emergency_events(h),
            [
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.access.released",
                "emergency.vault.read",
                "emergency.access.denied",
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.access.released",
                "emergency.grant.revoked",
                "emergency.grant.created",
                "emergency.access.requested",
                "emergency.grant.revoked",
            ]
        );
    });
}

#[test]
fn creation_refuses_vaults_the_owner_does_not_hold() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);
        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let own = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let unknown = VaultKey::generate(ModelVaultId([0x47; 16]), 1).unwrap();
        let foreign = VaultKey::generate(contact_dev.vault, 1).unwrap();

        for vaults in [&[&unknown][..], &[&foreign][..], &[&own, &unknown][..]] {
            let grant = owner_id.seal(
                EmergencyGrantId::generate().unwrap(),
                vaults,
                MIN_WAITING_PERIOD_SECS,
                &contact_id,
            );
            assert_eq!(
                refusal(&create(&mut session, &owner_dev, &grant)),
                (404, "not-found".to_owned())
            );
        }
        assert_eq!(stored_grants(h), 0);
        assert!(emergency_events(h).is_empty());

        let grant = owner_id.seal(
            EmergencyGrantId::generate().unwrap(),
            &[&own],
            MIN_WAITING_PERIOD_SECS,
            &contact_id,
        );
        assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
    });
}

fn list_requests(session: &mut Session<Wire<'_>>, device: &Device) -> HttpResponse {
    let request = emergency::list_requests(&device.client, &device.store, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn listed(session: &mut Session<Wire<'_>>, device: &Device) -> Vec<emergency::EmergencyRequest> {
    let response = list_requests(session, device);
    assert_eq!(response.status, 200);
    let requests = emergency::EmergencyRequests::from_cbor(&response.body).unwrap();
    assert_eq!(requests.to_cbor().unwrap(), response.body);
    requests.requests
}

#[test]
fn owner_lists_only_its_open_requests_and_nobody_else_sees_or_denies_them() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);
        let outsider = h.owner();
        let outsider_dev = first_device(h, &mut session, &outsider);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);
        let outsider_id = Identity::of(outsider.account.id);
        let key = VaultKey::generate(owner_dev.vault, 1).unwrap();
        let outsider_key = VaultKey::generate(outsider_dev.vault, 1).unwrap();
        let seal = |id| owner_id.seal(id, &[&key], MIN_WAITING_PERIOD_SECS, &contact_id);
        let [open, unrequested, denied, revoked, foreign] =
            std::array::from_fn(|_| EmergencyGrantId::generate().unwrap());
        let mut sealed = Vec::new();
        for id in [open, unrequested, denied, revoked] {
            let grant = seal(id);
            assert_eq!(create(&mut session, &owner_dev, &grant).status, 201);
            sealed.push(grant.to_cbor());
        }
        let foreign_grant = outsider_id.seal(
            foreign,
            &[&outsider_key],
            MIN_WAITING_PERIOD_SECS,
            &contact_id,
        );
        assert_eq!(
            create(&mut session, &outsider_dev, &foreign_grant).status,
            201
        );

        assert!(listed(&mut session, &owner_dev).is_empty());
        for id in [open, denied, revoked, foreign] {
            assert_eq!(request_access(&mut session, &contact_dev, id).status, 204);
        }
        assert_eq!(deny_access(&mut session, &owner_dev, denied).status, 204);
        assert_eq!(revoke(&mut session, &owner_dev, revoked).status, 204);

        let events = emergency_events(h).len();
        let requested_at = requested_at_of(h, open).unwrap() as u64;
        assert_eq!(
            listed(&mut session, &owner_dev),
            [emergency::EmergencyRequest {
                grant: open,
                requested_at,
                release_at: requested_at + MIN_WAITING_PERIOD_SECS,
            }]
        );
        let raw = list_requests(&mut session, &owner_dev).body;
        for secret in sealed.iter().chain([&foreign_grant.to_cbor()]) {
            assert!(!raw.windows(secret.len()).any(|window| window == secret));
        }
        for account in [contact.account.id.0, outsider.account.id.0] {
            assert!(!raw.windows(16).any(|window| window == account));
        }
        assert!(listed(&mut session, &contact_dev).is_empty());
        assert_eq!(
            listed(&mut session, &outsider_dev)
                .iter()
                .map(|request| request.grant)
                .collect::<Vec<_>>(),
            [foreign]
        );
        assert_eq!(emergency_events(h).len(), events);

        assert_eq!(
            refusal(&deny_access(&mut session, &outsider_dev, open)).0,
            404
        );
        assert_eq!(
            refusal(&deny_access(&mut session, &contact_dev, open)).0,
            404
        );
        assert_eq!(listed(&mut session, &owner_dev).len(), 1);

        for _ in 0..2 {
            session
                .deny_emergency_request(&owner_dev.client, &owner_dev.store, open)
                .unwrap();
        }
        assert!(
            session
                .emergency_requests(&owner_dev.client, &owner_dev.store)
                .unwrap()
                .is_empty()
        );

        let with_body = session
            .send(signed(
                &owner_dev,
                HttpMethod::Get,
                "/v1/emergency/requests",
                vec![0xa0],
            ))
            .unwrap();
        assert_eq!(with_body.status, 400);
        let queried = session
            .send(signed(
                &owner_dev,
                HttpMethod::Get,
                "/v1/emergency/requests?after=1",
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(queried.status, 400);
    });
}
