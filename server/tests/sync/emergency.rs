use super::held_requests::signed;
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DEFAULT_WAITING_PERIOD_SECS, DirectoryEntry, EmergencyGrant, EmergencyGrantId, IdentityKeys,
    ItemKey, MIN_WAITING_PERIOD_SECS, Pin, VaultKey, VerifiedIdentity,
};
use obsidian_model::{
    Field, FieldKind, Item, ItemId as ModelItemId, ItemKind, VaultId as ModelVaultId,
};
use obsidian_server::audit::export_json_lines;
use obsidian_sync::emergency;
use sqlx::{Column, Row};

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

struct Identity {
    keys: IdentityKeys,
    verified: VerifiedIdentity,
}

impl Identity {
    fn of(account: AccountId) -> Self {
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        let (_, verified, _) = Pin::trust_on_first_use(&entry).unwrap();
        Self { keys, verified }
    }

    fn seal(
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
            (&self.keys, &self.verified),
            &contact.verified,
        )
        .unwrap()
    }
}

fn create(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    grant: &EmergencyGrant,
) -> HttpResponse {
    let request = emergency::create_grant(&device.client, &device.store, grant, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn request_access(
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

fn release_grant(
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

fn rewind_requested_at(h: &Harness, id: EmergencyGrantId, delta_secs: i64) {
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
        let owner_dev = first_device(h, &mut session, &owner);
        let contact = h.owner();
        let contact_dev = first_device(h, &mut session, &contact);

        let owner_id = Identity::of(owner.account.id);
        let contact_id = Identity::of(contact.account.id);

        let vault_a = VaultKey::generate(ModelVaultId([0x10; 16]), 2).unwrap();
        let vault_b = VaultKey::generate(ModelVaultId([0x20; 16]), 5).unwrap();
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
        assert_eq!(
            (recovered[0].vault(), recovered[0].epoch()),
            (vault_a.vault(), vault_a.epoch())
        );
        assert_eq!(
            (recovered[1].vault(), recovered[1].epoch()),
            (vault_b.vault(), vault_b.epoch())
        );

        let unwrapped_a = recovered[0]
            .open_item_key(&wrapped_a, ModelItemId([0x01; 16]))
            .unwrap();
        let opened_a = unwrapped_a
            .open_item(&record_a, vault_a.vault(), ModelItemId([0x01; 16]), 1)
            .unwrap();
        assert_eq!(
            opened_a.to_cbor().unwrap().as_slice(),
            item_a.to_cbor().unwrap().as_slice()
        );

        let unwrapped_b = recovered[1]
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
        assert_eq!(rows.len(), 2);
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
            h.rt.block_on(export_json_lines(&h.server.state.db))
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
        let key = VaultKey::generate(ModelVaultId([0x31; 16]), 1).unwrap();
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
        let key = VaultKey::generate(ModelVaultId([0x32; 16]), 1).unwrap();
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
    let key = VaultKey::generate(ModelVaultId([0x33; 16]), 1).unwrap();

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
        let key = VaultKey::generate(ModelVaultId([0x34; 16]), 1).unwrap();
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
        let key = VaultKey::generate(ModelVaultId([0x35; 16]), 1).unwrap();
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
        let key = VaultKey::generate(ModelVaultId([0x36; 16]), 1).unwrap();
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
        let key = VaultKey::generate(ModelVaultId([0x37; 16]), 1).unwrap();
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
            h.rt.block_on(export_json_lines(&h.server.state.db))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        for grant in [&requested_grant, &idle_grant] {
            assert!(!json.contains(&data_encoding::HEXLOWER.encode(&grant.to_cbor())));
        }
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&requested_id.0)));
    });
}
