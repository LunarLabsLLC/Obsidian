use super::held_requests::signed;
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, KeyError, MembershipChange, MembershipLog, Pin, Role,
    ServiceAccount, ServiceAccountGrant, ServiceAccountSpec, ServiceRole, ServiceScope,
    ServiceTokenId, ServiceWrite, VaultKey, VerifiedIdentity,
};
use obsidian_model::{Field, FieldKind, ItemId, VaultId as ModelVaultId};
use obsidian_server::audit::export_json_lines;
use obsidian_server::state::now_secs;
use obsidian_sync::service_account::{
    MAX_PENDING_SERVICE_WRITES, PendingServiceWrites, RevokedServiceGrant, SettledServiceWrites,
};
use obsidian_sync::{ClientRequest, RegistryResponse, service_account};

const LIFETIME_CAP_SECS: u64 = 366 * 24 * 60 * 60;
const READ_VAULT: ModelVaultId = ModelVaultId([0x51; 16]);
const WRITE_VAULT: ModelVaultId = ModelVaultId([0x52; 16]);
const OUTSIDE_VAULT: ModelVaultId = ModelVaultId([0x53; 16]);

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

    fn issue(&self, service: &Identity, issued_at: u64, expires_at: u64) -> ServiceAccountGrant {
        self.issue_for(
            service,
            [(READ_VAULT, Role::View), (WRITE_VAULT, Role::Edit)],
            issued_at,
            expires_at,
        )
    }

    fn issue_for(
        &self,
        service: &Identity,
        roles: impl IntoIterator<Item = (ModelVaultId, Role)>,
        issued_at: u64,
        expires_at: u64,
    ) -> ServiceAccountGrant {
        let scope = ServiceScope::from_roles(roles).unwrap();
        let spec = ServiceAccountSpec::new(
            ServiceTokenId::generate().unwrap(),
            1,
            issued_at,
            expires_at,
            scope,
        )
        .unwrap();
        ServiceAccountGrant::issue(&service.verified, spec, (&self.keys, &self.verified)).unwrap()
    }
}

fn create(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    grant: &ServiceAccountGrant,
) -> HttpResponse {
    let request =
        service_account::create_grant(&device.client, &device.store, grant, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read(session: &mut Session<Wire<'_>>, device: &Device, token: ServiceTokenId) -> HttpResponse {
    let request =
        service_account::read_grant(&device.client, &device.store, token, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn revoke(session: &mut Session<Wire<'_>>, device: &Device, token: ServiceTokenId) -> HttpResponse {
    let request =
        service_account::revoke_grant(&device.client, &device.store, token, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read_vault(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    token: ServiceTokenId,
    vault: ModelVaultId,
) -> HttpResponse {
    let request =
        service_account::read_snapshot(&device.client, &device.store, token, vault, None, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read_registry(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    token: ServiceTokenId,
) -> HttpResponse {
    let request =
        service_account::read_registry(&device.client, &device.store, token, None, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn refusal(response: &HttpResponse) -> (u16, String) {
    let body = SyncErrorBody::from_cbor(&response.body).unwrap();
    (response.status, body.error.as_str().to_owned())
}

fn stored_grants(h: &Harness) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM service_account_grants")
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

fn service_events(h: &Harness) -> Vec<String> {
    h.rt.block_on(
        sqlx::query_scalar(
            "SELECT event FROM audit_log WHERE event LIKE 'service-account.%' ORDER BY seq",
        )
        .fetch_all(&h.server.state.db),
    )
    .unwrap()
}

fn expire(h: &Harness, token: ServiceTokenId) {
    h.rt.block_on(
        sqlx::query(
            "UPDATE service_account_grants SET issued_at = 1, expires_at = 2 WHERE token_id = $1",
        )
        .bind(token.0.to_vec())
        .execute(&h.server.state.db),
    )
    .unwrap();
}

fn vector_grant(name: &str) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/vectors/keys/service-account.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let case = vectors["refused"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    data_encoding::HEXLOWER
        .decode(case["grant_hex"].as_str().unwrap().as_bytes())
        .unwrap()
}

#[test]
fn fresh_service_client_opens_only_scoped_vaults_until_the_issuer_revokes() {
    both(|h| {
        let mut session = h.session();
        let issuer = h.owner();
        let issuer_dev = first_device(h, &mut session, &issuer);
        let service = h.owner();
        let service_dev = first_device(h, &mut session, &service);
        let outsider = h.owner();
        let outsider_dev = first_device(h, &mut session, &outsider);
        let issuer_id = Identity::of(issuer.account.id);
        let service_id = Identity::of(service.account.id);
        let now = now_secs();
        let grant = issuer_id.issue(&service_id, now - 10, now + 3_600);
        let token = grant.token_id();
        let kept = issuer_id.issue(&service_id, now - 10, now + 3_600);
        let expired = issuer_id.issue(&service_id, now - 10, now + 3_600);

        assert_eq!(create(&mut session, &issuer_dev, &grant).status, 201);

        let mut fresh = h.session();
        let fetched = read(&mut fresh, &service_dev, token);
        assert_eq!((fetched.status, &fetched.body), (200, &grant.to_cbor()));
        assert_eq!(read(&mut fresh, &issuer_dev, token).status, 200);
        assert_eq!(
            refusal(&read(&mut fresh, &outsider_dev, token)),
            (404, "not-found".to_owned())
        );

        let decoded = ServiceAccountGrant::from_cbor(&fetched.body).unwrap();
        let client = ServiceAccount::from_grant(
            service_id.keys,
            service_id.verified,
            decoded,
            &issuer_id.verified,
            now,
        )
        .unwrap();
        let issuer_pair = (&issuer_id.keys, &issuer_id.verified);
        let read_key = VaultKey::generate(READ_VAULT, 1).unwrap();
        let (mut log, _) = MembershipLog::genesis(READ_VAULT, 1, issuer_pair).unwrap();
        log.issue(
            MembershipChange::Add {
                member: client.account(),
                role: Role::View,
            },
            issuer_pair,
        )
        .unwrap();
        let share = client
            .grant()
            .seal_vault_grant(&read_key, client.identity(), issuer_pair)
            .unwrap();
        let opened = client
            .open_vault(&share, &issuer_id.verified, &log, &log.head(), now)
            .unwrap();
        assert_eq!(opened.role(), ServiceRole::View);
        assert_eq!(opened.write_key().err(), Some(KeyError::ReadOnly));
        assert_eq!(
            client.require_write(READ_VAULT, now).err(),
            Some(KeyError::ReadOnly)
        );
        assert!(client.require_write(WRITE_VAULT, now).is_ok());
        assert_eq!(
            client
                .grant()
                .seal_vault_grant(
                    &VaultKey::generate(OUTSIDE_VAULT, 1).unwrap(),
                    client.identity(),
                    issuer_pair,
                )
                .err(),
            Some(KeyError::VaultOutOfScope)
        );

        assert_eq!(
            refusal(&revoke(&mut session, &service_dev, token)),
            (404, "not-found".to_owned())
        );
        for grant in [&kept, &expired] {
            assert_eq!(create(&mut session, &issuer_dev, grant).status, 201);
        }
        expire(h, expired.token_id());
        for _ in 0..2 {
            let reply = revoke(&mut session, &issuer_dev, token);
            assert_eq!(reply.status, 200);
            let reply = RevokedServiceGrant::from_cbor(&reply.body).unwrap();
            assert_eq!(reply.grant, grant);
            assert_eq!(reply.live.len(), 1);
            assert_eq!(reply.live[0].grant, kept);
            let registered = reply.live[0].service.as_ref().unwrap();
            assert_eq!(registered.account(), service.account.id);
        }

        let mut after = h.session();
        assert_eq!(
            refusal(&read(&mut after, &service_dev, token)),
            (410, "service-grant-revoked".to_owned())
        );
        assert_eq!(
            service_events(h),
            [
                "service-account.grant.created",
                "service-account.grant.created",
                "service-account.grant.created",
                "service-account.grant.revoked"
            ]
        );

        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&token.0)));
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&grant.to_cbor())));
    });
}

#[test]
fn expired_grants_are_refused_and_free_the_issuer_quota() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let issuer = h.owner();
    let issuer_dev = first_device(&h, &mut session, &issuer);
    let service = h.owner();
    let service_dev = first_device(&h, &mut session, &service);
    let issuer_id = Identity::of(issuer.account.id);
    let service_id = Identity::of(service.account.id);
    let now = now_secs();

    let first = issuer_id.issue(&service_id, now - 10, now + 3_600);
    assert_eq!(create(&mut session, &issuer_dev, &first).status, 201);
    for _ in 1..64 {
        let grant = issuer_id.issue(&service_id, now - 10, now + 3_600);
        assert_eq!(create(&mut session, &issuer_dev, &grant).status, 201);
    }
    let over = issuer_id.issue(&service_id, now - 10, now + 3_600);
    assert_eq!(
        refusal(&create(&mut session, &issuer_dev, &over)),
        (413, "quota-exceeded".to_owned())
    );

    expire(&h, first.token_id());
    assert_eq!(
        refusal(&read(&mut session, &service_dev, first.token_id())),
        (410, "service-grant-expired".to_owned())
    );
    assert_eq!(create(&mut session, &issuer_dev, &over).status, 201);
}

#[test]
fn creation_refuses_unrestricted_unbounded_foreign_and_conflicting_grants() {
    both(|h| {
        let mut session = h.session();
        let issuer = h.owner();
        let issuer_dev = first_device(h, &mut session, &issuer);
        let service = h.owner();
        let issuer_id = Identity::of(issuer.account.id);
        let service_id = Identity::of(service.account.id);
        let now = now_secs();

        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: format!("{PUBLIC_URL}/v1/service-accounts/grants"),
                headers: vec![("content-type", "application/cbor".to_owned())],
                body: issuer_id.issue(&service_id, now - 10, now + 60).to_cbor(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);

        for name in [
            "empty scope",
            "manage role",
            "zero epoch",
            "invalid expiry window",
        ] {
            let request = signed(
                &issuer_dev,
                HttpMethod::Post,
                "/v1/service-accounts/grants",
                vector_grant(name),
            );
            assert_eq!(session.send(request).unwrap().status, 400, "{name}");
        }

        let unbounded = issuer_id.issue(&service_id, now - 10, now - 10 + LIFETIME_CAP_SECS + 1);
        assert_eq!(
            refusal(&create(&mut session, &issuer_dev, &unbounded)),
            (400, "invalid-request".to_owned())
        );
        let at_cap = issuer_id.issue(&service_id, now - 10, now - 10 + LIFETIME_CAP_SECS);
        assert_eq!(create(&mut session, &issuer_dev, &at_cap).status, 201);

        let expired = issuer_id.issue(&service_id, now - 120, now - 60);
        assert_eq!(
            refusal(&create(&mut session, &issuer_dev, &expired)),
            (400, "invalid-request".to_owned())
        );

        let foreign = Identity::of(AccountId([0x77; 16])).issue(&service_id, now - 10, now + 60);
        assert_eq!(
            refusal(&create(&mut session, &issuer_dev, &foreign)),
            (403, "forbidden".to_owned())
        );

        let grant = issuer_id.issue(&service_id, now - 10, now + 60);
        let again = create(&mut session, &issuer_dev, &grant);
        assert_eq!(again.status, 201);
        let repeat = create(&mut session, &issuer_dev, &grant);
        assert_eq!((repeat.status, &repeat.body), (200, &again.body));

        let stored = stored_grants(h);
        let rewrite = |epoch, expires_at, service: &Identity, issuer: &Identity, scope| {
            ServiceAccountGrant::issue(
                &service.verified,
                ServiceAccountSpec::new(grant.token_id(), epoch, now - 10, expires_at, scope)
                    .unwrap(),
                (&issuer.keys, &issuer.verified),
            )
            .unwrap()
        };
        let scope = || grant.scope().clone();
        let wider = ServiceScope::from_roles([(READ_VAULT, Role::Edit)]).unwrap();
        let new_keys = Identity::of(issuer.account.id);
        let other = Identity::of(service.account.id);
        let conflict = (409, "conflict".to_owned());
        for changed in [
            rewrite(1, now + 60, &service_id, &new_keys, scope()),
            rewrite(2, now + 61, &service_id, &new_keys, scope()),
            rewrite(2, now + 60, &other, &new_keys, scope()),
            rewrite(2, now + 60, &service_id, &new_keys, wider),
        ] {
            assert_eq!(
                refusal(&create(&mut session, &issuer_dev, &changed)),
                conflict
            );
        }
        let events = service_events(h).len();
        let renewed = rewrite(2, now + 60, &service_id, &new_keys, scope());
        for _ in 0..2 {
            let reply = create(&mut session, &issuer_dev, &renewed);
            assert_eq!((reply.status, reply.body), (200, renewed.to_cbor()));
        }
        assert_eq!(
            service_events(h)[events..],
            ["service-account.grant.renewed"]
        );
        assert_eq!(
            refusal(&create(&mut session, &issuer_dev, &grant)),
            conflict
        );
        assert_eq!(
            read(&mut session, &issuer_dev, grant.token_id()).body,
            renewed.to_cbor()
        );
        assert_eq!(
            revoke(&mut session, &issuer_dev, grant.token_id()).status,
            200
        );
        let late = rewrite(3, now + 60, &service_id, &new_keys, scope());
        assert_eq!(refusal(&create(&mut session, &issuer_dev, &late)), conflict);
        assert_eq!(stored_grants(h), stored);
        assert_eq!(service_events(h).len(), 4);
    });
}

#[test]
fn a_service_account_reads_only_scoped_vaults_while_its_grant_is_live() {
    both(|h| {
        let mut session = h.session();
        let issuer = h.owner();
        let mut issuer_dev = first_device(h, &mut session, &issuer);
        add_entry(&mut issuer_dev, "deploy", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut issuer_dev).unwrap();
        let service = h.owner();
        let service_dev = first_device(h, &mut session, &service);
        let outsider = h.owner();
        let outsider_dev = first_device(h, &mut session, &outsider);
        let issuer_id = Identity::of(issuer.account.id);
        let service_id = Identity::of(service.account.id);
        let now = now_secs();
        let grant = issuer_id.issue_for(
            &service_id,
            [(issuer_dev.vault, Role::View)],
            now - 10,
            now + 3_600,
        );
        let token = grant.token_id();
        assert_eq!(create(&mut session, &issuer_dev, &grant).status, 201);

        let mut fresh = h.session();
        let page = read_vault(&mut fresh, &service_dev, token, issuer_dev.vault);
        assert_eq!(page.status, 200);
        let page = SnapshotPageResponse::from_cbor(&page.body).unwrap();
        assert_eq!(page.records.len(), 2);
        assert_eq!(page.next_page, None);
        let registry = read_registry(&mut fresh, &service_dev, token);
        assert_eq!(registry.status, 200);
        assert!(
            !RegistryResponse::from_cbor(&registry.body)
                .unwrap()
                .entries
                .is_empty()
        );
        for device in [&issuer_dev, &outsider_dev] {
            assert_eq!(
                refusal(&read_registry(&mut fresh, device, token)),
                (404, "not-found".to_owned())
            );
        }

        assert_eq!(
            refusal(&read_vault(
                &mut fresh,
                &service_dev,
                token,
                service_dev.vault
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&read_vault(&mut fresh, &service_dev, token, OUTSIDE_VAULT)),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&read_vault(
                &mut fresh,
                &issuer_dev,
                token,
                issuer_dev.vault
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&read_vault(
                &mut fresh,
                &outsider_dev,
                token,
                issuer_dev.vault
            )),
            (404, "not-found".to_owned())
        );

        let expiring = issuer_id.issue_for(
            &service_id,
            [(issuer_dev.vault, Role::View)],
            now - 10,
            now + 3_600,
        );
        assert_eq!(create(&mut session, &issuer_dev, &expiring).status, 201);
        expire(h, expiring.token_id());
        assert_eq!(
            refusal(&read_vault(
                &mut fresh,
                &service_dev,
                expiring.token_id(),
                issuer_dev.vault
            )),
            (410, "service-grant-expired".to_owned())
        );
        assert_eq!(
            refusal(&read_registry(
                &mut fresh,
                &service_dev,
                expiring.token_id()
            )),
            (410, "service-grant-expired".to_owned())
        );

        assert_eq!(revoke(&mut session, &issuer_dev, token).status, 200);
        let mut after = h.session();
        assert_eq!(
            refusal(&read_registry(&mut after, &service_dev, token)),
            (410, "service-grant-revoked".to_owned())
        );
        assert_eq!(
            refusal(&read_vault(
                &mut after,
                &service_dev,
                token,
                issuer_dev.vault
            )),
            (410, "service-grant-revoked".to_owned())
        );
        assert_eq!(
            service_events(h),
            [
                "service-account.grant.created",
                "service-account.snapshot.read",
                "service-account.registry.read",
                "service-account.grant.created",
                "service-account.grant.revoked",
            ]
        );
        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        let entry = json
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|entry| entry["event"] == "service-account.snapshot.read")
            .unwrap();
        assert_eq!(
            entry["account_id"],
            data_encoding::HEXLOWER.encode(&service.account.id.0)
        );
        assert_eq!(
            entry["device_id"],
            data_encoding::HEXLOWER.encode(&service_dev.client.state().device().0)
        );
        assert!(!json.contains(&data_encoding::HEXLOWER.encode(&token.0)));
    });
}

fn send(session: &mut Session<Wire<'_>>, request: &ClientRequest) -> HttpResponse {
    session.send(HttpRequest::from_client(request)).unwrap()
}

#[test]
fn a_service_write_waits_for_the_issuer_until_it_is_settled_or_the_grant_ends() {
    both(|h| {
        let mut session = h.session();
        let issuer = h.owner();
        let mut issuer_dev = first_device(h, &mut session, &issuer);
        let service = h.owner();
        let service_dev = first_device(h, &mut session, &service);
        let issuer_id = Identity::of(issuer.account.id);
        let service_id = Identity::of(service.account.id);
        let now = now_secs();
        let grant = issuer_id.issue(&service_id, now - 10, now + 3_600);
        assert_eq!(create(&mut session, &issuer_dev, &grant).status, 201);
        let client = ServiceAccount::from_grant(
            service_id.keys,
            service_id.verified,
            grant.clone(),
            &issuer_id.verified,
            now,
        )
        .unwrap();
        let issuer_pair = (&issuer_id.keys, &issuer_id.verified);
        let (mut log, _) = MembershipLog::genesis(WRITE_VAULT, 1, issuer_pair).unwrap();
        log.issue(
            MembershipChange::Add {
                member: client.account(),
                role: Role::Edit,
            },
            issuer_pair,
        )
        .unwrap();
        let share = grant
            .seal_vault_grant(
                &VaultKey::generate(WRITE_VAULT, 1).unwrap(),
                client.identity(),
                issuer_pair,
            )
            .unwrap();
        let key = client
            .open_vault(&share, &issuer_id.verified, &log, &log.head(), now)
            .unwrap();
        let seal = |at: u64| {
            let field = Field::text("password", FieldKind::Hidden, "written").unwrap();
            client.seal_write(&key, ItemId([9; 16]), field, at).unwrap()
        };
        let store = |session: &mut Session<Wire<'_>>, device: &Device, write: &ServiceWrite| {
            let request =
                service_account::store_write(&device.client, &device.store, write, stamp())
                    .unwrap();
            send(session, &request)
        };
        let settle = |session: &mut Session<Wire<'_>>, device: &Device, write: &ServiceWrite| {
            let settled = SettledServiceWrites {
                applied: vec![write.id()],
                refused: Vec::new(),
            };
            let request =
                service_account::settle_writes(&device.client, &device.store, &settled, stamp())
                    .unwrap();
            assert_eq!(send(session, &request).status, 204);
        };
        let list = |session: &mut Session<Wire<'_>>, device: &Device| {
            let request =
                service_account::list_writes(&device.client, &device.store, stamp()).unwrap();
            let reply = send(session, &request);
            assert_eq!(reply.status, 200);
            PendingServiceWrites::from_cbor(&reply.body).unwrap().0
        };

        let write = seal(now);
        assert_eq!(store(&mut session, &service_dev, &write).status, 201);
        assert_eq!(store(&mut session, &service_dev, &write).status, 200);
        let invalid = (400, "invalid-request".to_owned());
        assert_eq!(refusal(&store(&mut session, &issuer_dev, &write)), invalid);
        let ahead = seal(now + 3_000);
        assert_eq!(refusal(&store(&mut session, &service_dev, &ahead)), invalid);

        assert!(list(&mut session, &service_dev).is_empty());
        let pending = list(&mut session, &issuer_dev);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].write, write.to_cbor());
        assert_eq!(pending[0].live.grant, grant);
        assert!(pending[0].live.service.is_some());

        settle(&mut session, &service_dev, &write);
        assert_eq!(list(&mut session, &issuer_dev).len(), 1);
        settle(&mut session, &issuer_dev, &write);
        settle(&mut session, &issuer_dev, &write);
        assert!(list(&mut session, &issuer_dev).is_empty());

        assert_eq!(store(&mut session, &service_dev, &seal(now)).status, 201);
        sync(&mut session, &mut issuer_dev).unwrap();
        assert!(list(&mut session, &issuer_dev).is_empty());

        for _ in 0..MAX_PENDING_SERVICE_WRITES {
            assert_eq!(store(&mut session, &service_dev, &seal(now)).status, 201);
        }
        assert_eq!(
            refusal(&store(&mut session, &service_dev, &seal(now))),
            (413, "quota-exceeded".to_owned())
        );
        assert_eq!(
            revoke(&mut session, &issuer_dev, grant.token_id()).status,
            200
        );
        assert!(list(&mut session, &issuer_dev).is_empty());
        assert_eq!(
            refusal(&store(&mut session, &service_dev, &seal(now))),
            (410, "service-grant-revoked".to_owned())
        );
        let events = service_events(h);
        let count = |event: &str| events.iter().filter(|seen| *seen == event).count();
        assert_eq!(
            count("service-account.write.stored"),
            2 + MAX_PENDING_SERVICE_WRITES
        );
        assert_eq!(count("service-account.write.applied"), 1);
        assert_eq!(count("service-account.write.refused"), 1);
    });
}

#[test]
fn the_server_refuses_a_service_write_the_registered_grant_does_not_allow() {
    both(|h| {
        let mut session = h.session();
        let issuer = h.owner();
        let issuer_dev = first_device(h, &mut session, &issuer);
        let service = h.owner();
        let service_dev = first_device(h, &mut session, &service);
        let issuer_id = Identity::of(issuer.account.id);
        let service_id = Identity::of(service.account.id);
        let now = now_secs();
        let grant = issuer_id.issue(&service_id, now - 10, now + 3_600);
        assert_eq!(create(&mut session, &issuer_dev, &grant).status, 201);

        let issuer_pair = (&issuer_id.keys, &issuer_id.verified);
        let vaults = [READ_VAULT, OUTSIDE_VAULT];
        let scope = ServiceScope::from_roles(vaults.map(|vault| (vault, Role::Edit))).unwrap();
        let spec =
            ServiceAccountSpec::new(grant.token_id(), 1, now - 10, now + 3_600, scope).unwrap();
        let wider = ServiceAccountGrant::issue(&service_id.verified, spec, issuer_pair).unwrap();
        let client = ServiceAccount::from_grant(
            service_id.keys,
            service_id.verified,
            wider.clone(),
            &issuer_id.verified,
            now,
        )
        .unwrap();
        for (vault, expected) in [
            (READ_VAULT, (403, "forbidden".to_owned())),
            (OUTSIDE_VAULT, (404, "not-found".to_owned())),
        ] {
            let (mut log, _) = MembershipLog::genesis(vault, 1, issuer_pair).unwrap();
            log.issue(
                MembershipChange::Add {
                    member: client.account(),
                    role: Role::Edit,
                },
                issuer_pair,
            )
            .unwrap();
            let share = wider
                .seal_vault_grant(
                    &VaultKey::generate(vault, 1).unwrap(),
                    client.identity(),
                    issuer_pair,
                )
                .unwrap();
            let key = client
                .open_vault(&share, &issuer_id.verified, &log, &log.head(), now)
                .unwrap();
            let field = Field::text("password", FieldKind::Hidden, "written").unwrap();
            let write = client
                .seal_write(&key, ItemId([9; 16]), field, now)
                .unwrap();
            let request = service_account::store_write(
                &service_dev.client,
                &service_dev.store,
                &write,
                stamp(),
            )
            .unwrap();
            assert_eq!(refusal(&send(&mut session, &request)), expected);
        }
        assert!(
            service_events(h)
                .iter()
                .all(|event| event != "service-account.write.stored")
        );
    });
}
