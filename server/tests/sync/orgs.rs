use super::held_requests::signed;
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRoster, Pin, PolicyRules,
};
use obsidian_server::audit::{Event, MAX_ORG_AUDIT_PAGE};
use obsidian_sync::org;
pub(super) use obsidian_sync::org::OrgAuditPage as AuditPage;

const RULES: PolicyRules = PolicyRules {
    mfa_required: true,
    external_sharing: false,
};

pub(super) fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

pub(super) struct Identity {
    pub(super) keys: IdentityKeys,
    pub(super) entry: DirectoryEntry,
}

impl Identity {
    pub(super) fn of(account: AccountId) -> Self {
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        Self { keys, entry }
    }

    fn pin(&self) -> Pin {
        Pin::trust_on_first_use(&self.entry).unwrap().0
    }

    pub(super) fn creation(&self, org: OrgId, name: &str) -> OrgCreation {
        let signer = (&self.keys, &self.entry);
        OrgCreation::new(
            OrgRoster::create(org, name, signer).unwrap(),
            OrgPolicy::sign(org, 1, RULES, signer).unwrap(),
        )
        .unwrap()
    }
}

pub(super) fn create(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    creation: &OrgCreation,
) -> HttpResponse {
    let request = org::create_request(&device.client, &device.store, creation, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn roster(session: &mut Session<Wire<'_>>, device: &Device, id: OrgId) -> HttpResponse {
    let request = org::roster_request(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn policy(session: &mut Session<Wire<'_>>, device: &Device, id: OrgId) -> HttpResponse {
    let request = org::policy_request(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn put_policy(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    policy: &OrgPolicy,
) -> HttpResponse {
    let request = org::put_policy(&device.client, &device.store, policy, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn org_events(h: &Harness) -> Vec<String> {
    h.rt.block_on(
        sqlx::query_scalar("SELECT event FROM audit_log WHERE event LIKE 'org.%' ORDER BY seq")
            .fetch_all(&h.server.state.db),
    )
    .unwrap()
}

pub(super) fn set_maintenance(h: &Harness, enabled: i64) {
    h.rt.block_on(
        sqlx::query("UPDATE instance_maintenance SET enabled = $1")
            .bind(enabled)
            .execute(&h.server.state.db),
    )
    .unwrap();
}

pub(super) fn refusal(response: &HttpResponse) -> (u16, String) {
    let body = SyncErrorBody::from_cbor(&response.body).unwrap();
    (response.status, body.error.as_str().to_owned())
}

fn stored_orgs(h: &Harness) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM organizations").fetch_one(&h.server.state.db),
    )
    .unwrap()
}

#[test]
fn the_owner_creates_an_org_and_reads_back_a_verified_roster_and_policy() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();

        let created = create(
            &mut session,
            &device,
            &identity.creation(id, "Acme Security"),
        );
        assert_eq!(created.status, 201);
        OrgRoster::from_cbor(&created.body)
            .unwrap()
            .verify(id, &identity.pin())
            .unwrap();

        let read = roster(&mut session, &device, id);
        assert_eq!(read.status, 200);
        let verified = OrgRoster::from_cbor(&read.body)
            .unwrap()
            .verify(id, &identity.pin())
            .unwrap();
        assert_eq!(verified.name(), "Acme Security");
        assert_eq!(verified.owner().account(), owner.account.id);
        assert_eq!(verified.owner().fingerprint(), identity.entry.fingerprint());

        let current = policy(&mut session, &device, id);
        assert_eq!(current.status, 200);
        let current = OrgPolicy::from_cbor(&current.body).unwrap();
        assert_eq!(current.seq(), 1);
        assert_eq!(current.verify(&verified).unwrap(), RULES);

        let events: Vec<String> =
            h.rt.block_on(
                sqlx::query_scalar("SELECT event FROM audit_log WHERE event LIKE 'org.%'")
                    .fetch_all(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(events, ["org.created"]);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn creation_needs_a_valid_proof_and_the_callers_own_identity() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        let creation = Identity::of(owner.account.id).creation(id, "Acme");

        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: format!("{PUBLIC_URL}/v1/orgs"),
                headers: vec![("content-type", "application/cbor".to_owned())],
                body: creation.to_cbor(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);

        let request =
            org::create_request(&device.client, &device.store, &creation, stamp()).unwrap();
        let mut swapped = HttpRequest::from_client(&request);
        swapped.body = Identity::of(owner.account.id)
            .creation(id, "Acme")
            .to_cbor();
        assert_eq!(session.send(swapped).unwrap().status, 401);

        let someone_else = Identity::of(AccountId([0x77; 16])).creation(id, "Acme");
        assert_eq!(
            refusal(&create(&mut session, &device, &someone_else)),
            (403, "forbidden".to_owned())
        );

        let garbage = signed(&device, HttpMethod::Post, "/v1/orgs", vec![0xa0]);
        assert_eq!(session.send(garbage).unwrap().status, 400);

        assert_eq!(stored_orgs(h), 0);
        assert_eq!(create(&mut session, &device, &creation).status, 201);
    });
}

#[test]
fn a_repeated_creation_is_idempotent_and_a_conflicting_one_is_refused() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme");

        let first = create(&mut session, &device, &creation);
        assert_eq!(first.status, 201);
        let again = create(&mut session, &device, &creation);
        assert_eq!((again.status, &again.body), (200, &first.body));

        let renamed = identity.creation(id, "Acme Two");
        assert_eq!(create(&mut session, &device, &renamed).status, 409);

        let rival_owner = h.owner();
        let rival = first_device(h, &mut session, &rival_owner);
        let taken = Identity::of(rival_owner.account.id).creation(id, "Acme");
        assert_eq!(create(&mut session, &rival, &taken).status, 409);

        assert_eq!(stored_orgs(h), 1);
        let read = roster(&mut session, &device, id);
        assert_eq!(read.body, first.body);
    });
}

#[test]
fn another_account_cannot_read_the_roster_or_policy() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        let creation = Identity::of(owner.account.id).creation(id, "Acme");
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let outsider_owner = h.owner();
        let outsider = first_device(h, &mut session, &outsider_owner);
        assert_eq!(refusal(&roster(&mut session, &outsider, id)).0, 404);
        assert_eq!(refusal(&policy(&mut session, &outsider, id)).0, 404);
        let missing = OrgId::generate().unwrap();
        assert_eq!(roster(&mut session, &device, missing).status, 404);

        let path = format!("/v1/orgs/{}/members", data_encoding::HEXLOWER.encode(&id.0));
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}{path}"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);
    });
}

#[test]
fn an_account_owns_a_bounded_number_of_orgs() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let device = first_device(&h, &mut session, &owner);
    let identity = Identity::of(owner.account.id);
    for _ in 0..16 {
        let creation = identity.creation(OrgId::generate().unwrap(), "Acme");
        assert_eq!(create(&mut session, &device, &creation).status, 201);
    }
    let creation = identity.creation(OrgId::generate().unwrap(), "Acme");
    assert_eq!(
        refusal(&create(&mut session, &device, &creation)),
        (413, "quota-exceeded".to_owned())
    );
}

#[test]
fn the_owner_updates_org_policy_monotonically_and_reads_it_back() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme Security");
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let verified = OrgRoster::from_cbor(&roster(&mut session, &device, id).body)
            .unwrap()
            .verify(id, &identity.pin())
            .unwrap();
        let p1 = OrgPolicy::from_cbor(&policy(&mut session, &device, id).body).unwrap();
        assert_eq!(p1.seq(), 1);

        let rules_2 = PolicyRules {
            mfa_required: true,
            external_sharing: true,
        };
        let p2 = p1
            .advance(rules_2, (&identity.keys, &identity.entry))
            .unwrap();
        let updated_2 = put_policy(&mut session, &device, &p2);
        assert_eq!(updated_2.status, 200);
        let returned_2 = OrgPolicy::from_cbor(&updated_2.body).unwrap();
        assert_eq!(returned_2, p2);
        assert_eq!(p1.verify_next(&verified, &returned_2).unwrap(), rules_2);

        let read_2 = policy(&mut session, &device, id);
        assert_eq!(read_2.status, 200);
        let read_2 = OrgPolicy::from_cbor(&read_2.body).unwrap();
        assert_eq!(read_2, p2);
        assert_eq!(p1.verify_next(&verified, &read_2).unwrap(), rules_2);

        let rules_3 = PolicyRules {
            mfa_required: false,
            external_sharing: false,
        };
        let p3 = p2
            .advance(rules_3, (&identity.keys, &identity.entry))
            .unwrap();
        let updated_3 = put_policy(&mut session, &device, &p3);
        assert_eq!(updated_3.status, 200);
        let read_3 = OrgPolicy::from_cbor(&policy(&mut session, &device, id).body).unwrap();
        assert_eq!(read_3, p3);
        assert_eq!(p2.verify_next(&verified, &read_3).unwrap(), rules_3);

        assert_eq!(
            org_events(h),
            ["org.created", "org.policy.updated", "org.policy.updated"]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn policy_update_retry_is_idempotent_and_stale_or_conflicting_updates_are_refused() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme Security");
        let p1 = creation.policy().clone();
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let retry_1 = put_policy(&mut session, &device, &p1);
        assert_eq!((retry_1.status, retry_1.body), (200, p1.to_cbor()));
        assert_eq!(org_events(h), ["org.created"]);

        let rules_2 = PolicyRules {
            mfa_required: true,
            external_sharing: true,
        };
        let p2 = p1
            .advance(rules_2, (&identity.keys, &identity.entry))
            .unwrap();
        let first_2 = put_policy(&mut session, &device, &p2);
        assert_eq!(first_2.status, 200);

        let retry_2 = put_policy(&mut session, &device, &p2);
        assert_eq!((retry_2.status, &retry_2.body), (200, &first_2.body));
        assert_eq!(org_events(h), ["org.created", "org.policy.updated"]);

        let conflict_2 = p1
            .advance(
                PolicyRules {
                    mfa_required: false,
                    external_sharing: true,
                },
                (&identity.keys, &identity.entry),
            )
            .unwrap();
        assert_eq!(
            refusal(&put_policy(&mut session, &device, &conflict_2)),
            (409, "conflict".to_owned())
        );

        assert_eq!(
            refusal(&put_policy(&mut session, &device, &p1)),
            (409, "conflict".to_owned())
        );

        let gap_4 =
            OrgPolicy::sign_update(id, 4, p2.hash(), RULES, (&identity.keys, &identity.entry))
                .unwrap();
        assert_eq!(
            refusal(&put_policy(&mut session, &device, &gap_4)),
            (409, "conflict".to_owned())
        );

        let wrong_prev =
            OrgPolicy::sign_update(id, 3, [0x55; 32], RULES, (&identity.keys, &identity.entry))
                .unwrap();
        assert_eq!(
            refusal(&put_policy(&mut session, &device, &wrong_prev)),
            (409, "conflict".to_owned())
        );

        let stored = OrgPolicy::from_cbor(&policy(&mut session, &device, id).body).unwrap();
        assert_eq!(stored, p2);
        assert_eq!(org_events(h), ["org.created", "org.policy.updated"]);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn policy_update_refuses_non_owners_unsigned_and_invalid_signers() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme");
        let p1 = creation.policy().clone();
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let rules_2 = PolicyRules {
            mfa_required: true,
            external_sharing: true,
        };
        let p2 = p1
            .advance(rules_2, (&identity.keys, &identity.entry))
            .unwrap();

        let outsider_owner = h.owner();
        let outsider = first_device(h, &mut session, &outsider_owner);
        let outsider_id = Identity::of(outsider_owner.account.id);
        let outsider_p2 = p1
            .advance(rules_2, (&outsider_id.keys, &outsider_id.entry))
            .unwrap();
        assert_eq!(refusal(&put_policy(&mut session, &outsider, &p2)).0, 404);
        assert_eq!(
            refusal(&put_policy(&mut session, &outsider, &outsider_p2)).0,
            404
        );

        let missing = OrgId::generate().unwrap();
        let missing_p1 =
            OrgPolicy::sign(missing, 1, RULES, (&identity.keys, &identity.entry)).unwrap();
        let missing_p2 = missing_p1
            .advance(rules_2, (&identity.keys, &identity.entry))
            .unwrap();
        assert_eq!(
            refusal(&put_policy(&mut session, &device, &missing_p2)).0,
            404
        );

        let path = format!(
            "/v1/orgs/{}/policy/server",
            data_encoding::HEXLOWER.encode(&id.0)
        );
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Put,
                url: format!("{PUBLIC_URL}{path}"),
                headers: vec![("content-type", "application/cbor".to_owned())],
                body: p2.to_cbor(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);

        let mismatched = signed(&device, HttpMethod::Put, &path, missing_p2.to_cbor());
        assert_eq!(session.send(mismatched).unwrap().status, 400);

        assert_eq!(
            refusal(&put_policy(&mut session, &device, &outsider_p2)),
            (403, "forbidden".to_owned())
        );

        let mut tampered = p2.to_cbor();
        let at = tampered
            .windows(b"lmfa_required\xf5".len())
            .position(|window| window == b"lmfa_required\xf5")
            .unwrap();
        tampered[at + b"lmfa_required".len()] = 0xf4;
        let bad_sig = signed(&device, HttpMethod::Put, &path, tampered);
        assert_eq!(session.send(bad_sig).unwrap().status, 400);

        let garbage = signed(&device, HttpMethod::Put, &path, vec![0xa0]);
        assert_eq!(session.send(garbage).unwrap().status, 400);

        let stored = OrgPolicy::from_cbor(&policy(&mut session, &device, id).body).unwrap();
        assert_eq!(stored, p1);
    });
}

#[test]
fn maintenance_mode_refuses_policy_updates_and_keeps_policy_reads_available() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme");
        let p1 = creation.policy().clone();
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let rules_2 = PolicyRules {
            mfa_required: true,
            external_sharing: true,
        };
        let p2 = p1
            .advance(rules_2, (&identity.keys, &identity.entry))
            .unwrap();

        set_maintenance(h, 1);
        assert_eq!(
            refusal(&put_policy(&mut session, &device, &p2)),
            (503, "maintenance".to_owned())
        );
        let during = policy(&mut session, &device, id);
        assert_eq!(during.status, 200);
        assert_eq!(OrgPolicy::from_cbor(&during.body).unwrap(), p1);

        set_maintenance(h, 0);
        let after = put_policy(&mut session, &device, &p2);
        assert_eq!(after.status, 200);
        assert_eq!(OrgPolicy::from_cbor(&after.body).unwrap(), p2);
    });
}

fn audit_path(id: OrgId) -> String {
    format!("/v1/orgs/{}/audit", data_encoding::HEXLOWER.encode(&id.0))
}

pub(super) fn audit(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    after: Option<i64>,
) -> HttpResponse {
    let request = org::audit_request(
        &device.client,
        &device.store,
        id,
        after.unwrap_or_default(),
        stamp(),
    )
    .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn audit_page(response: &HttpResponse) -> AuditPage {
    assert_eq!(response.status, 200);
    AuditPage::from_cbor(&response.body, 0).unwrap()
}

#[test]
fn the_org_audit_log_is_scoped_to_its_owner_and_org_and_carries_no_secrets() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme Security");
        assert_eq!(create(&mut session, &device, &creation).status, 201);
        let p2 = creation
            .policy()
            .advance(
                PolicyRules {
                    mfa_required: true,
                    external_sharing: true,
                },
                (&identity.keys, &identity.entry),
            )
            .unwrap();
        assert_eq!(put_policy(&mut session, &device, &p2).status, 200);

        let rival_owner = h.owner();
        let rival = first_device(h, &mut session, &rival_owner);
        let rival_id = OrgId::generate().unwrap();
        let rival_creation = Identity::of(rival_owner.account.id).creation(rival_id, "Rival");
        assert_eq!(create(&mut session, &rival, &rival_creation).status, 201);

        let response = audit(&mut session, &device, id, None);
        let page = audit_page(&response);
        let events: Vec<&str> = page.entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(events, ["org.created", "org.policy.updated"]);
        for entry in &page.entries {
            assert_eq!(
                entry.account.as_deref().map(Vec::as_slice),
                Some(&owner.account.id.0[..])
            );
            assert_eq!(entry.device.as_ref().map(|id| id.len()), Some(16));
        }
        assert_eq!(page.entries[0].device, page.entries[1].device);
        for secret in [
            b"Acme Security".as_slice(),
            &creation.roster().to_cbor(),
            &p2.to_cbor(),
            &p2.hash(),
        ] {
            assert!(
                !response
                    .body
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
        }

        let rival_page = audit_page(&audit(&mut session, &rival, rival_id, None));
        assert_eq!(rival_page.entries.len(), 1);
        assert_eq!(
            rival_page.entries[0].account.as_deref().map(Vec::as_slice),
            Some(&rival_owner.account.id.0[..])
        );
        assert!(
            rival_page
                .entries
                .iter()
                .all(|e| !page.entries.iter().any(|mine| mine.seq == e.seq))
        );

        assert_eq!(refusal(&audit(&mut session, &rival, id, None)).0, 404);
        assert_eq!(
            refusal(&audit(&mut session, &device, rival_id, None)).0,
            404
        );
        let missing = OrgId::generate().unwrap();
        assert_eq!(refusal(&audit(&mut session, &device, missing, None)).0, 404);
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}{}", audit_path(id)),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn the_org_audit_log_pages_by_sequence() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        let creation = Identity::of(owner.account.id).creation(id, "Acme");
        assert_eq!(create(&mut session, &device, &creation).status, 201);
        h.rt.block_on(async {
            let mut ledger = h.server.state.ledger().await.unwrap();
            for _ in 0..MAX_ORG_AUDIT_PAGE {
                ledger
                    .append_for_org(Event::OrgPolicyUpdated, id, None, None, None)
                    .await
                    .unwrap();
            }
            ledger.commit().await.unwrap();
        });

        let first = audit_page(&audit(&mut session, &device, id, None));
        assert_eq!(first.entries.len(), MAX_ORG_AUDIT_PAGE);
        assert_eq!(first.entries[0].event, "org.created");
        assert!(first.entries.windows(2).all(|w| w[0].seq < w[1].seq));
        let last = first.entries.last().unwrap().seq;

        let response = audit(&mut session, &device, id, Some(last));
        assert_eq!(response.status, 200);
        let second = AuditPage::from_cbor(&response.body, last).unwrap();
        assert_eq!(second.entries.len(), 1);
        assert!(second.entries[0].seq > last);
        assert_eq!(second.entries[0].account, None);
        assert_eq!(second.entries[0].device, None);

        let end = second.entries[0].seq;
        assert!(
            audit_page(&audit(&mut session, &device, id, Some(end)))
                .entries
                .is_empty()
        );

        let hex = data_encoding::HEXLOWER.encode(&id.0);
        for query in [
            "after=",
            "after=01",
            "after=-1",
            "before=1",
            "after=99999999999999999999",
        ] {
            let path = format!("/v1/orgs/{hex}/audit?{query}");
            let response = session
                .send(signed(&device, HttpMethod::Get, &path, Vec::new()))
                .unwrap();
            assert_eq!(response.status, 400, "{query}");
        }
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[derive(serde::Serialize)]
struct Grant<'a> {
    permissions: Vec<&'a str>,
}

fn admin_path(id: OrgId, account: AccountId) -> String {
    format!(
        "/v1/orgs/{}/admins/{}",
        data_encoding::HEXLOWER.encode(&id.0),
        data_encoding::HEXLOWER.encode(&account.0)
    )
}

pub(super) fn grant(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    account: AccountId,
    permissions: &[&str],
) -> HttpResponse {
    let body = obsidian_sync::cbor::encode(&Grant {
        permissions: permissions.to_vec(),
    });
    session
        .send(signed(
            device,
            HttpMethod::Put,
            &admin_path(id, account),
            body,
        ))
        .unwrap()
}

fn revoke(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    account: AccountId,
) -> HttpResponse {
    session
        .send(signed(
            device,
            HttpMethod::Delete,
            &admin_path(id, account),
            Vec::new(),
        ))
        .unwrap()
}

pub(super) fn subjects(page: &AuditPage, event: &str) -> Vec<Vec<u8>> {
    page.entries
        .iter()
        .filter(|entry| entry.event == event)
        .map(|entry| entry.subject.clone().unwrap().into_vec())
        .collect()
}

#[test]
fn an_auditor_reads_the_org_audit_log_and_nothing_else() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme");
        assert_eq!(create(&mut session, &device, &creation).status, 201);
        let other_id = OrgId::generate().unwrap();
        let other = identity.creation(other_id, "Other");
        assert_eq!(create(&mut session, &device, &other).status, 201);

        let auditor_owner = h.owner();
        let auditor = first_device(h, &mut session, &auditor_owner);
        let auditor_id = auditor_owner.account.id;
        let member_owner = h.owner();
        let member = first_device(h, &mut session, &member_owner);

        assert_eq!(refusal(&audit(&mut session, &auditor, id, None)).0, 404);
        assert_eq!(
            grant(&mut session, &device, id, auditor_id, &["audit.read"]).status,
            204
        );
        assert_eq!(
            grant(&mut session, &device, id, auditor_id, &["audit.read"]).status,
            204
        );

        let page = audit_page(&audit(&mut session, &auditor, id, None));
        let events: Vec<&str> = page.entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(events, ["org.created", "org.admin.granted"]);
        assert_eq!(
            subjects(&page, "org.admin.granted"),
            [auditor_id.0.to_vec()]
        );
        assert_eq!(
            page.entries[1].account.as_deref().map(Vec::as_slice),
            Some(&owner.account.id.0[..])
        );

        assert_eq!(
            refusal(&audit(
                &mut session,
                &auditor,
                other_id,
                Some(page.entries[0].seq)
            ))
            .0,
            404
        );
        assert_eq!(refusal(&audit(&mut session, &member, id, None)).0, 404);
        assert_eq!(refusal(&roster(&mut session, &auditor, id)).0, 404);
        assert_eq!(refusal(&policy(&mut session, &auditor, id)).0, 404);
        let p2 = creation
            .policy()
            .advance(
                PolicyRules {
                    mfa_required: false,
                    external_sharing: true,
                },
                (&identity.keys, &identity.entry),
            )
            .unwrap();
        assert_eq!(refusal(&put_policy(&mut session, &auditor, &p2)).0, 404);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn admins_cannot_escalate_or_manage_admins() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        let creation = Identity::of(owner.account.id).creation(id, "Acme");
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let admin_owner = h.owner();
        let admin = first_device(h, &mut session, &admin_owner);
        let admin_id = admin_owner.account.id;
        let member_id = h.owner().account.id;
        assert_eq!(
            grant(&mut session, &device, id, admin_id, &["audit.read"]).status,
            204
        );
        let events_before = org_events(h);

        for permissions in [
            &["owner"][..],
            &["policy.write"],
            &["recovery.perform"],
            &["audit.read", "owner"],
            &[],
            &["audit.read", "audit.read"],
        ] {
            assert_eq!(
                refusal(&grant(&mut session, &device, id, admin_id, permissions)).0,
                400,
                "{permissions:?}"
            );
        }
        assert_eq!(
            refusal(&grant(
                &mut session,
                &device,
                id,
                owner.account.id,
                &["audit.read"]
            ))
            .0,
            400
        );

        for target in [admin_id, member_id, owner.account.id] {
            assert_eq!(
                refusal(&grant(&mut session, &admin, id, target, &["audit.read"])).0,
                404
            );
            assert_eq!(refusal(&revoke(&mut session, &admin, id, target)).0, 404);
        }
        let missing = OrgId::generate().unwrap();
        assert_eq!(
            refusal(&grant(
                &mut session,
                &device,
                missing,
                admin_id,
                &["audit.read"]
            ))
            .0,
            404
        );

        let path = admin_path(id, member_id);
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Put,
                url: format!("{PUBLIC_URL}{path}"),
                headers: vec![("content-type", "application/cbor".to_owned())],
                body: obsidian_sync::cbor::encode(&Grant {
                    permissions: vec!["audit.read"],
                }),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);

        set_maintenance(h, 1);
        assert_eq!(
            refusal(&grant(
                &mut session,
                &device,
                id,
                member_id,
                &["audit.read"]
            )),
            (503, "maintenance".to_owned())
        );
        set_maintenance(h, 0);

        assert_eq!(org_events(h), events_before);
        let held: i64 =
            h.rt.block_on(
                sqlx::query_scalar("SELECT COUNT(*) FROM org_admin_permissions")
                    .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(held, 1);
    });
}

#[test]
fn a_removed_admin_loses_audit_access() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        let creation = Identity::of(owner.account.id).creation(id, "Acme");
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let admin_owner = h.owner();
        let admin = first_device(h, &mut session, &admin_owner);
        let admin_id = admin_owner.account.id;
        assert_eq!(
            grant(&mut session, &device, id, admin_id, &["audit.read"]).status,
            204
        );
        assert_eq!(audit(&mut session, &admin, id, None).status, 200);

        assert_eq!(revoke(&mut session, &device, id, admin_id).status, 204);
        assert_eq!(refusal(&audit(&mut session, &admin, id, None)).0, 404);
        assert_eq!(refusal(&revoke(&mut session, &device, id, admin_id)).0, 404);

        let page = audit_page(&audit(&mut session, &device, id, None));
        let events: Vec<&str> = page.entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(
            events,
            ["org.created", "org.admin.granted", "org.admin.removed"]
        );
        assert_eq!(subjects(&page, "org.admin.removed"), [admin_id.0.to_vec()]);
        assert_eq!(page.entries[0].subject, None);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn an_org_holds_a_bounded_number_of_admins() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let device = first_device(&h, &mut session, &owner);
    let id = OrgId::generate().unwrap();
    let creation = Identity::of(owner.account.id).creation(id, "Acme");
    assert_eq!(create(&mut session, &device, &creation).status, 201);
    let mut first = None;
    for n in 0..64u8 {
        let account = AccountId([n; 16]);
        first.get_or_insert(account);
        assert_eq!(
            grant(&mut session, &device, id, account, &["audit.read"]).status,
            204
        );
    }
    assert_eq!(
        refusal(&grant(
            &mut session,
            &device,
            id,
            AccountId([0xff; 16]),
            &["audit.read"]
        )),
        (413, "quota-exceeded".to_owned())
    );
    assert_eq!(
        grant(&mut session, &device, id, first.unwrap(), &["audit.read"]).status,
        204
    );
}

pub(super) fn create_group(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    request: &org::OrgGroupCreateRequest,
) -> HttpResponse {
    let request =
        org::create_group_request(&device.client, &device.store, id, request, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn list_groups(session: &mut Session<Wire<'_>>, device: &Device, id: OrgId) -> HttpResponse {
    let request = org::list_groups_request(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn delete_group(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
) -> HttpResponse {
    let request =
        org::delete_group_request(&device.client, &device.store, id, group, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn add_group_member(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
    account: AccountId,
) -> HttpResponse {
    let request =
        org::add_group_member_request(&device.client, &device.store, id, group, account, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

pub(super) fn remove_group_member(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
    account: AccountId,
) -> HttpResponse {
    let request = org::remove_group_member_request(
        &device.client,
        &device.store,
        id,
        group,
        account,
        stamp(),
    )
    .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn groups_path(id: OrgId) -> String {
    format!("/v1/orgs/{}/groups", data_encoding::HEXLOWER.encode(&id.0))
}

fn group_path(id: OrgId, group: org::OrgGroupId) -> String {
    format!(
        "/v1/orgs/{}/groups/{}",
        data_encoding::HEXLOWER.encode(&id.0),
        data_encoding::HEXLOWER.encode(&group.0)
    )
}

fn group_member_path(id: OrgId, group: org::OrgGroupId, account: AccountId) -> String {
    format!(
        "/v1/orgs/{}/groups/{}/members/{}",
        data_encoding::HEXLOWER.encode(&id.0),
        data_encoding::HEXLOWER.encode(&group.0),
        data_encoding::HEXLOWER.encode(&account.0)
    )
}

#[derive(serde::Serialize)]
struct RawGroupCreate<'a> {
    v: u64,
    id: serde_bytes::ByteArray<16>,
    name: &'a str,
}

#[test]
fn the_owner_manages_org_groups_and_memberships_with_audited_idempotency() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        let creation = Identity::of(owner.account.id).creation(id, "Acme Security");
        assert_eq!(create(&mut session, &device, &creation).status, 201);

        let initial = list_groups(&mut session, &device, id);
        assert_eq!(initial.status, 200);
        assert!(
            org::OrgGroupList::from_cbor(&initial.body)
                .unwrap()
                .groups
                .is_empty()
        );

        let high_id = org::OrgGroupId([0xff; 16]);
        let low_id = org::OrgGroupId([0x01; 16]);
        let raw_trimmed = obsidian_sync::cbor::encode(&RawGroupCreate {
            v: obsidian_sync::WIRE_VERSION,
            id: serde_bytes::ByteArray::new(high_id.0),
            name: "  Secret Team Alpha  ",
        });
        let created_high = session
            .send(signed(
                &device,
                HttpMethod::Post,
                &groups_path(id),
                raw_trimmed,
            ))
            .unwrap();
        assert_eq!(created_high.status, 201);
        let high_group = org::OrgGroup::from_cbor(&created_high.body).unwrap();
        assert_eq!(high_group.id, high_id);
        assert_eq!(high_group.name, "Secret Team Alpha");
        assert_eq!(high_group.member_count(), 0);

        let retry_high_req = org::OrgGroupCreateRequest::new(high_id, "Secret Team Alpha").unwrap();
        let retry_high = create_group(&mut session, &device, id, &retry_high_req);
        assert_eq!(retry_high.status, 200);
        assert_eq!(
            org::OrgGroup::from_cbor(&retry_high.body).unwrap(),
            high_group
        );

        let conflicting = org::OrgGroupCreateRequest::new(high_id, "Renamed").unwrap();
        assert_eq!(
            refusal(&create_group(&mut session, &device, id, &conflicting)),
            (409, "conflict".to_owned())
        );

        let low_req = org::OrgGroupCreateRequest::new(low_id, "Core Ops").unwrap();
        let created_low = create_group(&mut session, &device, id, &low_req);
        assert_eq!(created_low.status, 201);

        let member_high = AccountId([0xf0; 16]);
        let member_low = AccountId([0x10; 16]);
        assert_eq!(
            add_group_member(&mut session, &device, id, high_id, member_high).status,
            204
        );
        assert_eq!(
            add_group_member(&mut session, &device, id, high_id, member_low).status,
            204
        );
        assert_eq!(
            add_group_member(&mut session, &device, id, high_id, owner.account.id).status,
            204
        );
        assert_eq!(
            add_group_member(&mut session, &device, id, high_id, member_low).status,
            204
        );

        let mut expected_members = vec![member_low, member_high, owner.account.id];
        expected_members.sort_by_key(|member| member.0);

        let retry_after_members = create_group(&mut session, &device, id, &retry_high_req);
        assert_eq!(retry_after_members.status, 200);
        let retried = org::OrgGroup::from_cbor(&retry_after_members.body).unwrap();
        assert_eq!(retried.members, expected_members);
        assert_eq!(retried.member_count(), 3);

        let listed = list_groups(&mut session, &device, id);
        assert_eq!(listed.status, 200);
        let list = org::OrgGroupList::from_cbor(&listed.body).unwrap();
        assert_eq!(list.groups.len(), 2);
        assert_eq!(list.groups[0].id, low_id);
        assert_eq!(list.groups[0].name, "Core Ops");
        assert_eq!(list.groups[0].member_count(), 0);
        assert_eq!(list.groups[1].id, high_id);
        assert_eq!(list.groups[1].name, "Secret Team Alpha");
        assert_eq!(list.groups[1].members, expected_members);
        assert_eq!(list.groups[1].member_count(), 3);

        assert_eq!(
            remove_group_member(&mut session, &device, id, high_id, member_high).status,
            204
        );
        assert_eq!(
            remove_group_member(&mut session, &device, id, high_id, member_high).status,
            204
        );
        assert_eq!(
            remove_group_member(&mut session, &device, id, high_id, AccountId([0xaa; 16])).status,
            204
        );

        let listed_after_remove =
            org::OrgGroupList::from_cbor(&list_groups(&mut session, &device, id).body).unwrap();
        expected_members.retain(|member| *member != member_high);
        assert_eq!(listed_after_remove.groups[1].members, expected_members);
        assert_eq!(listed_after_remove.groups[1].member_count(), 2);

        assert_eq!(delete_group(&mut session, &device, id, high_id).status, 204);
        assert_eq!(
            refusal(&delete_group(&mut session, &device, id, high_id)),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&add_group_member(
                &mut session,
                &device,
                id,
                high_id,
                member_low
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&remove_group_member(
                &mut session,
                &device,
                id,
                high_id,
                member_low
            )),
            (404, "not-found".to_owned())
        );

        let remaining_members: i64 =
            h.rt.block_on(
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM org_group_members WHERE org_id = $1 AND group_id = $2",
                )
                .bind(id.0.to_vec())
                .bind(high_id.0.to_vec())
                .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(remaining_members, 0);

        let remaining_list =
            org::OrgGroupList::from_cbor(&list_groups(&mut session, &device, id).body).unwrap();
        assert_eq!(remaining_list.groups.len(), 1);
        assert_eq!(remaining_list.groups[0].id, low_id);

        let audit_reply = audit(&mut session, &device, id, None);
        let page = audit_page(&audit_reply);
        let events: Vec<&str> = page.entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(
            events,
            [
                "org.created",
                "org.group.created",
                "org.group.created",
                "org.group.member.added",
                "org.group.member.added",
                "org.group.member.added",
                "org.group.member.removed",
                "org.group.deleted",
            ]
        );
        assert_eq!(page.entries[1].subject, None);
        assert_eq!(page.entries[2].subject, None);
        assert_eq!(
            subjects(&page, "org.group.member.added"),
            vec![
                member_high.0.to_vec(),
                member_low.0.to_vec(),
                owner.account.id.0.to_vec(),
            ]
        );
        assert_eq!(
            subjects(&page, "org.group.member.removed"),
            vec![member_high.0.to_vec()]
        );
        assert_eq!(page.entries[7].subject, None);
        for entry in &page.entries {
            assert_eq!(
                entry.account.as_deref().map(Vec::as_slice),
                Some(&owner.account.id.0[..])
            );
            assert_eq!(entry.device.as_ref().map(|d| d.len()), Some(16));
        }
        for secret in [b"Secret Team Alpha".as_slice(), b"Core Ops".as_slice()] {
            assert!(
                !audit_reply
                    .body
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
        }
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn org_groups_enforce_separation_of_duties_and_cross_tenant_isolation() {
    both(|h| {
        let mut session = h.session();
        let owner_a = h.owner();
        let device_a = first_device(h, &mut session, &owner_a);
        let org_a = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device_a,
                &Identity::of(owner_a.account.id).creation(org_a, "Org A")
            )
            .status,
            201
        );

        let owner_b = h.owner();
        let device_b = first_device(h, &mut session, &owner_b);
        let org_b = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device_b,
                &Identity::of(owner_b.account.id).creation(org_b, "Org B")
            )
            .status,
            201
        );

        let group_a = org::OrgGroupId::generate().unwrap();
        let group_b = org::OrgGroupId::generate().unwrap();
        let member_a = AccountId([0x21; 16]);
        let member_b = AccountId([0x22; 16]);
        assert_eq!(
            create_group(
                &mut session,
                &device_a,
                org_a,
                &org::OrgGroupCreateRequest::new(group_a, "Alpha").unwrap()
            )
            .status,
            201
        );
        assert_eq!(
            add_group_member(&mut session, &device_a, org_a, group_a, member_a).status,
            204
        );
        assert_eq!(
            create_group(
                &mut session,
                &device_b,
                org_b,
                &org::OrgGroupCreateRequest::new(group_b, "Beta").unwrap()
            )
            .status,
            201
        );
        assert_eq!(
            add_group_member(&mut session, &device_b, org_b, group_b, member_b).status,
            204
        );

        let auditor_owner = h.owner();
        let auditor = first_device(h, &mut session, &auditor_owner);
        assert_eq!(
            grant(
                &mut session,
                &device_a,
                org_a,
                auditor_owner.account.id,
                &["audit.read"]
            )
            .status,
            204
        );
        let outsider_owner = h.owner();
        let outsider = first_device(h, &mut session, &outsider_owner);

        let auditor_log = audit_page(&audit(&mut session, &auditor, org_a, None));
        let auditor_events: Vec<&str> = auditor_log
            .entries
            .iter()
            .map(|e| e.event.as_str())
            .collect();
        assert_eq!(
            auditor_events,
            [
                "org.created",
                "org.group.created",
                "org.group.member.added",
                "org.admin.granted",
            ]
        );

        let events_before = org_events(h);
        let new_group =
            org::OrgGroupCreateRequest::new(org::OrgGroupId::generate().unwrap(), "Unauthorized")
                .unwrap();

        for caller in [&auditor, &outsider, &device_b] {
            assert_eq!(
                refusal(&create_group(&mut session, caller, org_a, &new_group)),
                (403, "forbidden".to_owned())
            );
            assert_eq!(
                refusal(&list_groups(&mut session, caller, org_a)),
                (403, "forbidden".to_owned())
            );
            assert_eq!(
                refusal(&delete_group(&mut session, caller, org_a, group_a)),
                (403, "forbidden".to_owned())
            );
            assert_eq!(
                refusal(&add_group_member(
                    &mut session,
                    caller,
                    org_a,
                    group_a,
                    AccountId([0x99; 16])
                )),
                (403, "forbidden".to_owned())
            );
            assert_eq!(
                refusal(&remove_group_member(
                    &mut session,
                    caller,
                    org_a,
                    group_a,
                    member_a
                )),
                (403, "forbidden".to_owned())
            );
        }

        assert_eq!(
            refusal(&create_group(&mut session, &device_a, org_b, &new_group)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&list_groups(&mut session, &device_a, org_b)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&delete_group(&mut session, &device_a, org_b, group_b)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&add_group_member(
                &mut session,
                &device_a,
                org_b,
                group_b,
                member_a
            )),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&remove_group_member(
                &mut session,
                &device_a,
                org_b,
                group_b,
                member_b
            )),
            (403, "forbidden".to_owned())
        );

        assert_eq!(
            refusal(&delete_group(&mut session, &device_a, org_a, group_b)),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&add_group_member(
                &mut session,
                &device_a,
                org_a,
                group_b,
                member_a
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&remove_group_member(
                &mut session,
                &device_a,
                org_a,
                group_b,
                member_b
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&create_group(
                &mut session,
                &device_a,
                org_a,
                &org::OrgGroupCreateRequest::new(group_b, "Hijack").unwrap()
            )),
            (409, "conflict".to_owned())
        );

        let missing_org = OrgId::generate().unwrap();
        assert_eq!(
            refusal(&create_group(
                &mut session,
                &device_a,
                missing_org,
                &new_group
            )),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&list_groups(&mut session, &device_a, missing_org)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&delete_group(&mut session, &device_a, missing_org, group_a)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&add_group_member(
                &mut session,
                &device_a,
                missing_org,
                group_a,
                member_a
            )),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&remove_group_member(
                &mut session,
                &device_a,
                missing_org,
                group_a,
                member_a
            )),
            (403, "forbidden".to_owned())
        );

        for (method, path, headers, body) in [
            (
                HttpMethod::Post,
                groups_path(org_a),
                vec![("content-type", "application/cbor".to_owned())],
                new_group.to_cbor().unwrap(),
            ),
            (HttpMethod::Get, groups_path(org_a), Vec::new(), Vec::new()),
            (
                HttpMethod::Delete,
                group_path(org_a, group_a),
                Vec::new(),
                Vec::new(),
            ),
            (
                HttpMethod::Put,
                group_member_path(org_a, group_a, member_a),
                Vec::new(),
                Vec::new(),
            ),
            (
                HttpMethod::Delete,
                group_member_path(org_a, group_a, member_a),
                Vec::new(),
                Vec::new(),
            ),
        ] {
            let reply = session
                .send(HttpRequest {
                    method,
                    url: format!("{PUBLIC_URL}{path}"),
                    headers,
                    body,
                })
                .unwrap();
            assert_eq!(reply.status, 401);
        }

        let org_b_groups =
            org::OrgGroupList::from_cbor(&list_groups(&mut session, &device_b, org_b).body)
                .unwrap();
        assert_eq!(org_b_groups.groups.len(), 1);
        assert_eq!(org_b_groups.groups[0].id, group_b);
        assert_eq!(org_b_groups.groups[0].members, vec![member_b]);
        assert_eq!(org_events(h), events_before);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn org_groups_reject_malformed_requests_and_respect_maintenance_mode() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device,
                &Identity::of(owner.account.id).creation(id, "Acme")
            )
            .status,
            201
        );

        let group_id = org::OrgGroupId::generate().unwrap();
        let member = AccountId([0x33; 16]);
        assert_eq!(
            create_group(
                &mut session,
                &device,
                id,
                &org::OrgGroupCreateRequest::new(group_id, "Ops").unwrap()
            )
            .status,
            201
        );

        let overlong = "a".repeat(org::MAX_ORG_GROUP_NAME_LEN + 1);
        for bad_name in ["", "   ", "ops\nline", "ops\0nul", "\tops", &overlong] {
            let body = obsidian_sync::cbor::encode(&RawGroupCreate {
                v: obsidian_sync::WIRE_VERSION,
                id: serde_bytes::ByteArray::new(org::OrgGroupId::generate().unwrap().0),
                name: bad_name,
            });
            let reply = session
                .send(signed(&device, HttpMethod::Post, &groups_path(id), body))
                .unwrap();
            assert_eq!(reply.status, 400, "{bad_name:?}");
        }

        let garbage = signed(&device, HttpMethod::Post, &groups_path(id), vec![0xa0]);
        assert_eq!(session.send(garbage).unwrap().status, 400);

        #[derive(serde::Serialize)]
        struct NonCanonicalGroupCreate<'a> {
            name: &'a str,
            id: serde_bytes::ByteArray<16>,
            v: u64,
        }
        let non_canonical = obsidian_sync::cbor::encode(&NonCanonicalGroupCreate {
            name: "Ops",
            id: serde_bytes::ByteArray::new(org::OrgGroupId::generate().unwrap().0),
            v: obsidian_sync::WIRE_VERSION,
        });
        let non_canonical_reply = session
            .send(signed(
                &device,
                HttpMethod::Post,
                &groups_path(id),
                non_canonical,
            ))
            .unwrap();
        assert_eq!(non_canonical_reply.status, 400);

        let mut wrong_ct = signed(
            &device,
            HttpMethod::Post,
            &groups_path(id),
            org::OrgGroupCreateRequest::new(org::OrgGroupId::generate().unwrap(), "X")
                .unwrap()
                .to_cbor()
                .unwrap(),
        );
        wrong_ct.headers.retain(|(name, _)| *name != "content-type");
        assert_eq!(session.send(wrong_ct).unwrap().status, 415);

        for (method, path) in [
            (HttpMethod::Get, format!("{}?x=1", groups_path(id))),
            (
                HttpMethod::Delete,
                format!("{}?x=1", group_path(id, group_id)),
            ),
            (
                HttpMethod::Put,
                format!("{}?x=1", group_member_path(id, group_id, member)),
            ),
            (
                HttpMethod::Delete,
                format!("{}?x=1", group_member_path(id, group_id, member)),
            ),
            (HttpMethod::Get, "/v1/orgs/bad-id/groups".to_owned()),
            (HttpMethod::Delete, format!("{}/not-hex", groups_path(id))),
        ] {
            let reply = session
                .send(signed(&device, method, &path, Vec::new()))
                .unwrap();
            assert_eq!(reply.status, 400, "{path}");
        }

        for (method, path) in [
            (HttpMethod::Get, groups_path(id)),
            (HttpMethod::Delete, group_path(id, group_id)),
            (HttpMethod::Put, group_member_path(id, group_id, member)),
            (HttpMethod::Delete, group_member_path(id, group_id, member)),
        ] {
            let reply = session
                .send(signed(&device, method, &path, vec![0xa0]))
                .unwrap();
            assert_eq!(reply.status, 400, "{path}");
        }

        set_maintenance(h, 1);
        assert_eq!(
            refusal(&create_group(
                &mut session,
                &device,
                id,
                &org::OrgGroupCreateRequest::new(org::OrgGroupId::generate().unwrap(), "During")
                    .unwrap()
            )),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&delete_group(&mut session, &device, id, group_id)),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&add_group_member(
                &mut session,
                &device,
                id,
                group_id,
                member
            )),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&remove_group_member(
                &mut session,
                &device,
                id,
                group_id,
                member
            )),
            (503, "maintenance".to_owned())
        );
        let during_read = list_groups(&mut session, &device, id);
        assert_eq!(during_read.status, 200);
        assert_eq!(
            org::OrgGroupList::from_cbor(&during_read.body)
                .unwrap()
                .groups
                .len(),
            1
        );

        set_maintenance(h, 0);
        assert_eq!(
            add_group_member(&mut session, &device, id, group_id, member).status,
            204
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn an_org_holds_a_bounded_number_of_groups_and_group_members() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device,
                &Identity::of(owner.account.id).creation(id, "Acme")
            )
            .status,
            201
        );

        let group_id = |n: u16| {
            let mut bytes = [0u8; 16];
            bytes[14..].copy_from_slice(&n.to_be_bytes());
            org::OrgGroupId(bytes)
        };
        let account_id = |n: u16| {
            let mut bytes = [0u8; 16];
            bytes[14..].copy_from_slice(&n.to_be_bytes());
            AccountId(bytes)
        };

        h.rt.block_on(async {
            let mut tx = h.server.state.db.begin().await.unwrap();
            for n in 0..(org::MAX_ORG_GROUPS as u16 - 1) {
                obsidian_server::store::orgs::insert_group(&mut *tx, id, group_id(n), "Seeded", 1)
                    .await
                    .unwrap();
            }
            tx.commit().await.unwrap();
        });

        let last_group =
            org::OrgGroupCreateRequest::new(group_id(org::MAX_ORG_GROUPS as u16 - 1), "Last")
                .unwrap();
        assert_eq!(
            create_group(&mut session, &device, id, &last_group).status,
            201
        );

        let overflow_group =
            org::OrgGroupCreateRequest::new(group_id(org::MAX_ORG_GROUPS as u16), "Overflow")
                .unwrap();
        assert_eq!(
            refusal(&create_group(&mut session, &device, id, &overflow_group)),
            (413, "quota-exceeded".to_owned())
        );
        assert_eq!(
            create_group(&mut session, &device, id, &last_group).status,
            200
        );

        let full_group = group_id(0);
        h.rt.block_on(async {
            let mut tx = h.server.state.db.begin().await.unwrap();
            for n in 0..(org::MAX_ORG_GROUP_MEMBERS as u16 - 1) {
                assert!(
                    obsidian_server::store::orgs::add_group_member(
                        &mut *tx,
                        id,
                        full_group,
                        account_id(n),
                        1,
                    )
                    .await
                    .unwrap()
                );
            }
            tx.commit().await.unwrap();
        });

        let last_member = account_id(org::MAX_ORG_GROUP_MEMBERS as u16 - 1);
        assert_eq!(
            add_group_member(&mut session, &device, id, full_group, last_member).status,
            204
        );
        let overflow_member = account_id(org::MAX_ORG_GROUP_MEMBERS as u16);
        assert_eq!(
            refusal(&add_group_member(
                &mut session,
                &device,
                id,
                full_group,
                overflow_member
            )),
            (413, "quota-exceeded".to_owned())
        );
        assert_eq!(
            add_group_member(&mut session, &device, id, full_group, last_member).status,
            204
        );

        let listed = list_groups(&mut session, &device, id);
        assert_eq!(listed.status, 200);
        let list = org::OrgGroupList::from_cbor(&listed.body).unwrap();
        assert_eq!(list.groups.len(), org::MAX_ORG_GROUPS);
        assert_eq!(list.groups[0].id, full_group);
        assert_eq!(list.groups[0].member_count(), org::MAX_ORG_GROUP_MEMBERS);

        assert_eq!(
            remove_group_member(&mut session, &device, id, full_group, last_member).status,
            204
        );
        assert_eq!(
            add_group_member(&mut session, &device, id, full_group, overflow_member).status,
            204
        );
        assert_eq!(
            delete_group(&mut session, &device, id, full_group).status,
            204
        );
        assert_eq!(
            create_group(&mut session, &device, id, &overflow_group).status,
            201
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

pub(super) fn bind_group_vault(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
    vault: VaultId,
) -> HttpResponse {
    let request =
        org::bind_group_vault_request(&device.client, &device.store, id, group, vault, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn unbind_group_vault(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
    vault: VaultId,
) -> HttpResponse {
    let request =
        org::unbind_group_vault_request(&device.client, &device.store, id, group, vault, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn list_group_vaults(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
) -> HttpResponse {
    let request =
        org::list_group_vaults_request(&device.client, &device.store, id, group, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn bound_vaults(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    group: org::OrgGroupId,
) -> Vec<VaultId> {
    let reply = list_group_vaults(session, device, id, group);
    assert_eq!(reply.status, 200);
    org::OrgGroupVaultList::from_cbor(&reply.body)
        .unwrap()
        .vaults
}

fn bound_vault_rows(h: &Harness, group: org::OrgGroupId) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM org_group_vaults WHERE group_id = $1")
            .bind(group.0.to_vec())
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

#[test]
fn the_owner_binds_groups_to_their_vaults_with_audited_idempotency() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device,
                &Identity::of(owner.account.id).creation(id, "Acme Vaults")
            )
            .status,
            201
        );
        let group = org::OrgGroupId::generate().unwrap();
        assert_eq!(
            create_group(
                &mut session,
                &device,
                id,
                &org::OrgGroupCreateRequest::new(group, "Ops").unwrap()
            )
            .status,
            201
        );
        assert!(bound_vaults(&mut session, &device, id, group).is_empty());

        assert_eq!(
            bind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
        assert_eq!(
            bind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
        assert_eq!(
            bound_vaults(&mut session, &device, id, group),
            vec![device.vault]
        );
        assert_eq!(bound_vault_rows(h, group), 1);

        assert_eq!(
            unbind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
        assert_eq!(
            unbind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
        assert!(bound_vaults(&mut session, &device, id, group).is_empty());

        assert_eq!(
            bind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
        assert_eq!(delete_group(&mut session, &device, id, group).status, 204);
        assert_eq!(bound_vault_rows(h, group), 0);
        assert_eq!(
            refusal(&list_group_vaults(&mut session, &device, id, group)),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&bind_group_vault(
                &mut session,
                &device,
                id,
                group,
                device.vault
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&unbind_group_vault(
                &mut session,
                &device,
                id,
                group,
                device.vault
            )),
            (404, "not-found".to_owned())
        );

        let page = audit_page(&audit(&mut session, &device, id, None));
        let events: Vec<&str> = page.entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(
            events,
            [
                "org.created",
                "org.group.created",
                "org.group.vault.bound",
                "org.group.vault.unbound",
                "org.group.vault.bound",
                "org.group.deleted",
            ]
        );
        for entry in &page.entries {
            assert_eq!(entry.subject, None);
        }
        let vault_hex = data_encoding::HEXLOWER.encode(&device.vault.0);
        let audit_body = audit(&mut session, &device, id, None).body;
        for needle in [device.vault.0.as_slice(), vault_hex.as_bytes()] {
            assert!(
                !audit_body
                    .windows(needle.len())
                    .any(|window| window == needle)
            );
        }
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn group_vault_bindings_require_a_vault_the_owner_holds_and_isolate_tenants() {
    both(|h| {
        let mut session = h.session();
        let owner_a = h.owner();
        let device_a = first_device(h, &mut session, &owner_a);
        let org_a = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device_a,
                &Identity::of(owner_a.account.id).creation(org_a, "Org A")
            )
            .status,
            201
        );
        let owner_b = h.owner();
        let device_b = first_device(h, &mut session, &owner_b);
        let org_b = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device_b,
                &Identity::of(owner_b.account.id).creation(org_b, "Org B")
            )
            .status,
            201
        );

        let group_a = org::OrgGroupId::generate().unwrap();
        let group_b = org::OrgGroupId::generate().unwrap();
        for (device, org_id, group) in [(&device_a, org_a, group_a), (&device_b, org_b, group_b)] {
            assert_eq!(
                create_group(
                    &mut session,
                    device,
                    org_id,
                    &org::OrgGroupCreateRequest::new(group, "Team").unwrap()
                )
                .status,
                201
            );
        }

        assert_eq!(
            refusal(&bind_group_vault(
                &mut session,
                &device_a,
                org_a,
                group_a,
                VaultId([0x77; 16])
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&bind_group_vault(
                &mut session,
                &device_a,
                org_a,
                group_a,
                device_b.vault
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(bound_vault_rows(h, group_a), 0);

        assert_eq!(
            bind_group_vault(&mut session, &device_a, org_a, group_a, device_a.vault).status,
            204
        );
        assert_eq!(
            refusal(&bind_group_vault(
                &mut session,
                &device_b,
                org_a,
                group_a,
                device_b.vault
            )),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&list_group_vaults(&mut session, &device_b, org_a, group_a)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&unbind_group_vault(
                &mut session,
                &device_b,
                org_a,
                group_a,
                device_a.vault
            )),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&bind_group_vault(
                &mut session,
                &device_a,
                org_a,
                group_b,
                device_a.vault
            )),
            (404, "not-found".to_owned())
        );
        assert_eq!(
            refusal(&list_group_vaults(&mut session, &device_a, org_b, group_b)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            bound_vaults(&mut session, &device_a, org_a, group_a),
            vec![device_a.vault]
        );
        assert!(bound_vaults(&mut session, &device_b, org_b, group_b).is_empty());
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn group_vault_bindings_reject_malformed_requests_and_respect_maintenance_mode() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device,
                &Identity::of(owner.account.id).creation(id, "Acme")
            )
            .status,
            201
        );
        let group = org::OrgGroupId::generate().unwrap();
        assert_eq!(
            create_group(
                &mut session,
                &device,
                id,
                &org::OrgGroupCreateRequest::new(group, "Ops").unwrap()
            )
            .status,
            201
        );

        let path = format!(
            "{}/vaults/{}",
            group_path(id, group),
            data_encoding::HEXLOWER.encode(&device.vault.0)
        );
        let with_body = session
            .send(signed(&device, HttpMethod::Put, &path, vec![0xa0]))
            .unwrap();
        assert_eq!(with_body.status, 400);
        let with_query = session
            .send(signed(
                &device,
                HttpMethod::Put,
                &format!("{path}?force=1"),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(with_query.status, 400);
        let short_vault = session
            .send(signed(
                &device,
                HttpMethod::Put,
                &format!("{}/vaults/abcd", group_path(id, group)),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(short_vault.status, 400);
        assert_eq!(bound_vault_rows(h, group), 0);

        assert_eq!(
            bind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
        set_maintenance(h, 1);
        assert_eq!(
            refusal(&unbind_group_vault(
                &mut session,
                &device,
                id,
                group,
                device.vault
            )),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            refusal(&bind_group_vault(
                &mut session,
                &device,
                id,
                group,
                VaultId([0x78; 16])
            )),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            bound_vaults(&mut session, &device, id, group),
            vec![device.vault]
        );
        set_maintenance(h, 0);
        assert_eq!(
            unbind_group_vault(&mut session, &device, id, group, device.vault).status,
            204
        );
    });
}

fn report_path(id: OrgId) -> String {
    format!(
        "/v1/orgs/{}/audit/report",
        data_encoding::HEXLOWER.encode(&id.0)
    )
}

fn report(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    after: Option<i64>,
) -> HttpResponse {
    let request = org::audit_report_request(
        &device.client,
        &device.store,
        id,
        after.unwrap_or_default(),
        stamp(),
    )
    .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn audit_rows(h: &Harness) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log").fetch_one(&h.server.state.db),
    )
    .unwrap()
}

fn org_report(h: &Harness, id: OrgId) -> Vec<u8> {
    h.rt.block_on(obsidian_server::audit::export_org_json_lines(
        &h.server.state.db,
        id,
        None,
    ))
    .unwrap()
}

fn downloaded_report(session: &mut Session<Wire<'_>>, device: &Device, id: OrgId) -> Vec<u8> {
    let mut after = None;
    let mut body = Vec::new();
    for _ in 0..8 {
        let response = report(session, device, id, after);
        assert_eq!(response.status, 200);
        let page =
            org::OrgAuditReportPage::from_json_lines(&response.body, id, after.unwrap_or_default())
                .unwrap();
        if page.entries == 0 {
            return body;
        }
        assert!(page.entries <= MAX_ORG_AUDIT_PAGE);
        body.extend_from_slice(&response.body);
        after = Some(page.last_seq);
    }
    panic!("audit report did not finish");
}

#[test]
fn an_owner_or_admin_downloads_the_verified_org_audit_report() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let identity = Identity::of(owner.account.id);
        let id = OrgId::generate().unwrap();
        let creation = identity.creation(id, "Acme Security");
        assert_eq!(create(&mut session, &device, &creation).status, 201);
        let p2 = creation
            .policy()
            .advance(
                PolicyRules {
                    mfa_required: true,
                    external_sharing: true,
                },
                (&identity.keys, &identity.entry),
            )
            .unwrap();
        assert_eq!(put_policy(&mut session, &device, &p2).status, 200);

        let rival_owner = h.owner();
        let rival = first_device(h, &mut session, &rival_owner);
        let rival_id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &rival,
                &Identity::of(rival_owner.account.id).creation(rival_id, "Rival")
            )
            .status,
            201
        );

        let admin_owner = h.owner();
        let admin = first_device(h, &mut session, &admin_owner);
        let admin_id = admin_owner.account.id;
        assert_eq!(
            grant(&mut session, &device, id, admin_id, &["audit.read"]).status,
            204
        );
        let member_owner = h.owner();
        let member = first_device(h, &mut session, &member_owner);

        let rows = audit_rows(h);
        let expected = org_report(h, id);
        let downloaded = downloaded_report(&mut session, &device, id);
        assert_eq!(downloaded, expected);
        assert!(
            expected
                .windows(b"org.created".len())
                .any(|window| window == b"org.created")
        );
        let rival_report = org_report(h, rival_id);
        assert!(!rival_report.is_empty());
        assert!(
            !downloaded
                .windows(rival_report.len())
                .any(|window| window == rival_report.as_slice())
        );
        for secret in [
            b"Acme Security".as_slice(),
            &creation.roster().to_cbor(),
            &p2.to_cbor(),
            &p2.hash(),
        ] {
            assert!(
                !downloaded
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
        }
        assert_eq!(downloaded_report(&mut session, &admin, id), expected);
        let denied = report(&mut session, &member, id, None);
        assert_eq!(refusal(&denied), (403, "forbidden".to_owned()));
        assert!(
            !denied
                .body
                .windows(b"org.created".len())
                .any(|window| window == b"org.created")
        );
        assert_eq!(
            refusal(&report(
                &mut session,
                &device,
                OrgId::generate().unwrap(),
                None
            )),
            (404, "not-found".to_owned())
        );
        let bad = session
            .send(signed(
                &device,
                HttpMethod::Get,
                &format!("{}?after=01", report_path(id)),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(bad.status, 400);
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}{}", report_path(id)),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);

        set_maintenance(h, 1);
        assert_eq!(downloaded_report(&mut session, &device, id), expected);
        set_maintenance(h, 0);
        assert_eq!(audit_rows(h), rows);

        assert_eq!(revoke(&mut session, &device, id, admin_id).status, 204);
        assert_eq!(
            refusal(&report(&mut session, &admin, id, None)),
            (403, "forbidden".to_owned())
        );
        let after_revoke = downloaded_report(&mut session, &device, id);
        assert_eq!(after_revoke, org_report(h, id));
        assert!(
            after_revoke
                .windows(b"org.admin.removed".len())
                .any(|window| window == b"org.admin.removed")
        );
        assert_eq!(audit_rows(h), rows + 1);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn the_org_audit_report_is_paged_and_a_broken_chain_returns_no_lines() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                &mut session,
                &device,
                &Identity::of(owner.account.id).creation(id, "Acme")
            )
            .status,
            201
        );
        h.rt.block_on(async {
            let mut ledger = h.server.state.ledger().await.unwrap();
            for _ in 0..MAX_ORG_AUDIT_PAGE {
                ledger
                    .append_for_org(Event::OrgPolicyUpdated, id, None, None, None)
                    .await
                    .unwrap();
            }
            ledger.commit().await.unwrap();
        });

        let expected = org_report(h, id);
        let mut after = None;
        let mut got = Vec::new();
        let mut pages = 0;
        loop {
            let response = report(&mut session, &device, id, after);
            assert_eq!(response.status, 200);
            let page = org::OrgAuditReportPage::from_json_lines(
                &response.body,
                id,
                after.unwrap_or_default(),
            )
            .unwrap();
            if page.entries == 0 {
                break;
            }
            if pages == 0 {
                assert_eq!(page.entries, MAX_ORG_AUDIT_PAGE);
            }
            got.extend_from_slice(&response.body);
            after = Some(page.last_seq);
            pages += 1;
        }
        assert_eq!(pages, 2);
        assert_eq!(got, expected);

        let drop_trigger = match obsidian_server::store::Dialect::of(&h.server.state.db) {
            Some(obsidian_server::store::Dialect::Postgres) => {
                "DROP TRIGGER audit_log_no_change ON audit_log"
            }
            _ => "DROP TRIGGER audit_log_no_update",
        };
        h.rt.block_on(async {
            sqlx::query(drop_trigger)
                .execute(&h.server.state.db)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE audit_log SET hash = $1 WHERE seq = (SELECT MAX(seq) FROM audit_log)",
            )
            .bind(vec![0x5a; 32])
            .execute(&h.server.state.db)
            .await
            .unwrap();
        });
        let refused = report(&mut session, &device, id, None);
        assert_eq!(refusal(&refused), (500, "internal".to_owned()));
        assert!(!refused.body.starts_with(b"{"));
        assert!(
            !refused
                .body
                .windows(b"org.created".len())
                .any(|window| window == b"org.created")
        );
        assert!(expected.len() > refused.body.len());
        assert!(h.rt.block_on(verify_chain(&h.server.state.db)).is_err());
    });
}
