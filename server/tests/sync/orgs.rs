use super::held_requests::signed;
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRoster, Pin, PolicyRules,
};
use obsidian_server::audit::{Event, MAX_ORG_AUDIT_PAGE};
use obsidian_sync::org;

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

fn roster(session: &mut Session<Wire<'_>>, device: &Device, id: OrgId) -> HttpResponse {
    let request = org::roster_request(&device.client, &device.store, id, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn policy(session: &mut Session<Wire<'_>>, device: &Device, id: OrgId) -> HttpResponse {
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

fn org_events(h: &Harness) -> Vec<String> {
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

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuditPage {
    pub(super) entries: Vec<AuditEntry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuditEntry {
    at: i64,
    seq: i64,
    pub(super) event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<serde_bytes::ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<serde_bytes::ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject: Option<serde_bytes::ByteBuf>,
}

fn audit_path(id: OrgId, after: Option<i64>) -> String {
    let hex = data_encoding::HEXLOWER.encode(&id.0);
    after.map_or_else(
        || format!("/v1/orgs/{hex}/audit"),
        |seq| format!("/v1/orgs/{hex}/audit?after={seq}"),
    )
}

pub(super) fn audit(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    id: OrgId,
    after: Option<i64>,
) -> HttpResponse {
    session
        .send(signed(
            device,
            HttpMethod::Get,
            &audit_path(id, after),
            Vec::new(),
        ))
        .unwrap()
}

pub(super) fn audit_page(response: &HttpResponse) -> AuditPage {
    assert_eq!(response.status, 200);
    obsidian_sync::cbor::decode_canonical(&response.body, 1 << 20).unwrap()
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
                url: format!("{PUBLIC_URL}{}", audit_path(id, None)),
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
        assert_eq!(first.entries.len(), MAX_ORG_AUDIT_PAGE as usize);
        assert_eq!(first.entries[0].event, "org.created");
        assert!(first.entries.windows(2).all(|w| w[0].seq < w[1].seq));
        let last = first.entries.last().unwrap().seq;

        let second = audit_page(&audit(&mut session, &device, id, Some(last)));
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
            refusal(&audit(&mut session, &auditor, other_id, None)).0,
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
