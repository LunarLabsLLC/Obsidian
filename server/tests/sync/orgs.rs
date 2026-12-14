use super::held_requests::signed;
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRoster, Pin, PolicyRules,
};
use obsidian_sync::org;

const RULES: PolicyRules = PolicyRules {
    mfa_required: true,
    external_sharing: false,
};

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

struct Identity {
    keys: IdentityKeys,
    entry: DirectoryEntry,
}

impl Identity {
    fn of(account: AccountId) -> Self {
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        Self { keys, entry }
    }

    fn pin(&self) -> Pin {
        Pin::trust_on_first_use(&self.entry).unwrap().0
    }

    fn creation(&self, org: OrgId, name: &str) -> OrgCreation {
        let signer = (&self.keys, &self.entry);
        OrgCreation::new(
            OrgRoster::create(org, name, signer).unwrap(),
            OrgPolicy::sign(org, 1, RULES, signer).unwrap(),
        )
        .unwrap()
    }
}

fn create(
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

fn refusal(response: &HttpResponse) -> (u16, String) {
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
