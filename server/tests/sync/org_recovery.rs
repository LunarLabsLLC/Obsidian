use super::held_requests::signed;
use super::orgs::{
    Identity, audit, audit_page, both, create, grant, put_policy, refusal, set_maintenance,
    subjects,
};
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRecoveryEnrolment,
    OrgRecoveryEnrolmentId, OrgRecoveryKey, OrgRecoveryRevocation, Pin, PolicyRules,
    VerifiedIdentity, org_policy_digest,
};

struct Member {
    account: AccountId,
    dev: Device,
    keys: IdentityKeys,
    id: VerifiedIdentity,
}

impl Member {
    fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let owner = h.owner();
        let dev = first_device(h, session, &owner);
        let keys = dev.store.identity_keys().unwrap();
        let (_, id, _) =
            Pin::trust_on_first_use(&DirectoryEntry::first(owner.account.id, &keys)).unwrap();
        Self {
            account: owner.account.id,
            dev,
            keys,
            id,
        }
    }

    fn enrolment(&self, ork: &OrgRecoveryKey, policy: &OrgPolicy) -> OrgRecoveryEnrolment {
        self.enrolment_as(OrgRecoveryEnrolmentId::generate().unwrap(), ork, policy)
    }

    fn enrolment_as(
        &self,
        id: OrgRecoveryEnrolmentId,
        ork: &OrgRecoveryKey,
        policy: &OrgPolicy,
    ) -> OrgRecoveryEnrolment {
        OrgRecoveryEnrolment::enrol(
            id,
            ork.public(),
            org_policy_digest(policy),
            1,
            &SymmetricKey::generate().unwrap(),
            (&self.keys, &self.id),
        )
        .unwrap()
    }

    fn revocation(&self, enrolment: &OrgRecoveryEnrolment) -> OrgRecoveryRevocation {
        enrolment.revoke((&self.keys, &self.id)).unwrap()
    }
}

struct Org {
    id: OrgId,
    owner: Identity,
    device: Device,
    creation: OrgCreation,
    ork: OrgRecoveryKey,
}

impl Org {
    fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let account = h.owner();
        let device = first_device(h, session, &account);
        let owner = Identity::of(account.account.id);
        let id = OrgId::generate().unwrap();
        let creation = owner.creation(id, "Acme");
        assert_eq!(create(session, &device, &creation).status, 201);
        Self {
            id,
            owner,
            device,
            creation,
            ork: OrgRecoveryKey::generate(id).unwrap(),
        }
    }

    fn policy(&self) -> &OrgPolicy {
        self.creation.policy()
    }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn enrolments_path(org: OrgId) -> String {
    format!("/v1/orgs/{}/recovery/enrolments", hex(&org.0))
}

fn enrol_at(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    org: OrgId,
    body: Vec<u8>,
) -> HttpResponse {
    session
        .send(signed(
            device,
            HttpMethod::Post,
            &enrolments_path(org),
            body,
        ))
        .unwrap()
}

fn enrol(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    enrolment: &OrgRecoveryEnrolment,
) -> HttpResponse {
    enrol_at(session, device, enrolment.org(), enrolment.to_cbor())
}

fn revoke_at(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    org: OrgId,
    enrolment: OrgRecoveryEnrolmentId,
    body: Vec<u8>,
) -> HttpResponse {
    let path = format!("{}/{}/revoke", enrolments_path(org), hex(&enrolment.0));
    session
        .send(signed(device, HttpMethod::Post, &path, body))
        .unwrap()
}

fn revoke(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    revocation: &OrgRecoveryRevocation,
) -> HttpResponse {
    revoke_at(
        session,
        device,
        revocation.org(),
        revocation.enrolment_id(),
        revocation.to_cbor(),
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Listed {
    enrolments: Vec<Record>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    enrolment: serde_bytes::ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation: Option<serde_bytes::ByteBuf>,
}

fn list(session: &mut Session<Wire<'_>>, device: &Device, org: OrgId) -> HttpResponse {
    session
        .send(signed(
            device,
            HttpMethod::Get,
            &enrolments_path(org),
            Vec::new(),
        ))
        .unwrap()
}

fn listed(response: &HttpResponse) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    assert_eq!(response.status, 200);
    let list: Listed = obsidian_sync::cbor::decode_canonical(&response.body, 1 << 20).unwrap();
    list.enrolments
        .into_iter()
        .map(|record| {
            (
                record.enrolment.into_vec(),
                record.revocation.map(serde_bytes::ByteBuf::into_vec),
            )
        })
        .collect()
}

fn stored_enrolments(h: &Harness) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM org_recovery_enrolments")
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

#[test]
fn a_member_enrols_and_revokes_and_the_owner_sees_both() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = Member::new(h, &mut session);
        let enrolment = member.enrolment(&org.ork, org.policy());

        let created = enrol(&mut session, &member.dev, &enrolment);
        assert_eq!(created.status, 201);
        assert_eq!(created.body, enrolment.to_cbor());
        let retried = enrol(&mut session, &member.dev, &enrolment);
        assert_eq!(retried.status, 200);
        assert_eq!(retried.body, enrolment.to_cbor());
        assert_eq!(stored_enrolments(h), 1);

        let seen = listed(&list(&mut session, &org.device, org.id));
        assert_eq!(seen, [(enrolment.to_cbor(), None)]);
        OrgRecoveryEnrolment::from_cbor(&seen[0].0)
            .unwrap()
            .verify(
                org.id,
                org.ork.public(),
                &member.id,
                &org_policy_digest(org.policy()),
            )
            .unwrap();
        assert_eq!(
            listed(&list(&mut session, &member.dev, org.id)),
            [(enrolment.to_cbor(), None)]
        );

        let revocation = member.revocation(&enrolment);
        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
        assert_eq!(
            listed(&list(&mut session, &org.device, org.id)),
            [(enrolment.to_cbor(), Some(revocation.to_cbor()))]
        );

        let response = audit(&mut session, &org.device, org.id, None);
        let page = audit_page(&response);
        let events: Vec<&str> = page.entries.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(
            events,
            [
                "org.created",
                "org.recovery.enrolled",
                "org.recovery.revoked"
            ]
        );
        assert_eq!(
            subjects(&page, "org.recovery.enrolled"),
            [member.account.0.to_vec()]
        );
        assert_eq!(
            subjects(&page, "org.recovery.revoked"),
            [member.account.0.to_vec()]
        );
        for secret in [enrolment.to_cbor(), revocation.to_cbor()] {
            assert!(
                !response
                    .body
                    .windows(secret.len())
                    .any(|window| window == secret)
            );
        }
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn enrolment_is_refused_unless_it_is_the_callers_own_current_opt_in() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = Member::new(h, &mut session);
        let other = Member::new(h, &mut session);
        let enrolment = member.enrolment(&org.ork, org.policy());

        assert_eq!(
            refusal(&enrol(&mut session, &other.dev, &enrolment)),
            (403, "forbidden".to_owned())
        );
        let missing = OrgId::generate().unwrap();
        assert_eq!(
            refusal(&enrol_at(
                &mut session,
                &member.dev,
                missing,
                enrolment.to_cbor()
            ))
            .0,
            400
        );
        let elsewhere = OrgRecoveryKey::generate(missing).unwrap();
        assert_eq!(
            refusal(&enrol(
                &mut session,
                &member.dev,
                &member.enrolment(&elsewhere, org.policy())
            ))
            .0,
            404
        );
        assert_eq!(
            refusal(&enrol_at(
                &mut session,
                &member.dev,
                org.id,
                b"not an enrolment".to_vec()
            ))
            .0,
            400
        );

        let rogue = Identity::of(member.account);
        let (_, rogue_id, _) = Pin::trust_on_first_use(&rogue.entry).unwrap();
        let unregistered = OrgRecoveryEnrolment::enrol(
            OrgRecoveryEnrolmentId::generate().unwrap(),
            org.ork.public(),
            org_policy_digest(org.policy()),
            1,
            &SymmetricKey::generate().unwrap(),
            (&rogue.keys, &rogue_id),
        )
        .unwrap();
        assert_eq!(
            refusal(&enrol(&mut session, &member.dev, &unregistered)).0,
            403
        );

        let next = org
            .policy()
            .advance(
                PolicyRules {
                    mfa_required: false,
                    external_sharing: true,
                },
                (&org.owner.keys, &org.owner.entry),
            )
            .unwrap();
        assert_eq!(put_policy(&mut session, &org.device, &next).status, 200);
        assert_eq!(
            refusal(&enrol(&mut session, &member.dev, &enrolment)).0,
            409
        );
        let current = member.enrolment(&org.ork, &next);
        assert_eq!(enrol(&mut session, &member.dev, &current).status, 201);
        let reused = member.enrolment_as(current.id(), &org.ork, &next);
        assert_ne!(reused.to_cbor(), current.to_cbor());
        assert_eq!(refusal(&enrol(&mut session, &member.dev, &reused)).0, 409);

        set_maintenance(h, 1);
        assert_eq!(
            refusal(&enrol(
                &mut session,
                &member.dev,
                &member.enrolment(&org.ork, &next)
            )),
            (503, "maintenance".to_owned())
        );
        set_maintenance(h, 0);

        assert_eq!(stored_enrolments(h), 1);
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(subjects(&page, "org.recovery.enrolled").len(), 1);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn a_member_holds_a_bounded_number_of_active_enrolments() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = Member::new(h, &mut session);
        let mut first = None;
        for _ in 0..4 {
            let enrolment = member.enrolment(&org.ork, org.policy());
            assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
            first.get_or_insert(enrolment);
        }
        let extra = member.enrolment(&org.ork, org.policy());
        assert_eq!(refusal(&enrol(&mut session, &member.dev, &extra)).0, 413);
        let first = first.unwrap();
        assert_eq!(
            revoke(&mut session, &member.dev, &member.revocation(&first)).status,
            204
        );
        assert_eq!(enrol(&mut session, &member.dev, &extra).status, 201);
    });
}

#[test]
fn only_the_member_revokes_with_a_signature_from_their_registered_identity() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = Member::new(h, &mut session);
        let other = Member::new(h, &mut session);
        let enrolment = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
        let second = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &second).status, 201);
        let revocation = member.revocation(&enrolment);

        assert_eq!(
            refusal(&revoke(&mut session, &other.dev, &revocation)).0,
            404
        );
        assert_eq!(
            refusal(&revoke(&mut session, &org.device, &revocation)).0,
            404
        );
        assert_eq!(
            refusal(&revoke_at(
                &mut session,
                &member.dev,
                org.id,
                second.id(),
                revocation.to_cbor()
            ))
            .0,
            400
        );
        assert_eq!(
            refusal(&revoke_at(
                &mut session,
                &member.dev,
                OrgId::generate().unwrap(),
                enrolment.id(),
                revocation.to_cbor()
            ))
            .0,
            400
        );
        assert_eq!(
            refusal(&revoke_at(
                &mut session,
                &member.dev,
                org.id,
                enrolment.id(),
                b"not a revocation".to_vec()
            ))
            .0,
            400
        );

        let rogue = Identity::of(member.account);
        let (_, rogue_id, _) = Pin::trust_on_first_use(&rogue.entry).unwrap();
        let forged = OrgRecoveryEnrolment::enrol(
            enrolment.id(),
            org.ork.public(),
            org_policy_digest(org.policy()),
            1,
            &SymmetricKey::generate().unwrap(),
            (&rogue.keys, &rogue_id),
        )
        .unwrap()
        .revoke((&rogue.keys, &rogue_id))
        .unwrap();
        assert_eq!(refusal(&revoke(&mut session, &member.dev, &forged)).0, 403);

        let other_ork = OrgRecoveryKey::generate(org.id).unwrap();
        let mismatched =
            member.revocation(&member.enrolment_as(enrolment.id(), &other_ork, org.policy()));
        assert_eq!(
            refusal(&revoke(&mut session, &member.dev, &mismatched)).0,
            400
        );

        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
        assert_eq!(
            refusal(&revoke_at(
                &mut session,
                &member.dev,
                org.id,
                enrolment.id(),
                mismatched.to_cbor()
            ))
            .0,
            409
        );

        let mut seen = listed(&list(&mut session, &org.device, org.id));
        seen.sort();
        let mut expected = vec![
            (enrolment.to_cbor(), Some(revocation.to_cbor())),
            (second.to_cbor(), None),
        ];
        expected.sort();
        assert_eq!(seen, expected);
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(subjects(&page, "org.recovery.revoked").len(), 1);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn enrolments_are_visible_only_to_the_owner_and_the_enrolled_member() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = Member::new(h, &mut session);
        let other = Member::new(h, &mut session);
        let auditor = Member::new(h, &mut session);

        assert!(listed(&list(&mut session, &org.device, org.id)).is_empty());
        assert_eq!(refusal(&list(&mut session, &member.dev, org.id)).0, 404);

        let mine = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &mine).status, 201);
        let theirs = other.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &other.dev, &theirs).status, 201);

        assert_eq!(
            listed(&list(&mut session, &member.dev, org.id)),
            [(mine.to_cbor(), None)]
        );
        assert_eq!(
            listed(&list(&mut session, &other.dev, org.id)),
            [(theirs.to_cbor(), None)]
        );
        assert_eq!(listed(&list(&mut session, &org.device, org.id)).len(), 2);

        assert_eq!(
            grant(
                &mut session,
                &org.device,
                org.id,
                auditor.account,
                &["audit.read"]
            )
            .status,
            204
        );
        assert_eq!(refusal(&list(&mut session, &auditor.dev, org.id)).0, 404);
        assert_eq!(
            refusal(&list(&mut session, &org.device, OrgId::generate().unwrap())).0,
            404
        );
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}{}", enrolments_path(org.id)),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);
    });
}
