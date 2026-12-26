use super::held_requests::signed;
use super::orgs::{
    Identity, add_group_member, audit, audit_page, both, create, create_group, grant, policy,
    put_policy, refusal, remove_group_member, roster, set_maintenance, subjects,
};
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgCreation, OrgId, OrgPolicy, OrgRecoveryEnrolment,
    OrgRecoveryEnrolmentId, OrgRecoveryKey, OrgRecoveryKeyStatement, OrgRecoveryPublic,
    OrgRecoveryRevocation, OrgRoster, Pin, PolicyRules, PublishedOrgRecoveryKey, VerifiedIdentity,
    org_policy_digest,
};
use obsidian_sync::org::{OrgGroupCreateRequest, OrgGroupId};
use obsidian_sync::org_recovery::{OrgRecoveryEnrolmentList, OrgRecoveryEnrolmentRecord};

pub(super) struct Member {
    pub(super) account: AccountId,
    pub(super) dev: Device,
    keys: IdentityKeys,
    id: VerifiedIdentity,
}

impl Member {
    pub(super) fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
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

    pub(super) fn enrolment(
        &self,
        ork: &OrgRecoveryKey,
        policy: &OrgPolicy,
    ) -> OrgRecoveryEnrolment {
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
    group: OrgGroupId,
}

impl Org {
    fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let org = Self::without_key(h, session);
        assert_eq!(org.publish(session, org.ork.public(), 1).status, 204);
        org
    }

    fn without_key(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let account = h.owner();
        let device = first_device(h, session, &account);
        let owner = Identity::of(account.account.id);
        let id = OrgId::generate().unwrap();
        let creation = owner.creation(id, "Acme");
        assert_eq!(create(session, &device, &creation).status, 201);
        let group = OrgGroupId::generate().unwrap();
        let request = OrgGroupCreateRequest::new(group, "Staff").unwrap();
        assert_eq!(create_group(session, &device, id, &request).status, 201);
        Self {
            id,
            owner,
            device,
            creation,
            ork: OrgRecoveryKey::generate(id).unwrap(),
            group,
        }
    }

    fn policy(&self) -> &OrgPolicy {
        self.creation.policy()
    }

    fn member(&self, h: &Harness, session: &mut Session<Wire<'_>>) -> Member {
        let member = Member::new(h, session);
        let added = add_group_member(session, &self.device, self.id, self.group, member.account);
        assert_eq!(added.status, 204);
        member
    }

    fn remove(&self, session: &mut Session<Wire<'_>>, member: &Member) {
        let removed =
            remove_group_member(session, &self.device, self.id, self.group, member.account);
        assert_eq!(removed.status, 204);
    }

    fn statement(&self, ork: &OrgRecoveryPublic, seq: u64) -> OrgRecoveryKeyStatement {
        OrgRecoveryKeyStatement::sign(ork, seq, (&self.owner.keys, &self.owner.entry)).unwrap()
    }

    fn publish(
        &self,
        session: &mut Session<Wire<'_>>,
        ork: &OrgRecoveryPublic,
        seq: u64,
    ) -> HttpResponse {
        put_key(
            session,
            &self.device,
            self.id,
            self.statement(ork, seq).to_cbor(),
        )
    }

    fn store_key(&self, h: &Harness, bytes: Vec<u8>) {
        h.rt.block_on(
            sqlx::query("UPDATE organizations SET recovery_key = $1 WHERE id = $2")
                .bind(bytes)
                .bind(self.id.0.to_vec())
                .execute(&h.server.state.db),
        )
        .unwrap();
    }
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn enrolments_path(org: OrgId) -> String {
    format!("/v1/orgs/{}/recovery/enrolments", hex(&org.0))
}

fn key_path(org: OrgId) -> String {
    format!("/v1/orgs/{}/recovery/key", hex(&org.0))
}

pub(super) fn put_key(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    org: OrgId,
    body: Vec<u8>,
) -> HttpResponse {
    session
        .send(signed(device, HttpMethod::Put, &key_path(org), body))
        .unwrap()
}

pub(super) fn get_key(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    org: OrgId,
) -> HttpResponse {
    session
        .send(signed(device, HttpMethod::Get, &key_path(org), Vec::new()))
        .unwrap()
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

pub(super) fn enrol(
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

pub(super) fn list(session: &mut Session<Wire<'_>>, device: &Device, org: OrgId) -> HttpResponse {
    session
        .send(signed(
            device,
            HttpMethod::Get,
            &enrolments_path(org),
            Vec::new(),
        ))
        .unwrap()
}

fn records(response: &HttpResponse) -> Vec<OrgRecoveryEnrolmentRecord> {
    assert_eq!(response.status, 200);
    OrgRecoveryEnrolmentList::from_cbor(&response.body)
        .unwrap()
        .enrolments
}

fn listed(response: &HttpResponse) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    records(response)
        .into_iter()
        .map(|record| {
            (
                record.enrolment.unwrap().into_vec(),
                record.revocation.map(serde_bytes::ByteBuf::into_vec),
            )
        })
        .collect()
}

type Overview = (OrgRecoveryEnrolmentId, AccountId, Option<Vec<u8>>);

fn overview(response: &HttpResponse) -> Vec<Overview> {
    let mut rows: Vec<_> = records(response)
        .into_iter()
        .map(|record| {
            assert_eq!(record.enrolment, None);
            (
                OrgRecoveryEnrolmentId(record.id.into_array()),
                AccountId(record.member.into_array()),
                record.revocation.map(serde_bytes::ByteBuf::into_vec),
            )
        })
        .collect();
    rows.sort_by_key(|row| row.0.0);
    rows
}

pub(super) fn superseded(response: &HttpResponse) -> Vec<([u8; 16], bool)> {
    let mut rows: Vec<_> = records(response)
        .into_iter()
        .map(|record| (record.id.into_array(), record.superseded))
        .collect();
    rows.sort();
    rows
}

fn events(page: &super::orgs::AuditPage) -> Vec<&str> {
    page.entries
        .iter()
        .map(|e| e.event.as_str())
        .filter(|event| event.starts_with("org.recovery."))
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
        let member = org.member(h, &mut session);
        let enrolment = member.enrolment(&org.ork, org.policy());

        let created = enrol(&mut session, &member.dev, &enrolment);
        assert_eq!(created.status, 201);
        assert_eq!(created.body, enrolment.to_cbor());
        let retried = enrol(&mut session, &member.dev, &enrolment);
        assert_eq!(retried.status, 200);
        assert_eq!(retried.body, enrolment.to_cbor());
        assert_eq!(stored_enrolments(h), 1);

        let seen = list(&mut session, &org.device, org.id);
        assert_eq!(overview(&seen), [(enrolment.id(), member.account, None)]);
        let sealed = enrolment.to_cbor();
        for part in sealed.as_chunks::<32>().0 {
            assert!(!seen.body.windows(32).any(|window| window == part));
        }
        let own = listed(&list(&mut session, &member.dev, org.id));
        assert_eq!(own, [(enrolment.to_cbor(), None)]);
        OrgRecoveryEnrolment::from_cbor(&own[0].0)
            .unwrap()
            .verify(
                org.id,
                org.ork.public(),
                &member.id,
                &org_policy_digest(org.policy()),
            )
            .unwrap();

        let revocation = member.revocation(&enrolment);
        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
        assert_eq!(
            overview(&list(&mut session, &org.device, org.id)),
            [(enrolment.id(), member.account, Some(revocation.to_cbor()))]
        );

        let response = audit(&mut session, &org.device, org.id, None);
        let page = audit_page(&response);
        assert_eq!(
            events(&page),
            [
                "org.recovery.key.set",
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
        let member = org.member(h, &mut session);
        let other = org.member(h, &mut session);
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
        let member = org.member(h, &mut session);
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
        let member = org.member(h, &mut session);
        let other = org.member(h, &mut session);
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

        let seen = overview(&list(&mut session, &org.device, org.id));
        let mut expected = vec![
            (enrolment.id(), member.account, Some(revocation.to_cbor())),
            (second.id(), member.account, None),
        ];
        expected.sort_by_key(|row| row.0.0);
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
        let member = org.member(h, &mut session);
        let other = org.member(h, &mut session);
        let auditor = Member::new(h, &mut session);

        for device in [&org.device, &member.dev] {
            assert!(records(&list(&mut session, device, org.id)).is_empty());
        }
        assert_eq!(refusal(&list(&mut session, &auditor.dev, org.id)).0, 404);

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
        assert_eq!(overview(&list(&mut session, &org.device, org.id)).len(), 2);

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

fn tampered_signature(enrolment: &OrgRecoveryEnrolment) -> Vec<u8> {
    let mut body = enrolment.to_cbor();
    let marker = b"\x63sig\x58\x40";
    let at = body
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap()
        + marker.len();
    body[at] ^= 1;
    body
}

fn insert_unverified(h: &Harness, enrolment: &OrgRecoveryEnrolment) {
    h.rt.block_on(
        sqlx::query(
            "INSERT INTO org_recovery_enrolments (enrolment_id, org_id, member_account, \
             enrolment_cbor, request_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(enrolment.id().0.to_vec())
        .bind(enrolment.org().0.to_vec())
        .bind(enrolment.member().0.to_vec())
        .bind(enrolment.to_cbor())
        .bind(vec![7u8; 32])
        .bind(1i64)
        .execute(&h.server.state.db),
    )
    .unwrap();
}

#[test]
fn the_owner_registers_the_org_recovery_key_and_only_the_owner_can() {
    both(|h| {
        let mut session = h.session();
        let org = Org::without_key(h, &mut session);
        let member = org.member(h, &mut session);
        let (id, device, ork, policy) = (org.id, &org.device, &org.ork, org.policy());
        let signed_key = org.statement(ork.public(), 1).to_cbor();

        assert_eq!(refusal(&get_key(&mut session, device, id)).0, 404);
        assert_eq!(
            refusal(&enrol(
                &mut session,
                &member.dev,
                &member.enrolment(ork, policy)
            ))
            .0,
            409
        );

        assert_eq!(
            refusal(&put_key(&mut session, &member.dev, id, signed_key.clone())).0,
            404
        );
        let elsewhere = OrgRecoveryKey::generate(OrgId::generate().unwrap()).unwrap();
        let foreign_key = org.statement(elsewhere.public(), 1).to_cbor();
        assert_eq!(
            refusal(&put_key(&mut session, device, id, foreign_key.clone())).0,
            400
        );
        assert_eq!(
            refusal(&put_key(&mut session, device, id, b"not a key".to_vec())).0,
            400
        );
        assert_eq!(
            refusal(&put_key(
                &mut session,
                device,
                OrgId::generate().unwrap(),
                foreign_key.clone()
            ))
            .0,
            400
        );
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Put,
                url: format!("{PUBLIC_URL}{}", key_path(id)),
                headers: vec![("content-type", "application/cbor".to_owned())],
                body: signed_key.clone(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);
        set_maintenance(h, 1);
        assert_eq!(
            refusal(&put_key(&mut session, device, id, signed_key.clone())),
            (503, "maintenance".to_owned())
        );
        set_maintenance(h, 0);
        assert_eq!(refusal(&get_key(&mut session, device, id)).0, 404);

        assert_eq!(
            put_key(&mut session, device, id, signed_key.clone()).status,
            204
        );
        assert_eq!(
            put_key(&mut session, device, id, signed_key.clone()).status,
            204
        );
        let read = get_key(&mut session, device, id);
        assert_eq!(read.status, 200);
        assert_eq!(read.body, signed_key);
        assert_eq!(get_key(&mut session, &member.dev, id).body, signed_key);

        assert_eq!(
            enrol(&mut session, &member.dev, &member.enrolment(ork, policy)).status,
            201
        );
        let page = audit_page(&audit(&mut session, device, id, None));
        assert_eq!(
            events(&page),
            ["org.recovery.key.set", "org.recovery.enrolled"]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn enrolment_must_verify_against_the_registered_recovery_key() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = org.member(h, &mut session);

        let enrolment = member.enrolment(&org.ork, org.policy());
        assert_eq!(
            refusal(&enrol_at(
                &mut session,
                &member.dev,
                org.id,
                tampered_signature(&enrolment)
            ))
            .0,
            400
        );
        let unregistered = OrgRecoveryKey::generate(org.id).unwrap();
        assert_eq!(
            refusal(&enrol(
                &mut session,
                &member.dev,
                &member.enrolment(&unregistered, org.policy())
            ))
            .0,
            409
        );
        assert_eq!(stored_enrolments(h), 0);
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
    });
}

#[test]
fn updating_the_policy_supersedes_only_that_orgs_active_enrolments() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let other = Org::new(h, &mut session);
        let member = org.member(h, &mut session);
        let old = member.enrolment(&org.ork, org.policy());
        let revoked = member.enrolment(&org.ork, org.policy());
        let joined = add_group_member(
            &mut session,
            &other.device,
            other.id,
            other.group,
            member.account,
        );
        assert_eq!(joined.status, 204);
        let unrelated = member.enrolment(&other.ork, other.policy());
        for entry in [&old, &revoked, &unrelated] {
            assert_eq!(enrol(&mut session, &member.dev, entry).status, 201);
        }
        let revocation = member.revocation(&revoked);
        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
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
        let rows = records(&list(&mut session, &member.dev, org.id));
        assert!(rows.iter().any(|row| {
            row.id.into_array() == old.id().0 && row.superseded && row.revocation.is_none()
        }));
        assert!(rows.iter().any(|row| {
            row.id.into_array() == revoked.id().0
                && !row.superseded
                && row
                    .revocation
                    .as_ref()
                    .is_some_and(|encoded| encoded.as_ref() == revocation.to_cbor())
        }));
        assert_eq!(
            superseded(&list(&mut session, &other.device, other.id)),
            [(unrelated.id().0, false)]
        );
        assert_eq!(refusal(&enrol(&mut session, &member.dev, &old)).0, 409);
        let replacement = member.enrolment(&org.ork, &next);
        assert_eq!(enrol(&mut session, &member.dev, &replacement).status, 201);
        assert_eq!(put_policy(&mut session, &org.device, &next).status, 200);
        assert_eq!(enrol(&mut session, &member.dev, &replacement).status, 200);
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            subjects(&page, "org.recovery.superseded"),
            [member.account.0.to_vec()]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn enrolments_left_active_by_an_older_server_cannot_replay_or_use_quota() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = org.member(h, &mut session);
        let old: Vec<_> = (0..4)
            .map(|_| member.enrolment(&org.ork, org.policy()))
            .collect();
        for entry in &old {
            assert_eq!(enrol(&mut session, &member.dev, entry).status, 201);
        }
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
        assert!(
            h.rt.block_on(obsidian_server::store::orgs::update_policy(
                &h.server.state.db,
                org.id,
                org.policy().seq(),
                &next,
            ))
            .unwrap()
        );
        let rows = records(&list(&mut session, &member.dev, org.id));
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| row.superseded));
        assert_eq!(refusal(&enrol(&mut session, &member.dev, &old[0])).0, 409);
        let replacement = member.enrolment(&org.ork, &next);
        assert_eq!(enrol(&mut session, &member.dev, &replacement).status, 201);
        assert_eq!(put_policy(&mut session, &org.device, &next).status, 200);
        assert_eq!(put_policy(&mut session, &org.device, &next).status, 200);
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            subjects(&page, "org.recovery.superseded"),
            vec![member.account.0.to_vec(); 4]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn rotating_the_recovery_key_supersedes_enrolments_sealed_to_the_old_one() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = org.member(h, &mut session);
        let old = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &old).status, 201);
        let revoked = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &revoked).status, 201);
        assert_eq!(
            revoke(&mut session, &member.dev, &member.revocation(&revoked)).status,
            204
        );

        let next = OrgRecoveryKey::generate(org.id).unwrap();
        assert_eq!(org.publish(&mut session, next.public(), 2).status, 204);
        assert_eq!(
            get_key(&mut session, &member.dev, org.id).body,
            org.statement(next.public(), 2).to_cbor()
        );

        let seen = superseded(&list(&mut session, &org.device, org.id));
        let mut expected = vec![(old.id().0, true), (revoked.id().0, false)];
        expected.sort();
        assert_eq!(seen, expected);

        assert_eq!(refusal(&enrol(&mut session, &member.dev, &old)).0, 409);
        assert_eq!(
            refusal(&enrol(
                &mut session,
                &member.dev,
                &member.enrolment(&org.ork, org.policy())
            ))
            .0,
            409
        );
        for _ in 0..4 {
            assert_eq!(
                enrol(
                    &mut session,
                    &member.dev,
                    &member.enrolment(&next, org.policy())
                )
                .status,
                201
            );
        }
        assert_eq!(
            revoke(&mut session, &member.dev, &member.revocation(&old)).status,
            204
        );

        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            page.entries
                .iter()
                .filter(|e| e.event == "org.recovery.key.rotated")
                .count(),
            1
        );
        assert_eq!(
            subjects(&page, "org.recovery.superseded"),
            [member.account.0.to_vec()]
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn first_registration_supersedes_stored_enrolments_that_do_not_verify() {
    both(|h| {
        let mut session = h.session();
        let org = Org::without_key(h, &mut session);
        let member = org.member(h, &mut session);
        let stray = OrgRecoveryKey::generate(org.id).unwrap();
        let matching = member.enrolment(&org.ork, org.policy());
        let sealed_elsewhere = member.enrolment(&stray, org.policy());
        insert_unverified(h, &matching);
        insert_unverified(h, &sealed_elsewhere);

        assert_eq!(org.publish(&mut session, org.ork.public(), 1).status, 204);
        let seen = superseded(&list(&mut session, &org.device, org.id));
        let mut expected = vec![(matching.id().0, false), (sealed_elsewhere.id().0, true)];
        expected.sort();
        assert_eq!(seen, expected);
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            events(&page),
            ["org.recovery.key.set", "org.recovery.superseded"]
        );
        for secret in [org.ork.public().to_cbor(), matching.to_cbor()] {
            let body = audit(&mut session, &org.device, org.id, None).body;
            assert!(!body.windows(secret.len()).any(|window| window == secret));
        }
    });
}

#[test]
fn members_read_the_signed_key_roster_and_policy_until_they_are_removed() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = org.member(h, &mut session);
        let outsider = Member::new(h, &mut session);
        let missing = OrgId::generate().unwrap();

        for device in [&org.device, &member.dev] {
            let served = roster(&mut session, device, org.id);
            assert_eq!(served.status, 200);
            let verified = OrgRoster::from_cbor(&served.body)
                .unwrap()
                .verify_out_of_band(org.id, &org.owner.entry.fingerprint())
                .unwrap();
            let served = policy(&mut session, device, org.id);
            assert_eq!(served.status, 200);
            OrgPolicy::from_cbor(&served.body)
                .unwrap()
                .verify(&verified)
                .unwrap();
            let served = get_key(&mut session, device, org.id);
            assert_eq!(served.status, 200);
            let statement = OrgRecoveryKeyStatement::from_cbor(&served.body).unwrap();
            assert_eq!(statement.verify(&verified).unwrap(), org.ork.public());
        }

        let enrolment = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
        org.remove(&mut session, &member);
        for (device, id) in [
            (&outsider.dev, org.id),
            (&member.dev, org.id),
            (&member.dev, missing),
        ] {
            for served in [
                roster(&mut session, device, id),
                policy(&mut session, device, id),
                get_key(&mut session, device, id),
            ] {
                assert_eq!(refusal(&served), (404, "not-found".to_owned()));
            }
        }
        assert_eq!(
            listed(&list(&mut session, &member.dev, org.id)),
            [(enrolment.to_cbor(), None)]
        );
        let revocation = member.revocation(&enrolment);
        assert_eq!(revoke(&mut session, &member.dev, &revocation).status, 204);
        assert_eq!(
            listed(&list(&mut session, &member.dev, org.id)),
            [(enrolment.to_cbor(), Some(revocation.to_cbor()))]
        );
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            subjects(&page, "org.recovery.revoked"),
            [member.account.0.to_vec()]
        );
    });
}

#[test]
fn only_a_current_member_enrols_and_a_removed_one_cannot_replay() {
    both(|h| {
        let mut session = h.session();
        let org = Org::new(h, &mut session);
        let member = org.member(h, &mut session);
        let outsider = Member::new(h, &mut session);
        let enrolment = member.enrolment(&org.ork, org.policy());
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);

        org.remove(&mut session, &member);
        for (caller, body) in [
            (&outsider, outsider.enrolment(&org.ork, org.policy())),
            (&member, enrolment),
            (&member, member.enrolment(&org.ork, org.policy())),
        ] {
            assert_eq!(
                refusal(&enrol(&mut session, &caller.dev, &body)),
                (404, "not-found".to_owned())
            );
        }
        assert_eq!(stored_enrolments(h), 1);
    });
}

#[test]
fn a_recovery_key_needs_the_owners_signature_and_a_higher_version() {
    both(|h| {
        let mut session = h.session();
        let org = Org::without_key(h, &mut session);
        let next = OrgRecoveryKey::generate(org.id).unwrap();
        let rogue = Identity::of(org.owner.entry.account());
        let forged =
            OrgRecoveryKeyStatement::sign(org.ork.public(), 1, (&rogue.keys, &rogue.entry))
                .unwrap();
        assert_eq!(
            refusal(&put_key(
                &mut session,
                &org.device,
                org.id,
                org.ork.public().to_cbor()
            ))
            .0,
            400
        );
        assert_eq!(
            refusal(&put_key(
                &mut session,
                &org.device,
                org.id,
                forged.to_cbor()
            )),
            (403, "forbidden".to_owned())
        );
        assert_eq!(refusal(&get_key(&mut session, &org.device, org.id)).0, 404);

        assert_eq!(
            refusal(&org.publish(&mut session, org.ork.public(), 2)).0,
            409
        );
        assert_eq!(org.publish(&mut session, org.ork.public(), 1).status, 204);
        for (key, seq) in [(&next, 1), (&next, 3), (&org.ork, 3), (&next, u64::MAX)] {
            assert_eq!(
                refusal(&org.publish(&mut session, key.public(), seq)).0,
                409
            );
        }
        assert_eq!(org.publish(&mut session, org.ork.public(), 1).status, 204);
        assert_eq!(org.publish(&mut session, next.public(), 2).status, 204);
        assert_eq!(
            refusal(&org.publish(&mut session, org.ork.public(), 1)).0,
            409
        );
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            events(&page),
            ["org.recovery.key.set", "org.recovery.key.rotated"]
        );
    });
}

#[test]
fn a_key_registered_before_signing_admits_no_enrolment_until_the_owner_signs_it() {
    both(|h| {
        let mut session = h.session();
        let org = Org::without_key(h, &mut session);
        let member = org.member(h, &mut session);
        org.store_key(h, org.ork.public().to_cbor());

        let served = get_key(&mut session, &member.dev, org.id);
        assert_eq!(served.status, 200);
        assert_eq!(
            PublishedOrgRecoveryKey::from_cbor(&served.body).unwrap(),
            PublishedOrgRecoveryKey::Unsigned(org.ork.public().clone())
        );
        let enrolment = member.enrolment(&org.ork, org.policy());
        assert_eq!(
            refusal(&enrol(&mut session, &member.dev, &enrolment)).0,
            409
        );
        assert_eq!(stored_enrolments(h), 0);

        assert_eq!(org.publish(&mut session, org.ork.public(), 1).status, 204);
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
        let page = audit_page(&audit(&mut session, &org.device, org.id, None));
        assert_eq!(
            events(&page),
            ["org.recovery.key.set", "org.recovery.enrolled"]
        );
    });
}
