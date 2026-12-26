mod restart;

use super::epochs::{reopen, rotate_keys};
use super::held_requests::signed;
use super::org_recovery::{Member, enrol, get_key, list as enrolments, put_key, superseded};
use super::orgs::{
    Identity, add_group_member, both, create, create_group, org_events, policy, put_policy,
    refusal, roster, set_maintenance,
};
use super::*;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, OrgId, OrgOwnerHandover, OrgPolicy, OrgRecoveryKey,
    OrgRecoveryKeyStatement, OrgRoster, PolicyRules, PublishedOrgRecoveryKey,
};
use obsidian_sync::org::{OrgGroupCreateRequest, OrgGroupId, OrgList};
use obsidian_sync::org_owner::{Confirmed, HandOver, OrgError, RecoveryKeyChoice, Unconfirmed};
use obsidian_sync::session::SessionError;
use obsidian_vault::{DeviceId, OrgRecoveryKeyTrust, OrgTrustError, OrgView};

const LOOSER: PolicyRules = PolicyRules {
    mfa_required: false,
    external_sharing: true,
};

struct Published {
    roster: OrgRoster,
    policy: OrgPolicy,
    statement: Option<OrgRecoveryKeyStatement>,
}

struct Org {
    id: OrgId,
    owner: Device,
    ork: OrgRecoveryKey,
    group: OrgGroupId,
}

impl Org {
    fn without_key(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let dir = Dir(temp_dir());
        let path = dir.0.join("vault.sqlite");
        let protection = Protection::Account(credential(), Argon2Profile::Constrained);
        let store = VaultStore::create(&path, protection).unwrap();
        let vault = store.personal_vault();
        let account = h.owner_as(VaultStore::account_id(&path).unwrap());
        let mut owner = register_store(h, session, &account, store, vault, dir);
        session.push(&mut owner.client, &mut owner.store).unwrap();
        let id = Self::create(session, &owner);
        let group = OrgGroupId::generate().unwrap();
        let staff = OrgGroupCreateRequest::new(group, "Staff").unwrap();
        assert_eq!(create_group(session, &owner, id, &staff).status, 201);
        Self {
            id,
            owner,
            ork: OrgRecoveryKey::generate(id).unwrap(),
            group,
        }
    }

    fn create(session: &mut Session<Wire<'_>>, owner: &Device) -> OrgId {
        let account = obsidian_account::AccountId(owner.client.state().account().0);
        let keys = owner.store.identity_keys().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        let id = OrgId::generate().unwrap();
        let creation = Identity { keys, entry }.creation(id, "Acme");
        assert_eq!(create(session, owner, &creation).status, 201);
        id
    }

    fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        let org = Self::without_key(h, session);
        let published = org.published(session);
        let statement = org.statement(&published, 1);
        assert_eq!(org.put_key(session, &statement).status, 204);
        org
    }

    fn member(&self, h: &Harness, session: &mut Session<Wire<'_>>) -> Member {
        let member = Member::new(h, session);
        let added = add_group_member(session, &self.owner, self.id, self.group, member.account);
        assert_eq!(added.status, 204);
        member
    }

    fn published(&self, session: &mut Session<Wire<'_>>) -> Published {
        let key = get_key(session, &self.owner, self.id);
        Published {
            roster: OrgRoster::from_cbor(&roster(session, &self.owner, self.id).body).unwrap(),
            policy: OrgPolicy::from_cbor(&policy(session, &self.owner, self.id).body).unwrap(),
            statement: (key.status == 200)
                .then(|| PublishedOrgRecoveryKey::from_cbor(&key.body).unwrap())
                .and_then(|key| match key {
                    PublishedOrgRecoveryKey::Signed(statement) => Some(statement),
                    PublishedOrgRecoveryKey::Unsigned(_) => None,
                }),
        }
    }

    fn statement(&self, published: &Published, seq: u64) -> OrgRecoveryKeyStatement {
        self.statement_by(&self.owner.store.identity_keys().unwrap(), published, seq)
    }

    fn statement_by(
        &self,
        keys: &IdentityKeys,
        published: &Published,
        seq: u64,
    ) -> OrgRecoveryKeyStatement {
        let signer = (keys, published.roster.owner_key());
        OrgRecoveryKeyStatement::sign(self.ork.public(), seq, signer).unwrap()
    }

    fn put_key(
        &self,
        session: &mut Session<Wire<'_>>,
        statement: &OrgRecoveryKeyStatement,
    ) -> HttpResponse {
        put_key(session, &self.owner, self.id, statement.to_cbor())
    }

    fn hand_over(&mut self, session: &mut Session<Wire<'_>>) -> Result<HandOver, OrgError> {
        let kept = self.ork.public().fingerprint();
        self.hand_over_with(session, Some(RecoveryKeyChoice::Keep(kept)))
    }

    fn hand_over_with(
        &mut self,
        session: &mut Session<Wire<'_>>,
        recovery_key: Option<RecoveryKeyChoice>,
    ) -> Result<HandOver, OrgError> {
        let confirmed = Confirmed {
            recovery_key,
            policy: Some(self.published(session).policy.hash()),
        };
        self.offer(session, &confirmed)
    }

    fn offer(
        &mut self,
        session: &mut Session<Wire<'_>>,
        confirmed: &Confirmed,
    ) -> Result<HandOver, OrgError> {
        let owner = &mut self.owner;
        session.hand_over_org(&owner.client, &mut owner.store, self.id, confirmed)
    }

    fn check_own(&mut self, session: &mut Session<Wire<'_>>) {
        let owner = &mut self.owner;
        session
            .check_org(&owner.client, &mut owner.store, self.id, None)
            .unwrap();
    }

    fn check(&self, session: &mut Session<Wire<'_>>, device: &mut Device) -> OrgView {
        let first = self.published(session).roster.owner_key().fingerprint();
        session
            .check_org(&device.client, &mut device.store, self.id, Some(first))
            .unwrap()
            .unwrap()
            .1
    }

    fn send(
        &self,
        session: &mut Session<Wire<'_>>,
        device: &Device,
        body: Vec<u8>,
    ) -> HttpResponse {
        let id = data_encoding::HEXLOWER.encode(&self.id.0);
        let path = format!("/v1/orgs/{id}/owner-key");
        session
            .send(signed(device, HttpMethod::Put, &path, body))
            .unwrap()
    }
}

fn signed_handover(
    published: &Published,
    current: &IdentityKeys,
    next: &IdentityKeys,
) -> OrgOwnerHandover {
    OrgOwnerHandover::sign(
        &published.roster,
        &published.policy,
        published.statement.as_ref(),
        published
            .statement
            .as_ref()
            .map(OrgRecoveryKeyStatement::key),
        (current, next),
    )
    .unwrap()
}

fn key_changes(h: &Harness) -> usize {
    let events = org_events(h);
    events
        .iter()
        .filter(|event| *event == "org.owner-key.changed")
        .count()
}

fn owner_key_put(request: &HttpRequest) -> bool {
    request.method == HttpMethod::Put && request.url.ends_with("/owner-key")
}

#[test]
fn the_owner_hands_over_after_a_key_change_and_a_member_follows() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let mut member = org.member(h, &mut session);
        let before = org.published(&mut session);
        let first = before.roster.owner_key().fingerprint();
        let enrolment = member.enrolment(&org.ork, &before.policy);
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
        let id = org.id;
        let mut check = |session: &mut Session<Wire<'_>>, given| {
            let (client, store) = (&member.dev.client, &mut member.dev.store);
            session
                .check_org(client, store, id, given)
                .unwrap()
                .unwrap()
                .1
        };
        assert!(check(&mut session, Some(first)).owner_compared);
        assert_eq!(org.hand_over(&mut session).unwrap(), HandOver::Current);

        let old = org.owner.store.identity_keys().unwrap();
        rotate_keys(&mut session, &mut org.owner);
        let by_old = before
            .policy
            .advance(LOOSER, (&old, before.roster.owner_key()))
            .unwrap();
        assert_eq!(
            refusal(&put_policy(&mut session, &org.owner, &by_old)),
            (403, "forbidden".to_owned())
        );
        let by_old = org.statement_by(&old, &before, 2);
        assert_eq!(
            refusal(&org.put_key(&mut session, &by_old)),
            (403, "forbidden".to_owned())
        );
        let unchanged = check(&mut session, None);
        assert_eq!(unchanged.replaced_owner, None);

        for confirmed in [None, Some(RecoveryKeyChoice::Keep(first))] {
            assert_eq!(
                org.hand_over_with(&mut session, confirmed).unwrap(),
                HandOver::Confirm(Unconfirmed {
                    recovery_key: Some(org.ork.public().fingerprint()),
                    policy: None,
                })
            );
        }
        assert_eq!(key_changes(h), 0);
        let HandOver::Done(done) = org.hand_over(&mut session).unwrap() else {
            panic!("the organization was not handed over");
        };
        assert_eq!(done.view.replaced_owner, Some(first));
        assert_eq!(done.dropped_keys, []);
        assert_eq!(org.hand_over(&mut session).unwrap(), HandOver::Current);
        assert_eq!(key_changes(h), 1);

        let after = org.published(&mut session);
        let current = after.roster.owner_key().fingerprint();
        assert_eq!(after.roster.owner_key().previous(), Some(first));
        assert_eq!(after.policy.rules(), before.policy.rules());
        assert_eq!(after.policy.prev_hash(), Some(before.policy.hash()));
        assert_eq!(after.statement.as_ref().unwrap().key(), org.ork.public());
        assert_eq!(
            superseded(&enrolments(&mut session, &org.owner, org.id)),
            [(enrolment.id().0, true)]
        );
        assert!(org_events(h).contains(&"org.recovery.superseded".to_owned()));
        let followed = check(&mut session, None);
        assert_eq!(followed.replaced_owner, Some(first));
        assert_eq!(followed.roster.owner().fingerprint(), current);
        assert!(!followed.owner_compared);
        assert_eq!(check(&mut session, None).replaced_owner, None);
        assert!(check(&mut session, Some(current)).owner_compared);

        let late = after
            .policy
            .advance(LOOSER, (&old, before.roster.owner_key()))
            .unwrap();
        assert_eq!(refusal(&put_policy(&mut session, &org.owner, &late)).0, 403);
        let late = org.statement_by(&old, &before, 3);
        assert_eq!(refusal(&org.put_key(&mut session, &late)).0, 403);
        let keys = org.owner.store.identity_keys().unwrap();
        let next = after
            .policy
            .advance(LOOSER, (&keys, after.roster.owner_key()))
            .unwrap();
        assert_eq!(put_policy(&mut session, &org.owner, &next).status, 200);
        let next = org.statement(&after, 3);
        assert_eq!(org.put_key(&mut session, &next).status, 204);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn a_leaked_old_key_a_stranger_or_a_changed_handover_moves_nothing() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let member = org.member(h, &mut session);
        let old = org.owner.store.identity_keys().unwrap();
        let before = org.published(&mut session);
        let thief = IdentityKeys::generate().unwrap();
        let theft = signed_handover(&before, &old, &thief);
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, theft.to_cbor())),
            (403, "forbidden".to_owned())
        );
        rotate_keys(&mut session, &mut org.owner);
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, theft.to_cbor())).0,
            403
        );
        let next = org.owner.store.identity_keys().unwrap();
        let handover = signed_handover(&before, &old, &next);
        for outsider in [&member.dev, &Member::new(h, &mut session).dev] {
            assert_eq!(
                refusal(&org.send(&mut session, outsider, handover.to_cbor())).0,
                404
            );
        }
        let skipped = Published {
            policy: before
                .policy
                .advance(LOOSER, (&old, before.roster.owner_key()))
                .unwrap(),
            roster: before.roster.clone(),
            statement: before.statement.clone(),
        };
        let skipped = signed_handover(&skipped, &old, &next);
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, skipped.to_cbor())).0,
            409
        );
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, vec![0xa0])).0,
            400
        );
        set_maintenance(h, 1);
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, handover.to_cbor())).0,
            503
        );
        set_maintenance(h, 0);
        let still = org.published(&mut session);
        assert_eq!(
            (&still.roster, &still.policy),
            (&before.roster, &before.policy)
        );
        assert_eq!(key_changes(h), 0);

        let accepted = org.send(&mut session, &org.owner, handover.to_cbor());
        assert_eq!(accepted.status, 200);
        let again = org.send(&mut session, &org.owner, handover.to_cbor());
        assert_eq!((again.status, &again.body), (200, &accepted.body));
        assert_eq!(key_changes(h), 1);
        rotate_keys(&mut session, &mut org.owner);
        let fork = signed_handover(&before, &old, &org.owner.store.identity_keys().unwrap());
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, fork.to_cbor())).0,
            409
        );
        assert_eq!(org.published(&mut session).roster.to_cbor(), accepted.body);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn several_key_changes_are_handed_over_one_by_one_or_together() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let mut member = org.member(h, &mut session);
        let first = org.published(&mut session).roster.owner_key().fingerprint();
        let (client, store) = (&member.dev.client, &mut member.dev.store);
        session
            .check_org(client, store, org.id, Some(first))
            .unwrap();
        for handovers in 1..=2 {
            rotate_keys(&mut session, &mut org.owner);
            assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
            assert_eq!(key_changes(h), handovers);
        }
        rotate_keys(&mut session, &mut org.owner);
        rotate_keys(&mut session, &mut org.owner);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
        let newest = org.published(&mut session).roster.owner_key().clone();
        assert_eq!((newest.seq(), key_changes(h)), (5, 4));
        let (_, view) = session
            .check_org(client, store, org.id, None)
            .unwrap()
            .unwrap();
        assert_eq!(view.replaced_owner, Some(first));
        assert_eq!(view.roster.owner().fingerprint(), newest.fingerprint());
    });
}

#[test]
fn a_handover_that_was_cut_off_is_finished_later() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        rotate_keys(&mut session, &mut org.owner);
        reopen(&mut org.owner);
        for reached_the_server in [false, true] {
            let mut session = h.session();
            let wire = &mut session.transport;
            if reached_the_server {
                wire.tamper = Some(Box::new(|request, response| match owner_key_put(request) {
                    true => HttpResponse {
                        status: 502,
                        body: Vec::new(),
                    },
                    false => response,
                }));
            } else {
                wire.intercept = Some(Box::new(|request| {
                    owner_key_put(request).then(|| HttpResponse {
                        status: 502,
                        body: Vec::new(),
                    })
                }));
            }
            assert!(matches!(
                org.hand_over(&mut session),
                Err(OrgError::Session(_))
            ));
            assert_eq!(key_changes(h), usize::from(reached_the_server));
            reopen(&mut org.owner);
        }
        assert_eq!(org.hand_over(&mut session).unwrap(), HandOver::Current);
        assert_eq!(key_changes(h), 1);
        rotate_keys(&mut session, &mut org.owner);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
    });
}

#[test]
fn another_owner_device_finishes_only_if_it_knew_the_organization_before() {
    both(|h| {
        for knew in [true, false] {
            let mut session = h.session();
            let mut org = Org::new(h, &mut session);
            let mut second = pair(&mut session, &mut org.owner);
            if knew {
                session
                    .check_org(&second.client, &mut second.store, org.id, None)
                    .unwrap();
            }
            rotate_keys(&mut session, &mut org.owner);
            sync(&mut session, &mut second).unwrap();
            let confirmed = Confirmed {
                recovery_key: Some(RecoveryKeyChoice::Keep(org.ork.public().fingerprint())),
                policy: Some(org.published(&mut session).policy.hash()),
            };
            let handed =
                session.hand_over_org(&second.client, &mut second.store, org.id, &confirmed);
            if knew {
                assert!(matches!(handed, Ok(HandOver::Done(_))));
                assert_eq!(org.hand_over(&mut session).unwrap(), HandOver::Current);
            } else {
                assert_eq!(handed, Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing)));
                assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
            }
        }
    });
}

#[test]
fn only_my_own_organizations_are_listed() {
    both(|h| {
        let mut session = h.session();
        let org = Org::without_key(h, &mut session);
        let member = org.member(h, &mut session);
        let mut mine = vec![org.id, Org::create(&mut session, &org.owner)];
        mine.sort();
        let mut owned = |device: &Device| {
            session
                .owned_orgs(&device.client, &device.store)
                .unwrap()
                .unwrap()
        };
        assert_eq!(owned(&org.owner), mine);
        assert_eq!(owned(&member.dev), []);
        let unsigned = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}/v1/orgs"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(unsigned.status, 401);
    });
}

#[test]
fn a_member_reading_during_the_handover_reads_again() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let mut org = Org::new(&h, &mut session);
    let mut member = org.member(&h, &mut session);
    let old = roster(&mut session, &org.owner, org.id).body;
    let first = org.published(&mut session).roster.owner_key().fingerprint();
    rotate_keys(&mut session, &mut org.owner);
    org.hand_over(&mut session).unwrap();
    let refusals = [
        Some(OrgTrustError::Unverified("organization policy")),
        None,
        Some(OrgTrustError::OwnerMismatch),
    ];
    for (stale_reads, refusal) in [3, 2, 1].into_iter().zip(refusals) {
        let mut left = stale_reads;
        let mut racing = h.session();
        let old = old.clone();
        racing.transport.tamper = Some(Box::new(move |request, response| {
            if left > 0 && request.url.ends_with("/members") {
                left -= 1;
                return HttpResponse {
                    status: 200,
                    body: old.clone(),
                };
            }
            response
        }));
        let (client, store) = (&member.dev.client, &mut member.dev.store);
        let checked = racing.check_org(client, store, org.id, Some(first));
        match refusal {
            Some(refusal) => assert_eq!(checked, Err(OrgError::Trust(refusal))),
            None => assert_eq!(checked.unwrap().unwrap().1.replaced_owner, Some(first)),
        }
    }
}

fn events_of(h: &Harness, name: &str) -> usize {
    let events = org_events(h);
    events.iter().filter(|event| *event == name).count()
}

#[test]
fn a_recovery_key_version_rises_by_one_and_never_blocks_the_handover() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::without_key(h, &mut session);
        let before = org.published(&mut session);
        for (seq, status) in [
            (2, 409),
            (u64::MAX, 409),
            (1, 204),
            (3, 409),
            (u64::MAX, 409),
            (2, 204),
        ] {
            let statement = org.statement(&before, seq);
            assert_eq!(org.put_key(&mut session, &statement).status, status);
        }
        rotate_keys(&mut session, &mut org.owner);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));

        let top = org.statement(&org.published(&mut session), u64::MAX);
        overwrite(h, SET_KEY, org.id, top.to_cbor());
        rotate_keys(&mut session, &mut org.owner);
        assert!(org.hand_over(&mut session).is_err());
        let removed = org.hand_over_with(&mut session, Some(RecoveryKeyChoice::Remove));
        assert!(matches!(removed, Ok(HandOver::Done(_))));
        let first = org.statement(&org.published(&mut session), 1);
        assert_eq!(org.put_key(&mut session, &first).status, 204);
    });
}

#[test]
fn an_owner_replaces_or_removes_a_foreign_recovery_key_while_handing_over() {
    both(|h| {
        for replace in [true, false] {
            let mut session = h.session();
            let mut org = Org::new(h, &mut session);
            let mut member = org.member(h, &mut session);
            org.check(&mut session, &mut member.dev);
            let before = org.published(&mut session);
            let foreign = OrgRecoveryKey::generate(org.id).unwrap();
            let genuine = std::mem::replace(&mut org.ork, foreign);
            let planted = org.statement(&before, 2);
            assert_eq!(org.put_key(&mut session, &planted).status, 204);
            let enrolment = member.enrolment(&org.ork, &before.policy);
            assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
            rotate_keys(&mut session, &mut org.owner);
            let late = member.enrolment(&org.ork, &before.policy);
            assert_eq!(
                refusal(&enrol(&mut session, &member.dev, &late)),
                (403, "forbidden".to_owned())
            );
            let Ok(HandOver::Confirm(shown)) = org.hand_over_with(&mut session, None) else {
                panic!("the planted recovery key was not shown");
            };
            assert_eq!(shown.recovery_key, Some(org.ork.public().fingerprint()));

            let count = |name| events_of(h, name);
            let changes = ["org.recovery.key.rotated", "org.recovery.key.removed"];
            let logged = changes.map(count);
            let (choice, expected) = match replace {
                true => (
                    RecoveryKeyChoice::Replace(Box::new(genuine.public().clone())),
                    OrgRecoveryKeyTrust::Verified {
                        key: genuine.public().clone(),
                        seq: 3,
                    },
                ),
                false => (RecoveryKeyChoice::Remove, OrgRecoveryKeyTrust::Missing),
            };
            let handed = org.hand_over_with(&mut session, Some(choice)).unwrap();
            let HandOver::Done(done) = handed else {
                panic!("the organization was not handed over");
            };
            assert_eq!(done.dropped_keys, [org.ork.public().fingerprint()]);
            let expected_changes = [
                logged[0] + usize::from(replace),
                logged[1] + usize::from(!replace),
            ];
            assert_eq!(changes.map(count), expected_changes);
            assert_eq!(
                superseded(&enrolments(&mut session, &org.owner, org.id)),
                [(enrolment.id().0, true)]
            );
            let after = org.published(&mut session);
            let refused = member.enrolment(&org.ork, &after.policy);
            assert_eq!(refusal(&enrol(&mut session, &member.dev, &refused)).0, 409);
            let (client, store) = (&member.dev.client, &mut member.dev.store);
            let (_, view) = session
                .check_org(client, store, org.id, None)
                .unwrap()
                .unwrap();
            assert_eq!(view.recovery_key, expected);
            if replace {
                let enrolment = member.enrolment(&genuine, &after.policy);
                assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
            }
            h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        }
    });
}

#[test]
fn an_organization_never_goes_back_to_an_older_key_of_the_account() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let first = org.owner.store.identity_keys().unwrap();
        rotate_keys(&mut session, &mut org.owner);
        let second = org.owner.store.identity_keys().unwrap();
        rotate_keys(&mut session, &mut org.owner);
        let third = org.owner.store.identity_keys().unwrap();
        let forward = signed_handover(&org.published(&mut session), &first, &third);
        let sent = org.send(&mut session, &org.owner, forward.to_cbor());
        assert_eq!(sent.status, 200);
        let back = signed_handover(&org.published(&mut session), &third, &second);
        assert_eq!(
            refusal(&org.send(&mut session, &org.owner, back.to_cbor())),
            (403, "forbidden".to_owned())
        );
        assert_eq!(key_changes(h), 1);
    });
}

#[test]
fn a_repeated_handover_that_differs_from_the_stored_one_is_a_conflict() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let old = org.owner.store.identity_keys().unwrap();
        let before = org.published(&mut session);
        rotate_keys(&mut session, &mut org.owner);
        let next = org.owner.store.identity_keys().unwrap();
        let handover = signed_handover(&before, &old, &next);
        let mut send = |handover: &OrgOwnerHandover| {
            org.send(&mut session, &org.owner, handover.to_cbor())
                .status
        };
        assert_eq!(send(&handover), 200);
        assert_eq!(send(&handover), 200);
        let another = OrgRecoveryKey::generate(org.id).unwrap();
        for carried in [Some(another.public()), None] {
            let altered = OrgOwnerHandover::sign(
                &before.roster,
                &before.policy,
                before.statement.as_ref(),
                carried,
                (&old, &next),
            );
            assert_eq!(send(&altered.unwrap()), 409);
        }
        let after = org.published(&mut session);
        assert_eq!(after.statement.as_ref(), handover.recovery_key());
        let later = after
            .policy
            .advance(LOOSER, (&next, after.roster.owner_key()))
            .unwrap();
        assert_eq!(put_policy(&mut session, &org.owner, &later).status, 200);
        let repeated = org.send(&mut session, &org.owner, handover.to_cbor());
        assert_eq!(refusal(&repeated).0, 409);
        assert_eq!(key_changes(h), 1);
    });
}

#[test]
fn a_listed_organization_the_server_then_hides_does_not_cost_the_old_key() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let mut org = Org::new(&h, &mut session);
    session.transport.tamper = Some(Box::new(|request, response| {
        match request.method == HttpMethod::Get && request.url.ends_with("/members") {
            true => HttpResponse {
                status: 404,
                body: Vec::new(),
            },
            false => response,
        }
    }));
    rotate_keys(&mut session, &mut org.owner);
    rotate_keys(&mut session, &mut org.owner);
    session.transport.tamper = None;
    assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
}

#[test]
fn a_policy_the_owner_did_not_confirm_is_shown_before_it_is_signed_again() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::without_key(h, &mut session);
        org.check_own(&mut session);
        rotate_keys(&mut session, &mut org.owner);
        let nothing = Confirmed::default();
        let first = org.offer(&mut session, &nothing).unwrap();
        assert!(matches!(first, HandOver::Confirm(_)), "{first:?}");
        let handed = org.hand_over_with(&mut session, None).unwrap();
        assert!(matches!(handed, HandOver::Done(_)));

        rotate_keys(&mut session, &mut org.owner);
        let handed = org.offer(&mut session, &nothing).unwrap();
        assert!(matches!(handed, HandOver::Done(_)), "{handed:?}");

        let before = org.published(&mut session);
        let old = org.owner.store.identity_keys().unwrap();
        let looser = before
            .policy
            .advance(LOOSER, (&old, before.roster.owner_key()))
            .unwrap();
        assert_eq!(put_policy(&mut session, &org.owner, &looser).status, 200);
        rotate_keys(&mut session, &mut org.owner);
        reopen(&mut org.owner);
        let shown = HandOver::Confirm(Unconfirmed {
            recovery_key: None,
            policy: Some((looser.hash(), LOOSER)),
        });
        let changes = key_changes(h);
        for policy in [None, Some(before.policy.hash())] {
            let confirmed = Confirmed {
                recovery_key: None,
                policy,
            };
            assert_eq!(org.offer(&mut session, &confirmed), Ok(shown.clone()));
        }
        assert_eq!(key_changes(h), changes);
        let handed = org.hand_over_with(&mut session, None).unwrap();
        assert!(matches!(handed, HandOver::Done(_)));
    });
}

fn follow(
    device: &mut Device,
    org: OrgId,
    roster: &OrgRoster,
    policy: &OrgPolicy,
    statement: Option<&OrgRecoveryKeyStatement>,
) -> Result<OrgView, OrgTrustError> {
    let key = statement.cloned().map(PublishedOrgRecoveryKey::Signed);
    device
        .store
        .receive_org(org, None, roster, policy.clone(), key)
}

#[test]
fn a_server_that_withheld_a_handover_cannot_split_members_later() {
    use std::sync::{Arc, Mutex};
    both(|h| {
        for changed_by_another_device in [false, true] {
            let mut session = h.session();
            let mut org = Org::new(h, &mut session);
            let mut member = org.member(h, &mut session);
            org.check(&mut session, &mut member.dev);
            let mut second = pair(&mut session, &mut org.owner);
            org.check(&mut session, &mut second);
            let before = org.published(&mut session);
            rotate_keys(&mut session, &mut org.owner);
            sync(&mut session, &mut second).unwrap();

            let sent = Arc::new(Mutex::new(None));
            let seen = sent.clone();
            let mut dropping = h.session();
            dropping.transport.intercept = Some(Box::new(move |request| {
                owner_key_put(request).then(|| {
                    *seen.lock().unwrap() = Some(request.body.clone());
                    HttpResponse {
                        status: 502,
                        body: Vec::new(),
                    }
                })
            }));
            assert!(org.hand_over(&mut dropping).is_err());
            let withheld = sent.lock().unwrap().take().unwrap();
            let withheld = OrgOwnerHandover::from_cbor(&withheld).unwrap();
            reopen(&mut org.owner);

            if changed_by_another_device {
                rotate_keys(&mut session, &mut second);
                sync(&mut session, &mut org.owner).unwrap();
                std::mem::swap(&mut second, &mut org.owner);
            } else {
                rotate_keys(&mut session, &mut org.owner);
                reopen(&mut org.owner);
            }
            assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
            let real = org.published(&mut session);
            assert!(real.roster.names_owner_key(withheld.entry().fingerprint()));

            let held = before.statement.as_ref();
            let shown = before
                .roster
                .hand_over(&before.policy, held, &withheld)
                .unwrap();
            let device = &mut member.dev;
            let carried = withheld.recovery_key();
            follow(device, org.id, &shown, withheld.policy(), carried).unwrap();
            let statement = real.statement.as_ref();
            let view = follow(device, org.id, &real.roster, &real.policy, statement).unwrap();
            assert_eq!(view.replaced_owner, Some(withheld.entry().fingerprint()));
        }
    });
}

#[test]
fn a_signed_handover_is_finished_unchanged_before_the_next_one() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        rotate_keys(&mut session, &mut org.owner);
        let mut dropping = h.session();
        dropping.transport.intercept = Some(Box::new(|request| {
            owner_key_put(request).then(|| HttpResponse {
                status: 502,
                body: Vec::new(),
            })
        }));
        assert!(org.hand_over(&mut dropping).is_err());
        rotate_keys(&mut session, &mut org.owner);
        reopen(&mut org.owner);
        let shown = org.offer(&mut session, &Confirmed::default()).unwrap();
        assert_eq!(key_changes(h), 1);
        assert_eq!(
            shown,
            HandOver::Confirm(Unconfirmed {
                recovery_key: Some(org.ork.public().fingerprint()),
                policy: None,
            })
        );
        let removed = org.hand_over_with(&mut session, Some(RecoveryKeyChoice::Remove));
        assert!(matches!(removed, Ok(HandOver::Done(_))));
        assert_eq!(key_changes(h), 2);
        assert!(org.published(&mut session).statement.is_none());
    });
}

#[test]
fn a_server_that_confirms_a_handover_without_storing_it_is_not_believed() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let mut org = Org::new(&h, &mut session);
    rotate_keys(&mut session, &mut org.owner);
    let mut lying = h.session();
    lying.transport.intercept = Some(Box::new(|request| {
        owner_key_put(request).then(|| HttpResponse {
            status: 200,
            body: Vec::new(),
        })
    }));
    assert_eq!(
        org.hand_over(&mut lying),
        Err(OrgError::Trust(OrgTrustError::Rollback(
            "organization owner key"
        )))
    );
    assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
}

fn overwrite(h: &Harness, statement: &'static str, org: OrgId, body: Vec<u8>) {
    let query = sqlx::query(statement).bind(body).bind(org.0.to_vec());
    h.rt.block_on(query.execute(&h.server.state.db)).unwrap();
}

const SET_POLICY: &str = "UPDATE organizations SET policy = $1 WHERE id = $2";
const SET_KEY: &str = "UPDATE organizations SET recovery_key = $1 WHERE id = $2";

struct Cut<'a> {
    wire: Wire<'a>,
    route: &'static str,
}

impl Transport for Cut<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        match request.method == HttpMethod::Get && request.url.ends_with(self.route) {
            true => Err(SessionError::Unreachable),
            false => self.wire.send(request),
        }
    }
}

fn revoke(
    session: &mut Session<impl Transport>,
    owner: &mut Device,
    device: DeviceId,
) -> Result<(), SessionError> {
    session.rotate_keys(
        &mut owner.client,
        &mut owner.store,
        super::epochs::rotation(),
        None,
        Some(device),
    )
}

#[test]
fn an_organization_that_cannot_be_checked_never_stops_a_key_change_or_costs_the_old_key() {
    let h = Harness::sqlite();
    let odd = [
        ("/v1/orgs", 200, vec![0xa0]),
        ("/v1/orgs", 401, Vec::new()),
        ("/v1/orgs", 404, Vec::new()),
        ("/v1/orgs", 405, Vec::new()),
        ("/v1/orgs", 503, Vec::new()),
        ("/members", 200, vec![0xa0]),
        ("/members", 503, Vec::new()),
        ("/policy/server", 200, vec![0xa0]),
        ("/policy/server", 404, Vec::new()),
        ("/recovery/key", 200, vec![0xa0]),
        ("/recovery/key", 404, Vec::new()),
    ];
    let mut session = h.session();
    for checked_before in [false, true] {
        let mut org = Org::new(&h, &mut session);
        for (route, status, body) in odd.clone() {
            org.id = Org::create(&mut session, &org.owner);
            org.ork = OrgRecoveryKey::generate(org.id).unwrap();
            let statement = org.statement(&org.published(&mut session), 1);
            assert_eq!(org.put_key(&mut session, &statement).status, 204);
            if checked_before {
                org.check_own(&mut session);
            }
            session.transport.tamper = Some(Box::new(move |request, response| {
                match request.method == HttpMethod::Get && request.url.ends_with(route) {
                    true => HttpResponse {
                        status,
                        body: body.clone(),
                    },
                    false => response,
                }
            }));
            rotate_keys(&mut session, &mut org.owner);
            session.transport.tamper = None;
            let handed = org.hand_over(&mut session);
            assert!(matches!(handed, Ok(HandOver::Done(_))), "{route} {status}");
        }
    }
}

#[test]
fn a_connection_lost_while_checking_organizations_costs_neither_the_revocation_nor_the_old_key() {
    let h = Harness::sqlite();
    for route in ["/v1/orgs", "/members", "/policy/server", "/recovery/key"] {
        let mut session = h.session();
        let mut org = Org::new(&h, &mut session);
        let stolen = pair(&mut session, &mut org.owner);
        sync(&mut session, &mut org.owner).unwrap();
        let device = stolen.store.device_id();
        let mut cut = Session::new(Cut {
            wire: h.session().transport,
            route,
        });
        revoke(&mut cut, &mut org.owner, device).unwrap();
        assert!(!org.owner.store.active_devices().contains(&device));
        reopen(&mut org.owner);
        let handed = org.hand_over(&mut session);
        assert!(matches!(handed, Ok(HandOver::Done(_))), "{route}");
    }
}

#[test]
fn an_organization_whose_key_is_lost_does_not_make_the_device_keep_every_replaced_key() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let mut org = Org::new(&h, &mut session);
    let mut second = pair(&mut session, &mut org.owner);
    rotate_keys(&mut session, &mut org.owner);
    sync(&mut session, &mut second).unwrap();
    let left_out = Org::create(&mut session, &second);
    let owned = vec![org.id];
    session.transport.intercept = Some(Box::new(move |request| {
        let owned = owned.clone();
        request.url.ends_with("/v1/orgs").then(|| HttpResponse {
            status: 200,
            body: OrgList { owned }.to_cbor(),
        })
    }));
    rotate_keys(&mut session, &mut second);
    let handed = session.hand_over_org(
        &second.client,
        &mut second.store,
        left_out,
        &Confirmed::default(),
    );
    assert_eq!(handed, Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing)));
}

#[test]
fn an_organization_damaged_on_the_server_does_not_keep_a_stolen_device_signed_in() {
    both(|h| {
        for restored_backup in [false, true] {
            let mut session = h.session();
            let mut org = Org::new(h, &mut session);
            let stolen = pair(&mut session, &mut org.owner);
            sync(&mut session, &mut org.owner).unwrap();
            let before = org.published(&mut session);
            let mut newest = before.policy.clone();
            let mut damaged = vec![0xa0];
            if restored_backup {
                let keys = org.owner.store.identity_keys().unwrap();
                newest = newest
                    .advance(LOOSER, (&keys, before.roster.owner_key()))
                    .unwrap();
                assert_eq!(put_policy(&mut session, &org.owner, &newest).status, 200);
                damaged = before.policy.to_cbor();
            }
            org.check_own(&mut session);
            overwrite(h, SET_POLICY, org.id, damaged);
            let device = stolen.store.device_id();
            revoke(&mut session, &mut org.owner, device).unwrap();
            assert!(!org.owner.store.active_devices().contains(&device));
            overwrite(h, SET_POLICY, org.id, newest.to_cbor());
            assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
        }
    });
}

fn dropping<'a>(
    h: &'a Harness,
    seen: std::sync::Arc<std::sync::Mutex<Vec<OrgOwnerHandover>>>,
    stale: Option<(&'static str, HttpResponse)>,
) -> Session<Wire<'a>> {
    let mut session = h.session();
    session.transport.intercept = Some(Box::new(move |request| {
        if let Some((route, answer)) = &stale
            && request.method == HttpMethod::Get
            && request.url.ends_with(route)
        {
            return Some(answer.clone());
        }
        owner_key_put(request).then(|| {
            let sent = OrgOwnerHandover::from_cbor(&request.body).unwrap();
            seen.lock().unwrap().push(sent);
            HttpResponse {
                status: 502,
                body: Vec::new(),
            }
        })
    }));
    session
}

#[test]
fn a_handover_signed_over_an_old_answer_is_signed_again_and_its_followers_move_on() {
    both(|h| {
        for later_change in [false, true] {
            let mut session = h.session();
            let mut org = Org::new(h, &mut session);
            let mut member = org.member(h, &mut session);
            org.check(&mut session, &mut member.dev);
            let before = org.published(&mut session);
            let keys = org.owner.store.identity_keys().unwrap();
            let newer = before
                .policy
                .advance(LOOSER, (&keys, before.roster.owner_key()))
                .unwrap();
            assert_eq!(put_policy(&mut session, &org.owner, &newer).status, 200);

            let seen = std::sync::Arc::default();
            let stale = HttpResponse {
                status: 200,
                body: before.policy.to_cbor(),
            };
            let mut lagging = dropping(
                h,
                std::sync::Arc::clone(&seen),
                Some(("/policy/server", stale)),
            );
            rotate_keys(&mut lagging, &mut org.owner);
            let ork = org.ork.public().fingerprint();
            let keep = |policy: Option<&OrgPolicy>| Confirmed {
                recovery_key: Some(RecoveryKeyChoice::Keep(ork)),
                policy: policy.map(OrgPolicy::hash),
            };
            let lost = org.offer(&mut lagging, &keep(Some(&before.policy)));
            assert!(lost.is_err());
            let withheld = seen.lock().unwrap().pop().unwrap();
            let shown = before
                .roster
                .hand_over(&before.policy, before.statement.as_ref(), &withheld)
                .unwrap();
            let device = &mut member.dev;
            let carried = withheld.recovery_key();
            follow(device, org.id, &shown, withheld.policy(), carried).unwrap();
            if later_change {
                rotate_keys(&mut session, &mut org.owner);
            }
            reopen(&mut org.owner);

            let changes = key_changes(h);
            let asked = HandOver::Confirm(Unconfirmed {
                recovery_key: None,
                policy: Some((newer.hash(), LOOSER)),
            });
            for policy in [None, Some(&before.policy)] {
                assert_eq!(org.offer(&mut session, &keep(policy)), Ok(asked.clone()));
            }
            if !later_change {
                let other = org.hand_over_with(&mut session, Some(RecoveryKeyChoice::Remove));
                assert_eq!(other, Err(OrgError::AlreadySigned(Some(ork))));
            }
            assert_eq!(key_changes(h), changes);
            let handed = org.offer(&mut session, &keep(Some(&newer))).unwrap();
            assert!(matches!(handed, HandOver::Done(_)));
            assert_eq!(key_changes(h), changes + 1 + usize::from(later_change));

            let real = org.published(&mut session);
            assert!(real.roster.names_owner_key(withheld.entry().fingerprint()));
            assert_eq!(real.policy.rules(), LOOSER);
            let statement = real.statement.as_ref();
            let view = follow(device, org.id, &real.roster, &real.policy, statement).unwrap();
            assert!(matches!(
                view.recovery_key,
                OrgRecoveryKeyTrust::Verified { .. }
            ));
        }
    });
}

#[test]
fn a_recovery_key_hidden_while_signing_is_asked_for_and_can_still_be_refused() {
    let h = Harness::sqlite();
    for replace in [true, false] {
        let mut session = h.session();
        let mut org = Org::new(&h, &mut session);
        let hidden = HttpResponse {
            status: 404,
            body: Vec::new(),
        };
        let stale = Some(("/recovery/key", hidden));
        let seen = std::sync::Arc::default();
        let mut lagging = dropping(&h, std::sync::Arc::clone(&seen), stale);
        rotate_keys(&mut lagging, &mut org.owner);
        let own = OrgRecoveryKey::generate(org.id).unwrap();
        let replaced = RecoveryKeyChoice::Replace(Box::new(own.public().clone()));
        let first = org.hand_over_with(&mut lagging, Some(replaced.clone()));
        assert!(first.is_err());
        let withheld = seen.lock().unwrap().pop().unwrap();
        assert_eq!(withheld.recovery_key().unwrap().seq(), 1);
        let Ok(HandOver::Confirm(shown)) = org.offer(&mut session, &Confirmed::default()) else {
            panic!("the hidden recovery key was not shown");
        };
        assert_eq!(shown.recovery_key, Some(org.ork.public().fingerprint()));
        let (choice, expected) = match replace {
            true => (replaced, Some(own.public())),
            false => (RecoveryKeyChoice::Remove, None),
        };
        let handed = org.hand_over_with(&mut session, Some(choice));
        assert!(matches!(handed, Ok(HandOver::Done(_))), "{handed:?}");
        let after = org.published(&mut session).statement;
        assert_eq!(after.as_ref().map(OrgRecoveryKeyStatement::key), expected);
    }
}

#[test]
fn a_handover_whose_answer_was_lost_is_not_signed_again() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        rotate_keys(&mut session, &mut org.owner);
        let mut losing = h.session();
        losing.transport.tamper =
            Some(Box::new(|request, response| match owner_key_put(request) {
                true => HttpResponse {
                    status: 502,
                    body: Vec::new(),
                },
                false => response,
            }));
        assert!(org.hand_over(&mut losing).is_err());
        assert_eq!(key_changes(h), 1);
        reopen(&mut org.owner);
        let stored = org.published(&mut session);
        let seen = std::sync::Arc::default();
        let mut watching = dropping(h, std::sync::Arc::clone(&seen), None);
        assert_eq!(org.hand_over(&mut watching), Ok(HandOver::Current));
        assert!(seen.lock().unwrap().is_empty());
        let after = org.published(&mut session);
        assert_eq!(after.roster, stored.roster);
        assert_eq!(after.statement, stored.statement);
    });
}

#[test]
fn another_recovery_key_choice_than_the_signed_one_is_refused_until_that_step_is_done() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let mut org = Org::new(&h, &mut session);
    let ork = org.ork.public().fingerprint();
    let own = OrgRecoveryKey::generate(org.id).unwrap();
    let replace = RecoveryKeyChoice::Replace(Box::new(own.public().clone()));
    let keep = RecoveryKeyChoice::Keep(ork);
    let choices = [keep, replace, RecoveryKeyChoice::Remove];
    let signed = [Some(ork), Some(own.public().fingerprint()), None];
    for first in 0..choices.len() {
        rotate_keys(&mut session, &mut org.owner);
        let mut lost = dropping(&h, std::sync::Arc::default(), None);
        let choice = Some(choices[first].clone());
        assert!(org.hand_over_with(&mut lost, choice).is_err());
        for (other, choice) in choices.iter().enumerate() {
            if other != first {
                let refused = org.hand_over_with(&mut session, Some(choice.clone()));
                assert_eq!(refused, Err(OrgError::AlreadySigned(signed[first])));
            }
        }
        if first + 1 < choices.len() {
            let finished = org.offer(&mut session, &Confirmed::default());
            assert!(matches!(finished, Ok(HandOver::Done(_))), "{finished:?}");
        }
        if first == 1 {
            let statement = org.published(&mut session).statement.unwrap();
            assert_eq!(statement.key(), own.public());
        }
    }
    rotate_keys(&mut session, &mut org.owner);
    let chosen = org.hand_over_with(&mut session, Some(choices[1].clone()));
    assert!(matches!(chosen, Ok(HandOver::Done(_))));
    let statement = org.published(&mut session).statement.unwrap();
    assert_eq!(statement.key(), own.public());
}

#[test]
fn an_unsigned_recovery_key_is_asked_for_like_a_signed_one_and_removed_when_refused() {
    both(|h| {
        for keep in [true, false] {
            let mut session = h.session();
            let mut org = Org::without_key(h, &mut session);
            overwrite(h, SET_KEY, org.id, org.ork.public().to_cbor());
            rotate_keys(&mut session, &mut org.owner);
            let ork = org.ork.public().fingerprint();
            let Ok(HandOver::Confirm(shown)) = org.hand_over_with(&mut session, None) else {
                panic!("the unsigned recovery key was not shown");
            };
            assert_eq!(shown.recovery_key, Some(ork));
            let logged = ["org.recovery.key.set", "org.recovery.key.removed"];
            let before = logged.map(|name| events_of(h, name));
            let choice = match keep {
                true => RecoveryKeyChoice::Keep(ork),
                false => RecoveryKeyChoice::Remove,
            };
            let Ok(HandOver::Done(done)) = org.hand_over_with(&mut session, Some(choice)) else {
                panic!("the organization was not handed over");
            };
            let dropped = if keep { vec![] } else { vec![ork] };
            assert_eq!(done.dropped_keys, dropped);
            let expected = [
                before[0] + usize::from(keep),
                before[1] + usize::from(!keep),
            ];
            assert_eq!(logged.map(|name| events_of(h, name)), expected);
            let key = get_key(&mut session, &org.owner, org.id);
            assert_eq!(key.status, if keep { 200 } else { 404 });
            assert_eq!(org.published(&mut session).statement.is_some(), keep);
        }
        let mut session = h.session();
        let mut org = Org::without_key(h, &mut session);
        rotate_keys(&mut session, &mut org.owner);
        let handed = org.hand_over_with(&mut session, None);
        assert!(matches!(handed, Ok(HandOver::Done(_))));
        assert_eq!(get_key(&mut session, &org.owner, org.id).status, 404);
    });
}

#[test]
fn two_owner_devices_with_different_choices_both_go_on() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let mut second = pair(&mut session, &mut org.owner);
        org.check(&mut session, &mut second);
        rotate_keys(&mut session, &mut org.owner);
        sync(&mut session, &mut second).unwrap();
        let mut lost = dropping(h, std::sync::Arc::default(), None);
        assert!(org.hand_over(&mut lost).is_err());
        std::mem::swap(&mut second, &mut org.owner);
        let removed = org.hand_over_with(&mut session, Some(RecoveryKeyChoice::Remove));
        assert!(matches!(removed, Ok(HandOver::Done(_))), "{removed:?}");
        std::mem::swap(&mut second, &mut org.owner);
        assert_eq!(org.hand_over(&mut session), Ok(HandOver::Current));
        rotate_keys(&mut session, &mut org.owner);
        let handed = org.hand_over_with(&mut session, None);
        assert!(matches!(handed, Ok(HandOver::Done(_))));
    });
}
