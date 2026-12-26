mod forget;

use std::sync::{Arc, Mutex};

use super::*;
use obsidian_keys::{Fingerprint, OrgOwnerRestart};
use obsidian_sync::org_owner::{RestartOwner, RestartPreview};

const RESTARTED: &str = "org.owner-key.restarted";

impl Org {
    fn locked_out(h: &Harness, session: &mut Session<Wire<'_>>) -> (Self, IdentityKeys) {
        let mut org = Self::new(h, session);
        let old = org.owner.store.identity_keys().unwrap();
        org.lose_old_keys(session);
        (org, old)
    }

    fn lose_old_keys(&mut self, session: &mut Session<Wire<'_>>) {
        rotate_keys(session, &mut self.owner);
        self.owner = pair(session, &mut self.owner);
    }

    fn restart_with(
        &mut self,
        session: &mut Session<Wire<'_>>,
        policy: Option<[u8; 32]>,
    ) -> Result<RestartOwner, OrgError> {
        let owner = &mut self.owner;
        session.restart_org_owner(&mut owner.client, &mut owner.store, self.id, policy)
    }

    fn restart(&mut self, session: &mut Session<Wire<'_>>) -> Result<RestartOwner, OrgError> {
        let policy = self.published(session).policy.hash();
        self.restart_with(session, Some(policy))
    }

    fn restarted(&mut self, session: &mut Session<Wire<'_>>) -> Fingerprint {
        let done = self.restart(session);
        assert!(matches!(done, Ok(RestartOwner::Done { .. })), "{done:?}");
        self.published(session).roster.owner_key().fingerprint()
    }

    fn send_restart(
        &self,
        session: &mut Session<Wire<'_>>,
        device: &Device,
        body: Vec<u8>,
    ) -> HttpResponse {
        let id = data_encoding::HEXLOWER.encode(&self.id.0);
        let path = format!("/v1/orgs/{id}/owner-restart");
        session
            .send(signed(device, HttpMethod::Put, &path, body))
            .unwrap()
    }

    fn read(
        &self,
        session: &mut Session<Wire<'_>>,
        device: &mut Device,
        given: Option<Fingerprint>,
    ) -> Result<OrgView, OrgError> {
        session
            .check_org(&device.client, &mut device.store, self.id, given)
            .map(|checked| checked.unwrap().1)
    }

    fn confirm(
        &self,
        session: &mut Session<Wire<'_>>,
        device: &mut Device,
        typed: Fingerprint,
        policy: [u8; 32],
    ) -> Result<OrgView, OrgError> {
        session
            .confirm_org_owner(&device.client, &mut device.store, self.id, typed, policy)
            .map(Option::unwrap)
    }
}

fn signed_restart(published: &Published, next: &IdentityKeys) -> OrgOwnerRestart {
    let key = published
        .statement
        .as_ref()
        .map(OrgRecoveryKeyStatement::key);
    OrgOwnerRestart::sign(&published.roster, &published.policy, key, next).unwrap()
}

fn fingerprint(keys: &IdentityKeys) -> Fingerprint {
    keys.public_at(2).fingerprint()
}

fn current(owner: Fingerprint, restarted: bool) -> Result<RestartOwner, OrgError> {
    Ok(RestartOwner::Current { owner, restarted })
}

fn asks(result: &Result<OrgView, OrgError>, trusted: Fingerprint, published: &Published) -> bool {
    matches!(result, Err(OrgError::Trust(OrgTrustError::OwnerRestarted(shown)))
        if shown.trusted == trusted
            && shown.newest == published.roster.owner_key().fingerprint()
            && shown.policy == (published.policy.seq(), published.policy.hash())
            && shown.rules == published.policy.rules())
}

fn restart_put(request: &HttpRequest) -> bool {
    request.method == HttpMethod::Put && request.url.ends_with("/owner-restart")
}

fn answering(h: &Harness, status: u16) -> Session<Wire<'_>> {
    let mut session = h.session();
    session.transport.intercept = Some(Box::new(move |request| {
        restart_put(request).then(|| HttpResponse {
            status,
            body: Vec::new(),
        })
    }));
    session
}

fn serving<'a>(h: &'a Harness, published: &Published) -> Session<Wire<'a>> {
    let answers = [
        ("/members", Some(published.roster.to_cbor())),
        ("/policy/server", Some(published.policy.to_cbor())),
        (
            "/recovery/key",
            published
                .statement
                .as_ref()
                .map(OrgRecoveryKeyStatement::to_cbor),
        ),
    ];
    let mut session = h.session();
    session.transport.intercept = Some(Box::new(move |request| {
        let (_, body) = answers
            .iter()
            .find(|(route, _)| request.url.ends_with(route))?;
        Some(HttpResponse {
            status: if body.is_some() { 200 } else { 404 },
            body: body.clone().unwrap_or_default(),
        })
    }));
    session
}

#[test]
fn a_member_follows_a_restart_only_after_confirming_the_new_owner() {
    both(|h| {
        let mut session = h.session();
        let (mut org, old) = Org::locked_out(h, &mut session);
        let mut member = org.member(h, &mut session);
        let before = org.published(&mut session);
        let first = before.roster.owner_key().fingerprint();
        let ended = org.ork.public().fingerprint();
        org.check(&mut session, &mut member.dev);

        assert_eq!(
            org.hand_over(&mut session),
            Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing))
        );
        for unseen in [None, Some([7; 32])] {
            let Ok(RestartOwner::Confirm(shown)) = org.restart_with(&mut session, unseen) else {
                panic!("the rules were not shown");
            };
            let RestartPreview {
                roster,
                known_key,
                policy,
                recovery_key,
            } = *shown;
            assert_eq!(roster.owner().fingerprint(), first);
            assert!(known_key);
            assert_eq!((policy, recovery_key), (before.policy.clone(), Some(ended)));
        }
        assert_eq!(events_of(h, RESTARTED), 0);
        let done = org.restart(&mut session).unwrap();
        let RestartOwner::Done { view, ended_key } = done else {
            panic!("the owner was not restarted");
        };
        assert!(view.owner_compared);
        assert_eq!(ended_key, Some(ended));
        let owner = view.roster.owner().fingerprint();
        assert_eq!(org.restart(&mut session), current(owner, true));
        assert_eq!(events_of(h, RESTARTED), 1);
        assert_eq!(events_of(h, "org.recovery.key.removed"), 1);

        let after = org.published(&mut session);
        let new = after.roster.owner_key().fingerprint();
        assert_eq!(new, fingerprint(&org.owner.store.identity_keys().unwrap()));
        assert_eq!(after.policy.rules(), before.policy.rules());
        assert_eq!(after.policy.prev_hash(), Some(before.policy.hash()));
        assert!(after.statement.is_none());

        let device = &mut member.dev;
        let wrong = fingerprint(&IdentityKeys::generate().unwrap());
        for given in [None, Some(first), Some(new)] {
            let read = org.read(&mut session, device, given);
            assert!(asks(&read, first, &after), "{read:?}");
        }
        for typed in [first, wrong] {
            assert_eq!(
                org.confirm(&mut session, device, typed, after.policy.hash()),
                Err(OrgError::Trust(OrgTrustError::OwnerMismatch))
            );
        }
        let unseen = org.confirm(&mut session, device, new, before.policy.hash());
        assert!(asks(&unseen, first, &after), "{unseen:?}");
        reopen(device);
        let view = org
            .confirm(&mut session, device, new, after.policy.hash())
            .unwrap();
        assert_eq!(
            (view.replaced_owner, view.owner_compared, view.restarted),
            (Some(first), true, true)
        );
        assert_eq!(view.recovery_key, OrgRecoveryKeyTrust::Missing);
        reopen(device);
        let view = org.read(&mut session, device, None).unwrap();
        assert_eq!((view.replaced_owner, view.owner_compared), (None, true));

        let late = after
            .policy
            .advance(LOOSER, (&old, before.roster.owner_key()))
            .unwrap();
        assert_eq!(refusal(&put_policy(&mut session, &org.owner, &late)).0, 403);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn after_a_restart_recovery_starts_again_and_handovers_continue() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let mut member = org.member(h, &mut session);
        let before = org.published(&mut session);
        org.check(&mut session, &mut member.dev);
        let enrolment = member.enrolment(&org.ork, &before.policy);
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
        org.lose_old_keys(&mut session);
        let new = org.restarted(&mut session);
        assert_eq!(
            superseded(&enrolments(&mut session, &org.owner, org.id)),
            [(enrolment.id().0, true)]
        );
        assert_eq!(events_of(h, "org.recovery.superseded"), 1);
        let after = org.published(&mut session);
        let hash = after.policy.hash();
        org.confirm(&mut session, &mut member.dev, new, hash)
            .unwrap();

        let ended = member.enrolment(&org.ork, &after.policy);
        assert_eq!(refusal(&enrol(&mut session, &member.dev, &ended)).0, 409);
        let ended = org.statement(&after, 1);
        let status = org.put_key(&mut session, &ended).status;
        assert!((400..500).contains(&status), "{status}");
        assert!(org.published(&mut session).statement.is_none());
        org.ork = OrgRecoveryKey::generate(org.id).unwrap();
        let fresh = org.statement(&after, 1);
        assert_eq!(org.put_key(&mut session, &fresh).status, 204);
        let enrolment = member.enrolment(&org.ork, &after.policy);
        assert_eq!(enrol(&mut session, &member.dev, &enrolment).status, 201);
        let view = org.read(&mut session, &mut member.dev, None).unwrap();
        let key = org.ork.public().clone();
        assert_eq!(
            view.recovery_key,
            OrgRecoveryKeyTrust::Verified { key, seq: 1 }
        );

        org.check_own(&mut session);
        rotate_keys(&mut session, &mut org.owner);
        assert_eq!(
            org.restart(&mut session),
            Ok(RestartOwner::HandOver { restarted: true })
        );
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
        let view = org.read(&mut session, &mut member.dev, None).unwrap();
        assert_eq!(view.replaced_owner, Some(new));
        assert_eq!((key_changes(h), events_of(h, RESTARTED)), (1, 1));

        let third = org.published(&mut session).roster.owner_key().fingerprint();
        org.lose_old_keys(&mut session);
        org.restarted(&mut session);
        let again = org.published(&mut session);
        assert!(!view.restarted);
        let read = org.read(&mut session, &mut member.dev, None);
        assert!(asks(&read, third, &again), "{read:?}");
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn a_restart_is_never_offered_while_the_owner_still_holds_the_old_key() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let first = org.published(&mut session).roster.owner_key().fingerprint();
        assert_eq!(org.restart(&mut session), current(first, false));
        rotate_keys(&mut session, &mut org.owner);
        assert_eq!(
            org.restart(&mut session),
            Ok(RestartOwner::HandOver { restarted: false })
        );
        assert_eq!(events_of(h, RESTARTED), 0);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
    });
}

#[test]
fn a_stolen_session_a_stranger_or_a_changed_restart_moves_nothing() {
    both(|h| {
        let mut session = h.session();
        let (org, old) = Org::locked_out(h, &mut session);
        let member = org.member(h, &mut session);
        let before = org.published(&mut session);
        let next = org.owner.store.identity_keys().unwrap();
        let restart = signed_restart(&before, &next);
        for outsider in [&member.dev, &Member::new(h, &mut session).dev] {
            let sent = org.send_restart(&mut session, outsider, restart.to_cbor());
            assert_eq!(refusal(&sent).0, 404);
        }
        let mut send =
            |restart: Vec<u8>| refusal(&org.send_restart(&mut session, &org.owner, restart)).0;
        let stolen = IdentityKeys::generate().unwrap();
        assert_eq!(send(signed_restart(&before, &stolen).to_cbor()), 403);

        let mut session = h.session();
        let other = Org::create(&mut session, &org.owner);
        let elsewhere = Published {
            roster: OrgRoster::from_cbor(&roster(&mut session, &org.owner, other).body).unwrap(),
            policy: OrgPolicy::from_cbor(&policy(&mut session, &org.owner, other).body).unwrap(),
            statement: None,
        };
        let skipped = Published {
            policy: before
                .policy
                .advance(LOOSER, (&old, before.roster.owner_key()))
                .unwrap(),
            roster: before.roster.clone(),
            statement: before.statement.clone(),
        };
        let without_key = Published {
            statement: None,
            policy: before.policy.clone(),
            roster: before.roster.clone(),
        };
        let first_try = IdentityKeys::generate().unwrap();
        for (body, status) in [
            (signed_restart(&elsewhere, &first_try).to_cbor(), 403),
            (signed_restart(&skipped, &next).to_cbor(), 409),
            (signed_restart(&without_key, &next).to_cbor(), 409),
            (vec![0xa0], 400),
            (Vec::new(), 400),
        ] {
            assert_eq!(send(body), status);
        }
        set_maintenance(h, 1);
        assert_eq!(send(restart.to_cbor()), 503);
        set_maintenance(h, 0);
        let still = org.published(&mut session);
        assert_eq!(
            (&still.roster, &still.policy, &still.statement),
            (&before.roster, &before.policy, &before.statement)
        );
        assert_eq!(events_of(h, RESTARTED), 0);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn a_repeated_restart_changes_nothing_and_an_old_or_changed_one_is_refused() {
    both(|h| {
        let mut session = h.session();
        let (mut org, _) = Org::locked_out(h, &mut session);
        let before = org.published(&mut session);
        let next = org.owner.store.identity_keys().unwrap();
        let restart = signed_restart(&before, &next).to_cbor();
        let accepted = org.send_restart(&mut session, &org.owner, restart.clone());
        assert_eq!(accepted.status, 200);
        let again = org.send_restart(&mut session, &org.owner, restart.clone());
        assert_eq!((again.status, &again.body), (200, &accepted.body));
        let changed = Published {
            statement: None,
            policy: before.policy.clone(),
            roster: before.roster.clone(),
        };
        let changed = signed_restart(&changed, &next).to_cbor();
        let sent = org.send_restart(&mut session, &org.owner, changed);
        assert_eq!(refusal(&sent).0, 409);

        let after = org.published(&mut session);
        let later = after
            .policy
            .advance(LOOSER, (&next, after.roster.owner_key()))
            .unwrap();
        assert_eq!(put_policy(&mut session, &org.owner, &later).status, 200);
        let sent = org.send_restart(&mut session, &org.owner, restart.clone());
        assert_eq!(refusal(&sent).0, 409);

        rotate_keys(&mut session, &mut org.owner);
        let third = org.owner.store.identity_keys().unwrap();
        let competing = signed_restart(&before, &third).to_cbor();
        let sent = org.send_restart(&mut session, &org.owner, competing);
        assert_eq!(refusal(&sent).0, 409);
        assert!(matches!(
            org.hand_over_with(&mut session, None),
            Ok(HandOver::Done(_))
        ));
        let sent = org.send_restart(&mut session, &org.owner, restart);
        assert_eq!(refusal(&sent).0, 409);
        let newest = org.published(&mut session);
        let back = OrgOwnerRestart::sign(&newest.roster, &newest.policy, None, &next);
        assert!(back.is_err());
        assert_eq!((events_of(h, RESTARTED), key_changes(h)), (1, 1));
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn a_handover_and_a_restart_signed_next_to_each_other_never_both_land() {
    both(|h| {
        for restart_first in [false, true] {
            let mut session = h.session();
            let (mut org, old) = Org::locked_out(h, &mut session);
            let mut member = org.member(h, &mut session);
            org.check(&mut session, &mut member.dev);
            let before = org.published(&mut session);
            let first = before.roster.owner_key().fingerprint();
            let second = org.owner.store.identity_keys().unwrap();
            let handover = signed_handover(&before, &old, &second);
            rotate_keys(&mut session, &mut org.owner);
            let third = org.owner.store.identity_keys().unwrap();
            let restart = signed_restart(&before, &third);
            let counts = (key_changes(h), events_of(h, RESTARTED));
            let hand_over = |session: &mut Session<Wire<'_>>| {
                org.send(session, &org.owner, handover.to_cbor()).status
            };
            let restarts = |session: &mut Session<Wire<'_>>| {
                org.send_restart(session, &org.owner, restart.to_cbor())
                    .status
            };
            if restart_first {
                assert_eq!(restarts(&mut session), 200);
                let refused = hand_over(&mut session);
                assert!([403, 409].contains(&refused), "{refused}");
                let after = org.published(&mut session);
                let read = org.read(&mut session, &mut member.dev, None);
                assert!(asks(&read, first, &after), "{read:?}");
                let typed = (fingerprint(&third), after.policy.hash());
                org.confirm(&mut session, &mut member.dev, typed.0, typed.1)
                    .unwrap();
                let forked = Published {
                    roster: before
                        .roster
                        .hand_over(&before.policy, before.statement.as_ref(), &handover)
                        .unwrap(),
                    policy: handover.policy().clone(),
                    statement: handover.recovery_key().cloned(),
                };
                for old_state in [&before, &forked] {
                    let newest = old_state.roster.owner_key().fingerprint();
                    let mut hostile = serving(h, old_state);
                    for given in [None, Some(newest)] {
                        assert_eq!(
                            org.read(&mut hostile, &mut member.dev, given),
                            Err(OrgError::Trust(OrgTrustError::OwnerMismatch))
                        );
                    }
                    let hash = old_state.policy.hash();
                    assert_eq!(
                        org.confirm(&mut hostile, &mut member.dev, newest, hash),
                        Err(OrgError::Trust(OrgTrustError::OwnerMismatch))
                    );
                }
                let view = org.read(&mut session, &mut member.dev, None).unwrap();
                assert!(view.owner_compared);
            } else {
                assert_eq!(hand_over(&mut session), 200);
                assert_eq!(restarts(&mut session), 409);
                let view = org.read(&mut session, &mut member.dev, None).unwrap();
                assert_eq!(view.replaced_owner, Some(first));
            }
            assert_eq!(
                (key_changes(h), events_of(h, RESTARTED)),
                (
                    counts.0 + usize::from(!restart_first),
                    counts.1 + usize::from(restart_first)
                )
            );
        }
    });
}

#[test]
fn a_restart_that_was_cut_off_is_finished_later() {
    both(|h| {
        let mut session = h.session();
        let (mut org, _) = Org::locked_out(h, &mut session);
        assert!(matches!(
            org.restart(&mut answering(h, 502)),
            Err(OrgError::Session(_))
        ));
        assert_eq!(events_of(h, RESTARTED), 0);
        reopen(&mut org.owner);
        let mut lost_reply = h.session();
        lost_reply.transport.tamper =
            Some(Box::new(|request, response| match restart_put(request) {
                true => HttpResponse {
                    status: 502,
                    body: Vec::new(),
                },
                false => response,
            }));
        assert!(matches!(
            org.restart_with(&mut lost_reply, None),
            Err(OrgError::Session(_))
        ));
        assert_eq!(events_of(h, RESTARTED), 1);
        reopen(&mut org.owner);
        let mine = fingerprint(&org.owner.store.identity_keys().unwrap());
        assert_eq!(org.restart_with(&mut session, None), current(mine, true));
        assert_eq!(events_of(h, RESTARTED), 1);
        rotate_keys(&mut session, &mut org.owner);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
    });
}

#[test]
fn a_withheld_restart_is_finished_unchanged_before_the_next_key_change_is_handed_over() {
    both(|h| {
        let mut session = h.session();
        let (mut org, _) = Org::locked_out(h, &mut session);
        let mut member = org.member(h, &mut session);
        org.check(&mut session, &mut member.dev);
        let before = org.published(&mut session);
        let kept = Arc::new(Mutex::new(None));
        let seen = kept.clone();
        let mut withholding = h.session();
        withholding.transport.intercept = Some(Box::new(move |request| {
            restart_put(request).then(|| {
                *seen.lock().unwrap() = Some(request.body.clone());
                HttpResponse {
                    status: 502,
                    body: Vec::new(),
                }
            })
        }));
        assert!(org.restart(&mut withholding).is_err());
        let withheld = kept.lock().unwrap().take().unwrap();
        let withheld = OrgOwnerRestart::from_cbor(&withheld).unwrap();
        let second = withheld.entry().fingerprint();

        let shown = Published {
            roster: before
                .roster
                .restart(&before.policy, Some(org.ork.public()), &withheld)
                .unwrap(),
            policy: withheld.policy().clone(),
            statement: None,
        };
        let hash = shown.policy.hash();
        org.confirm(&mut serving(h, &shown), &mut member.dev, second, hash)
            .unwrap();

        rotate_keys(&mut session, &mut org.owner);
        reopen(&mut org.owner);
        let newest = org.restarted(&mut session);
        let keys = org.owner.store.identity_keys().unwrap();
        assert_eq!(newest, fingerprint(&keys));
        let after = org.published(&mut session);
        assert!(after.roster.names_owner_key(second));
        assert_eq!((events_of(h, RESTARTED), key_changes(h)), (1, 1));
        let view = org.read(&mut session, &mut member.dev, None).unwrap();
        assert_eq!(view.replaced_owner, Some(second));
    });
}

#[test]
fn a_server_that_cannot_or_does_not_restart_is_not_believed() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let (mut org, _) = Org::locked_out(&h, &mut session);
    for older in [404, 405] {
        assert_eq!(
            org.restart(&mut answering(&h, older)),
            Err(OrgError::RestartUnsupported)
        );
    }
    let lied = org.restart(&mut answering(&h, 200));
    assert_eq!(lied, Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing)));
    assert_eq!(events_of(&h, RESTARTED), 0);
    org.restarted(&mut session);
    assert_eq!(events_of(&h, RESTARTED), 1);
}

#[test]
fn an_organization_without_a_recovery_key_restarts_without_a_removal_event() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::without_key(h, &mut session);
        org.lose_old_keys(&mut session);
        let removed = events_of(h, "org.recovery.key.removed");
        org.restarted(&mut session);
        assert_eq!(events_of(h, RESTARTED), 1);
        assert_eq!(events_of(h, "org.recovery.key.removed"), removed);
    });
}

#[test]
fn a_restart_goes_to_the_newest_keys_of_the_account_and_not_to_replaced_ones() {
    both(|h| {
        let mut session = h.session();
        let (mut org, _) = Org::locked_out(h, &mut session);
        let mut other = pair(&mut session, &mut org.owner);
        rotate_keys(&mut session, &mut other);
        let newest = fingerprint(&other.store.identity_keys().unwrap());
        assert_ne!(
            fingerprint(&org.owner.store.identity_keys().unwrap()),
            newest
        );
        assert_eq!(org.restarted(&mut session), newest);
        assert_eq!((events_of(h, RESTARTED), key_changes(h)), (1, 0));
    });
}
