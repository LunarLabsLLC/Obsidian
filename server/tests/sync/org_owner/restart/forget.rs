use super::*;
use obsidian_vault::{OwnerHandover, SavedOrg};

const SET_ROSTER: &str = "UPDATE organizations SET roster = $1 WHERE id = $2";
const SET_FIRST_POLICY: &str = "UPDATE organizations SET policy = $1, policy_seq = 1 WHERE id = $2";

const MISMATCH: OrgError = OrgError::Trust(OrgTrustError::OwnerMismatch);

fn saved(device: &Device, org: OrgId) -> SavedOrg {
    device.store.saved_org(org).unwrap().unwrap()
}

fn forget(device: &mut Device, org: OrgId) {
    let state = saved(device, org).state;
    device.store.forget_org(org, state).unwrap();
    reopen(device);
    assert!(saved(device, org).forgotten);
}

fn forgotten<T: std::fmt::Debug>(result: &Result<T, OrgError>) -> bool {
    matches!(
        result,
        Err(OrgError::Trust(OrgTrustError::OwnerForgotten(_)))
    )
}

fn put_back(h: &Harness, org: &Org, before: &Published) {
    overwrite(h, SET_ROSTER, org.id, before.roster.to_cbor());
    overwrite(h, SET_FIRST_POLICY, org.id, before.policy.to_cbor());
    if let Some(statement) = &before.statement {
        overwrite(h, SET_KEY, org.id, statement.to_cbor());
    }
}

fn false_states(org: &Org, old: &IdentityKeys, before: &Published) -> [Published; 3] {
    let handed_to = |next: &IdentityKeys| {
        let handover = signed_handover(before, old, next);
        Published {
            roster: before
                .roster
                .hand_over(&before.policy, before.statement.as_ref(), &handover)
                .unwrap(),
            policy: handover.policy().clone(),
            statement: handover.recovery_key().cloned(),
        }
    };
    let signer = (old, before.roster.owner_key());
    [
        handed_to(&IdentityKeys::generate().unwrap()),
        Published {
            roster: before.roster.clone(),
            policy: OrgPolicy::sign_update(org.id, u64::MAX, [7; 32], LOOSER, signer).unwrap(),
            statement: before.statement.clone(),
        },
        handed_to(&org.owner.store.identity_keys().unwrap()),
    ]
}

fn a_member_recovers_from(case: usize) {
    both(|h| {
        let mut session = h.session();
        let (mut org, old) = Org::locked_out(h, &mut session);
        let mut member = org.member(h, &mut session);
        let before = org.published(&mut session);
        let first = before.roster.owner_key().fingerprint();
        let shown = &false_states(&org, &old, &before)[case];
        org.check(&mut session, &mut member.dev);
        let mut other = pair(&mut session, &mut member.dev);
        org.check(&mut session, &mut other);
        let mut hostile = serving(h, shown);
        org.read(&mut hostile, &mut member.dev, None).unwrap();

        let new = org.restarted(&mut session);
        let after = org.published(&mut session);
        let hash = after.policy.hash();
        let device = &mut member.dev;
        let stuck = org.confirm(&mut session, device, new, hash);
        assert!(
            matches!(
                stuck,
                Err(OrgError::Trust(
                    OrgTrustError::OwnerMismatch | OrgTrustError::Rollback(_)
                ))
            ),
            "{case}: {stuck:?}"
        );

        let known = saved(device, org.id);
        forget(device, org.id);
        for given in [None, Some(new)] {
            let read = org.read(&mut session, device, given);
            assert!(
                matches!(&read, Err(OrgError::Trust(OrgTrustError::OwnerForgotten(asked)))
                    if asked.known_policy == known.policy
                        && asked.policy == (after.policy.seq(), hash)
                        && asked.own_key.is_none()),
                "{case}: {read:?}"
            );
        }
        let stranger = fingerprint(&IdentityKeys::generate().unwrap());
        for typed in [first, stranger] {
            let read = org.read(&mut session, device, Some(typed));
            assert_eq!(read, Err(MISMATCH));
            let confirmed = org.confirm(&mut session, device, typed, hash);
            assert_eq!(confirmed, Err(MISMATCH));
        }
        let unseen = org.confirm(&mut session, device, new, before.policy.hash());
        assert!(forgotten(&unseen), "{case}: {unseen:?}");
        for state in [shown, &before] {
            let mut hostile = serving(h, state);
            let read = org.read(&mut hostile, device, None);
            assert!(forgotten(&read), "{case}: {read:?}");
            if state.roster.owner_key().fingerprint() != new {
                let hash = state.policy.hash();
                let confirmed = org.confirm(&mut hostile, device, new, hash);
                assert_eq!(confirmed, Err(MISMATCH));
            }
        }
        reopen(device);
        assert!(saved(device, org.id).forgotten);

        let view = org.confirm(&mut session, device, new, hash).unwrap();
        assert!(view.owner_compared && view.first_seen);
        assert_eq!(view.recovery_key, OrgRecoveryKeyTrust::Missing);
        reopen(device);
        assert!(org.read(&mut session, device, None).unwrap().owner_compared);
        let back = org.read(&mut serving(h, &before), device, None);
        assert_eq!(back, Err(MISMATCH));

        assert!(!saved(&other, org.id).forgotten);
        let read = org.read(&mut session, &mut other, None);
        assert!(asks(&read, first, &after), "{case}: {read:?}");
    });
}

#[test]
fn a_member_who_followed_a_forged_owner_forgets_it_and_confirms_the_real_one() {
    a_member_recovers_from(0);
}

#[test]
fn a_member_who_accepted_a_forged_policy_version_forgets_it_and_confirms_the_real_one() {
    a_member_recovers_from(1);
}

#[test]
fn a_member_who_followed_a_hidden_owner_change_forgets_it_and_confirms_the_real_one() {
    a_member_recovers_from(2);
}

fn an_owner_restarts_after_forgetting(with_key: bool) {
    both(|h| {
        let mut session = h.session();
        let mut org = match with_key {
            true => Org::new(h, &mut session),
            false => Org::without_key(h, &mut session),
        };
        let id = org.id;
        let mut behind = org.member(h, &mut session);
        let mut ahead = org.member(h, &mut session);
        let before = org.published(&mut session);
        let first = before.roster.owner_key().fingerprint();
        for member in [&mut behind, &mut ahead] {
            org.check(&mut session, &mut member.dev);
        }
        rotate_keys(&mut session, &mut org.owner);
        let done = org.hand_over(&mut session);
        assert!(matches!(done, Ok(HandOver::Done(_))), "{done:?}");
        let mut second = pair(&mut session, &mut org.owner);
        org.read(&mut session, &mut second, None).unwrap();
        org.read(&mut session, &mut ahead.dev, None).unwrap();
        put_back(h, &org, &before);

        assert_eq!(org.restart(&mut session), Err(MISMATCH));
        forget(&mut org.owner, id);
        assert_eq!(
            org.hand_over(&mut session),
            Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing))
        );
        let shown = org.restart_with(&mut session, None);
        assert!(
            matches!(&shown, Ok(RestartOwner::Confirm(shown)) if shown.known_key),
            "{shown:?}"
        );
        assert!(saved(&org.owner, id).forgotten);
        let new = org.restarted(&mut session);
        let hash = org.published(&mut session).policy.hash();
        assert_eq!(org.restart(&mut session), current(new, true));

        let after = org.published(&mut session);
        let read = org.read(&mut session, &mut behind.dev, None);
        assert!(asks(&read, first, &after), "{read:?}");
        org.confirm(&mut session, &mut behind.dev, new, hash)
            .unwrap();
        for (device, own_key) in [(&mut ahead.dev, None), (&mut second, Some(new))] {
            let read = org.read(&mut session, device, None);
            if with_key {
                let lost = OrgTrustError::Rollback("organization recovery key");
                assert_eq!(read, Err(OrgError::Trust(lost)));
                forget(device, id);
                let asked = org.read(&mut session, device, None);
                assert!(
                    matches!(&asked, Err(OrgError::Trust(OrgTrustError::OwnerForgotten(asked)))
                        if asked.own_key == own_key && asked.known_recovery_key == Some(2)),
                    "{asked:?}"
                );
                org.confirm(&mut session, device, new, hash).unwrap();
            } else {
                assert_eq!(read.unwrap().roster.owner().fingerprint(), new);
            }
        }
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn an_owner_whose_handover_the_server_lost_restarts_after_forgetting() {
    an_owner_restarts_after_forgetting(false);
}

#[test]
fn a_recovery_key_in_the_lost_handover_makes_the_other_devices_forget_too() {
    an_owner_restarts_after_forgetting(true);
}

#[test]
fn a_key_change_after_forgetting_neither_trusts_the_organization_nor_loses_the_old_key() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::new(h, &mut session);
        let id = org.id;
        org.check_own(&mut session);
        let before = org.published(&mut session);
        let first = before.roster.owner_key().fingerprint();
        forget(&mut org.owner, id);
        rotate_keys(&mut session, &mut org.owner);
        rotate_keys(&mut session, &mut org.owner);
        reopen(&mut org.owner);
        assert!(saved(&org.owner, id).forgotten);
        let refused = org.hand_over(&mut session);
        assert!(forgotten(&refused), "{refused:?}");
        let refused = org.restart(&mut session);
        assert!(forgotten(&refused), "{refused:?}");
        assert_eq!((key_changes(h), events_of(h, RESTARTED)), (0, 0));

        let confirmed = session.confirm_org_owner(
            &org.owner.client,
            &mut org.owner.store,
            id,
            first,
            before.policy.hash(),
        );
        assert_eq!(confirmed.unwrap().unwrap().handover, OwnerHandover::Due);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
        assert_eq!(key_changes(h), 2);
        let newest = org.published(&mut session).roster.owner_key().fingerprint();
        let keys = org.owner.store.identity_keys().unwrap();
        assert_eq!(newest, fingerprint(&keys));
    });
}

#[test]
fn a_false_restart_the_server_refused_does_not_cost_the_owner_the_replaced_key() {
    both(|h| {
        let mut session = h.session();
        let mut org = Org::without_key(h, &mut session);
        let id = org.id;
        org.check_own(&mut session);
        let before = org.published(&mut session);
        let first = before.roster.owner_key().fingerprint();
        rotate_keys(&mut session, &mut org.owner);
        forget(&mut org.owner, id);

        let foreign = IdentityKeys::generate().unwrap();
        let account = obsidian_account::AccountId(org.owner.client.state().account().0);
        let entry = DirectoryEntry::first(account, &foreign);
        let signer = (&foreign, &entry);
        let shown = Published {
            roster: OrgRoster::create(id, "Acme", signer).unwrap(),
            policy: OrgPolicy::sign(id, 1, LOOSER, signer).unwrap(),
            statement: None,
        };
        let mut hostile = serving(h, &shown);
        let sent = org.restart_with(&mut hostile, Some(shown.policy.hash()));
        assert!(matches!(sent, Err(OrgError::Session(_))), "{sent:?}");
        let unsent = saved(&org.owner, id);
        assert!(unsent.signed_restart.is_some() && !unsent.owner_compared);
        rotate_keys(&mut hostile, &mut org.owner);
        reopen(&mut org.owner);

        forget(&mut org.owner, id);
        let confirmed = session.confirm_org_owner(
            &org.owner.client,
            &mut org.owner.store,
            id,
            first,
            before.policy.hash(),
        );
        assert_eq!(confirmed.unwrap().unwrap().handover, OwnerHandover::Due);
        assert!(matches!(org.hand_over(&mut session), Ok(HandOver::Done(_))));
    });
}
