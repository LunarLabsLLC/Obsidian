use super::*;
use crate::store::BOUND_SLOTS;

impl Org {
    fn forgotten(&self, before: &OrgPin, key: Option<u64>) -> Result<OrgView, OrgTrustError> {
        self.forgotten_with(before, key, None)
    }

    fn forgotten_with(
        &self,
        before: &OrgPin,
        recovery_key: Option<u64>,
        own_key: Option<Fingerprint>,
    ) -> Result<OrgView, OrgTrustError> {
        Err(OrgTrustError::OwnerForgotten(ForgottenOwner {
            own_key,
            known_policy: before.policy.0,
            known_recovery_key: before.recovery_key.map(|(seq, _)| seq),
            policy: (self.policy.seq(), self.policy.hash()),
            rules: self.policy.rules(),
            recovery_key,
        }))
    }

    fn state(&self) -> (OrgRoster, OrgPolicy) {
        (self.roster.clone(), self.policy.clone())
    }

    fn handed_to(&self, next: &IdentityKeys, carried: bool) -> (OrgOwnerHandover, OrgRoster) {
        let PublishedOrgRecoveryKey::Signed(held) = self.signed(1) else {
            unreachable!()
        };
        let (held, key) = match carried {
            true => (Some(&held), Some(held.key())),
            false => (None, None),
        };
        let signers = (&self.keys, next);
        let handover =
            OrgOwnerHandover::sign(&self.roster, &self.policy, held, key, signers).unwrap();
        let roster = self.roster.hand_over(&self.policy, held, &handover);
        (handover, roster.unwrap())
    }
}

fn pin(store: &VaultStore) -> OrgPin {
    pins(store)
        .into_iter()
        .find(|pin| pin.org == ORG)
        .expect("the organization is saved")
}

fn forget(store: &mut VaultStore) -> OrgPin {
    let before = pin(store);
    let state = store.saved_org(ORG).unwrap().unwrap().state;
    store.forget_org(ORG, state).unwrap();
    before
}

fn reopened(store: VaultStore, fixture: &Fixture, key: &FixedKey) -> VaultStore {
    drop(store);
    VaultStore::unlock(&fixture.path, Unlock::Device(key)).unwrap()
}

fn slots(store: &VaultStore) -> Vec<Option<Vec<u8>>> {
    BOUND_SLOTS
        .iter()
        .filter(|name| **name != ORG_PINS_SLOT)
        .map(|name| db::slot(&store.connection, name).unwrap())
        .collect()
}

const MISMATCH: OrgTrustError = OrgTrustError::OwnerMismatch;

#[test]
fn a_forgotten_organization_needs_the_newest_fingerprint_and_its_rules_also_after_reopening() {
    let key = FixedKey::fixed();
    let mut org = Org::owned_by(1);
    let first = org.fingerprint();
    let (fixture, mut member) = known_member(&key, &org);
    org.hand_over(1);
    let second = org.fingerprint();
    let current = Some(org.signed(2));
    let hash = org.policy.hash();
    org.confirm(&mut member, second, hash, current.clone())
        .unwrap();
    let trusted = pin(&member);

    let shown = member.saved_org(ORG).unwrap().unwrap();
    assert_eq!(
        (shown.owner, shown.owner_compared, shown.policy),
        (second, true, 2)
    );
    assert_eq!(
        (shown.recovery_key, shown.forgotten),
        (trusted.recovery_key, false)
    );
    assert_eq!((shown.signed_handover, shown.signed_restart), (None, None));
    let elsewhere = OrgId([9; ID_LEN]);
    assert_eq!(member.saved_org(elsewhere), Ok(None));
    assert_eq!(
        member.forget_org(elsewhere, shown.state),
        Err(VaultError::NotFound)
    );
    assert_eq!(member.forget_org(ORG, [0; KEY_LEN]), Err(VaultError::Stale));
    assert_eq!(pin(&member), trusted);

    forget(&mut member);
    let stranger = Org::owned_by(1).fingerprint();
    for _ in 0..2 {
        member = reopened(member, &fixture, &key);
        let asked = org.forgotten(&trusted, Some(2));
        for given in [None, Some(second)] {
            assert_eq!(org.receive(&mut member, given, current.clone()), asked);
        }
        for wrong in [first, stranger] {
            assert_eq!(
                org.receive(&mut member, Some(wrong), current.clone()),
                Err(MISMATCH)
            );
            assert_eq!(
                org.confirm(&mut member, wrong, hash, current.clone()),
                Err(MISMATCH)
            );
        }
        for other in [[0; KEY_LEN], shown.state] {
            assert_eq!(
                org.confirm(&mut member, second, other, current.clone()),
                asked
            );
        }
        let saved = member.saved_org(ORG).unwrap().unwrap();
        assert!(saved.forgotten);
        assert_eq!((saved.owner, saved.policy), (second, 2));
    }
    let view = org
        .confirm(&mut member, second, hash, current.clone())
        .unwrap();
    assert!(view.owner_compared && view.first_seen);
    assert_eq!((view.replaced_owner, view.restarted), (None, false));
    assert_eq!(pin(&member), trusted);
    assert!(!org.receive(&mut member, None, current).unwrap().first_seen);
}

#[test]
fn a_change_after_the_state_was_shown_and_a_failed_write_forget_nothing() {
    let key = FixedKey::fixed();
    let mut org = Org::owned_by(1);
    let (fixture, mut member) = known_member(&key, &org);
    let shown = member.saved_org(ORG).unwrap().unwrap().state;
    org.policy = org.next_policy();
    org.receive(&mut member, None, Some(org.signed(1))).unwrap();
    let before = pin(&member);
    assert_eq!(member.forget_org(ORG, shown), Err(VaultError::Stale));

    let state = member.saved_org(ORG).unwrap().unwrap().state;
    member.read_only = Some(VaultError::NotEnrolled);
    assert_eq!(member.forget_org(ORG, state), Err(VaultError::NotEnrolled));
    let mut member = reopened(member, &fixture, &key);
    assert_eq!(pin(&member), before);
    org.receive(&mut member, None, Some(org.signed(1))).unwrap();
}

#[test]
fn forgetting_one_organization_leaves_the_rest_of_the_vault_alone() {
    let key = FixedKey::fixed();
    let org = Org::owned_by(1);
    let (_fixture, mut member) = known_member(&key, &org);
    let elsewhere = OrgId([9; ID_LEN]);
    let owner = (&org.keys, &org.entry);
    let roster = OrgRoster::create(elsewhere, "Other", owner).unwrap();
    let policy = OrgPolicy::sign(elsewhere, 1, RULES, owner).unwrap();
    let receive = |member: &mut VaultStore, given| {
        member.receive_org(elsewhere, given, &roster, policy.clone(), None)
    };
    receive(&mut member, Some(org.fingerprint())).unwrap();
    let other = |member: &VaultStore| pins(member).into_iter().find(|pin| pin.org == elsewhere);
    let before = (slots(&member), other(&member));
    forget(&mut member);
    assert_eq!((slots(&member), other(&member)), before);
    assert!(receive(&mut member, None).unwrap().owner_compared);
}

#[test]
fn a_member_who_followed_a_forged_handover_confirms_the_real_restart() {
    let key = FixedKey::fixed();
    let mut org = Org::owned_by(1);
    let first = org.fingerprint();
    let (_fixture, mut member) = known_member(&key, &org);
    let thief = IdentityKeys::generate().unwrap();
    let (forged, fork) = org.handed_to(&thief, false);
    let thief = forged.entry().fingerprint();
    let follow = |member: &mut VaultStore, given| {
        member.receive_org(ORG, given, &fork, forged.policy().clone(), None)
    };
    assert!(!follow(&mut member, None).unwrap().owner_compared);
    let new = org.restart(Some(&org.ork.public().clone()));
    let hash = org.policy.hash();
    assert_eq!(org.confirm(&mut member, new, hash, None), Err(MISMATCH));

    assert!(!member.saved_org(ORG).unwrap().unwrap().owner_compared);
    let before = forget(&mut member);
    assert_eq!(before.owner_fp, thief);
    for wrong in [first, thief] {
        assert_eq!(org.confirm(&mut member, wrong, hash, None), Err(MISMATCH));
    }
    for given in [first, new] {
        assert_eq!(follow(&mut member, Some(given)), Err(MISMATCH));
        let typed = (given, forged.policy().hash());
        let forged = member.confirm_org_owner(ORG, typed, &fork, forged.policy().clone(), None);
        assert_eq!(forged, Err(MISMATCH));
    }
    org.confirm(&mut member, new, hash, None).unwrap();
    assert_eq!((pin(&member).owner_fp, pin(&member).followed), (new, false));
    assert_eq!(follow(&mut member, None), Err(MISMATCH));
}

#[test]
fn a_member_who_accepted_a_forged_policy_version_confirms_the_real_policy() {
    let key = FixedKey::fixed();
    let mut org = Org::owned_by(1);
    let (_fixture, mut member) = known_member(&key, &org);
    let signer = (&org.keys, &org.entry);
    let forged = OrgPolicy::sign_update(ORG, u64::MAX, [7; KEY_LEN], RULES, signer).unwrap();
    member
        .receive_org(ORG, None, &org.roster, forged, Some(org.signed(1)))
        .unwrap();
    let new = org.restart(Some(&org.ork.public().clone()));
    let hash = org.policy.hash();
    assert_eq!(
        org.confirm(&mut member, new, hash, None),
        Err(POLICY_ROLLBACK)
    );
    let before = forget(&mut member);
    assert_eq!(before.policy.0, u64::MAX);
    assert_eq!(
        org.receive(&mut member, None, None),
        org.forgotten(&before, None)
    );
    org.confirm(&mut member, new, hash, None).unwrap();
    let older = pin(&member);
    assert_eq!(older.policy.0, org.policy.seq());
    let (roster, policy) = org.state();
    org.policy = org.next_policy();
    org.receive(&mut member, None, None).unwrap();
    assert_eq!(
        member.receive_org(ORG, None, &roster, policy, None),
        Err(POLICY_ROLLBACK)
    );
}

#[test]
fn a_member_who_followed_a_withheld_handover_confirms_the_restart_to_the_same_key() {
    let key = FixedKey::fixed();
    let mut org = Org::owned_by(1);
    let (_fixture, mut member) = known_member(&key, &org);
    let next = IdentityKeys::generate().unwrap();
    let (handover, handed) = org.handed_to(&next, true);
    let carried = handover
        .recovery_key()
        .cloned()
        .map(PublishedOrgRecoveryKey::Signed);
    member
        .receive_org(ORG, None, &handed, handover.policy().clone(), carried)
        .unwrap();
    let ork = org.ork.public().clone();
    let restart = OrgOwnerRestart::sign(&org.roster, &org.policy, Some(&ork), &next).unwrap();
    org.follow_restart(&restart, Some(&ork));
    let (new, hash) = (org.fingerprint(), org.policy.hash());
    assert_eq!(org.confirm(&mut member, new, hash, None), Err(KEY_ROLLBACK));
    forget(&mut member);
    let view = org.confirm(&mut member, new, hash, None).unwrap();
    assert_eq!(view.recovery_key, OrgRecoveryKeyTrust::Missing);
}

#[test]
fn an_owner_whose_server_lost_the_handover_restarts_after_forgetting() {
    let key = FixedKey::fixed();
    let (fixture, mut owner, recovery_key, mut org) = owner(&key);
    org.receive(&mut owner, None, None).unwrap();
    let lost = org.state();
    let first = org.fingerprint();
    rotate(&mut owner, &key, &recovery_key);
    let handover = sign(&mut owner, &org, None).unwrap().unwrap();
    org.roster = org.roster.hand_over(&org.policy, None, &handover).unwrap();
    org.policy = handover.policy().clone();
    org.receive(&mut owner, None, None).unwrap();
    assert!(owner.held_identity(first).unwrap().is_none());
    (org.roster, org.policy) = lost;
    let confirmed = Some(org.policy.hash());
    assert_eq!(org.sign_restart(&mut owner, None, confirmed), Err(MISMATCH));

    forget(&mut owner);
    let mut owner = reopened(owner, &fixture, &key);
    assert_eq!(
        org.receive(&mut owner, None, None),
        Err(OrgTrustError::OwnerKeyMissing)
    );
    assert_eq!(
        org.sign_restart(&mut owner, None, None),
        Ok(OwnerRestart::Unconfirmed { known_key: true })
    );
    assert!(pin(&owner).forgotten);
    let restart = org.restarted_by(&mut owner, None);
    assert_eq!(restart.entry().fingerprint(), own_fingerprint(&owner));
    let mut owner = reopened(owner, &fixture, &key);
    assert_eq!(org.restarted_by(&mut owner, None), restart);
    org.follow_restart(&restart, None);
    let view = org.receive(&mut owner, None, None).unwrap();
    assert!(view.owner_compared && view.policy_confirmed);
}

#[test]
fn an_owner_who_forgets_keeps_the_replaced_key_and_the_signed_handover() {
    let key = FixedKey::fixed();
    let (fixture, mut owner, recovery_key, mut org) = owner(&key);
    let held = org.signed(1);
    org.receive(&mut owner, None, Some(held.clone())).unwrap();
    rotate(&mut owner, &key, &recovery_key);
    let first = org.fingerprint();
    let signed = sign(&mut owner, &org, Some(&held)).unwrap().unwrap();
    let before = forget(&mut owner);
    let saved = owner.saved_org(ORG).unwrap().unwrap();
    assert_eq!(saved.signed_handover, Some(signed.entry().fingerprint()));
    rotate(&mut owner, &key, &recovery_key);
    owner.keep_replaced_keys(false).unwrap();
    rotate(&mut owner, &key, &recovery_key);
    let mut owner = reopened(owner, &fixture, &key);
    for kept in [first, signed.entry().fingerprint()] {
        assert!(owner.held_identity(kept).unwrap().is_some());
    }

    assert_eq!(
        sign(&mut owner, &org, Some(&held)),
        Err(OrgTrustError::OwnerUnknown)
    );
    assert_eq!(
        org.receive(&mut owner, None, Some(held.clone())),
        org.forgotten_with(&before, Some(1), Some(first))
    );
    let hash = org.policy.hash();
    let view = org
        .confirm(&mut owner, first, hash, Some(held.clone()))
        .unwrap();
    assert!(!view.policy_confirmed);
    assert_eq!(
        view.handover,
        OwnerHandover::Signed {
            recovery_key: Some(org.ork.public().fingerprint()),
            last: false,
        }
    );
    assert_eq!(
        sign(&mut owner, &org, Some(&held)),
        Ok(Some(signed.clone()))
    );
    org.take(&signed, &held);
    assert_eq!(org.fingerprint(), signed.entry().fingerprint());
}

#[test]
fn a_signed_restart_is_sent_after_forgetting_only_when_the_rules_are_confirmed_again() {
    let key = FixedKey::fixed();
    let (_fixture, mut owner, recovery_key, mut org) = owner(&key);
    rotate(&mut owner, &key, &recovery_key);
    let restart = org.restarted_by(&mut owner, None);
    let promised = restart.entry().fingerprint();
    rotate(&mut owner, &key, &recovery_key);
    forget(&mut owner);
    let saved = owner.saved_org(ORG).unwrap().unwrap();
    assert_eq!(saved.signed_restart, Some(promised));
    assert!(!saved.owner_compared);
    assert_eq!(
        org.sign_restart(&mut owner, None, None),
        Ok(OwnerRestart::Unconfirmed { known_key: true })
    );
    assert_eq!(org.restarted_by(&mut owner, None), restart);

    forget(&mut owner);
    org.policy = org.next_policy();
    let again = org.restarted_by(&mut owner, None);
    assert_ne!(again, restart);
    assert_eq!(again.entry().fingerprint(), promised);
}

#[test]
fn a_false_organization_shown_after_forgetting_does_not_cost_the_owner_the_replaced_key() {
    let key = FixedKey::fixed();
    let (fixture, mut owner, recovery_key, org) = owner(&key);
    org.receive(&mut owner, None, None).unwrap();
    rotate(&mut owner, &key, &recovery_key);
    forget(&mut owner);
    let foreign = Org::owned_with(owner.own_account(), IdentityKeys::generate().unwrap());
    assert_eq!(
        foreign.sign_restart(&mut owner, None, None),
        Ok(OwnerRestart::Unconfirmed { known_key: false })
    );
    foreign.restarted_by(&mut owner, None);
    let mut owner = reopened(owner, &fixture, &key);
    assert_eq!(org.receive(&mut owner, None, None), Err(MISMATCH));
    forget(&mut owner);
    let (first, hash) = (org.fingerprint(), org.policy.hash());
    let view = org.confirm(&mut owner, first, hash, None).unwrap();
    assert_eq!(view.handover, OwnerHandover::Due);
    assert!(sign(&mut owner, &org, None).unwrap().is_some());
}

#[test]
fn a_version_that_does_not_know_forgotten_organizations_refuses_them_until_they_are_confirmed() {
    #[derive(Serialize, Deserialize)]
    struct OldPins {
        v: u64,
        pins: Vec<OldPin>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unlisted: bool,
    }
    #[derive(Serialize, Deserialize)]
    struct OldPin {
        org: ByteArray<ID_LEN>,
        policy: WireHead,
        owner_fp: ByteArray<FINGERPRINT_LEN>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_key: Option<WireHead>,
    }
    let key = FixedKey::fixed();
    let org = Org::owned_by(1);
    let (_fixture, mut member) = known_member(&key, &org);
    let old = |member: &VaultStore| {
        let bytes = db::slot(&member.connection, ORG_PINS_SLOT)
            .unwrap()
            .unwrap();
        decode_canonical::<OldPins>(&bytes, MAX_PINS_LEN).map(|old| old.pins.len())
    };
    assert_eq!(old(&member), Ok(1));
    forget(&mut member);
    assert_eq!(old(&member), Err(VaultError::NonCanonical));
    let hash = org.policy.hash();
    org.confirm(&mut member, org.fingerprint(), hash, Some(org.signed(1)))
        .unwrap();
    assert_eq!(old(&member), Ok(1));
}
