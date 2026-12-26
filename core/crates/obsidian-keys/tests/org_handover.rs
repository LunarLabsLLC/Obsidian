mod support;

use ciborium::Value;
use obsidian_account::AccountId;
use obsidian_crypto::CryptoError;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, KeyError, MAX_ORG_OWNER_HANDOVERS, OrgCreation, OrgId,
    OrgOwnerHandover, OrgPolicy, OrgRecoveryKey, OrgRecoveryKeyStatement, OrgRoster, Pin,
    PolicyRules, Trust,
};
use support::Person;

const ORG: OrgId = OrgId([0x0a; 16]);
const RULES: PolicyRules = PolicyRules {
    mfa_required: true,
    external_sharing: false,
};
const LOOSER: PolicyRules = PolicyRules {
    mfa_required: false,
    external_sharing: true,
};

struct Org {
    keys: IdentityKeys,
    roster: OrgRoster,
    policy: OrgPolicy,
    recovery_key: Option<OrgRecoveryKeyStatement>,
}

impl Org {
    fn new(owner: Person) -> Self {
        let signer = (&owner.keys, &owner.entry);
        let ork = OrgRecoveryKey::generate(ORG).unwrap();
        Self {
            roster: OrgRoster::create(ORG, "Acme", signer).unwrap(),
            policy: OrgPolicy::sign(ORG, 1, RULES, signer).unwrap(),
            recovery_key: Some(OrgRecoveryKeyStatement::sign(ork.public(), 1, signer).unwrap()),
            keys: owner.keys,
        }
    }

    fn entry(&self) -> &DirectoryEntry {
        self.roster.owner_key()
    }

    fn pin(&self) -> Pin {
        Pin::trust_on_first_use(self.entry()).unwrap().0
    }

    fn signed(&self, next: &IdentityKeys) -> OrgOwnerHandover {
        OrgOwnerHandover::sign(
            &self.roster,
            &self.policy,
            self.recovery_key.as_ref(),
            self.recovery_key.as_ref().map(OrgRecoveryKeyStatement::key),
            (&self.keys, next),
        )
        .unwrap()
    }

    fn accept(&self, handover: &OrgOwnerHandover) -> Result<OrgRoster, KeyError> {
        self.roster
            .hand_over(&self.policy, self.recovery_key.as_ref(), handover)
    }

    fn hand_over(&mut self) {
        let next = IdentityKeys::generate().unwrap();
        let handover = OrgOwnerHandover::from_cbor(&self.signed(&next).to_cbor()).unwrap();
        self.roster = OrgRoster::from_cbor(&self.accept(&handover).unwrap().to_cbor()).unwrap();
        self.policy = handover.policy().clone();
        self.recovery_key = handover.recovery_key().cloned();
        self.keys = next;
    }
}

fn chained(roster: &OrgRoster, handovers: &[&DirectoryEntry]) -> Result<OrgRoster, KeyError> {
    let mut value: Value = ciborium::from_reader(roster.to_cbor().as_slice()).unwrap();
    let fields = value.as_map_mut().unwrap();
    fields.retain(|(key, _)| key.as_text() != Some("handovers"));
    fields.push((
        "handovers".into(),
        Value::Array(
            handovers
                .iter()
                .map(|entry| Value::Bytes(entry.to_cbor()))
                .collect(),
        ),
    ));
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).unwrap();
    OrgRoster::from_cbor(&bytes)
}

fn assembled(
    entry: &DirectoryEntry,
    policy: &OrgPolicy,
    recovery_key: Option<&OrgRecoveryKeyStatement>,
) -> OrgOwnerHandover {
    let bytes = |bytes: Vec<u8>| Value::Bytes(bytes);
    let mut fields = vec![
        ("v".into(), 1.into()),
        ("entry".into(), bytes(entry.to_cbor())),
        ("policy".into(), bytes(policy.to_cbor())),
    ];
    if let Some(statement) = recovery_key {
        fields.push(("recovery_key".into(), bytes(statement.to_cbor())));
    }
    let mut encoded = Vec::new();
    ciborium::into_writer(&Value::Map(fields), &mut encoded).unwrap();
    OrgOwnerHandover::from_cbor(&encoded).unwrap()
}

#[test]
fn a_handover_moves_a_pin_to_the_new_key_and_keeps_rules_and_recovery_key() {
    let mut org = Org::new(Person::new(1));
    let before = (org.pin(), org.policy.clone(), org.recovery_key.clone());
    let first = org.entry().fingerprint();
    org.hand_over();
    let verified = org.roster.verify(ORG, &before.0).unwrap();
    assert_eq!(verified.trust(), Trust::Rotated);
    assert_eq!(verified.owner().fingerprint(), org.entry().fingerprint());
    assert_ne!(org.entry().fingerprint(), first);
    assert_eq!(org.entry().previous(), Some(first));
    assert_eq!(org.policy.verify(&verified).unwrap(), RULES);
    assert_eq!(org.policy.seq(), 2);
    assert_eq!(org.policy.prev_hash(), Some(before.1.hash()));
    let (held, renewed) = (before.2.unwrap(), org.recovery_key.clone().unwrap());
    assert_eq!(renewed.key(), held.key());
    assert_eq!(renewed.seq(), 2);
    assert!(renewed.verify(&verified).is_ok());
    let again = org.roster.verify(ORG, &verified.owner_pin()).unwrap();
    assert_eq!(again.trust(), Trust::Pinned);
}

#[test]
fn a_pin_that_missed_several_handovers_follows_all_of_them_at_once() {
    let mut org = Org::new(Person::new(1));
    let (pin, first) = (org.pin(), org.entry().fingerprint());
    org.hand_over();
    let second = org.entry().fingerprint();
    org.hand_over();
    org.hand_over();
    let verified = org.roster.verify(ORG, &pin).unwrap();
    assert_eq!(verified.owner().fingerprint(), org.entry().fingerprint());
    assert_eq!(verified.owner().seq(), 4);
    for known in [first, second, org.entry().fingerprint()] {
        assert!(org.roster.names_owner_key(known));
        let given = org.roster.verify_out_of_band(ORG, &known).unwrap();
        assert_eq!(given.owner().fingerprint(), org.entry().fingerprint());
    }
    let stranger = Person::new(2).entry.fingerprint();
    assert!(!org.roster.names_owner_key(stranger));
    assert_eq!(
        org.roster.verify_out_of_band(ORG, &stranger).err(),
        Some(KeyError::KeyChanged)
    );
}

#[test]
fn nothing_signed_by_a_replaced_key_counts_after_the_handover() {
    let org = Org::new(Person::new(1));
    let handover = org.signed(&IdentityKeys::generate().unwrap());
    let after = org.accept(&handover).unwrap();
    let signer = (&org.keys, org.entry());
    let late = handover.policy().advance(LOOSER, signer).unwrap();
    assert_eq!(
        after.admits_policy(&late).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        after.admits_policy_update(handover.policy(), &late).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        after.admits_policy(&org.policy).err(),
        Some(KeyError::WrongSender)
    );
    let swapped = OrgRecoveryKey::generate(ORG).unwrap();
    let late = OrgRecoveryKeyStatement::sign(swapped.public(), 3, signer).unwrap();
    assert_eq!(
        after.admits_recovery_key(&late).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        after
            .admits_recovery_key(org.recovery_key.as_ref().unwrap())
            .err(),
        Some(KeyError::WrongSender)
    );
    let verified = after.verify(ORG, &org.pin()).unwrap();
    assert_eq!(late.verify(&verified).err(), Some(KeyError::WrongSender));
    assert_eq!(
        org.roster.admits_policy(handover.policy()).err(),
        Some(KeyError::WrongSender)
    );
}

#[test]
fn a_second_handover_from_the_same_key_forks_and_is_refused() {
    let mut org = Org::new(Person::new(1));
    let first = org.roster.clone();
    let pin = org.pin();
    let other = first
        .owner_key()
        .rotate(&org.keys, &IdentityKeys::generate().unwrap())
        .unwrap();
    let fork = chained(&first, &[&other]).unwrap();
    org.hand_over();
    let followed = org.roster.verify(ORG, &pin).unwrap().owner_pin();
    assert_eq!(
        fork.verify(ORG, &followed).err(),
        Some(KeyError::KeyChanged)
    );
    assert_eq!(
        first.verify(ORG, &followed).err(),
        Some(KeyError::StaleDirectory)
    );
    let fork_again = other
        .rotate(&org.keys, &IdentityKeys::generate().unwrap())
        .err();
    assert_eq!(fork_again, Some(KeyError::WrongKey));
    let late = assembled(&other, &org.policy, None);
    assert_eq!(
        org.roster.hand_over(&org.policy, None, &late).err(),
        Some(KeyError::KeyChanged)
    );
}

#[test]
fn a_chain_with_gaps_repeats_or_foreign_links_is_refused() {
    let org = Org::new(Person::new(1));
    let a = org.entry().clone();
    let (b_keys, c_keys) = (
        IdentityKeys::generate().unwrap(),
        IdentityKeys::generate().unwrap(),
    );
    let b = a.rotate(&org.keys, &b_keys).unwrap();
    let c = b.rotate(&b_keys, &c_keys).unwrap();
    let back = b.rotate(&b_keys, &org.keys).unwrap();
    assert_eq!(chained(&org.roster, &[&b, &c]).unwrap().owner_key(), &c);
    let impostor = IdentityKeys::generate().unwrap();
    let unlinked = DirectoryEntry::first(a.account(), &impostor)
        .rotate(&impostor, &c_keys)
        .unwrap();
    let beside = DirectoryEntry::first(a.account(), &impostor);
    let elsewhere = DirectoryEntry::first(AccountId([9; 16]), &impostor)
        .rotate(&impostor, &c_keys)
        .unwrap();
    for (chain, error) in [
        (vec![&c], KeyError::KeyChanged),
        (vec![&c, &b], KeyError::KeyChanged),
        (vec![&b, &b], KeyError::KeyChanged),
        (vec![&unlinked], KeyError::KeyChanged),
        (vec![&elsewhere], KeyError::AccountMismatch),
        (vec![&a], KeyError::Malformed),
        (vec![&b, &a], KeyError::Malformed),
        (vec![&beside, &b], KeyError::Malformed),
        (vec![&b, &back], KeyError::Malformed),
    ] {
        assert_eq!(chained(&org.roster, &chain).err(), Some(error));
    }
    assert_eq!(
        chained(&org.roster, &[]).err(),
        Some(KeyError::NonCanonical)
    );
}

#[test]
fn a_tampered_continuity_signature_breaks_the_chain() {
    let org = Org::new(Person::new(1));
    let next = org
        .entry()
        .rotate(&org.keys, &IdentityKeys::generate().unwrap())
        .unwrap();
    let mut value: Value = ciborium::from_reader(next.to_cbor().as_slice()).unwrap();
    for (key, field) in value.as_map_mut().unwrap() {
        if key.as_text() == Some("cont") {
            field.as_bytes_mut().unwrap()[0] ^= 1;
        }
    }
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).unwrap();
    let tampered = DirectoryEntry::from_cbor(&bytes).unwrap();
    assert_eq!(
        chained(&org.roster, &[&tampered]).err(),
        Some(KeyError::KeyChanged)
    );
}

#[test]
fn a_handover_may_not_change_the_rules_or_skip_a_policy() {
    let org = Org::new(Person::new(1));
    let next = IdentityKeys::generate().unwrap();
    let handover = org.signed(&next);
    let (entry, signer) = (handover.entry(), (&next, handover.entry()));
    let renewed = handover.recovery_key();
    let with = |policy: &OrgPolicy| org.accept(&assembled(entry, policy, renewed)).err();
    let looser = org.policy.advance(LOOSER, signer).unwrap();
    assert_eq!(with(&looser), Some(KeyError::PolicyMismatch));
    let skipped = OrgPolicy::sign_update(ORG, 3, org.policy.hash(), RULES, signer).unwrap();
    assert_eq!(with(&skipped), Some(KeyError::PolicyOutOfOrder));
    let unbound = OrgPolicy::sign_update(ORG, 2, [9; 32], RULES, signer).unwrap();
    assert_eq!(with(&unbound), Some(KeyError::PolicyOutOfOrder));
    assert_eq!(with(&org.policy), Some(KeyError::WrongSender));
    let by_old = org.policy.advance(RULES, (&org.keys, org.entry())).unwrap();
    assert_eq!(with(&by_old), Some(KeyError::WrongSender));
    assert!(org.accept(&handover).is_ok());
    let stranger = Person::new(2);
    let foreign = OrgPolicy::sign(ORG, 1, RULES, (&stranger.keys, &stranger.entry)).unwrap();
    let onto_foreign = assembled(entry, &foreign.advance(RULES, signer).unwrap(), renewed);
    assert_eq!(
        org.roster
            .hand_over(&foreign, org.recovery_key.as_ref(), &onto_foreign)
            .err(),
        Some(KeyError::WrongSender)
    );
    let later = org
        .policy
        .advance(LOOSER, (&org.keys, org.entry()))
        .unwrap();
    assert_eq!(
        org.roster
            .hand_over(&later, org.recovery_key.as_ref(), &handover)
            .err(),
        Some(KeyError::StalePolicy)
    );
}

#[test]
fn a_handover_carries_the_next_version_of_the_same_another_or_no_recovery_key() {
    let org = Org::new(Person::new(1));
    let next = IdentityKeys::generate().unwrap();
    let handover = org.signed(&next);
    let (entry, policy) = (handover.entry(), handover.policy());
    let signer = (&next, entry);
    let held = org.recovery_key.as_ref().unwrap();
    let with = |statement: Option<&OrgRecoveryKeyStatement>| {
        org.accept(&assembled(entry, policy, statement)).err()
    };
    assert_eq!(with(None), None);
    let another = OrgRecoveryKey::generate(ORG).unwrap();
    for key in [held.key(), another.public()] {
        for (seq, refusal) in [
            (1, Some(KeyError::WrongKey)),
            (2, None),
            (3, Some(KeyError::WrongKey)),
            (u64::MAX, Some(KeyError::WrongKey)),
        ] {
            let carried = OrgRecoveryKeyStatement::sign(key, seq, signer).unwrap();
            assert_eq!(with(Some(&carried)), refusal);
        }
    }
    let by_old = OrgRecoveryKeyStatement::sign(held.key(), 2, (&org.keys, org.entry())).unwrap();
    assert_eq!(with(Some(&by_old)), Some(KeyError::WrongSender));
    assert_eq!(
        org.roster.hand_over(&org.policy, None, &handover).err(),
        Some(KeyError::WrongKey)
    );
    let stranger = Person::new(2);
    let foreign =
        OrgRecoveryKeyStatement::sign(held.key(), 1, (&stranger.keys, &stranger.entry)).unwrap();
    assert_eq!(
        org.roster
            .hand_over(&org.policy, Some(&foreign), &handover)
            .err(),
        Some(KeyError::WrongSender)
    );
    let elsewhere = OrgRecoveryKey::generate(OrgId([0x0b; 16])).unwrap();
    let elsewhere = OrgRecoveryKeyStatement::sign(elsewhere.public(), 2, signer).unwrap();
    assert_eq!(with(Some(&elsewhere)), Some(KeyError::WrongOrganization));
}

#[test]
fn a_first_recovery_key_starts_at_one_and_a_key_at_the_last_version_can_only_be_dropped() {
    let mut org = Org::new(Person::new(1));
    let next = IdentityKeys::generate().unwrap();
    let ork = OrgRecoveryKey::generate(ORG).unwrap();
    let top =
        OrgRecoveryKeyStatement::sign(ork.public(), u64::MAX, (&org.keys, org.entry())).unwrap();
    let sign = |held: Option<&OrgRecoveryKeyStatement>, carried| {
        OrgOwnerHandover::sign(&org.roster, &org.policy, held, carried, (&org.keys, &next))
    };
    let first = sign(None, Some(ork.public())).unwrap();
    assert_eq!(first.recovery_key().unwrap().seq(), 1);
    assert_eq!(
        sign(Some(&top), Some(ork.public())).err(),
        Some(KeyError::Malformed)
    );
    let dropped = sign(Some(&top), None).unwrap();
    assert_eq!(dropped.recovery_key(), None);
    org.recovery_key = Some(top);
    assert!(org.accept(&dropped).is_ok());
}

#[test]
fn only_the_current_owner_key_signs_a_handover() {
    let org = Org::new(Person::new(1));
    let next = IdentityKeys::generate().unwrap();
    let stranger = IdentityKeys::generate().unwrap();
    let handover = org.signed(&next);
    let sign = |roster: &OrgRoster, from: &OrgOwnerHandover, current, next| {
        let held = from.recovery_key();
        let carried = held.map(OrgRecoveryKeyStatement::key);
        OrgOwnerHandover::sign(roster, from.policy(), held, carried, (current, next)).err()
    };
    let first = |current, next| {
        OrgOwnerHandover::sign(&org.roster, &org.policy, None, None, (current, next)).err()
    };
    assert_eq!(first(&stranger, &next), Some(KeyError::WrongKey));
    assert_eq!(first(&org.keys, &org.keys), Some(KeyError::Malformed));
    let after = org.accept(&handover).unwrap();
    assert_eq!(
        sign(&after, &handover, &org.keys, &stranger),
        Some(KeyError::WrongKey)
    );
    assert_eq!(sign(&after, &handover, &next, &stranger), None);
}

#[test]
fn a_roster_without_handovers_keeps_its_released_bytes() {
    let org = Org::new(Person::new(1));
    let bytes = org.roster.to_cbor();
    let value: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
    let names: Vec<_> = value
        .as_map()
        .unwrap()
        .iter()
        .map(|(key, _)| key.as_text().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["v", "owner", "genesis"]);
    assert_eq!(OrgRoster::from_cbor(&bytes).unwrap().to_cbor(), bytes);
}

#[test]
fn an_organization_is_not_created_with_a_chain() {
    let mut org = Org::new(Person::new(1));
    org.hand_over();
    let first = OrgPolicy::sign(ORG, 1, RULES, (&org.keys, org.entry())).unwrap();
    assert_eq!(
        OrgCreation::new(org.roster, first).err(),
        Some(KeyError::Malformed)
    );
}

#[test]
fn a_chain_ends_at_the_cap() {
    let org = Org::new(Person::new(1));
    let mut entries: Vec<DirectoryEntry> = Vec::new();
    let mut keys = org.keys;
    for _ in 0..=MAX_ORG_OWNER_HANDOVERS {
        let next = IdentityKeys::generate().unwrap();
        let entry = entries
            .last()
            .unwrap_or(org.roster.owner_key())
            .rotate(&keys, &next)
            .unwrap();
        entries.push(entry);
        keys = next;
    }
    let all: Vec<_> = entries.iter().collect();
    assert_eq!(chained(&org.roster, &all).err(), Some(KeyError::TooLarge));
    let full = chained(&org.roster, &all[..MAX_ORG_OWNER_HANDOVERS]).unwrap();
    assert_eq!(full.owner_key().seq(), 256);
    assert_eq!(OrgRoster::from_cbor(&full.to_cbor()).unwrap(), full);
}

#[test]
fn a_handover_with_a_tampered_or_padded_encoding_is_refused() {
    let org = Org::new(Person::new(1));
    let handover = org.signed(&IdentityKeys::generate().unwrap());
    let bytes = handover.to_cbor();
    assert_eq!(OrgOwnerHandover::from_cbor(&bytes).unwrap(), handover);
    let mut padded = bytes.clone();
    padded.push(0);
    assert!(OrgOwnerHandover::from_cbor(&padded).is_err());
    assert_eq!(
        OrgOwnerHandover::from_cbor(&vec![0; 9000]).err(),
        Some(KeyError::TooLarge)
    );
    let at = bytes
        .windows(16)
        .position(|window| window == [1; 16])
        .unwrap();
    let mut moved = bytes;
    moved[at] = 2;
    assert_eq!(
        OrgOwnerHandover::from_cbor(&moved).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
}
