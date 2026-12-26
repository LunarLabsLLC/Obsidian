mod support;

use ciborium::Value;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, KeyError, MAX_ORG_OWNER_HANDOVERS, MAX_ORG_OWNER_RESTARTS,
    OrgCreation, OrgId, OrgOwnerHandover, OrgOwnerRestart, OrgPolicy, OrgRecoveryKey,
    OrgRecoveryKeyStatement, OrgRecoveryPublic, OrgRoster, Pin, PolicyRules, Trust,
};
use support::Person;

const ORG: OrgId = OrgId([0x0a; 16]);
const RULES: PolicyRules = PolicyRules {
    mfa_required: true,
    external_sharing: false,
};

struct Org {
    keys: IdentityKeys,
    roster: OrgRoster,
    policy: OrgPolicy,
    ork: Option<OrgRecoveryPublic>,
}

impl Org {
    fn new(org: OrgId) -> Self {
        let owner = Person::new(1);
        let signer = (&owner.keys, &owner.entry);
        Self {
            roster: OrgRoster::create(org, "Acme", signer).unwrap(),
            policy: OrgPolicy::sign(org, 1, RULES, signer).unwrap(),
            ork: Some(OrgRecoveryKey::generate(org).unwrap().public().clone()),
            keys: owner.keys,
        }
    }

    fn fingerprint(&self) -> obsidian_keys::Fingerprint {
        self.roster.owner_key().fingerprint()
    }

    fn pin(&self) -> Pin {
        Pin::trust_on_first_use(self.roster.owner_key()).unwrap().0
    }

    fn signed(&self, next: &IdentityKeys) -> Result<OrgOwnerRestart, KeyError> {
        OrgOwnerRestart::sign(&self.roster, &self.policy, self.ork.as_ref(), next)
    }

    fn restart(&mut self) -> OrgOwnerRestart {
        let next = IdentityKeys::generate().unwrap();
        let restart = self.signed(&next).unwrap();
        let sent = OrgOwnerRestart::from_cbor(&restart.to_cbor()).unwrap();
        assert_eq!(sent, restart);
        let roster = self
            .roster
            .restart(&self.policy, self.ork.as_ref(), &sent)
            .unwrap();
        self.roster = OrgRoster::from_cbor(&roster.to_cbor()).unwrap();
        assert_eq!(self.roster, roster);
        self.policy = sent.policy().clone();
        self.ork = None;
        self.keys = next;
        restart
    }

    fn hand_over(&mut self) -> OrgOwnerHandover {
        let next = IdentityKeys::generate().unwrap();
        let signers = (&self.keys, &next);
        let handover =
            OrgOwnerHandover::sign(&self.roster, &self.policy, None, None, signers).unwrap();
        let roster = self.roster.hand_over(&self.policy, None, &handover);
        self.roster = OrgRoster::from_cbor(&roster.unwrap().to_cbor()).unwrap();
        self.policy = handover.policy().clone();
        self.keys = next;
        handover
    }
}

fn field(encoded: &[u8], name: &str) -> Option<Value> {
    let value: Value = ciborium::from_reader(encoded).unwrap();
    let fields = value.into_map().unwrap();
    fields
        .into_iter()
        .find_map(|(key, field)| (key.as_text() == Some(name)).then_some(field))
}

#[test]
fn a_restart_moves_no_pin_and_only_the_new_fingerprint_opens_it() {
    let mut org = Org::new(ORG);
    let (old_pin, old) = (org.pin(), org.fingerprint());
    let before = org.policy.clone();
    let restart = org.restart();
    let new = org.fingerprint();
    assert_eq!(restart.entry(), org.roster.owner_key());
    assert!(restart.is_newest_in(&org.roster));
    assert_eq!(
        org.roster.verify(ORG, &old_pin).err(),
        Some(KeyError::KeyChanged)
    );
    assert!(org.roster.names_owner_key(old) && org.roster.names_owner_key(new));
    assert!(org.roster.restarted_since(old) && !org.roster.restarted_since(new));
    let stranger = Person::new(2).entry.fingerprint();
    assert!(!org.roster.restarted_since(stranger));
    for refused in [old, stranger] {
        assert_eq!(
            org.roster.verify_out_of_band(ORG, &refused).err(),
            Some(KeyError::KeyChanged)
        );
    }
    let verified = org.roster.verify_out_of_band(ORG, &new).unwrap();
    assert_eq!(verified.name(), "Acme");
    assert_eq!(org.policy.verify(&verified).unwrap(), RULES);
    assert_eq!(org.policy.seq(), 2);
    assert_eq!(org.policy.prev_hash(), Some(before.hash()));
    assert_eq!(
        org.roster.admits_policy(&before).err(),
        Some(KeyError::WrongSender)
    );
}

#[test]
fn a_restarted_owner_hands_over_and_restarts_again() {
    let mut org = Org::new(ORG);
    let first = org.fingerprint();
    org.hand_over();
    let handed = org.fingerprint();
    let restart = org.restart();
    let confirmed = org.pin();
    org.hand_over();
    org.hand_over();
    assert!(!restart.is_newest_in(&org.roster));
    let verified = org.roster.verify(ORG, &confirmed).unwrap();
    assert_eq!(verified.trust(), Trust::Rotated);
    assert_eq!(verified.owner().fingerprint(), org.fingerprint());
    org.policy.verify(&verified).unwrap();
    for replaced in [first, handed] {
        assert!(org.roster.restarted_since(replaced));
    }
    assert!(!org.roster.restarted_since(confirmed.fingerprint()));
    org.restart();
    assert!(org.roster.restarted_since(confirmed.fingerprint()));
    assert_eq!(
        org.roster.verify(ORG, &confirmed).err(),
        Some(KeyError::KeyChanged)
    );
    assert!(org.roster.verify(ORG, &org.pin()).is_ok());
}

#[test]
fn a_restart_fits_only_the_state_it_was_signed_for() {
    let org = Org::new(ORG);
    let next = IdentityKeys::generate().unwrap();
    let restart = org.signed(&next).unwrap();
    let admits = |org: &Org, ork: Option<&OrgRecoveryPublic>| {
        assert_eq!(
            restart.admitted_by(&org.roster, &org.policy, ork),
            org.roster.restart(&org.policy, ork, &restart).is_ok()
        );
        org.roster.restart(&org.policy, ork, &restart).err()
    };
    assert_eq!(admits(&org, org.ork.as_ref()), None);
    let another = OrgRecoveryKey::generate(ORG).unwrap();
    for changed in [None, Some(another.public())] {
        assert_eq!(admits(&org, changed), Some(KeyError::WrongKey));
    }

    let ork = org.ork.clone();
    let later = org
        .policy
        .advance(RULES, (&org.keys, org.roster.owner_key()));
    let moved = Org {
        policy: later.unwrap(),
        ..org
    };
    assert_eq!(
        admits(&moved, ork.as_ref()),
        Some(KeyError::PolicyOutOfOrder)
    );
    let mut handed = Org::new(ORG);
    let beside = handed.signed(&next).unwrap();
    let ork = handed.ork.clone();
    handed.hand_over();
    assert_eq!(
        handed
            .roster
            .restart(&handed.policy, ork.as_ref(), &beside)
            .err(),
        Some(KeyError::KeyChanged)
    );
    let elsewhere = Org::new(OrgId([0x0b; 16]));
    assert_eq!(
        admits(&elsewhere, elsewhere.ork.as_ref()),
        Some(KeyError::WrongOrganization)
    );
}

#[test]
fn a_repeated_or_competing_restart_is_refused() {
    let mut org = Org::new(ORG);
    let next = IdentityKeys::generate().unwrap();
    let competing = org.signed(&next).unwrap();
    let replayed = org.restart();
    for refused in [&competing, &replayed] {
        assert_eq!(
            org.roster.restart(&org.policy, None, refused).err(),
            Some(KeyError::KeyChanged)
        );
    }
    assert!(!competing.is_newest_in(&org.roster));
}

#[test]
fn a_key_the_organization_had_before_never_comes_back() {
    let mut org = Org::new(ORG);
    let first = std::mem::replace(&mut org.keys, IdentityKeys::generate().unwrap());
    let second = IdentityKeys::generate().unwrap();
    let restart = org.signed(&second).unwrap();
    org.roster = org
        .roster
        .restart(&org.policy, org.ork.as_ref(), &restart)
        .unwrap();
    org.policy = restart.policy().clone();
    org.ork = None;
    for listed in [&first, &second] {
        assert_eq!(org.signed(listed).err(), Some(KeyError::Malformed));
    }
    let back = OrgOwnerHandover::sign(&org.roster, &org.policy, None, None, (&second, &first));
    assert_eq!(back.err(), Some(KeyError::Malformed));
}

#[test]
fn the_ended_recovery_key_never_counts_again_and_a_new_one_starts_at_one() {
    let mut org = Org::new(ORG);
    let ended = org.ork.clone().unwrap();
    org.restart();
    org.hand_over();
    let verified = org.roster.verify(ORG, &org.pin()).unwrap();
    let signer = (&org.keys, org.roster.owner_key());
    let back = OrgRecoveryKeyStatement::sign(&ended, 1, signer).unwrap();
    assert_eq!(
        org.roster.admits_recovery_key(&back).err(),
        Some(KeyError::WrongKey)
    );
    assert_eq!(back.verify(&verified).err(), Some(KeyError::WrongKey));
    let fresh = OrgRecoveryKey::generate(ORG).unwrap();
    let fresh = OrgRecoveryKeyStatement::sign(fresh.public(), 1, signer).unwrap();
    assert!(org.roster.admits_recovery_key(&fresh).is_ok());
    assert!(fresh.verify(&verified).is_ok());
}

fn handed_over(roster: &OrgRoster, entries: &[DirectoryEntry]) -> Result<OrgRoster, KeyError> {
    let mut value: Value = ciborium::from_reader(roster.to_cbor().as_slice()).unwrap();
    let fields = value.as_map_mut().unwrap();
    let restarts = fields
        .iter_mut()
        .find_map(|(key, field)| (key.as_text() == Some("restarts")).then_some(field));
    let newest = restarts.unwrap().as_array_mut().unwrap().last_mut();
    let entries = entries.iter().map(|entry| Value::Bytes(entry.to_cbor()));
    newest
        .unwrap()
        .as_map_mut()
        .unwrap()
        .push(("handovers".into(), Value::Array(entries.collect())));
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).unwrap();
    OrgRoster::from_cbor(&bytes)
}

#[test]
fn restarts_and_later_keys_are_bounded_and_the_largest_roster_still_reads() {
    for restarts in [1, MAX_ORG_OWNER_RESTARTS] {
        let mut org = Org::new(ORG);
        for _ in 0..restarts {
            org.restart();
        }
        let mut entries = vec![org.roster.owner_key().clone()];
        for _ in restarts..=MAX_ORG_OWNER_HANDOVERS {
            let next = IdentityKeys::generate().unwrap();
            entries.push(entries.last().unwrap().rotate(&org.keys, &next).unwrap());
            org.keys = next;
        }
        let over = handed_over(&org.roster, &entries[1..]);
        assert_eq!(over.err(), Some(KeyError::TooLarge));
        entries.pop();
        let full = handed_over(&org.roster, &entries[1..]).unwrap();
        assert_eq!(OrgRoster::from_cbor(&full.to_cbor()).unwrap(), full);
    }
    let mut org = Org::new(ORG);
    for _ in 0..MAX_ORG_OWNER_RESTARTS {
        org.restart();
    }
    let next = IdentityKeys::generate().unwrap();
    assert_eq!(org.signed(&next).err(), Some(KeyError::TooLarge));
}

#[test]
fn a_creation_with_a_restart_is_refused() {
    let mut org = Org::new(ORG);
    org.restart();
    assert_eq!(
        OrgCreation::new(org.roster.clone(), org.policy).err(),
        Some(KeyError::Malformed)
    );
    let signer = (&org.keys, org.roster.owner_key());
    let first = OrgPolicy::sign(ORG, 1, RULES, signer).unwrap();
    assert_eq!(
        OrgCreation::new(org.roster.clone(), first).err(),
        Some(KeyError::Malformed)
    );
}

#[test]
fn a_reader_from_before_restarts_refuses_the_roster_and_older_rosters_keep_their_bytes() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct EarlierRoster {
        v: u64,
        owner: serde_bytes::ByteBuf,
        genesis: serde_bytes::ByteBuf,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        handovers: Vec<serde_bytes::ByteBuf>,
    }
    let reads = |bytes: &[u8]| {
        let earlier: EarlierRoster = ciborium::from_reader(bytes).unwrap();
        let mut again = Vec::new();
        ciborium::into_writer(&earlier, &mut again).unwrap();
        again == bytes
    };
    let mut org = Org::new(ORG);
    org.hand_over();
    assert!(field(&org.roster.to_cbor(), "restarts").is_none());
    assert!(reads(&org.roster.to_cbor()));
    org.restart();
    assert!(field(&org.roster.to_cbor(), "restarts").is_some());
    assert!(!reads(&org.roster.to_cbor()));
}

#[test]
fn a_restart_starts_with_a_first_directory_entry_of_the_same_account() {
    let org = Org::new(ORG);
    let next = IdentityKeys::generate().unwrap();
    let restart = org.signed(&next).unwrap();
    let with = |entry: &DirectoryEntry| {
        let value: Value = ciborium::from_reader(restart.to_cbor().as_slice()).unwrap();
        let mut fields = value.into_map().unwrap();
        for (key, field) in &mut fields {
            if key.as_text() == Some("entry") {
                *field = Value::Bytes(entry.to_cbor());
            }
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&Value::Map(fields), &mut bytes).unwrap();
        let altered = OrgOwnerRestart::from_cbor(&bytes).unwrap();
        org.roster
            .restart(&org.policy, org.ork.as_ref(), &altered)
            .err()
    };
    assert_eq!(with(restart.entry()), None);
    let rotated = org.roster.owner_key().rotate(&org.keys, &next).unwrap();
    assert_eq!(with(&rotated), Some(KeyError::Malformed));
    let foreign = Person::new(2).entry;
    assert_eq!(with(&foreign), Some(KeyError::AccountMismatch));
    let other = IdentityKeys::generate().unwrap();
    let other = DirectoryEntry::first(org.roster.owner(), &other);
    assert_eq!(with(&other), Some(KeyError::WrongSender));
}
