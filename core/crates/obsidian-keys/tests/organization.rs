mod support;

use obsidian_crypto::CryptoError;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, KeyError, OrgCreation, OrgId, OrgPolicy, OrgRoster, Pin,
    PolicyRules, Trust,
};
use support::Person;

const ORG: OrgId = OrgId([0x0a; 16]);
const RULES: PolicyRules = PolicyRules {
    mfa_required: true,
    external_sharing: false,
};

fn pin(person: &Person) -> Pin {
    Pin::trust_on_first_use(&person.entry).unwrap().0
}

fn roster(owner: &Person) -> OrgRoster {
    OrgRoster::create(ORG, "Acme Security", (&owner.keys, &owner.entry)).unwrap()
}

fn policy(signer: &Person, org: OrgId, seq: u64) -> OrgPolicy {
    OrgPolicy::sign(org, seq, RULES, (&signer.keys, &signer.entry)).unwrap()
}

fn flip(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = bytes
        .windows(from.len())
        .position(|window| window == from)
        .unwrap();
    let mut changed = bytes.to_vec();
    changed[at..at + from.len()].copy_from_slice(to);
    changed
}

#[test]
fn the_owner_reads_back_a_verified_roster_and_policy() {
    let owner = Person::new(1);
    let roster = OrgRoster::from_cbor(&roster(&owner).to_cbor()).unwrap();
    let verified = roster.verify(ORG, &pin(&owner)).unwrap();
    assert_eq!(verified.org(), ORG);
    assert_eq!(verified.name(), "Acme Security");
    assert_eq!(verified.owner().account(), owner.account);
    assert_eq!(verified.owner().fingerprint(), owner.entry.fingerprint());
    assert_eq!(verified.owner().keys(), owner.entry.keys());
    assert_eq!(verified.trust(), Trust::Pinned);
    let policy = OrgPolicy::from_cbor(&policy(&owner, ORG, 1).to_cbor()).unwrap();
    assert_eq!(policy.verify(&verified).unwrap(), RULES);
}

#[test]
fn creation_survives_the_wire_and_needs_the_first_policy() {
    let owner = Person::new(1);
    let creation = OrgCreation::new(roster(&owner), policy(&owner, ORG, 1)).unwrap();
    assert_eq!(
        OrgCreation::from_cbor(&creation.to_cbor()).unwrap(),
        creation
    );
    assert_eq!(
        OrgCreation::new(roster(&owner), policy(&owner, ORG, 2)).err(),
        Some(KeyError::Malformed)
    );
    assert_eq!(
        OrgCreation::new(roster(&owner), policy(&owner, OrgId([0x0b; 16]), 1)).err(),
        Some(KeyError::WrongOrganization)
    );
    assert_eq!(
        OrgCreation::new(roster(&owner), policy(&Person::new(2), ORG, 1)).err(),
        Some(KeyError::WrongSender)
    );
}

#[test]
fn only_the_owner_keys_can_create() {
    let owner = Person::new(1);
    let other = IdentityKeys::generate().unwrap();
    assert_eq!(
        OrgRoster::create(ORG, "Acme", (&other, &owner.entry)).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        OrgPolicy::sign(ORG, 1, RULES, (&other, &owner.entry)).err(),
        Some(KeyError::WrongSender)
    );
    for name in ["", "  ", "line\nbreak", &"x".repeat(129)] {
        assert_eq!(
            OrgRoster::create(ORG, name, (&owner.keys, &owner.entry)).err(),
            Some(KeyError::Malformed)
        );
    }
}

#[test]
fn a_roster_for_another_org_is_refused() {
    let owner = Person::new(1);
    assert_eq!(
        roster(&owner).verify(OrgId([0x0b; 16]), &pin(&owner)).err(),
        Some(KeyError::WrongOrganization)
    );
}

#[test]
fn a_roster_with_a_substituted_owner_is_refused() {
    let owner = Person::new(1);
    let intruder = Person::new(2);
    let forged = roster(&intruder);
    assert_eq!(
        forged.verify(ORG, &pin(&owner)).err(),
        Some(KeyError::AccountMismatch)
    );
    let claimed = DirectoryEntry::first(owner.account, &intruder.keys);
    let impostor = OrgRoster::create(ORG, "Acme Security", (&intruder.keys, &claimed)).unwrap();
    assert_eq!(
        impostor.verify(ORG, &pin(&owner)).err(),
        Some(KeyError::KeyChanged)
    );
}

#[test]
fn a_tampered_genesis_is_refused() {
    let owner = Person::new(1);
    let encoded = roster(&owner).to_cbor();
    let renamed = flip(&encoded, b"Acme Security", b"Evil Security");
    assert_eq!(
        OrgRoster::from_cbor(&renamed).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
    let moved = flip(&encoded, &[0x0a; 16], &[0x0b; 16]);
    assert_eq!(
        OrgRoster::from_cbor(&moved).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
}

#[test]
fn a_genesis_paired_with_another_identity_is_refused() {
    let owner = Person::new(1);
    let other = DirectoryEntry::first(owner.account, &IdentityKeys::generate().unwrap());
    let spliced = flip(
        &roster(&owner).to_cbor(),
        &owner.entry.to_cbor(),
        &other.to_cbor(),
    );
    assert_eq!(
        OrgRoster::from_cbor(&spliced).err(),
        Some(KeyError::WrongSender)
    );
}

#[test]
fn a_policy_not_signed_by_the_owner_or_altered_is_refused() {
    let owner = Person::new(1);
    let verified = roster(&owner).verify(ORG, &pin(&owner)).unwrap();
    assert_eq!(
        policy(&Person::new(2), ORG, 1).verify(&verified).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        policy(&owner, OrgId([0x0b; 16]), 1).verify(&verified).err(),
        Some(KeyError::WrongOrganization)
    );
    let encoded = policy(&owner, ORG, 1).to_cbor();
    let loosened = flip(&encoded, b"lmfa_required\xf5", b"lmfa_required\xf4");
    assert_eq!(
        OrgPolicy::from_cbor(&loosened)
            .unwrap()
            .verify(&verified)
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
}

#[test]
fn non_canonical_or_oversized_encodings_are_refused() {
    let owner = Person::new(1);
    let mut padded = roster(&owner).to_cbor();
    padded.push(0);
    assert!(OrgRoster::from_cbor(&padded).is_err());
    assert_eq!(
        OrgRoster::from_cbor(&vec![0; 5000]).err(),
        Some(KeyError::TooLarge)
    );
}
