mod support;

use obsidian_crypto::{CryptoError, Suite};
use obsidian_keys::{DirectoryEntry, IdentityKeys, KeyError, Pin, Trust};
use support::Person;

fn reloaded(entry: &DirectoryEntry) -> DirectoryEntry {
    DirectoryEntry::from_cbor(&entry.to_cbor()).unwrap()
}

#[test]
fn first_use_pins_the_entry_and_the_same_entry_is_then_trusted() {
    let bob = Person::new(2);
    let (pin, identity, trust) = Pin::trust_on_first_use(&reloaded(&bob.entry)).unwrap();
    assert_eq!(trust, Trust::FirstUse);
    assert!(!pin.out_of_band());
    assert_eq!(
        identity.fingerprint(),
        bob.keys.public_at(Suite::Two.id()).fingerprint()
    );
    let pin = Pin::from_cbor(&pin.to_cbor()).unwrap();
    let (again, _, trust) = pin.check(&[reloaded(&bob.entry)]).unwrap();
    assert_eq!(trust, Trust::Pinned);
    assert_eq!(again, pin);
}

#[test]
fn a_rotated_key_with_a_continuity_signature_is_accepted_with_a_warning() {
    let bob = Person::new(2);
    let (pin, _, _) = Pin::trust_on_first_use(&bob.entry).unwrap();
    let second_keys = IdentityKeys::generate().unwrap();
    let second = bob.entry.rotate(&bob.keys, &second_keys).unwrap();
    let third_keys = IdentityKeys::generate().unwrap();
    let third = second.rotate(&second_keys, &third_keys).unwrap();
    let (next, identity, trust) = pin.check(&[reloaded(&second)]).unwrap();
    assert_eq!(trust, Trust::Rotated);
    assert_eq!(next.seq(), 2);
    assert_eq!(identity.keys(), &second_keys.public_at(Suite::Two.id()));
    let (latest, identity, trust) = pin
        .check(&[reloaded(&bob.entry), reloaded(&second), reloaded(&third)])
        .unwrap();
    assert_eq!((trust, latest.seq()), (Trust::Rotated, 3));
    assert_eq!(identity.keys(), &third_keys.public_at(Suite::Two.id()));
    assert_eq!(
        pin.check(&[reloaded(&third)]).err(),
        Some(KeyError::KeyChanged)
    );
    assert_eq!(
        bob.entry.rotate(&second_keys, &third_keys).err(),
        Some(KeyError::WrongKey)
    );
}

#[test]
fn a_key_substituted_by_the_server_is_refused() {
    let bob = Person::new(2);
    let (pin, _, _) = Pin::trust_on_first_use(&bob.entry).unwrap();
    let mallory = IdentityKeys::generate().unwrap();
    let same_seq = DirectoryEntry::first(bob.account, &mallory);
    assert_eq!(
        pin.check(std::slice::from_ref(&same_seq)).err(),
        Some(KeyError::KeyChanged)
    );
    let forged = same_seq
        .rotate(&mallory, &IdentityKeys::generate().unwrap())
        .unwrap();
    assert_eq!(forged.seq(), 2);
    assert_eq!(
        forged.previous(),
        Some(mallory.public_at(Suite::Two.id()).fingerprint())
    );
    assert_eq!(pin.check(&[forged]).err(), Some(KeyError::KeyChanged));
}

#[test]
fn a_stale_directory_entry_is_refused() {
    let bob = Person::new(2);
    let second_keys = IdentityKeys::generate().unwrap();
    let second = bob.entry.rotate(&bob.keys, &second_keys).unwrap();
    let (pin, _, _) = Pin::trust_on_first_use(&second).unwrap();
    assert_eq!(
        pin.check(&[reloaded(&bob.entry)]).err(),
        Some(KeyError::StaleDirectory)
    );
}

#[test]
fn an_entry_for_another_account_is_refused() {
    let bob = Person::new(2);
    let carol = Person::new(3);
    let (pin, _, _) = Pin::trust_on_first_use(&bob.entry).unwrap();
    assert_eq!(
        pin.check(&[carol.entry]).err(),
        Some(KeyError::AccountMismatch)
    );
    assert_eq!(pin.check(&[]).err(), Some(KeyError::Malformed));
}

#[test]
fn a_tampered_directory_entry_does_not_verify() {
    let bob = Person::new(2);
    let mut bytes = bob.entry.to_cbor();
    let account = bytes
        .windows(16)
        .position(|window| window == [2; 16])
        .unwrap();
    bytes[account] = 9;
    assert_eq!(
        DirectoryEntry::from_cbor(&bytes).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
    let mut signature = bob.entry.to_cbor();
    let at = signature
        .windows(4)
        .position(|window| window == [0x63, b's', b'i', b'g'])
        .unwrap();
    signature[at + 6] ^= 1;
    assert_eq!(
        DirectoryEntry::from_cbor(&signature).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
}

#[test]
fn a_directory_entry_must_name_suite_two() {
    let bob = Person::new(2);
    let bytes = bob.entry.to_cbor();
    let suite = bytes
        .windows(7)
        .position(|window| window == [0x65, b's', b'u', b'i', b't', b'e', 2])
        .unwrap();
    for other in [1, 3] {
        let mut relabelled = bytes.clone();
        relabelled[suite + 6] = other;
        assert_eq!(
            DirectoryEntry::from_cbor(&relabelled).err(),
            Some(KeyError::UnsupportedSuite)
        );
    }
    let mut untagged = bytes.clone();
    untagged.drain(suite..suite + 7);
    untagged[0] -= 1;
    assert_eq!(
        DirectoryEntry::from_cbor(&untagged).err(),
        Some(KeyError::Malformed)
    );
}

#[test]
fn out_of_band_verification_needs_the_compared_fingerprint() {
    let bob = Person::new(2);
    let fingerprint = bob.keys.public_at(Suite::Two.id()).fingerprint();
    let (pin, _, trust) = Pin::verified_out_of_band(&bob.entry, &fingerprint).unwrap();
    assert_eq!(trust, Trust::VerifiedOutOfBand);
    assert!(pin.out_of_band());
    let other = Person::new(3).keys.public_at(Suite::Two.id()).fingerprint();
    assert_eq!(
        Pin::verified_out_of_band(&bob.entry, &other).err(),
        Some(KeyError::KeyChanged)
    );
}

#[test]
fn a_rotated_identity_drops_out_of_band_verification_until_compared_again() {
    let bob = Person::new(2);
    let fingerprint = bob.keys.public_at(Suite::Two.id()).fingerprint();
    let (pin, _, _) = Pin::verified_out_of_band(&bob.entry, &fingerprint).unwrap();
    let (kept, _, trust) = pin.check(&[reloaded(&bob.entry)]).unwrap();
    assert_eq!(trust, Trust::Pinned);
    assert!(kept.out_of_band());
    let next_keys = IdentityKeys::generate().unwrap();
    let rotated = reloaded(&bob.entry.rotate(&bob.keys, &next_keys).unwrap());
    let (moved, identity, trust) = pin.check(std::slice::from_ref(&rotated)).unwrap();
    assert_eq!(trust, Trust::Rotated);
    assert!(!moved.out_of_band());
    let moved = Pin::from_cbor(&moved.to_cbor()).unwrap();
    assert!(
        !moved
            .check(std::slice::from_ref(&rotated))
            .unwrap()
            .0
            .out_of_band()
    );
    let (again, _, trust) = Pin::verified_out_of_band(&rotated, &identity.fingerprint()).unwrap();
    assert_eq!(trust, Trust::VerifiedOutOfBand);
    assert!(again.out_of_band());
    assert!(again.check(&[rotated]).unwrap().0.out_of_band());
    let mallory = IdentityKeys::generate().unwrap();
    let forged = reloaded(
        &DirectoryEntry::first(bob.account, &mallory)
            .rotate(&mallory, &next_keys)
            .unwrap(),
    );
    assert_eq!(pin.check(&[forged]).err(), Some(KeyError::KeyChanged));
}

#[test]
fn safety_numbers_are_six_groups_of_five_digits() {
    let number = Person::new(2)
        .keys
        .public_at(Suite::Two.id())
        .fingerprint()
        .safety_number();
    let groups: Vec<_> = number.split(' ').collect();
    assert_eq!(groups.len(), 6);
    assert!(
        groups
            .iter()
            .all(|group| group.len() == 5 && group.bytes().all(|byte| byte.is_ascii_digit()))
    );
    assert_ne!(
        number,
        Person::new(3)
            .keys
            .public_at(Suite::Two.id())
            .fingerprint()
            .safety_number()
    );
}
