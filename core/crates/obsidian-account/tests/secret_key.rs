use obsidian_account::{
    AccountId, SECRET_KEY_ENCODED_LEN, SECRET_KEY_PREFIX, SecretKey, SecretKeyError,
};
use proptest::prelude::*;

const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn payload_positions(encoded: &str) -> Vec<usize> {
    encoded
        .char_indices()
        .skip(SECRET_KEY_PREFIX.len())
        .filter(|(_, symbol)| *symbol != '-')
        .map(|(index, _)| index)
        .collect()
}

#[test]
fn generated_keys_differ_and_round_trip_through_their_text_form() {
    let account = AccountId([0x0a; 16]);
    let first = SecretKey::generate().unwrap();
    let second = SecretKey::generate().unwrap();
    assert_ne!(*first.to_bytes(), *second.to_bytes());
    for key in [first, second] {
        let encoded = key.encode(account);
        assert_eq!(encoded.len(), SECRET_KEY_ENCODED_LEN);
        assert!(encoded.starts_with("S1-"));
        let parsed = SecretKey::parse(&encoded, account).unwrap();
        assert_eq!(*parsed.to_bytes(), *key.to_bytes());
    }
}

proptest! {
    #[test]
    fn any_key_round_trips_for_its_account_only(
        bytes in any::<[u8; 16]>(),
        account in any::<[u8; 16]>(),
        other in any::<[u8; 16]>(),
    ) {
        let account = AccountId(account);
        let encoded = SecretKey::from_bytes(bytes).encode(account);
        prop_assert_eq!(*SecretKey::parse(&encoded, account).unwrap().to_bytes(), bytes);
        prop_assert_eq!(*SecretKey::parse(&encoded.to_lowercase(), account).unwrap().to_bytes(), bytes);
        prop_assume!(other != account.0);
        prop_assert_eq!(
            SecretKey::parse(&encoded, AccountId(other)).err(),
            Some(SecretKeyError::ChecksumMismatch)
        );
    }

    #[test]
    fn any_single_symbol_substitution_is_rejected(
        bytes in any::<[u8; 16]>(),
        position in 0usize..32,
        replacement in 0usize..ALPHABET.len(),
    ) {
        let account = AccountId([0x0a; 16]);
        let encoded = SecretKey::from_bytes(bytes).encode(account).to_string();
        let index = payload_positions(&encoded)[position];
        let symbol = ALPHABET[replacement];
        prop_assume!(encoded.as_bytes()[index] != symbol);
        let mut mistyped = encoded.into_bytes();
        mistyped[index] = symbol;
        let mistyped = String::from_utf8(mistyped).unwrap();
        prop_assert_eq!(
            SecretKey::parse(&mistyped, account).err(),
            Some(SecretKeyError::ChecksumMismatch)
        );
    }

    #[test]
    fn any_adjacent_transposition_is_rejected(
        bytes in any::<[u8; 16]>(),
        position in 0usize..31,
    ) {
        let account = AccountId([0x0a; 16]);
        let encoded = SecretKey::from_bytes(bytes).encode(account).to_string();
        let positions = payload_positions(&encoded);
        let (left, right) = (positions[position], positions[position + 1]);
        let mut swapped = encoded.into_bytes();
        prop_assume!(swapped[left] != swapped[right]);
        swapped.swap(left, right);
        let swapped = String::from_utf8(swapped).unwrap();
        prop_assert_eq!(
            SecretKey::parse(&swapped, account).err(),
            Some(SecretKeyError::ChecksumMismatch)
        );
    }
}

#[test]
fn non_ascii_input_is_rejected_as_an_invalid_character() {
    let account = AccountId([0x0a; 16]);
    let encoded = SecretKey::from_bytes([7; 16]).encode(account);
    let with_accent = encoded.replacen('-', "\u{e9}", 1);
    assert_eq!(
        SecretKey::parse(&with_accent, account).err(),
        Some(SecretKeyError::InvalidCharacter)
    );
    let with_fullwidth_digit = format!("{}\u{ff11}", &encoded[..encoded.len() - 1]);
    assert_eq!(
        SecretKey::parse(&with_fullwidth_digit, account).err(),
        Some(SecretKeyError::InvalidCharacter)
    );
}
