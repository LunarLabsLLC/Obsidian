use data_encoding::{Encoding, Specification};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    CryptoError, KEY_LEN, Purpose, RecoveryId, SealingKey, SigningKey, SubKey, SymmetricKey,
};

pub const RK_CHECK_LABEL: &str = "obsidian/v1/rk-check";
pub const RK_CHECK_LEN: usize = 3;
pub const RK_SYMBOLS: usize = 56;
pub const RK_GROUP_LEN: usize = 4;

const ENCODED_LEN: usize = KEY_LEN + RK_CHECK_LEN;
const GROUPED_LEN: usize = RK_SYMBOLS + RK_SYMBOLS / RK_GROUP_LEN - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKeyError {
    #[error("the recovery key contains a character outside the alphabet")]
    InvalidCharacter,
    #[error("the recovery key has the wrong number of characters")]
    InvalidLength,
    #[error("the recovery key is mistyped")]
    Mistyped,
}

pub struct RecoveryKey(SymmetricKey);

impl RecoveryKey {
    pub fn generate() -> Result<Self, CryptoError> {
        SymmetricKey::generate().map(Self)
    }

    pub fn from_key(key: SymmetricKey) -> Self {
        Self(key)
    }

    pub fn key(&self) -> &SymmetricKey {
        &self.0
    }

    pub fn encode(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new([0u8; ENCODED_LEN]);
        raw[..KEY_LEN].copy_from_slice(self.0.expose());
        raw[KEY_LEN..].copy_from_slice(&check(self.0.expose()));
        let mut symbols = Zeroizing::new([0u8; RK_SYMBOLS]);
        crockford().encode_mut(raw.as_slice(), symbols.as_mut_slice());
        let mut grouped = Zeroizing::new(String::with_capacity(GROUPED_LEN));
        for (index, group) in symbols.chunks(RK_GROUP_LEN).enumerate() {
            if index > 0 {
                grouped.push('-');
            }
            grouped.extend(group.iter().map(|&symbol| char::from(symbol)));
        }
        grouped
    }

    pub fn parse(input: &str) -> Result<Self, RecoveryKeyError> {
        let mut symbols = Zeroizing::new([0u8; RK_SYMBOLS]);
        let mut count = 0;
        for byte in input.bytes().filter(|byte| !matches!(byte, b' ' | b'-')) {
            if !is_symbol(byte) {
                return Err(RecoveryKeyError::InvalidCharacter);
            }
            if count == RK_SYMBOLS {
                return Err(RecoveryKeyError::InvalidLength);
            }
            symbols[count] = byte;
            count += 1;
        }
        if count != RK_SYMBOLS {
            return Err(RecoveryKeyError::InvalidLength);
        }
        let mut raw = Zeroizing::new([0u8; ENCODED_LEN]);
        crockford()
            .decode_mut(symbols.as_slice(), raw.as_mut_slice())
            .map_err(|_| RecoveryKeyError::InvalidCharacter)?;
        let key = SymmetricKey::from_slice(&raw[..KEY_LEN])
            .map_err(|_| RecoveryKeyError::InvalidLength)?;
        if check(key.expose()) != raw[KEY_LEN..] {
            return Err(RecoveryKeyError::Mistyped);
        }
        Ok(Self(key))
    }

    pub fn recovery_id(&self) -> RecoveryId {
        self.0.recovery_id()
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_seed(self.0.derive(Purpose::RecoverySign).to_key())
    }

    pub fn sealing_key(&self) -> Result<SealingKey, CryptoError> {
        SealingKey::from_subkey(&self.0.derive(Purpose::RecoverySeal))
    }

    pub fn wrapping_key(&self) -> SubKey {
        self.0.derive(Purpose::KeyWrap)
    }
}

fn check(key: &[u8; KEY_LEN]) -> [u8; RK_CHECK_LEN] {
    let digest = Sha256::new()
        .chain_update(RK_CHECK_LABEL.as_bytes())
        .chain_update(key)
        .finalize();
    let mut check = [0u8; RK_CHECK_LEN];
    check.copy_from_slice(&digest[..RK_CHECK_LEN]);
    check
}

fn is_symbol(byte: u8) -> bool {
    byte.is_ascii_digit()
        || (byte.is_ascii_alphabetic() && !matches!(byte.to_ascii_uppercase(), b'U'))
}

fn crockford() -> Encoding {
    let mut spec = Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    spec.translate.from.push_str("abcdefghjkmnpqrstvwxyziIlLoO");
    spec.translate.to.push_str("ABCDEFGHJKMNPQRSTVWXYZ111100");
    spec.encoding()
        .expect("the Crockford base32 specification is valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        key_hex: String,
        check_hex: String,
        encoded: String,
        recovery_id_hex: String,
        recovery_signing_public_key_hex: String,
        recovery_sealing_public_key_hex: String,
        key_wrap_subkey_hex: String,
        accepted_inputs: Vec<String>,
        rejected_inputs: Vec<Rejected>,
    }

    #[derive(serde::Deserialize)]
    struct Rejected {
        input: String,
        error: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../spec/vectors/crypto/recovery-key.json"
        ))
        .unwrap()
    }

    fn vector_key(vectors: &Vectors) -> RecoveryKey {
        RecoveryKey::from_key(SymmetricKey::from_bytes(
            hex::decode(&vectors.key_hex).unwrap().try_into().unwrap(),
        ))
    }

    fn error_name(error: RecoveryKeyError) -> &'static str {
        match error {
            RecoveryKeyError::InvalidCharacter => "invalid_character",
            RecoveryKeyError::InvalidLength => "invalid_length",
            RecoveryKeyError::Mistyped => "mistyped",
        }
    }

    #[test]
    fn encoding_and_derivations_match_the_shared_vectors() {
        let vectors = vectors();
        let key = vector_key(&vectors);
        assert_eq!(hex::encode(check(key.0.expose())), vectors.check_hex);
        assert_eq!(key.encode().as_str(), vectors.encoded);
        assert_eq!(vectors.encoded.len(), GROUPED_LEN);
        assert_eq!(
            hex::encode(key.recovery_id().as_bytes()),
            vectors.recovery_id_hex
        );
        assert_eq!(
            hex::encode(key.signing_key().verifying_key().to_bytes()),
            vectors.recovery_signing_public_key_hex
        );
        assert_eq!(
            hex::encode(key.sealing_key().unwrap().public_key().to_bytes()),
            vectors.recovery_sealing_public_key_hex
        );
        assert_eq!(
            hex::encode(key.wrapping_key().to_key().expose()),
            vectors.key_wrap_subkey_hex
        );
    }

    #[test]
    fn lenient_inputs_parse_to_the_same_key() {
        let vectors = vectors();
        let expected = vector_key(&vectors);
        assert!(!vectors.accepted_inputs.is_empty());
        for input in &vectors.accepted_inputs {
            let parsed =
                RecoveryKey::parse(input).unwrap_or_else(|error| panic!("{input}: {error}"));
            assert_eq!(parsed.0.expose(), expected.0.expose(), "{input}");
        }
    }

    #[test]
    fn rejected_inputs_fail_with_the_expected_error() {
        let vectors = vectors();
        assert!(!vectors.rejected_inputs.is_empty());
        for case in &vectors.rejected_inputs {
            let error = RecoveryKey::parse(&case.input)
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.input));
            assert_eq!(error_name(error), case.error, "{}", case.input);
        }
    }

    #[test]
    fn generated_keys_round_trip_through_their_encoding() {
        for _ in 0..32 {
            let key = RecoveryKey::generate().unwrap();
            let encoded = key.encode();
            assert_eq!(encoded.len(), GROUPED_LEN);
            assert_eq!(
                RecoveryKey::parse(&encoded).unwrap().0.expose(),
                key.0.expose()
            );
            assert_eq!(
                RecoveryKey::parse(&encoded.to_lowercase())
                    .unwrap()
                    .0
                    .expose(),
                key.0.expose()
            );
        }
    }
}
