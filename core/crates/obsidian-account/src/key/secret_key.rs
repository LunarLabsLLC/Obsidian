use data_encoding::{Encoding, Specification};
use obsidian_crypto::{RK_GROUP_LEN, random_bytes, sha256};
use zeroize::Zeroizing;

use crate::{AccountError, AccountId};

pub const SECRET_KEY_LEN: usize = 16;
pub const SECRET_KEY_VERSION: u8 = 1;
pub const SECRET_KEY_PREFIX: &str = "S1";
pub const SECRET_KEY_CHECK_LABEL: &str = "obsidian/v1/secret-key-check";
pub const SECRET_KEY_CHECK_LEN: usize = 4;
pub const SECRET_KEY_SYMBOLS: usize = 32;
pub const SECRET_KEY_ENCODED_LEN: usize =
    SECRET_KEY_PREFIX.len() + SECRET_KEY_SYMBOLS + SECRET_KEY_SYMBOLS / RK_GROUP_LEN;

const RAW_LEN: usize = SECRET_KEY_LEN + SECRET_KEY_CHECK_LEN;
const PREFIXED_SYMBOLS: usize = SECRET_KEY_PREFIX.len() + SECRET_KEY_SYMBOLS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretKeyError {
    #[error("the Secret Key contains a character outside the alphabet")]
    InvalidCharacter,
    #[error("the Secret Key has the wrong number of characters")]
    InvalidLength,
    #[error("the Secret Key version is not supported")]
    UnsupportedVersion,
    #[error("the Secret Key is mistyped or belongs to another account")]
    ChecksumMismatch,
}

pub struct SecretKey(Zeroizing<[u8; SECRET_KEY_LEN]>);

impl SecretKey {
    pub fn generate() -> Result<Self, AccountError> {
        Ok(Self::from_bytes(random_bytes()?))
    }

    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        self.0.clone()
    }

    pub(crate) fn expose(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    pub(crate) fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }

    pub fn encode(&self, account: AccountId) -> Zeroizing<String> {
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        raw[..SECRET_KEY_LEN].copy_from_slice(self.0.as_slice());
        raw[SECRET_KEY_LEN..].copy_from_slice(&check(account, &self.0));
        let mut symbols = Zeroizing::new([0u8; SECRET_KEY_SYMBOLS]);
        crockford().encode_mut(raw.as_slice(), symbols.as_mut_slice());
        let mut encoded = Zeroizing::new(String::with_capacity(SECRET_KEY_ENCODED_LEN));
        encoded.push_str(SECRET_KEY_PREFIX);
        for group in symbols.chunks(RK_GROUP_LEN) {
            encoded.push('-');
            encoded.extend(group.iter().map(|&symbol| char::from(symbol)));
        }
        encoded
    }

    pub fn parse(input: &str, account: AccountId) -> Result<Self, SecretKeyError> {
        let mut symbols = Zeroizing::new([0u8; PREFIXED_SYMBOLS]);
        let mut count = 0;
        for byte in input.bytes().filter(|byte| !matches!(byte, b' ' | b'-')) {
            let symbol = canonical_symbol(byte).ok_or(SecretKeyError::InvalidCharacter)?;
            if count == PREFIXED_SYMBOLS {
                return Err(SecretKeyError::InvalidLength);
            }
            symbols[count] = symbol;
            count += 1;
        }
        if count != PREFIXED_SYMBOLS {
            return Err(SecretKeyError::InvalidLength);
        }
        let (prefix, payload) = symbols.split_at(SECRET_KEY_PREFIX.len());
        if prefix != SECRET_KEY_PREFIX.as_bytes() {
            return Err(SecretKeyError::UnsupportedVersion);
        }
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        crockford()
            .decode_mut(payload, raw.as_mut_slice())
            .map_err(|_| SecretKeyError::InvalidCharacter)?;
        let mut key = Self::from_bytes([0u8; SECRET_KEY_LEN]);
        key.0.copy_from_slice(&raw[..SECRET_KEY_LEN]);
        if check(account, &key.0) != raw[SECRET_KEY_LEN..] {
            return Err(SecretKeyError::ChecksumMismatch);
        }
        Ok(key)
    }
}

pub(crate) fn check(account: AccountId, key: &[u8; SECRET_KEY_LEN]) -> [u8; SECRET_KEY_CHECK_LEN] {
    let mut input = Zeroizing::new(Vec::with_capacity(
        SECRET_KEY_CHECK_LABEL.len() + 1 + account.0.len() + SECRET_KEY_LEN,
    ));
    input.extend_from_slice(SECRET_KEY_CHECK_LABEL.as_bytes());
    input.push(SECRET_KEY_VERSION);
    input.extend_from_slice(&account.0);
    input.extend_from_slice(key);
    let digest = sha256(&input);
    let mut check = [0u8; SECRET_KEY_CHECK_LEN];
    check.copy_from_slice(&digest[..SECRET_KEY_CHECK_LEN]);
    check
}

fn canonical_symbol(byte: u8) -> Option<u8> {
    match byte.to_ascii_uppercase() {
        b'I' | b'L' => Some(b'1'),
        b'O' => Some(b'0'),
        b'U' => None,
        symbol @ (b'0'..=b'9' | b'A'..=b'Z') => Some(symbol),
        _ => None,
    }
}

fn crockford() -> Encoding {
    let mut spec = Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    spec.encoding()
        .expect("the Crockford base32 specification is valid")
}
