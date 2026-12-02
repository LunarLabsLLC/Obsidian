use obsidian_crypto::{
    Argon2Profile, CryptoError, Purpose, SALT_LEN, SubKey, SymmetricKey, derive_password_key,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::cbor::{decode_canonical, encode};
use crate::keys::strength::MAX_PASSWORD_LEN;
use crate::{VaultError, WrapContext, WrappedKey};

const MAX_PASSWORD_SLOT_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordTarget {
    UserKey,
    BackupKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordSlot {
    salt: [u8; SALT_LEN],
    profile: Argon2Profile,
    wrapped: WrappedKey,
}

impl PasswordSlot {
    pub fn seal(
        password: &[u8],
        profile: Argon2Profile,
        target: PasswordTarget,
        key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        Self::seal_deriving(password, profile, target, key).map(|(slot, _)| slot)
    }

    pub(crate) fn seal_deriving(
        password: &[u8],
        profile: Argon2Profile,
        target: PasswordTarget,
        key: &SymmetricKey,
    ) -> Result<(Self, SubKey), VaultError> {
        if password.len() > MAX_PASSWORD_LEN {
            return Err(VaultError::TooLarge);
        }
        let password = normalize_password(password);
        if password.is_empty() {
            return Err(VaultError::InvalidField);
        }
        let salt = obsidian_crypto::random_bytes()?;
        let password_key = derive_password_key(&password, &salt, profile)?;
        let wrapped = WrappedKey::wrap(
            &password_key.derive(Purpose::KeyWrap),
            &context(target, salt, profile),
            key,
        )?;
        let slot = Self {
            salt,
            profile,
            wrapped,
        };
        Ok((slot, password_key.derive(Purpose::PasswordIdentity)))
    }

    pub fn open(
        &self,
        password: &[u8],
        target: PasswordTarget,
    ) -> Result<SymmetricKey, VaultError> {
        self.open_deriving(password, target).map(|(key, _)| key)
    }

    pub(crate) fn open_deriving(
        &self,
        password: &[u8],
        target: PasswordTarget,
    ) -> Result<(SymmetricKey, SubKey), VaultError> {
        if password.len() > MAX_PASSWORD_LEN {
            return Err(VaultError::Crypto(CryptoError::Decrypt));
        }
        let password = normalize_password(password);
        let password_key = derive_password_key(&password, &self.salt, self.profile)?;
        let key = self.wrapped.unwrap(
            &password_key.derive(Purpose::KeyWrap),
            &context(target, self.salt, self.profile),
        )?;
        Ok((key, password_key.derive(Purpose::PasswordIdentity)))
    }

    pub fn profile(&self) -> Argon2Profile {
        self.profile
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WirePasswordSlot {
            key: ByteBuf::from(self.wrapped.to_cbor()),
            salt: ByteArray::new(self.salt),
            argon2: self.profile.name().to_owned(),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WirePasswordSlot = decode_canonical(bytes, MAX_PASSWORD_SLOT_LEN)?;
        Ok(Self {
            salt: wire.salt.into_array(),
            profile: Argon2Profile::from_name(&wire.argon2).ok_or(VaultError::InvalidField)?,
            wrapped: WrappedKey::from_cbor(&wire.key)?,
        })
    }
}

pub fn normalize_password(password: &[u8]) -> Zeroizing<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(password) else {
        return Zeroizing::new(password.to_vec());
    };
    let length = text.nfc().map(char::len_utf8).sum();
    let mut normalized = Zeroizing::new(Vec::with_capacity(length));
    let mut encoded = [0u8; 4];
    for symbol in text.nfc() {
        normalized.extend_from_slice(symbol.encode_utf8(&mut encoded).as_bytes());
    }
    encoded.zeroize();
    normalized
}

fn context(target: PasswordTarget, salt: [u8; SALT_LEN], profile: Argon2Profile) -> WrapContext {
    match target {
        PasswordTarget::UserKey => WrapContext::UserKeyByPassword { salt, profile },
        PasswordTarget::BackupKey => WrapContext::BackupKeyByPassword { salt, profile },
    }
}

#[derive(Serialize, Deserialize)]
struct WirePasswordSlot {
    key: ByteBuf,
    salt: ByteArray<SALT_LEN>,
    argon2: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        password_hex: String,
        normalized_hex: String,
    }

    #[test]
    fn passwords_normalise_to_the_shared_nfc_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/password-normalization.json"
        ))
        .unwrap();
        for case in vectors.cases {
            let normalized = normalize_password(&hex::decode(&case.password_hex).unwrap());
            assert_eq!(
                hex::encode(&*normalized),
                case.normalized_hex,
                "{}",
                case.name
            );
            assert_eq!(normalized.len(), normalized.capacity(), "{}", case.name);
        }
    }

    #[test]
    fn a_password_slot_opens_only_with_its_password_and_target() {
        let key = SymmetricKey::from_bytes([7; 32]);
        let slot = PasswordSlot::seal(
            b"correct horse",
            Argon2Profile::Constrained,
            PasswordTarget::UserKey,
            &key,
        )
        .unwrap();
        let decoded = PasswordSlot::from_cbor(&slot.to_cbor()).unwrap();
        assert_eq!(decoded, slot);
        assert_eq!(decoded.profile(), Argon2Profile::Constrained);
        assert!(
            decoded
                .open(b"correct horse", PasswordTarget::UserKey)
                .is_ok()
        );
        assert!(
            decoded
                .open(b"wrong horse", PasswordTarget::UserKey)
                .is_err()
        );
        assert!(
            decoded
                .open(b"correct horse", PasswordTarget::BackupKey)
                .is_err()
        );
    }
}
