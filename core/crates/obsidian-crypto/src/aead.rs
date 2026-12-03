use chacha20poly1305::aead::{Aead, Generate, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{CryptoError, SubKey};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    pub fn generate() -> Result<Self, CryptoError> {
        <[u8; NONCE_LEN]>::try_generate()
            .map(Self)
            .map_err(|_| CryptoError::Random)
    }

    pub const fn from_bytes(bytes: [u8; NONCE_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }
}

pub struct Plaintext(Zeroizing<Vec<u8>>);

impl Plaintext {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub fn encrypt(
    key: &SubKey,
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cipher(key)?
        .encrypt(
            &XNonce::from(nonce.0),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)
}

pub fn decrypt(
    key: &SubKey,
    nonce: &Nonce,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Plaintext, CryptoError> {
    cipher(key)?
        .decrypt(
            &XNonce::from(nonce.0),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(|bytes| Plaintext(Zeroizing::new(bytes)))
        .map_err(|_| CryptoError::Decrypt)
}

fn cipher(key: &SubKey) -> Result<XChaCha20Poly1305, CryptoError> {
    if !key.purpose().is_encryption() {
        return Err(CryptoError::WrongPurpose);
    }
    Ok(XChaCha20Poly1305::new(key.expose().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Purpose, SymmetricKey};

    fn key() -> SubKey {
        SymmetricKey::from_bytes([7; 32]).derive(Purpose::Item)
    }

    #[test]
    fn round_trip_binds_the_associated_data() {
        let nonce = Nonce::generate().unwrap();
        let ciphertext = encrypt(&key(), &nonce, b"aad", b"record").unwrap();
        assert_eq!(ciphertext.len(), b"record".len() + TAG_LEN);
        assert_eq!(
            decrypt(&key(), &nonce, b"aad", &ciphertext)
                .unwrap()
                .as_bytes(),
            b"record"
        );
        assert_eq!(
            decrypt(&key(), &nonce, b"other", &ciphertext).err(),
            Some(CryptoError::Decrypt)
        );
        let other_key = SymmetricKey::from_bytes([8; 32]).derive(Purpose::Item);
        assert_eq!(
            decrypt(&other_key, &nonce, b"aad", &ciphertext).err(),
            Some(CryptoError::Decrypt)
        );
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 1;
        assert_eq!(
            decrypt(&key(), &nonce, b"aad", &tampered).err(),
            Some(CryptoError::Decrypt)
        );
    }

    #[test]
    fn only_encryption_purposes_reach_the_cipher() {
        let root = SymmetricKey::from_bytes([9; 32]);
        let nonce = Nonce::generate().unwrap();
        for purpose in Purpose::ALL {
            let key = root.derive(purpose);
            let sealed = encrypt(&key, &nonce, b"aad", b"record");
            if purpose.is_encryption() {
                let ciphertext = sealed.unwrap();
                assert_eq!(
                    decrypt(&key, &nonce, b"aad", &ciphertext)
                        .unwrap()
                        .as_bytes(),
                    b"record"
                );
            } else {
                assert_eq!(sealed.err(), Some(CryptoError::WrongPurpose), "{purpose:?}");
                assert_eq!(
                    decrypt(&key, &nonce, b"aad", &[0; 32]).err(),
                    Some(CryptoError::WrongPurpose),
                    "{purpose:?}"
                );
            }
        }
        assert!(!Purpose::RecoverySign.is_encryption());
        assert!(!Purpose::RecoverySeal.is_encryption());
    }

    #[test]
    fn generated_nonces_differ() {
        assert_ne!(Nonce::generate().unwrap(), Nonce::generate().unwrap());
    }
}
