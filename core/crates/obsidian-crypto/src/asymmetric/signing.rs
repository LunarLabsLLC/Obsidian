use ed25519_dalek::Signer;

use crate::{CryptoError, KEY_LEN, SymmetricKey};

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

pub struct SigningKey {
    seed: SymmetricKey,
    key: ed25519_dalek::SigningKey,
}

impl SigningKey {
    pub fn generate() -> Result<Self, CryptoError> {
        SymmetricKey::generate().map(Self::from_seed)
    }

    pub fn from_seed(seed: SymmetricKey) -> Self {
        let key = ed25519_dalek::SigningKey::from_bytes(seed.expose());
        Self { seed, key }
    }

    pub fn seed(&self) -> &SymmetricKey {
        &self.seed
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.key.verifying_key())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.key.sign(message).to_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        ed25519_dalek::VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidPublicKey)
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), CryptoError> {
        self.0
            .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature.0))
            .map_err(|_| CryptoError::Signature)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl Signature {
    pub const fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0
    }
}

const _: () = assert!(KEY_LEN == ed25519_dalek::SECRET_KEY_LENGTH);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_1_signs_and_verifies() {
        let seed: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let key = SigningKey::from_seed(SymmetricKey::from_bytes(seed));
        assert_eq!(
            hex::encode(key.verifying_key().to_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let signature = key.sign(b"");
        assert_eq!(
            hex::encode(signature.to_bytes()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(key.verifying_key().verify(b"", &signature).is_ok());
        assert_eq!(
            key.verifying_key().verify(b"x", &signature).err(),
            Some(CryptoError::Signature)
        );
    }

    #[test]
    fn small_order_public_keys_are_refused_by_strict_verification() {
        let mut small_order = [0u8; PUBLIC_KEY_LEN];
        small_order[0] = 1;
        let key = VerifyingKey::from_bytes(&small_order).unwrap();
        let mut forged = [0u8; SIGNATURE_LEN];
        forged[0] = 1;
        assert_eq!(
            key.verify(b"anything", &Signature::from_bytes(forged))
                .err(),
            Some(CryptoError::Signature)
        );
    }
}
