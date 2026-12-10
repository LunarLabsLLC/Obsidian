mod directory;

use obsidian_crypto::{
    KEY_LEN, PUBLIC_KEY_LEN, SEALING_PUBLIC_KEY_LEN, SealingKey, SealingPublicKey,
    SignatureAlgorithm, SigningKey, Suite, SymmetricKey, VerifyingKey, sha256,
};
use serde::Serialize;
use serde_bytes::ByteArray;

use crate::cbor::encode;
use crate::{FORMAT_VERSION, KeyError};

pub use directory::{
    DIRECTORY_CONTINUITY_LABEL, DIRECTORY_LABEL, DirectoryEntry, Pin, Trust, VerifiedIdentity,
};

pub const FINGERPRINT_LEN: usize = 32;
pub const SAFETY_NUMBER_GROUPS: usize = 6;

pub struct IdentityKeys {
    uek: SealingKey,
    ask: SigningKey,
}

impl IdentityKeys {
    pub fn generate() -> Result<Self, KeyError> {
        Self::from_seeds(&SymmetricKey::generate()?, SymmetricKey::generate()?)
    }

    pub fn from_seeds(uek_seed: &SymmetricKey, ask_seed: SymmetricKey) -> Result<Self, KeyError> {
        Ok(Self {
            uek: SealingKey::from_seed(uek_seed)?,
            ask: SigningKey::from_seed(ask_seed),
        })
    }

    pub fn public(&self) -> IdentityPublic {
        self.public_at(Suite::Two.id())
    }

    pub(crate) fn public_at(&self, suite: u64) -> IdentityPublic {
        IdentityPublic {
            uek: self.uek.public_key(),
            ask: self.ask.verifying_key(),
            suite,
            sig_alg: SignatureAlgorithm::Ed25519.id(),
        }
    }

    pub(crate) fn sealing(&self) -> &SealingKey {
        &self.uek
    }

    pub(crate) fn signing(&self) -> &SigningKey {
        &self.ask
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    uek: SealingPublicKey,
    ask: VerifyingKey,
    suite: u64,
    sig_alg: u64,
}

impl IdentityPublic {
    pub fn from_bytes(
        uek: [u8; SEALING_PUBLIC_KEY_LEN],
        ask: &[u8; PUBLIC_KEY_LEN],
        (suite, sig_alg): (u64, u64),
    ) -> Result<Self, KeyError> {
        Ok(Self {
            uek: SealingPublicKey::from_bytes(uek)?,
            ask: VerifyingKey::from_bytes(ask)?,
            suite,
            sig_alg,
        })
    }

    pub fn uek(&self) -> &SealingPublicKey {
        &self.uek
    }

    pub fn ask(&self) -> VerifyingKey {
        self.ask
    }

    pub(crate) fn suite(&self) -> u64 {
        self.suite
    }

    pub(crate) fn sig_alg(&self) -> u64 {
        self.sig_alg
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(sha256(&encode(&FingerprintInput {
            v: FORMAT_VERSION,
            ask: ByteArray::new(self.ask.to_bytes()),
            uek: ByteArray::new(self.uek.to_bytes()),
            suite: self.suite,
            sig_alg: self.sig_alg,
        })))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; FINGERPRINT_LEN]);

impl Fingerprint {
    pub fn safety_number(&self) -> String {
        self.0
            .as_chunks::<5>()
            .0
            .iter()
            .take(SAFETY_NUMBER_GROUPS)
            .map(|chunk| {
                let value = chunk
                    .iter()
                    .fold(0u64, |value, byte| value << 8 | u64::from(*byte));
                format!("{:05}", value % 100_000)
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Serialize)]
struct FingerprintInput {
    v: u64,
    ask: ByteArray<PUBLIC_KEY_LEN>,
    uek: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    suite: u64,
    sig_alg: u64,
}

const _: () = assert!(SAFETY_NUMBER_GROUPS * 5 <= FINGERPRINT_LEN && KEY_LEN == FINGERPRINT_LEN);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fingerprint_covers_the_suite_and_signature_algorithm() {
        let public = IdentityKeys::from_seeds(
            &SymmetricKey::from_bytes([1; KEY_LEN]),
            SymmetricKey::from_bytes([2; KEY_LEN]),
        )
        .unwrap()
        .public();
        let tagged = |tags| {
            IdentityPublic::from_bytes(public.uek.to_bytes(), &public.ask.to_bytes(), tags)
                .unwrap()
                .fingerprint()
        };
        let two = (Suite::Two.id(), SignatureAlgorithm::Ed25519.id());
        assert_eq!(tagged(two), public.fingerprint());
        assert_ne!(tagged((3, two.1)), public.fingerprint());
        assert_ne!(tagged((two.0, 2)), public.fingerprint());
    }
}
