use ed25519_dalek::{Signer, SigningKey};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{Algorithm, HashAlg, Signature};
use zeroize::Zeroizing;

use crate::{KeyType, SshError};

pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SignFlags {
    #[default]
    Default,
    RsaSha256,
    RsaSha512,
}

impl SignFlags {
    pub fn from_bits(bits: u32) -> Result<Self, SshError> {
        match bits {
            0 => Ok(Self::Default),
            SSH_AGENT_RSA_SHA2_256 => Ok(Self::RsaSha256),
            SSH_AGENT_RSA_SHA2_512 => Ok(Self::RsaSha512),
            _ => Err(SshError::UnsupportedFlags),
        }
    }

    pub fn bits(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::RsaSha256 => SSH_AGENT_RSA_SHA2_256,
            Self::RsaSha512 => SSH_AGENT_RSA_SHA2_512,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignAlgorithm {
    Ed25519,
    RsaSha256,
    RsaSha512,
}

impl SignAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::RsaSha256 => "rsa-sha2-256",
            Self::RsaSha512 => "rsa-sha2-512",
        }
    }

    pub fn for_key(key_type: KeyType, flags: SignFlags) -> Result<Self, SshError> {
        match (key_type, flags) {
            (KeyType::Ed25519, SignFlags::Default) => Ok(Self::Ed25519),
            (KeyType::Rsa, SignFlags::RsaSha256) => Ok(Self::RsaSha256),
            (KeyType::Rsa, SignFlags::RsaSha512) => Ok(Self::RsaSha512),
            (KeyType::Ed25519 | KeyType::Rsa, _) => Err(SshError::UnsupportedFlags),
            (KeyType::MlDsa44Ed25519, _) => Err(SshError::Unsupported),
        }
    }

    pub(crate) fn ssh_algorithm(self) -> Algorithm {
        match self {
            Self::Ed25519 => Algorithm::Ed25519,
            Self::RsaSha256 => Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            Self::RsaSha512 => Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
        }
    }
}

pub(crate) fn sign_ed25519(pair: &Ed25519Keypair, data: &[u8]) -> Result<Vec<u8>, SshError> {
    let seed = Zeroizing::new(pair.private.to_bytes());
    let signing_key = SigningKey::from_bytes(&seed);
    if signing_key.verifying_key().to_bytes() != pair.public.0 {
        return Err(SshError::Damaged);
    }
    Ok(signing_key.sign(data).to_bytes().to_vec())
}

pub(crate) fn encode_wire_signature(
    algorithm: SignAlgorithm,
    raw_signature: Vec<u8>,
) -> Result<Vec<u8>, SshError> {
    let signature =
        Signature::new(algorithm.ssh_algorithm(), raw_signature).map_err(|_| SshError::Encoding)?;
    Vec::try_from(signature).map_err(|_| SshError::Encoding)
}
