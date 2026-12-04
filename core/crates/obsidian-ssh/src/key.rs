use std::fmt;

use ed25519_dalek::SigningKey;
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_key::{Cipher, HashAlg, Kdf, LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::{KeyType, NewKey, SshError, rsa_key};

pub const MAX_OPENSSH_LEN: usize = 16 * 1024;
pub const MAX_KDF_ROUNDS: u32 = 256;
const EXPORT_KDF_ROUNDS: u32 = 16;
const EXPORT_SALT_LEN: usize = 16;

pub struct SshKey {
    key: PrivateKey,
    key_type: KeyType,
    bits: u32,
}

impl SshKey {
    pub fn generate(new: NewKey, comment: &str) -> Result<Self, SshError> {
        check_comment(comment)?;
        let data = match new {
            NewKey::Ed25519 => ed25519_keypair()?,
            NewKey::Rsa3072 => rsa_key::generate(3072)?,
            NewKey::Rsa4096 => rsa_key::generate(4096)?,
            NewKey::MlDsa44Ed25519 => return Err(SshError::Unavailable),
        };
        Self::from_key(PrivateKey::new(data, comment).map_err(|_| SshError::Encoding)?)
    }

    pub fn import(openssh: &str, passphrase: Option<&str>) -> Result<Self, SshError> {
        if openssh.len() > MAX_OPENSSH_LEN {
            return Err(SshError::Malformed);
        }
        let key = PrivateKey::from_openssh(openssh).map_err(|error| match error {
            ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
                SshError::Unsupported
            }
            _ => SshError::Malformed,
        })?;
        match key.public_key().key_data() {
            KeyData::Ed25519(_) => {}
            KeyData::Rsa(public) => {
                rsa_key::checked_modulus(public)?;
            }
            _ => return Err(SshError::Unsupported),
        }
        if !key.is_encrypted() {
            return Self::from_key(key);
        }
        let passphrase = passphrase.ok_or(SshError::PassphraseRequired)?;
        if let Kdf::Bcrypt { rounds, .. } = key.kdf()
            && *rounds > MAX_KDF_ROUNDS
        {
            return Err(SshError::KdfTooExpensive);
        }
        let key = key.decrypt(passphrase).map_err(|error| match error {
            ssh_key::Error::Crypto => SshError::WrongPassphrase,
            _ => SshError::Damaged,
        })?;
        Self::from_key(key).map_err(|error| match error {
            SshError::Malformed => SshError::Damaged,
            other => other,
        })
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    pub fn bits(&self) -> u32 {
        self.bits
    }

    pub fn comment(&self) -> &str {
        self.key.comment()
    }

    pub fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }

    pub fn public_openssh(&self) -> Result<String, SshError> {
        self.key
            .public_key()
            .to_openssh()
            .map_err(|_| SshError::Encoding)
    }

    pub fn private_openssh(&self, passphrase: &str) -> Result<Zeroizing<String>, SshError> {
        if passphrase.is_empty() {
            return Err(SshError::EmptyPassphrase);
        }
        let kdf = Kdf::Bcrypt {
            salt: obsidian_crypto::random_bytes::<EXPORT_SALT_LEN>()?.to_vec(),
            rounds: EXPORT_KDF_ROUNDS,
        };
        let checkint = u32::from_le_bytes(obsidian_crypto::random_bytes()?);
        self.key
            .encrypt_with(Cipher::Aes256Ctr, kdf, checkint, passphrase)
            .and_then(|encrypted| encrypted.to_openssh(LineEnding::LF))
            .map_err(|_| SshError::Encoding)
    }

    pub fn private_openssh_unencrypted(&self) -> Result<Zeroizing<String>, SshError> {
        self.key
            .to_openssh(LineEnding::LF)
            .map_err(|_| SshError::Encoding)
    }

    fn from_key(key: PrivateKey) -> Result<Self, SshError> {
        check_comment(key.comment())?;
        let (key_type, bits) = match key.key_data() {
            KeypairData::Ed25519(pair) => {
                let seed = Zeroizing::new(pair.private.to_bytes());
                if ed25519_public(&seed) != pair.public {
                    return Err(SshError::Malformed);
                }
                (KeyType::Ed25519, 256)
            }
            KeypairData::Rsa(pair) => (KeyType::Rsa, rsa_key::validate(pair)?),
            _ => return Err(SshError::Unsupported),
        };
        Ok(Self {
            key,
            key_type,
            bits,
        })
    }
}

impl fmt::Debug for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKey")
            .field("key_type", &self.key_type)
            .field("bits", &self.bits)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

fn ed25519_keypair() -> Result<KeypairData, SshError> {
    let seed = Zeroizing::new(obsidian_crypto::random_bytes::<
        { Ed25519PrivateKey::BYTE_SIZE },
    >()?);
    Ok(KeypairData::Ed25519(Ed25519Keypair {
        public: ed25519_public(&seed),
        private: Ed25519PrivateKey::from_bytes(&seed),
    }))
}

fn ed25519_public(seed: &[u8; Ed25519PrivateKey::BYTE_SIZE]) -> Ed25519PublicKey {
    Ed25519PublicKey(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

fn check_comment(comment: &str) -> Result<(), SshError> {
    if comment.chars().any(char::is_control) {
        return Err(SshError::InvalidComment);
    }
    Ok(())
}
