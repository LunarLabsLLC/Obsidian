use chacha20poly1305::aead::Generate;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Argon2Profile, CryptoError, SALT_LEN, derive_password_key, normalize_password};

pub const KEY_LEN: usize = 32;
pub const RECOVERY_ID_LABEL: &str = "obsidian/v1/recovery-id";
pub const USER_KEY_ID_LABEL: &str = "obsidian/v1/user-key-id";
pub const SHARE_STATUS_LABEL: &str = "obsidian/v1/share-link-status";
pub const SHARE_OPEN_LABEL: &str = "obsidian/v1/share-link-open";
pub const SHARE_PASSCODE_LABEL: &str = "obsidian/v1/share-link-passcode";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    Item,
    VaultManifest,
    Backup,
    SecretPortal,
    RecoverySign,
    RecoverySeal,
    KeyWrap,
    AccountKeyring,
    RestoredVault,
    PasswordIdentity,
    BackupAuth,
    Export,
    Attachment,
    PendingAuth,
    ShareLink,
    BreachCacheIdentity,
}

impl Purpose {
    pub const ALL: [Self; 16] = [
        Self::Item,
        Self::VaultManifest,
        Self::Backup,
        Self::SecretPortal,
        Self::RecoverySign,
        Self::RecoverySeal,
        Self::KeyWrap,
        Self::AccountKeyring,
        Self::RestoredVault,
        Self::PasswordIdentity,
        Self::BackupAuth,
        Self::Export,
        Self::Attachment,
        Self::PendingAuth,
        Self::ShareLink,
        Self::BreachCacheIdentity,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Item => "obsidian/v1/item",
            Self::VaultManifest => "obsidian/v1/vault-manifest",
            Self::Backup => "obsidian/v1/backup",
            Self::SecretPortal => "obsidian/v1/secret-portal",
            Self::RecoverySign => "obsidian/v1/recovery-sign",
            Self::RecoverySeal => "obsidian/v1/recovery-seal",
            Self::KeyWrap => "obsidian/v1/key-wrap",
            Self::AccountKeyring => "obsidian/v1/account-keyring",
            Self::RestoredVault => "obsidian/v1/restored-vault",
            Self::PasswordIdentity => "obsidian/v1/password-identity",
            Self::BackupAuth => "obsidian/v1/backup-auth",
            Self::Export => "obsidian/v1/export",
            Self::Attachment => "obsidian/v1/attachment",
            Self::PendingAuth => "obsidian/v1/pending-auth",
            Self::ShareLink => "obsidian/v1/share-link",
            Self::BreachCacheIdentity => "obsidian/v1/breach-cache-identity",
        }
    }

    pub const fn is_mac(self) -> bool {
        matches!(
            self,
            Self::RestoredVault | Self::BackupAuth | Self::BreachCacheIdentity
        )
    }

    pub const fn is_encryption(self) -> bool {
        matches!(
            self,
            Self::Item
                | Self::VaultManifest
                | Self::Backup
                | Self::SecretPortal
                | Self::KeyWrap
                | Self::AccountKeyring
                | Self::PasswordIdentity
                | Self::Export
                | Self::Attachment
                | Self::PendingAuth
                | Self::ShareLink
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecoveryId([u8; KEY_LEN]);

impl RecoveryId {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

pub struct SymmetricKey(Zeroizing<[u8; KEY_LEN]>);

impl SymmetricKey {
    pub fn generate() -> Result<Self, CryptoError> {
        <[u8; KEY_LEN]>::try_generate()
            .map(Self::from_bytes)
            .map_err(|_| CryptoError::Random)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_zeroizing(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(bytes)
    }

    pub fn into_zeroizing(self) -> Zeroizing<[u8; KEY_LEN]> {
        self.0
    }

    pub(crate) fn zeroed() -> Self {
        Self::from_bytes([0u8; KEY_LEN])
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::Decrypt);
        }
        let mut key = Self::zeroed();
        key.expose_mut().copy_from_slice(bytes);
        Ok(key)
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub(crate) fn expose_mut(&mut self) -> &mut [u8; KEY_LEN] {
        &mut self.0
    }

    pub fn derive(&self, purpose: Purpose) -> SubKey {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        self.expand(purpose.label(), &mut bytes);
        SubKey { bytes, purpose }
    }

    pub fn recovery_id(&self) -> RecoveryId {
        let mut bytes = [0u8; KEY_LEN];
        self.expand(RECOVERY_ID_LABEL, &mut bytes);
        RecoveryId(bytes)
    }

    pub fn user_key_id(&self) -> [u8; KEY_LEN] {
        let mut bytes = [0u8; KEY_LEN];
        self.expand(USER_KEY_ID_LABEL, &mut bytes);
        bytes
    }

    pub fn share_status_token(&self) -> Zeroizing<[u8; KEY_LEN]> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        self.expand(SHARE_STATUS_LABEL, &mut bytes);
        bytes
    }

    pub fn share_open_token(&self) -> Zeroizing<[u8; KEY_LEN]> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        self.expand(SHARE_OPEN_LABEL, &mut bytes);
        bytes
    }

    pub fn with_share_passcode(
        &self,
        passcode: &str,
        salt: &[u8; SALT_LEN],
    ) -> Result<Self, CryptoError> {
        let stretched =
            derive_password_key(&normalize_password(passcode), salt, Argon2Profile::Standard)?;
        let mut both = Zeroizing::new([0u8; 2 * KEY_LEN]);
        both[..KEY_LEN].copy_from_slice(self.expose());
        both[KEY_LEN..].copy_from_slice(stretched.expose());
        let mut key = Self::zeroed();
        expand(both.as_slice(), SHARE_PASSCODE_LABEL, key.expose_mut());
        Ok(key)
    }

    fn expand(&self, label: &str, output: &mut [u8; KEY_LEN]) {
        expand(self.0.as_slice(), label, output);
    }
}

fn expand(ikm: &[u8], label: &str, output: &mut [u8; KEY_LEN]) {
    Hkdf::<Sha256>::new(None, ikm)
        .expand(label.as_bytes(), output)
        .expect("32 bytes is a valid HKDF-SHA-256 output length");
}

pub struct SubKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
    purpose: Purpose,
}

pub fn sha256(data: &[u8]) -> [u8; KEY_LEN] {
    use sha2::Digest;
    Sha256::digest(data).into()
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    <[u8; N]>::try_generate().map_err(|_| CryptoError::Random)
}

impl SubKey {
    pub(crate) fn from_agreement(
        shared: &[u8; KEY_LEN],
        ephemeral_public: &[u8],
        device_public: &[u8],
        aad: &[u8],
    ) -> Self {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(None, shared)
            .expand_multi_info(
                &[
                    crate::DEVICE_AGREEMENT_LABEL.as_bytes(),
                    ephemeral_public,
                    device_public,
                    aad,
                ],
                bytes.as_mut_slice(),
            )
            .expect("32 bytes is a valid HKDF-SHA-256 output length");
        Self {
            bytes,
            purpose: Purpose::KeyWrap,
        }
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    pub fn mac_bytes(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        if !self.purpose.is_mac() {
            return Err(CryptoError::WrongPurpose);
        }
        Ok(self.bytes.clone())
    }

    pub fn from_mac_bytes(purpose: Purpose, key: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
        if !purpose.is_mac() {
            return Err(CryptoError::WrongPurpose);
        }
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        bytes.copy_from_slice(key);
        Ok(Self { bytes, purpose })
    }

    pub fn mac(&self, message: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {
        if !self.purpose.is_mac() {
            return Err(CryptoError::WrongPurpose);
        }
        let mut mac = self.hmac();
        mac.update(message);
        Ok(mac.finalize().into_bytes().into())
    }

    pub fn verify(&self, message: &[u8], tag: &[u8; KEY_LEN]) -> Result<(), CryptoError> {
        if !self.purpose.is_mac() {
            return Err(CryptoError::WrongPurpose);
        }
        let mut mac = self.hmac();
        mac.update(message);
        mac.verify_slice(tag).map_err(|_| CryptoError::Decrypt)
    }

    fn hmac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(self.bytes.as_slice())
            .expect("HMAC-SHA-256 accepts a 32-byte key")
    }

    pub(crate) fn to_key(&self) -> SymmetricKey {
        let mut key = SymmetricKey::zeroed();
        key.expose_mut().copy_from_slice(self.bytes.as_slice());
        key
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        ikm_hex: String,
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        label: String,
        okm_hex: String,
    }

    #[test]
    fn subkeys_match_the_shared_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../spec/vectors/crypto/hkdf-subkeys.json"
        ))
        .unwrap();
        let root =
            SymmetricKey::from_bytes(hex::decode(&vectors.ikm_hex).unwrap().try_into().unwrap());
        assert_eq!(vectors.cases.len(), Purpose::ALL.len() + 4);
        for case in &vectors.cases {
            let output = match Purpose::ALL
                .into_iter()
                .find(|purpose| purpose.label() == case.label)
            {
                Some(purpose) => {
                    let subkey = root.derive(purpose);
                    assert_eq!(subkey.purpose(), purpose);
                    *subkey.expose()
                }
                None if case.label == USER_KEY_ID_LABEL => root.user_key_id(),
                None if case.label == SHARE_STATUS_LABEL => *root.share_status_token(),
                None if case.label == SHARE_OPEN_LABEL => *root.share_open_token(),
                None => {
                    assert_eq!(case.label, RECOVERY_ID_LABEL);
                    *root.recovery_id().as_bytes()
                }
            };
            assert_eq!(hex::encode(output), case.okm_hex, "{}", case.label);
        }
    }

    #[test]
    fn every_purpose_yields_a_distinct_subkey() {
        let root = SymmetricKey::generate().unwrap();
        let subkeys: std::collections::HashSet<[u8; KEY_LEN]> = Purpose::ALL
            .into_iter()
            .map(|purpose| *root.derive(purpose).expose())
            .collect();
        assert_eq!(subkeys.len(), Purpose::ALL.len());
    }

    #[test]
    fn only_mac_subkeys_compute_a_mac() {
        let root = SymmetricKey::from_bytes([0x0b; KEY_LEN]);
        for purpose in Purpose::ALL {
            let subkey = root.derive(purpose);
            let mac = subkey.mac(b"Hi There");
            if purpose.is_mac() {
                assert_eq!(
                    *subkey.mac_bytes().unwrap(),
                    *subkey.expose(),
                    "{purpose:?}"
                );
                let tag = mac.unwrap();
                assert!(subkey.verify(b"Hi There", &tag).is_ok(), "{purpose:?}");
                let mut wrong = tag;
                wrong[0] ^= 1;
                assert_eq!(
                    subkey.verify(b"Hi There", &wrong).err(),
                    Some(CryptoError::Decrypt),
                    "{purpose:?}"
                );
            } else {
                assert_eq!(
                    subkey.mac_bytes().err(),
                    Some(CryptoError::WrongPurpose),
                    "{purpose:?}"
                );
                assert_eq!(mac.err(), Some(CryptoError::WrongPurpose), "{purpose:?}");
                assert_eq!(
                    subkey.verify(b"Hi There", &[0; KEY_LEN]).err(),
                    Some(CryptoError::WrongPurpose),
                    "{purpose:?}"
                );
                assert_eq!(
                    SubKey::from_mac_bytes(purpose, &[0x0b; KEY_LEN]).err(),
                    Some(CryptoError::WrongPurpose),
                    "{purpose:?}"
                );
            }
        }
        let subkey = SubKey {
            bytes: Zeroizing::new([0x0b; KEY_LEN]),
            purpose: Purpose::RestoredVault,
        };
        assert_eq!(
            hex::encode(subkey.mac(b"Hi There").unwrap()),
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );
        assert!(Purpose::BackupAuth.is_mac());
        assert!(!Purpose::BackupAuth.is_encryption());
    }

    #[test]
    fn generated_keys_differ() {
        let first = SymmetricKey::generate().unwrap();
        let second = SymmetricKey::generate().unwrap();
        assert_ne!(*first.0, *second.0);
    }
}
