use obsidian_crypto::{
    Argon2Profile, KEY_LEN, NONCE_LEN, Nonce, Purpose, SALT_LEN, SubKey, Suite, SymmetricKey,
    WRAPPED_KEY_LEN,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use crate::cbor::{decode_canonical, encode};
use crate::{AccountId, DeviceId, FORMAT_VERSION, ID_LEN, StoreId, VaultError};

pub const WRAP_LABEL: &str = "obsidian/v1/key-wrap";
const PASSWORD_IDENTITY_LABEL: &str = "obsidian/v1/password-identity";
const SIGN_IN_IDENTITY_LABEL: &str = "obsidian/v1/sign-in-identity";
const PENDING_IDENTITY_LABEL: &str = "obsidian/v1/pending-identity";
const PENDING_ROTATION_LABEL: &str = "obsidian/v1/pending-rotation";
const MAX_WRAPPED_KEY_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapContext {
    DeviceSlot {
        device: DeviceId,
        store: StoreId,
    },
    PasswordIdentity {
        device: DeviceId,
        store: StoreId,
    },
    UserKeyByRecovery,
    UserKeyByPassword {
        salt: [u8; SALT_LEN],
        profile: Argon2Profile,
    },
    BackupKeyByPassword {
        salt: [u8; SALT_LEN],
        profile: Argon2Profile,
    },
    RecoveryPublicKey,
    BackupAuth,
    RecoveryKeyDisplayed,
    RecoveryKeyPending,
    AccountState {
        store: StoreId,
        account: AccountId,
        generation: u64,
    },
    AccountKeyring {
        account: AccountId,
        epoch: u64,
    },
    SignInIdentity {
        device: DeviceId,
        account: AccountId,
        epoch: u64,
    },
    PendingIdentity {
        device: DeviceId,
        account: AccountId,
        store: StoreId,
    },
    PendingRotation {
        device: DeviceId,
        account: AccountId,
        store: StoreId,
        epoch: u64,
    },
    RetainedKeyring {
        account: AccountId,
        epoch: u64,
    },
}

impl WrapContext {
    pub fn aad(&self) -> Vec<u8> {
        let mut aad = WrapAad {
            v: FORMAT_VERSION,
            kind: "",
            salt: None,
            epoch: None,
            label: WRAP_LABEL,
            store: None,
            suite: Suite::Two.id(),
            argon2: None,
            device: None,
            account: None,
            generation: None,
        };
        match *self {
            Self::DeviceSlot { device, store } => {
                aad.kind = "device-slot";
                aad.device = Some(ByteArray::new(device.0));
                aad.store = Some(ByteArray::new(store.0));
            }
            Self::PasswordIdentity { device, store } => {
                aad.label = PASSWORD_IDENTITY_LABEL;
                aad.kind = "password-identity";
                aad.device = Some(ByteArray::new(device.0));
                aad.store = Some(ByteArray::new(store.0));
            }
            Self::UserKeyByRecovery => aad.kind = "user-key-recovery",
            Self::UserKeyByPassword { salt, profile } => {
                aad.kind = "user-key-password";
                aad.salt = Some(ByteArray::new(salt));
                aad.argon2 = Some(profile.name());
            }
            Self::BackupKeyByPassword { salt, profile } => {
                aad.kind = "backup-key-password";
                aad.salt = Some(ByteArray::new(salt));
                aad.argon2 = Some(profile.name());
            }
            Self::RecoveryPublicKey => aad.kind = "recovery-public-key",
            Self::BackupAuth => aad.kind = "backup-auth",
            Self::RecoveryKeyDisplayed => aad.kind = "recovery-key-displayed",
            Self::RecoveryKeyPending => aad.kind = "recovery-key-pending",
            Self::AccountState {
                store,
                account,
                generation,
            } => {
                aad.kind = "account-state";
                aad.store = Some(ByteArray::new(store.0));
                aad.account = Some(ByteArray::new(account.0));
                aad.generation = Some(generation);
            }
            Self::AccountKeyring { account, epoch } => {
                aad.kind = "account-keyring";
                aad.account = Some(ByteArray::new(account.0));
                aad.epoch = Some(epoch);
            }
            Self::SignInIdentity {
                device,
                account,
                epoch,
            } => {
                aad.label = SIGN_IN_IDENTITY_LABEL;
                aad.kind = "sign-in-identity";
                aad.device = Some(ByteArray::new(device.0));
                aad.account = Some(ByteArray::new(account.0));
                aad.epoch = Some(epoch);
            }
            Self::PendingIdentity {
                device,
                account,
                store,
            } => {
                aad.label = PENDING_IDENTITY_LABEL;
                aad.kind = "pending-identity";
                aad.device = Some(ByteArray::new(device.0));
                aad.account = Some(ByteArray::new(account.0));
                aad.store = Some(ByteArray::new(store.0));
            }
            Self::PendingRotation {
                device,
                account,
                store,
                epoch,
            } => {
                aad.label = PENDING_ROTATION_LABEL;
                aad.kind = "pending-rotation";
                aad.device = Some(ByteArray::new(device.0));
                aad.account = Some(ByteArray::new(account.0));
                aad.store = Some(ByteArray::new(store.0));
                aad.epoch = Some(epoch);
            }
            Self::RetainedKeyring { account, epoch } => {
                aad.kind = "retained-keyring";
                aad.account = Some(ByteArray::new(account.0));
                aad.epoch = Some(epoch);
            }
        }
        encode(&aad)
    }
}

#[derive(Serialize)]
struct WrapAad {
    v: u64,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    salt: Option<ByteArray<SALT_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    store: Option<ByteArray<ID_LEN>>,
    suite: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    argon2: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<ByteArray<ID_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<ByteArray<ID_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrappedKey {
    nonce: Nonce,
    ciphertext: [u8; WRAPPED_KEY_LEN],
}

impl WrappedKey {
    pub fn wrap(
        wrapping: &SubKey,
        context: &WrapContext,
        key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        Self::wrap_with_nonce(wrapping, context, Nonce::generate()?, key)
    }

    pub(crate) fn wrap_with_nonce(
        wrapping: &SubKey,
        context: &WrapContext,
        nonce: Nonce,
        key: &SymmetricKey,
    ) -> Result<Self, VaultError> {
        let ciphertext = obsidian_crypto::wrap_key(wrapping, &nonce, &context.aad(), key)?;
        Ok(Self { nonce, ciphertext })
    }

    pub fn unwrap(
        &self,
        wrapping: &SubKey,
        context: &WrapContext,
    ) -> Result<SymmetricKey, VaultError> {
        Ok(obsidian_crypto::unwrap_key(
            wrapping,
            &self.nonce,
            &context.aad(),
            &self.ciphertext,
        )?)
    }

    pub fn seal_bytes(
        wrapping: &SubKey,
        context: &WrapContext,
        bytes: &[u8; KEY_LEN],
    ) -> Result<Self, VaultError> {
        let nonce = Nonce::generate()?;
        let ciphertext =
            obsidian_crypto::encrypt(require_key_wrap(wrapping)?, &nonce, &context.aad(), bytes)?
                .try_into()
                .map_err(|_| VaultError::InvalidField)?;
        Ok(Self { nonce, ciphertext })
    }

    pub fn open_bytes(
        &self,
        wrapping: &SubKey,
        context: &WrapContext,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        let plaintext = obsidian_crypto::decrypt(
            require_key_wrap(wrapping)?,
            &self.nonce,
            &context.aad(),
            &self.ciphertext,
        )?;
        if plaintext.as_bytes().len() != KEY_LEN {
            return Err(VaultError::InvalidField);
        }
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        bytes.copy_from_slice(plaintext.as_bytes());
        Ok(bytes)
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireWrappedKey {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.ciphertext),
            nonce: ByteArray::new(*self.nonce.as_bytes()),
            suite: Suite::Two.id(),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireWrappedKey = decode_canonical(bytes, MAX_WRAPPED_KEY_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
        Ok(Self {
            nonce: Nonce::from_bytes(wire.nonce.into_array()),
            ciphertext: wire.ct.into_array(),
        })
    }
}

fn require_key_wrap(key: &SubKey) -> Result<&SubKey, VaultError> {
    if key.purpose() == Purpose::KeyWrap {
        Ok(key)
    } else {
        Err(VaultError::Crypto(
            obsidian_crypto::CryptoError::WrongPurpose,
        ))
    }
}

#[derive(Serialize, Deserialize)]
struct WireWrappedKey {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        wrapping_key_hex: String,
        key_hex: String,
        nonce_hex: String,
        cases: Vec<Case>,
        decode_failures: Vec<Failure>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        context: String,
        device_id_hex: Option<String>,
        store_id_hex: Option<String>,
        account_id_hex: Option<String>,
        generation: Option<u64>,
        epoch: Option<u64>,
        salt_hex: Option<String>,
        argon2: Option<String>,
        aad_hex: String,
        wrapped_hex: String,
    }

    #[derive(serde::Deserialize)]
    struct Failure {
        name: String,
        wrapped_hex: String,
        error: String,
    }

    fn array<const N: usize>(text: &Option<String>) -> [u8; N] {
        hex::decode(text.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn context(case: &Case) -> WrapContext {
        let profile = || Argon2Profile::from_name(case.argon2.as_deref().unwrap()).unwrap();
        match case.context.as_str() {
            "device-slot" => WrapContext::DeviceSlot {
                device: DeviceId(array(&case.device_id_hex)),
                store: StoreId(array(&case.store_id_hex)),
            },
            "user-key-recovery" => WrapContext::UserKeyByRecovery,
            "user-key-password" => WrapContext::UserKeyByPassword {
                salt: array(&case.salt_hex),
                profile: profile(),
            },
            "backup-key-password" => WrapContext::BackupKeyByPassword {
                salt: array(&case.salt_hex),
                profile: profile(),
            },
            "recovery-public-key" => WrapContext::RecoveryPublicKey,
            "backup-auth" => WrapContext::BackupAuth,
            "recovery-key-displayed" => WrapContext::RecoveryKeyDisplayed,
            "recovery-key-pending" => WrapContext::RecoveryKeyPending,
            "account-state" => WrapContext::AccountState {
                store: StoreId(array(&case.store_id_hex)),
                account: AccountId(array(&case.account_id_hex)),
                generation: case.generation.unwrap(),
            },
            "account-keyring" => WrapContext::AccountKeyring {
                account: AccountId(array(&case.account_id_hex)),
                epoch: case.epoch.unwrap(),
            },
            other => panic!("unknown context {other}"),
        }
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/key-wrap.json"
        ))
        .unwrap()
    }

    #[test]
    fn wrapped_keys_match_the_shared_vectors() {
        let vectors = vectors();
        let wrapping = SymmetricKey::from_bytes(array(&Some(vectors.wrapping_key_hex.clone())))
            .derive(Purpose::KeyWrap);
        let key: [u8; 32] = array(&Some(vectors.key_hex.clone()));
        let nonce = Nonce::from_bytes(array(&Some(vectors.nonce_hex.clone())));
        assert_eq!(vectors.cases.len(), 10);
        let mut aads = std::collections::HashSet::new();
        for case in &vectors.cases {
            let context = context(case);
            assert_eq!(hex::encode(context.aad()), case.aad_hex, "{}", case.context);
            assert!(aads.insert(case.aad_hex.clone()));
            let wrapped = WrappedKey::wrap_with_nonce(
                &wrapping,
                &context,
                nonce,
                &SymmetricKey::from_bytes(key),
            )
            .unwrap();
            assert_eq!(
                hex::encode(wrapped.to_cbor()),
                case.wrapped_hex,
                "{}",
                case.context
            );
            let decoded = WrappedKey::from_cbor(&hex::decode(&case.wrapped_hex).unwrap()).unwrap();
            assert_eq!(decoded, wrapped);
            let unwrapped = decoded.unwrap(&wrapping, &context).unwrap();
            let rewrapped =
                WrappedKey::wrap_with_nonce(&wrapping, &context, nonce, &unwrapped).unwrap();
            assert_eq!(rewrapped, wrapped);
            for other in vectors
                .cases
                .iter()
                .filter(|other| other.context != case.context)
            {
                assert!(decoded.unwrap(&wrapping, &self::context(other)).is_err());
            }
        }
    }

    #[test]
    fn malformed_wrapped_keys_are_rejected() {
        let vectors = vectors();
        assert!(!vectors.decode_failures.is_empty());
        for case in &vectors.decode_failures {
            let error = WrappedKey::from_cbor(&hex::decode(&case.wrapped_hex).unwrap())
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.name));
            assert_eq!(crate::tests::error_name(error), case.error, "{}", case.name);
        }
    }
}
