use obsidian_crypto::{
    Argon2Profile, ENCAPPED_KEY_LEN, KEY_LEN, NONCE_LEN, Nonce, Purpose, RecoveryId, RecoveryKey,
    SALT_LEN, SealedKey, SealingPublicKey, SubKey, Suite, SymmetricKey, WRAPPED_KEY_LEN,
    random_bytes, seal_key, unwrap_key, wrap_key,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use crate::cbor::{decode_canonical, encode};
use crate::key::{local_identity_key, local_password_key};
use crate::{ACCOUNT_ID_LEN, AccountError, AccountId, ExportKey, SecretKey};

pub const SLOT_LABEL: &str = "obsidian/v1/account-slot";
pub const SLOT_VERSION: u64 = 1;

const MAX_SLOT_LEN: usize = 1536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    ServerPassword,
    LocalPassword,
    Recovery,
}

impl SlotKind {
    pub const ALL: [Self; 3] = [Self::ServerPassword, Self::LocalPassword, Self::Recovery];

    pub const fn name(self) -> &'static str {
        match self {
            Self::ServerPassword => "server-password",
            Self::LocalPassword => "local-password",
            Self::Recovery => "recovery",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootKeySlot {
    account: AccountId,
    epoch: u64,
    sealed: Sealed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sealed {
    Wrapped {
        lock: Lock,
        nonce: Nonce,
        ciphertext: [u8; WRAPPED_KEY_LEN],
    },
    Recovery(Box<SealedKey>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lock {
    ServerPassword,
    LocalPassword {
        salt: [u8; SALT_LEN],
        profile: Argon2Profile,
    },
}

impl Lock {
    fn kind(self) -> SlotKind {
        match self {
            Self::ServerPassword => SlotKind::ServerPassword,
            Self::LocalPassword { .. } => SlotKind::LocalPassword,
        }
    }

    fn argon2(self) -> Option<([u8; SALT_LEN], Argon2Profile)> {
        match self {
            Self::ServerPassword => None,
            Self::LocalPassword { salt, profile } => Some((salt, profile)),
        }
    }
}

impl RootKeySlot {
    pub fn seal_server_password(
        account: AccountId,
        epoch: u64,
        root_key: &SymmetricKey,
        export_key: &ExportKey,
    ) -> Result<Self, AccountError> {
        Self::wrap(
            account,
            epoch,
            Lock::ServerPassword,
            export_key.password_wrapping_key(),
            Nonce::generate()?,
            root_key,
        )
    }

    pub fn seal_local_password(
        account: AccountId,
        epoch: u64,
        root_key: &SymmetricKey,
        secret_key: &SecretKey,
        password: &str,
        profile: Argon2Profile,
    ) -> Result<Self, AccountError> {
        Self::seal_local_password_deriving(account, epoch, root_key, secret_key, password, profile)
            .map(|(slot, _)| slot)
    }

    pub fn seal_local_password_deriving(
        account: AccountId,
        epoch: u64,
        root_key: &SymmetricKey,
        secret_key: &SecretKey,
        password: &str,
        profile: Argon2Profile,
    ) -> Result<(Self, SymmetricKey), AccountError> {
        let salt = random_bytes()?;
        let wrapping_key = local_password_key(secret_key, password, &salt, profile)?;
        let identity = local_identity_key(&wrapping_key);
        let slot = Self::wrap(
            account,
            epoch,
            Lock::LocalPassword { salt, profile },
            wrapping_key,
            Nonce::generate()?,
            root_key,
        )?;
        Ok((slot, identity))
    }

    pub fn seal_recovery(
        account: AccountId,
        epoch: u64,
        root_key: &SymmetricKey,
        recovery_public: &SealingPublicKey,
        recovery_id: &RecoveryId,
    ) -> Result<Self, AccountError> {
        let aad = aad(account, epoch, SlotKind::Recovery, None, Some(recovery_id));
        let sealed = seal_key(recovery_public, SLOT_LABEL.as_bytes(), &aad, root_key)?;
        Ok(Self {
            account,
            epoch,
            sealed: Sealed::Recovery(Box::new(sealed)),
        })
    }

    pub(crate) fn wrap(
        account: AccountId,
        epoch: u64,
        lock: Lock,
        wrapping_key: Zeroizing<[u8; KEY_LEN]>,
        nonce: Nonce,
        root_key: &SymmetricKey,
    ) -> Result<Self, AccountError> {
        let aad = aad(account, epoch, lock.kind(), lock.argon2(), None);
        let ciphertext = wrap_key(&key_wrap(wrapping_key), &nonce, &aad, root_key)?;
        Ok(Self {
            account,
            epoch,
            sealed: Sealed::Wrapped {
                lock,
                nonce,
                ciphertext,
            },
        })
    }

    pub fn open_server_password(
        &self,
        account: AccountId,
        export_key: &ExportKey,
    ) -> Result<SymmetricKey, AccountError> {
        match self.sealed {
            Sealed::Wrapped {
                lock: Lock::ServerPassword,
                ..
            } => self.unwrap(account, export_key.password_wrapping_key()),
            _ => Err(AccountError::SlotKindMismatch),
        }
    }

    pub fn open_local_password(
        &self,
        account: AccountId,
        secret_key: &SecretKey,
        password: &str,
    ) -> Result<SymmetricKey, AccountError> {
        self.open_local_password_deriving(account, secret_key, password)
            .map(|(root_key, _)| root_key)
    }

    pub fn open_local_password_deriving(
        &self,
        account: AccountId,
        secret_key: &SecretKey,
        password: &str,
    ) -> Result<(SymmetricKey, SymmetricKey), AccountError> {
        match self.sealed {
            Sealed::Wrapped {
                lock: Lock::LocalPassword { salt, profile },
                ..
            } => {
                let wrapping_key = local_password_key(secret_key, password, &salt, profile)?;
                let identity = local_identity_key(&wrapping_key);
                Ok((self.unwrap(account, wrapping_key)?, identity))
            }
            _ => Err(AccountError::SlotKindMismatch),
        }
    }

    pub fn open_recovery(
        &self,
        account: AccountId,
        recovery_key: &RecoveryKey,
    ) -> Result<SymmetricKey, AccountError> {
        let Sealed::Recovery(sealed) = &self.sealed else {
            return Err(AccountError::SlotKindMismatch);
        };
        let aad = aad(
            account,
            self.epoch,
            SlotKind::Recovery,
            None,
            Some(&recovery_key.recovery_id()),
        );
        recovery_key
            .sealing_key()?
            .open_key(SLOT_LABEL.as_bytes(), &aad, sealed)
            .map_err(|_| AccountError::WrongCredentials)
    }

    fn unwrap(
        &self,
        account: AccountId,
        wrapping_key: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<SymmetricKey, AccountError> {
        let Sealed::Wrapped {
            lock,
            nonce,
            ciphertext,
        } = &self.sealed
        else {
            return Err(AccountError::SlotKindMismatch);
        };
        let aad = aad(account, self.epoch, lock.kind(), lock.argon2(), None);
        unwrap_key(&key_wrap(wrapping_key), nonce, &aad, ciphertext)
            .map_err(|_| AccountError::WrongCredentials)
    }

    pub fn kind(&self) -> SlotKind {
        match self.sealed {
            Sealed::Wrapped { lock, .. } => lock.kind(),
            Sealed::Recovery(_) => SlotKind::Recovery,
        }
    }

    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn argon2_profile(&self) -> Option<Argon2Profile> {
        match self.sealed {
            Sealed::Wrapped {
                lock: Lock::LocalPassword { profile, .. },
                ..
            } => Some(profile),
            _ => None,
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        let mut wire = WireSlot {
            v: SLOT_VERSION,
            ct: ByteArray::new([0u8; WRAPPED_KEY_LEN]),
            enc: None,
            kind: self.kind().name().to_owned(),
            salt: None,
            epoch: self.epoch,
            nonce: None,
            suite: Suite::One.id(),
            argon2: None,
            account: ByteArray::new(self.account.0),
        };
        match self.sealed {
            Sealed::Wrapped {
                lock,
                nonce,
                ciphertext,
            } => {
                wire.ct = ByteArray::new(ciphertext);
                wire.nonce = Some(ByteArray::new(*nonce.as_bytes()));
                if let Some((salt, profile)) = lock.argon2() {
                    wire.salt = Some(ByteArray::new(salt));
                    wire.argon2 = Some(profile.name().to_owned());
                }
            }
            Sealed::Recovery(ref sealed) => {
                wire.ct = ByteArray::new(sealed.ciphertext);
                wire.enc = Some(ByteArray::new(sealed.encapped));
            }
        }
        encode(&wire)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, AccountError> {
        let wire: WireSlot = decode_canonical(bytes, MAX_SLOT_LEN)?;
        if wire.v != SLOT_VERSION {
            return Err(AccountError::UnsupportedVersion);
        }
        Suite::from_id(wire.suite).ok_or(AccountError::UnsupportedSuite)?;
        let ciphertext = wire.ct.into_array();
        let wrapped = |lock, nonce: ByteArray<NONCE_LEN>| Sealed::Wrapped {
            lock,
            nonce: Nonce::from_bytes(nonce.into_array()),
            ciphertext,
        };
        let sealed = match (
            SlotKind::from_name(&wire.kind),
            wire.nonce,
            wire.enc,
            wire.salt,
            wire.argon2,
        ) {
            (Some(SlotKind::ServerPassword), Some(nonce), None, None, None) => {
                wrapped(Lock::ServerPassword, nonce)
            }
            (Some(SlotKind::LocalPassword), Some(nonce), None, Some(salt), Some(argon2)) => {
                let profile = Argon2Profile::from_name(&argon2).ok_or(AccountError::Malformed)?;
                let salt = salt.into_array();
                wrapped(Lock::LocalPassword { salt, profile }, nonce)
            }
            (Some(SlotKind::Recovery), None, Some(enc), None, None) => {
                Sealed::Recovery(Box::new(SealedKey {
                    encapped: enc.into_array(),
                    ciphertext,
                }))
            }
            _ => return Err(AccountError::Malformed),
        };
        Ok(Self {
            account: AccountId(wire.account.into_array()),
            epoch: wire.epoch,
            sealed,
        })
    }
}

fn key_wrap(wrapping_key: Zeroizing<[u8; KEY_LEN]>) -> SubKey {
    SymmetricKey::from_zeroizing(wrapping_key).derive(Purpose::KeyWrap)
}

pub(crate) fn aad(
    account: AccountId,
    epoch: u64,
    kind: SlotKind,
    argon2: Option<([u8; SALT_LEN], Argon2Profile)>,
    recovery_id: Option<&RecoveryId>,
) -> Vec<u8> {
    encode(&SlotAad {
        v: SLOT_VERSION,
        kind: kind.name(),
        salt: argon2.map(|(salt, _)| ByteArray::new(salt)),
        epoch,
        label: SLOT_LABEL,
        suite: Suite::One.id(),
        argon2: argon2.map(|(_, profile)| profile.name()),
        account: ByteArray::new(account.0),
        recovery_id: recovery_id.map(|id| ByteArray::new(*id.as_bytes())),
    })
}

#[derive(Serialize)]
struct SlotAad {
    v: u64,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    salt: Option<ByteArray<SALT_LEN>>,
    epoch: u64,
    label: &'static str,
    suite: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    argon2: Option<&'static str>,
    account: ByteArray<ACCOUNT_ID_LEN>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_id: Option<ByteArray<KEY_LEN>>,
}

#[derive(Serialize, Deserialize)]
struct WireSlot {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enc: Option<ByteArray<ENCAPPED_KEY_LEN>>,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    salt: Option<ByteArray<SALT_LEN>>,
    epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<ByteArray<NONCE_LEN>>,
    suite: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    argon2: Option<String>,
    account: ByteArray<ACCOUNT_ID_LEN>,
}
