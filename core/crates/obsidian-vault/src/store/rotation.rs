use std::collections::{BTreeMap, BTreeSet};

use obsidian_crypto::{
    Argon2Profile, CryptoError, DeviceWrappingKey, ENCAPPED_KEY_LEN, Purpose, RecoveryKey,
    SealingKey, SealingPublicKey, SigningKey, Suite, SymmetricKey, VerifyingKey, WRAPPED_KEY_LEN,
    seal_key, sha256,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::account::{AccountState, Keyring, RecoveryPublic};
use super::identity::{Identity, StoredIdentity};
use super::recovery::{RecoveryBlob, RecoverySlot};
use super::{
    ACCOUNT_SLOT, BACKUP_AUTH_SLOT, Change, DEVICE_SLOT, IDENTITY_SLOT, PASSWORD_IDENTITY_SLOT,
    PASSWORD_SLOT, PENDING_EPOCH_SLOT, PENDING_REVOKE_SLOT, RECOVERY_DISPLAYED_SLOT,
    RECOVERY_PENDING_SLOT, RECOVERY_PUBLIC_SLOT, RECOVERY_SLOT, ROTATION_BLOBS_SLOT, Unlock,
    VaultState, VaultStore, bound_state_matches, check_account, check_account_keys,
    check_backup_auth, check_recovery, db, device, device_slot, final_counters, next_position,
    open_recovery_public, password_identity_slot, slot_digests,
};
use super::{AccountCredential, account_of, account_root_slot, open_vault_key};
use crate::cbor::{decode_canonical, encode};
use crate::commit::{
    Commit, CommitHeader, Leaf, RekeyRecords, SealedRecord, record_set_digest, verify_rekey,
    verify_signer,
};
use crate::registry::{EntryKind, Hash, RecoveryInfo, Registry, Signer, Via};
use crate::{
    AccountId, DeviceId, FORMAT_VERSION, ID_LEN, PasswordSlot, PasswordTarget, RecordContext,
    VaultError, VaultId, VaultKind, WrapContext, WrappedKey,
};
use obsidian_keys::{ItemKey, VaultKey};

const MAX_PLAN_LEN: usize = 128;
const MAX_ROTATION_BLOB_LEN: usize = 1536;
pub(crate) const ROTATION_BLOB_INFO: &[u8] = b"obsidian/v1/rotation-blob";

#[derive(Clone, Copy)]
pub enum RotationRecovery<'a> {
    Entered(&'a RecoveryKey),
    Replace(&'a RecoveryKey),
    New,
    None,
}

#[derive(Clone, Copy)]
pub enum RotationPassword<'a> {
    Current(&'a [u8]),
    New(&'a [u8], Argon2Profile),
    Account(AccountCredential<'a>),
}

#[derive(Clone, Copy)]
pub struct Rotation<'a> {
    pub recovery: RotationRecovery<'a>,
    pub device_key: Option<&'a dyn DeviceWrappingKey>,
    pub password: Option<RotationPassword<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    Rotate,
    RevokeDevice,
    ReplaceRecoveryKey,
}

impl Reason {
    const fn name(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::RevokeDevice => "revoke-device",
            Self::ReplaceRecoveryKey => "replace-recovery-key",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [Self::Rotate, Self::RevokeDevice, Self::ReplaceRecoveryKey]
            .into_iter()
            .find(|reason| reason.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) epoch: u64,
    pub(crate) reason: Reason,
    pub(crate) new_password: bool,
}

impl Plan {
    pub(crate) fn to_cbor(self) -> Vec<u8> {
        encode(&WirePlan {
            v: FORMAT_VERSION,
            epoch: self.epoch,
            reason: self.reason.name().to_owned(),
            new_password: self.new_password,
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WirePlan = decode_canonical(bytes, MAX_PLAN_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Ok(Self {
            epoch: wire.epoch,
            reason: Reason::from_name(&wire.reason).ok_or(VaultError::InvalidField)?,
            new_password: wire.new_password,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WirePlan {
    v: u64,
    epoch: u64,
    reason: String,
    new_password: bool,
}

pub(crate) fn seal_rotation_blob(
    recipient: &SealingPublicKey,
    account: AccountId,
    epoch: u64,
    device: DeviceId,
    user_key: &SymmetricKey,
) -> Result<Vec<u8>, VaultError> {
    let sealed = seal_key(
        recipient,
        ROTATION_BLOB_INFO,
        &rotation_blob_aad(account, epoch, device),
        user_key,
    )?;
    Ok(encode(&WireRotationBlob {
        v: FORMAT_VERSION,
        ct: ByteArray::new(sealed.ciphertext),
        enc: ByteArray::new(sealed.encapped),
        epoch,
        suite: Suite::Two.id(),
        device: ByteArray::new(device.0),
        account: ByteArray::new(account.0),
    }))
}

#[derive(Clone, Copy)]
pub(crate) struct ExpectedRotationBlob {
    pub(crate) account: AccountId,
    pub(crate) epoch: u64,
    pub(crate) device: DeviceId,
    pub(crate) blob_hash: Hash,
    pub(crate) user_key_id: Hash,
}

pub(crate) fn open_rotation_blob(
    key: &SealingKey,
    bytes: &[u8],
    expected: &ExpectedRotationBlob,
) -> Result<SymmetricKey, VaultError> {
    if sha256(bytes) != expected.blob_hash {
        return Err(VaultError::Tampered);
    }
    let wire: WireRotationBlob = decode_canonical(bytes, MAX_ROTATION_BLOB_LEN)?;
    if wire.v != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    if wire.suite != Suite::Two.id() {
        return Err(VaultError::UnsupportedSuite);
    }
    let device = DeviceId(wire.device.into_array());
    let account = AccountId(wire.account.into_array());
    if wire.epoch != expected.epoch || device != expected.device || account != expected.account {
        return Err(VaultError::Tampered);
    }
    let user_key = key.open_key(
        ROTATION_BLOB_INFO,
        &rotation_blob_aad(expected.account, expected.epoch, expected.device),
        &obsidian_crypto::SealedKey {
            encapped: wire.enc.into_array(),
            ciphertext: wire.ct.into_array(),
        },
    )?;
    if user_key.user_key_id() != expected.user_key_id {
        return Err(VaultError::Tampered);
    }
    Ok(user_key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RevokeIntent {
    device: DeviceId,
    recovery: bool,
}

impl RevokeIntent {
    fn to_cbor(self) -> Vec<u8> {
        encode(&WireRevoke {
            v: FORMAT_VERSION,
            device: ByteArray::new(self.device.0),
            recovery: self.recovery,
        })
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireRevoke = decode_canonical(bytes, 128)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Ok(Self {
            device: DeviceId(wire.device.into_array()),
            recovery: wire.recovery,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireRevoke {
    v: u64,
    device: ByteArray<ID_LEN>,
    recovery: bool,
}

fn rotation_blob_aad(account: AccountId, epoch: u64, device: DeviceId) -> Vec<u8> {
    encode(&WireRotationAad {
        v: FORMAT_VERSION,
        epoch,
        suite: Suite::Two.id(),
        device: ByteArray::new(device.0),
        account: ByteArray::new(account.0),
    })
}

#[derive(Serialize, Deserialize)]
struct WireRotationBlob {
    v: u64,
    ct: ByteArray<WRAPPED_KEY_LEN>,
    enc: ByteArray<ENCAPPED_KEY_LEN>,
    epoch: u64,
    suite: u64,
    device: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
}

#[derive(Serialize)]
struct WireRotationAad {
    v: u64,
    epoch: u64,
    suite: u64,
    device: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Prepared,
    Written,
}

pub struct RotationSeals<'a> {
    pub(super) device_key: Option<&'a dyn DeviceWrappingKey>,
    password: Option<&'a [u8]>,
    account: Option<AccountCredential<'a>>,
    new_password: bool,
    pub(super) argon2: Option<Argon2Profile>,
    pub(super) via: Via,
}

pub(super) struct EpochRecovery {
    pub(super) blob: Option<Vec<u8>>,
    pub(super) public: Option<SealingPublicKey>,
    pub(super) displayed: bool,
    pub(super) backup_auth: Option<Zeroizing<[u8; obsidian_crypto::KEY_LEN]>>,
}

pub(super) struct EpochState {
    pub(super) user_key: SymmetricKey,
    pub(super) registry: Registry,
    pub(super) account: AccountState,
    pub(super) account_slot: Option<Vec<u8>>,
    pub(super) keyring: Keyring,
    pub(super) identity: Option<(DeviceId, VerifyingKey)>,
    pub(super) device: DeviceId,
    pub(super) signer: SigningKey,
    pub(super) encryption: SymmetricKey,
    pub(super) argon2: Option<Argon2Profile>,
    pub(super) vaults: BTreeMap<VaultId, VaultState>,
    pub(super) recovery_public: Option<SealingPublicKey>,
    pub(super) recovery_displayed: bool,
}

impl VaultStore {
    pub fn rotate_keys(&mut self, rotation: Rotation<'_>) -> Result<(), VaultError> {
        self.rotate_with(&rotation, None, None, |_| Ok(()))
    }

    pub fn revoke_device(
        &mut self,
        device: DeviceId,
        credential: Unlock<'_>,
        rotation: Rotation<'_>,
    ) -> Result<RecoveryKey, VaultError> {
        if device == self.device || self.registry.active(device).is_none() {
            return Err(VaultError::NotFound);
        }
        let signer = match &credential {
            Unlock::RecoveryKey(key) => Some(*key),
            Unlock::Device(_) | Unlock::Password(_) | Unlock::Account(_) => None,
        };
        self.reauthenticated(&credential)?;
        self.rotate_with(&rotation, Some(device), signer, |_| Ok(()))?;
        self.pending_recovery_key()?.ok_or(VaultError::Tampered)
    }

    pub fn sync_ready(&self) -> Result<(), VaultError> {
        if self.account.stale.is_empty() {
            Ok(())
        } else {
            Err(VaultError::RotationRequired)
        }
    }

    pub fn resume_rotation(
        &mut self,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
    ) -> Result<(), VaultError> {
        if !self.rotation_pending()? {
            return Ok(());
        }
        let seals = self.rotation_seals(&Rotation {
            recovery: RotationRecovery::None,
            device_key,
            password,
        })?;
        self.finish_rotation(&seals, None, None, &|_| Ok(()))
    }

    pub fn master_password_needs_reentry(&self) -> bool {
        self.account.password_reentry
    }

    pub fn rotation_pending(&self) -> Result<bool, VaultError> {
        Ok(db::slot(&self.connection, PENDING_EPOCH_SLOT)?.is_some())
    }

    pub fn pending_rotation_replaces_recovery_key(&self) -> Result<bool, VaultError> {
        let plan = db::slot(&self.connection, PENDING_EPOCH_SLOT)?
            .map(|plan| Plan::from_cbor(&plan))
            .transpose()?;
        Ok(plan.is_some_and(|plan| plan.reason == Reason::ReplaceRecoveryKey))
    }

    pub fn epoch(&self) -> u64 {
        self.registry.epoch()
    }

    pub(crate) fn rotate_with(
        &mut self,
        rotation: &Rotation<'_>,
        revoke: Option<DeviceId>,
        recovery_signer: Option<&RecoveryKey>,
        interrupt: impl Fn(Stage) -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        self.linked_refused()?;
        let seals = self.rotation_seals(rotation)?;
        self.prepare_rotation(
            &rotation.recovery,
            revoke,
            recovery_signer.is_some(),
            seals.new_password,
        )?;
        interrupt(Stage::Prepared)?;
        let replacement = match rotation.recovery {
            RotationRecovery::Replace(key) => Some(key),
            RotationRecovery::Entered(_) | RotationRecovery::New | RotationRecovery::None => None,
        };
        self.finish_rotation(&seals, recovery_signer, replacement, &interrupt)
    }

    pub(super) fn linked_refused(&self) -> Result<(), VaultError> {
        if self.syncs_registry()? {
            Err(VaultError::LinkedRotation)
        } else {
            Ok(())
        }
    }

    pub fn resume_with_keys(
        &mut self,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<RotationPassword<'_>>,
        recovery_signer: Option<&RecoveryKey>,
        replacement: Option<&RecoveryKey>,
    ) -> Result<(), VaultError> {
        if !self.rotation_pending()? {
            return Ok(());
        }
        let seals = self.rotation_seals(&Rotation {
            recovery: RotationRecovery::None,
            device_key,
            password,
        })?;
        self.finish_rotation(&seals, recovery_signer, replacement, &|_| Ok(()))
    }

    pub(super) fn finish_on_unlock(
        &mut self,
        device_key: Option<&dyn DeviceWrappingKey>,
        password: Option<&[u8]>,
        account: Option<AccountCredential<'_>>,
    ) -> Result<(), VaultError> {
        if self.read_only.is_some() || self.needs_device_enrolment() || !self.rotation_pending()? {
            return Ok(());
        }
        let device_slot = db::slot(&self.connection, DEVICE_SLOT)?.is_some();
        let password_slot = db::slot(&self.connection, PASSWORD_SLOT)?.is_some();
        let seals = match (device_key, password) {
            (Some(device_key), _)
                if !password_slot && account.is_none() && !self.is_account_store()? =>
            {
                RotationSeals {
                    device_key: Some(device_key),
                    password: None,
                    account: None,
                    new_password: false,
                    argon2: None,
                    via: Via::DeviceCredential,
                }
            }
            (None, Some(password)) if !device_slot => RotationSeals {
                device_key: None,
                password: Some(password),
                account: None,
                new_password: false,
                argon2: self.argon2,
                via: Via::PasswordCredential,
            },
            (None, None) if !device_slot && account.is_some() => RotationSeals {
                device_key: None,
                password: None,
                account,
                new_password: false,
                argon2: self.argon2,
                via: Via::PasswordCredential,
            },
            _ => return Ok(()),
        };
        if let Err(error) = self.finish_rotation(&seals, None, None, &|_| Ok(()))
            && !self.rotation_pending()?
        {
            return Err(error);
        }
        Ok(())
    }

    pub fn rotation_seals<'a>(
        &self,
        rotation: &Rotation<'a>,
    ) -> Result<RotationSeals<'a>, VaultError> {
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let device_key = match (
            db::slot(&self.connection, DEVICE_SLOT)?.is_some(),
            rotation.device_key,
        ) {
            (true, Some(device_key)) => {
                self.check_device_key(device_key)?;
                Some(device_key)
            }
            (true, None) => return Err(VaultError::CredentialRequired),
            (false, _) => None,
        };
        let account_store = self.is_account_store()?;
        let (password, new_password, argon2, account) = match rotation.password {
            Some(RotationPassword::Account(credential)) if account_store => {
                self.reauthenticated(&Unlock::Account(credential))?;
                (None, false, self.argon2, Some(credential))
            }
            _ if account_store => return Err(VaultError::CredentialRequired),
            Some(RotationPassword::Account(_)) => return Err(VaultError::NotFound),
            Some(RotationPassword::Current(password)) => {
                self.reauthenticated(&Unlock::Password(password))?;
                (Some(password), false, self.argon2, None)
            }
            Some(RotationPassword::New(password, profile)) => {
                crate::keys::require_strength(password)?;
                self.check_profile(profile)?;
                (Some(password), true, Some(profile), None)
            }
            None if device_key.is_none() && self.has_master_password()? => {
                return Err(VaultError::CredentialRequired);
            }
            None => (None, false, None, None),
        };
        Ok(RotationSeals {
            device_key,
            password,
            account,
            new_password,
            argon2,
            via: if password.is_some() || account.is_some() {
                Via::PasswordCredential
            } else {
                Via::DeviceCredential
            },
        })
    }

    pub(super) fn check_device_key(
        &self,
        device_key: &dyn DeviceWrappingKey,
    ) -> Result<(), VaultError> {
        let slot = db::slot(&self.connection, DEVICE_SLOT)?.ok_or(VaultError::NotFound)?;
        let sealed = StoredIdentity::from_cbor(
            &db::slot(&self.connection, IDENTITY_SLOT)?.ok_or(VaultError::NotFound)?,
        )?
        .device;
        let opened = device::open_keys(device_key, sealed, self.store, &slot)?;
        if opened.user_key.user_key_id() == self.user_key.user_key_id()
            || Self::carries_old_key(&self.connection, opened.user_key.user_key_id())?
        {
            Ok(())
        } else {
            Err(VaultError::UnknownSigner)
        }
    }

    fn prepare_rotation(
        &mut self,
        recovery: &RotationRecovery<'_>,
        revoke: Option<DeviceId>,
        recovery_signed: bool,
        new_password: bool,
    ) -> Result<(), VaultError> {
        if matches!(recovery, RotationRecovery::New)
            || revoke.is_some() && matches!(recovery, RotationRecovery::Replace(_))
        {
            return Err(VaultError::InvalidField);
        }
        let mut changes = Vec::new();
        if let Some(device) = revoke {
            changes.push(self.reseal_change(device)?);
            changes.push(Change::Slot(
                PENDING_REVOKE_SLOT,
                RevokeIntent {
                    device,
                    recovery: recovery_signed,
                }
                .to_cbor(),
            ));
        } else {
            changes.push(Change::DeleteSlot(PENDING_REVOKE_SLOT));
            changes.extend(self.abandoned_reseal_change()?);
        }
        match recovery {
            RotationRecovery::Entered(recovery_key) => self.check_entered(recovery_key)?,
            RotationRecovery::Replace(_) | RotationRecovery::New => {}
            RotationRecovery::None if revoke.is_none() && self.registry.recovery().is_some() => {
                return Err(VaultError::CredentialRequired);
            }
            RotationRecovery::None => {}
        }
        let plan = Plan {
            epoch: next_position(self.registry.epoch())?,
            reason: match (revoke, recovery) {
                (Some(_), _) => Reason::RevokeDevice,
                (None, RotationRecovery::Replace(_)) => Reason::ReplaceRecoveryKey,
                (None, _) => Reason::Rotate,
            },
            new_password,
        };
        changes.push(Change::Slot(PENDING_EPOCH_SLOT, plan.to_cbor()));
        self.apply(changes)
    }

    pub(super) fn check_entered(&self, recovery_key: &RecoveryKey) -> Result<(), VaultError> {
        self.require_confirmed_recovery_key()?;
        let info = self.registry.recovery().ok_or(VaultError::NoRecoveryKey)?;
        let public = recovery_key.sealing_key()?.public_key();
        let slot = db::slot(&self.connection, RECOVERY_SLOT)?.ok_or(VaultError::Tampered)?;
        let opens = RecoverySlot::from_cbor(&slot)
            .and_then(|slot| slot.open(recovery_key))
            .is_ok_and(|user_key| user_key.user_key_id() == self.user_key.user_key_id());
        let expected_auth = crate::backup::derive_backup_auth(recovery_key);
        let auth_matches = self
            .keyring
            .backup_auth()
            .is_some_and(|auth| bool::from(auth.as_slice().ct_eq(expected_auth.as_slice())));
        let named = info.id == *recovery_key.recovery_id().as_bytes()
            && info.sign == recovery_key.signing_key().verifying_key()
            && self
                .keyring
                .recovery
                .as_ref()
                .map(|recovery| &recovery.seal)
                == Some(&public)
            && self.recovery_public.as_ref() == Some(&public)
            && auth_matches;
        if opens && named {
            Ok(())
        } else {
            Err(VaultError::Crypto(CryptoError::Decrypt))
        }
    }

    fn finish_rotation(
        &mut self,
        seals: &RotationSeals<'_>,
        recovery_signer: Option<&RecoveryKey>,
        replacement: Option<&RecoveryKey>,
        interrupt: &dyn Fn(Stage) -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        if let Some(error) = self.read_only {
            return Err(error);
        }
        if replacement.is_some() && db::slot(&self.connection, PENDING_REVOKE_SLOT)?.is_some() {
            return Err(VaultError::InvalidField);
        }
        let generated = match replacement {
            None if db::slot(&self.connection, PENDING_REVOKE_SLOT)?.is_some() => {
                Some(RecoveryKey::generate()?)
            }
            _ => None,
        };
        let replacement = replacement.or(generated.as_ref());
        self.install_epoch(|store| {
            let state = store.write_epoch(seals, recovery_signer, replacement, &BTreeSet::new())?;
            interrupt(Stage::Written)?;
            Ok(state)
        })
    }

    pub(super) fn install_epoch(
        &mut self,
        write: impl FnOnce(&Self) -> Result<EpochState, VaultError>,
    ) -> Result<(), VaultError> {
        self.enrolment_until = None;
        let current = self.anchored_position();
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let outcome = write(self).and_then(|state| {
            let previous = self.swap_epoch(state);
            let verified = self
                .load()
                .and_then(|()| self.verify_epoch())
                .and_then(|()| {
                    self.announce_anchor(current, self.account.generation, &self.account_digest()?)
                })
                .and_then(|()| Ok(self.connection.execute_batch("COMMIT")?));
            if verified.is_err() {
                self.swap_epoch(previous);
            }
            verified
        });
        if outcome.is_err() {
            let _ = self.connection.execute_batch("ROLLBACK");
        }
        outcome?;
        self.pending.clear();
        self.revision = self.revision.wrapping_add(1);
        self.publish_anchor()
    }

    pub(super) fn write_epoch(
        &self,
        seals: &RotationSeals<'_>,
        recovery_signer: Option<&RecoveryKey>,
        replacement: Option<&RecoveryKey>,
        revoked_too: &BTreeSet<DeviceId>,
    ) -> Result<EpochState, VaultError> {
        let connection = &self.connection;
        if db::slot(connection, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        let account = self.registry.account();
        let epoch = next_position(self.registry.epoch())?;
        let plan = Plan::from_cbor(
            &db::slot(connection, PENDING_EPOCH_SLOT)?.ok_or(VaultError::NotFound)?,
        )?;
        if plan.epoch != epoch {
            return Err(VaultError::Tampered);
        }
        if plan.new_password && seals.password.is_some() && !seals.new_password {
            return Err(VaultError::PasswordChangeRequired);
        }
        if replacement.is_none() {
            self.require_confirmed_recovery_key()?;
        }
        let intent = db::slot(connection, PENDING_REVOKE_SLOT)?
            .map(|bytes| RevokeIntent::from_cbor(&bytes))
            .transpose()?;
        if intent.is_some_and(|intent| intent.recovery) && recovery_signer.is_none()
            || matches!(
                plan.reason,
                Reason::ReplaceRecoveryKey | Reason::RevokeDevice
            ) && replacement.is_none()
        {
            return Err(VaultError::CredentialRequired);
        }
        let password_reentry = seals.password.is_none()
            && (self.account.password_reentry || db::slot(connection, PASSWORD_SLOT)?.is_some());
        let next = SymmetricKey::generate()?;
        let mut registry = self.registry.clone();
        let mut entries = self.pending.clone();
        let mut revoked = BTreeSet::new();
        if let Some(intent) = intent {
            if intent.recovery {
                let key = recovery_signer.ok_or(VaultError::CredentialRequired)?;
                let info = registry.recovery().ok_or(VaultError::NoRecoveryKey)?;
                let signing = key.signing_key();
                if info.id != *key.recovery_id().as_bytes() || info.sign != signing.verifying_key()
                {
                    return Err(VaultError::Crypto(CryptoError::Decrypt));
                }
                entries.push(registry.append(
                    EntryKind::RevokeDevice {
                        device: intent.device,
                        last: final_counters(&self.vaults, intent.device),
                    },
                    Signer::Recovery(info.id),
                    &[&signing],
                )?);
            } else {
                entries.push(registry.append(
                    EntryKind::RevokeDevice {
                        device: intent.device,
                        last: final_counters(&self.vaults, intent.device),
                    },
                    Signer::Device(self.device),
                    &[&self.signer],
                )?);
            }
            revoked.insert(intent.device);
        }
        let stale: BTreeSet<DeviceId> = self
            .account
            .stale
            .iter()
            .copied()
            .chain(self.identity.map(|(device, _)| device))
            .chain(revoked_too.iter().copied())
            .filter(|device| {
                *device != self.device
                    && !revoked.contains(device)
                    && registry.active(*device).is_some()
            })
            .collect();
        for device in stale {
            entries.push(registry.append(
                EntryKind::RevokeDevice {
                    device,
                    last: final_counters(&self.vaults, device),
                },
                Signer::Device(self.device),
                &[&self.signer],
            )?);
        }
        let mut recovery_public = self.recovery_public.clone();
        let mut recovery_displayed = self.recovery_displayed;
        if let Some(recovery_key) = replacement {
            let public = recovery_key.sealing_key()?.public_key();
            let signing = recovery_key.signing_key();
            let recovery_slot = RecoveryBlob::seal(
                &public,
                account,
                recovery_key.recovery_id().as_bytes(),
                registry.epoch(),
                &self.user_key,
            )?;
            entries.push(registry.append(
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(RecoveryInfo {
                        id: *recovery_key.recovery_id().as_bytes(),
                        sign: signing.verifying_key(),
                        blob: sha256(&recovery_slot),
                    })),
                },
                Signer::Device(self.device),
                &[&self.signer, &signing],
            )?);
            recovery_public = Some(public);
            recovery_displayed = intent.is_none();
        }
        if let Some(error) = self.read_only {
            return Err(error);
        }
        let (fresh, identity) = self.fresh_identity(&mut registry, seals.via)?;
        let fresh = fresh.ok_or(VaultError::InvalidField)?;
        entries.extend(identity.into_iter().filter_map(|change| match change {
            Change::Registry(entry) => Some(entry),
            _ => None,
        }));
        let epoch_material = match replacement {
            Some(recovery_key) => Some((
                RecoveryPublic {
                    seal: recovery_key.sealing_key()?.public_key(),
                    sign: recovery_key.signing_key().verifying_key(),
                },
                crate::backup::derive_backup_auth(recovery_key),
            )),
            None => match (self.keyring.recovery.clone(), self.keyring.backup_auth()) {
                (Some(recovery), Some(auth)) => Some((recovery, auth)),
                (None, None) => None,
                _ => return Err(VaultError::Tampered),
            },
        };
        let mut keyring = Keyring::generate(epoch_material)?;
        if let Some(key) = self.restored_vault_key_to_keep(&self.published_keyring()?)? {
            keyring = keyring.keeping_restored_vault_key(&key)?;
        }
        let mut blobs = BTreeMap::new();
        for device in registry
            .active_devices()
            .filter(|device| *device != fresh.device)
        {
            let recipient = registry
                .encryption_key(device)
                .ok_or(VaultError::InvalidField)?;
            blobs.insert(
                device,
                seal_rotation_blob(&recipient, account, epoch, device, &next)?,
            );
        }
        let (uek, ask) = keyring.public_keys()?;
        let blob = match (registry.recovery(), &recovery_public) {
            (Some(info), Some(public)) => {
                Some(RecoveryBlob::seal(public, account, &info.id, epoch, &next)?)
            }
            (None, _) => None,
            (Some(_), None) => return Err(VaultError::Tampered),
        };
        entries.push(
            registry.append(
                EntryKind::Epoch {
                    user_key: next.user_key_id(),
                    uek,
                    ask,
                    keyring: keyring.seal(&next, account, epoch)?,
                    sealed: blobs
                        .iter()
                        .map(|(device, blob)| (*device, sha256(blob)))
                        .collect(),
                    recovery_blob: blob.as_deref().map(sha256),
                },
                Signer::Device(fresh.device),
                &[&fresh.signer],
            )?,
        );
        if self.received_registry(connection, &entries)? != registry {
            return Err(VaultError::InvalidField);
        }
        let opened = Keyring::open(
            &next,
            account,
            epoch,
            registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|_| VaultError::Tampered)?;
        check_account_keys(&registry, &opened)?;
        let first = next_position(self.account.registry.0)?;
        for (seq, entry) in (first..).zip(&entries) {
            db::put_registry(connection, seq, entry)?;
        }
        let heads = self.rekey_vaults(&registry, &fresh, &next, epoch, seals.argon2)?;
        let kept = match replacement {
            None => self.pending_recovery_key()?,
            Some(_) => None,
        };
        self.write_epoch_slots(
            seals,
            &fresh,
            (&next, epoch),
            EpochRecovery {
                blob,
                public: recovery_public.clone(),
                displayed: recovery_displayed,
                backup_auth: keyring.backup_auth(),
            },
        )?;
        let held = match (intent, replacement) {
            (Some(_), Some(recovery_key)) => Some(recovery_key),
            _ => kept.as_ref(),
        };
        if let Some(recovery_key) = held {
            db::put_slot(
                connection,
                RECOVERY_PENDING_SLOT,
                &super::sealed_pending_recovery(&next, recovery_key)?,
            )?;
        }
        self.carry_emergency_keys(connection, &next)?;
        if blobs.is_empty() {
            db::delete_slot(connection, ROTATION_BLOBS_SLOT)?;
        } else {
            let listed: Vec<ByteBuf> = blobs.into_values().map(ByteBuf::from).collect();
            db::put_slot(connection, ROTATION_BLOBS_SLOT, &encode(&listed))?;
        }
        let mut state = self.account.clone();
        state.generation = next_position(state.generation)?;
        state.pin_registry(&registry);
        state.epoch = epoch;
        state.adopt_server(&registry);
        state.vaults.extend(heads);
        state.stale.clear();
        state.password_reentry = password_reentry;
        state.slots = slot_digests(connection)?;
        let sealed = state.seal(&next, self.store)?;
        db::put_slot(connection, ACCOUNT_SLOT, &sealed)?;
        let Identity {
            device,
            signer,
            encryption,
        } = fresh;
        Ok(EpochState {
            user_key: next,
            registry,
            account: state,
            account_slot: Some(sealed),
            keyring,
            identity: Some((device, signer.verifying_key())),
            device,
            signer,
            encryption,
            argon2: seals.argon2,
            vaults: BTreeMap::new(),
            recovery_public,
            recovery_displayed,
        })
    }

    fn rekey_vaults(
        &self,
        registry: &Registry,
        fresh: &Identity,
        next: &SymmetricKey,
        epoch: u64,
        argon2: Option<Argon2Profile>,
    ) -> Result<BTreeMap<VaultId, (u64, [u8; 32])>, VaultError> {
        let connection = &self.connection;
        self.reseal_outboxes(next)?;
        let rows = db::records(connection)?;
        let mut heads = BTreeMap::new();
        for (vault, state) in &self.vaults {
            if state.vault.kind() != VaultKind::Personal {
                return Err(VaultError::OrganisationVault);
            }
            let vault_key = VaultKey::generate(*vault, epoch)?;
            let before: Vec<SealedRecord> = rows
                .iter()
                .filter(|row| row.vault == *vault)
                .map(|row| SealedRecord {
                    item: row.item,
                    version: row.version,
                    wrapped_key: row.wrapped_key.clone(),
                    envelope: row.envelope.clone(),
                })
                .collect();
            for row in rows.iter().filter(|row| row.vault == *vault) {
                let (_, plaintext) =
                    db::open_record(row, &state.key, state.head.header().min_suite)?;
                db::put_record(
                    connection,
                    &RecordContext {
                        vault_id: *vault,
                        item_id: row.item,
                        item_version: row.version,
                    },
                    &vault_key,
                    &ItemKey::generate()?,
                    plaintext.as_bytes(),
                )?;
            }
            let after = db::records(connection)?
                .into_iter()
                .filter(|row| row.vault == *vault)
                .map(|row| SealedRecord {
                    item: row.item,
                    version: row.version,
                    wrapped_key: row.wrapped_key,
                    envelope: row.envelope,
                })
                .collect::<Vec<_>>();
            let tombs = tombstones_for(connection, *vault)?;
            verify_rekey(
                *vault,
                RekeyRecords {
                    key: &state.key,
                    records: &before,
                    tombstones: &tombs,
                },
                RekeyRecords {
                    key: &vault_key,
                    records: &after,
                    tombstones: &tombs,
                },
                &state.vault,
                &state.vault,
                state.head.header().min_suite,
            )?;
            let mut header =
                CommitHeader::after(Some(&state.head), *vault, state.vault.kind(), fresh.device)?;
            header.registry = registry.head();
            header.epoch = epoch;
            header.rekey = true;
            header.min_suite = header.min_suite.max(registry.suite_floor());
            header.argon2 = argon2.unwrap_or(header.argon2);
            header.vault_key =
                Some(vault_key.wrap_for_user(account_of(registry.account()), epoch, next)?);
            let leaves = db::leaves(connection, *vault)?;
            header.records = (
                leaves.len() as u64,
                record_set_digest(*vault, epoch, &leaves),
            );
            let commit = Commit::seal(&fresh.signer, header, &vault_key, &state.vault)?;
            commit.check_follows(&state.head)?;
            verify_signer(registry, &commit)?;
            db::put_commit(connection, *vault, commit.header().seq, &commit.to_cbor())?;
            heads.insert(*vault, (commit.header().seq, commit.hash()));
        }
        Ok(heads)
    }

    pub(super) fn write_epoch_slots(
        &self,
        seals: &RotationSeals<'_>,
        fresh: &Identity,
        (next, epoch): (&SymmetricKey, u64),
        recovery: EpochRecovery,
    ) -> Result<(), VaultError> {
        let connection = &self.connection;
        let mut changes = Vec::new();
        if let Some(device_key) = seals.device_key {
            changes.push(device_slot(device_key, self.store, fresh.parts(), next)?);
        }
        match (seals.password, seals.account) {
            (None, Some(credential)) => {
                let (slot, identity_key) = account_root_slot(
                    self.registry.account(),
                    epoch,
                    next,
                    credential,
                    seals.argon2.ok_or(VaultError::InvalidField)?,
                )?;
                changes.push(slot);
                changes.push(password_identity_slot(
                    &identity_key,
                    self.store,
                    fresh.parts(),
                )?);
            }
            (Some(password), _) => {
                let (slot, identity_key) = PasswordSlot::seal_deriving(
                    password,
                    seals.argon2.ok_or(VaultError::InvalidField)?,
                    PasswordTarget::UserKey,
                    next,
                )?;
                changes.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                changes.push(password_identity_slot(
                    &identity_key,
                    self.store,
                    fresh.parts(),
                )?);
            }
            (None, None) => {
                changes.push(Change::DeleteSlot(PASSWORD_SLOT));
                changes.push(Change::DeleteSlot(PASSWORD_IDENTITY_SLOT));
            }
        }
        changes.push(Change::Slot(
            IDENTITY_SLOT,
            StoredIdentity::to_cbor(fresh.device),
        ));
        let wrapping = next.derive(Purpose::KeyWrap);
        match (recovery.blob, recovery.public, recovery.backup_auth) {
            (Some(blob), Some(public), Some(auth)) => {
                changes.push(Change::Slot(RECOVERY_SLOT, blob));
                changes.push(Change::Slot(
                    RECOVERY_PUBLIC_SLOT,
                    WrappedKey::seal_bytes(
                        &wrapping,
                        &WrapContext::RecoveryPublicKey,
                        &sha256(&public.to_bytes()),
                    )?
                    .to_cbor(),
                ));
                changes.push(Change::Slot(
                    BACKUP_AUTH_SLOT,
                    WrappedKey::seal_bytes(&wrapping, &WrapContext::BackupAuth, &auth)?.to_cbor(),
                ));
                changes.push(if recovery.displayed {
                    Change::Slot(
                        RECOVERY_DISPLAYED_SLOT,
                        WrappedKey::seal_bytes(
                            &wrapping,
                            &WrapContext::RecoveryKeyDisplayed,
                            &sha256(&public.to_bytes()),
                        )?
                        .to_cbor(),
                    )
                } else {
                    Change::DeleteSlot(RECOVERY_DISPLAYED_SLOT)
                });
            }
            (None, None, None) => {
                for name in [
                    RECOVERY_SLOT,
                    RECOVERY_PUBLIC_SLOT,
                    RECOVERY_DISPLAYED_SLOT,
                    BACKUP_AUTH_SLOT,
                ] {
                    changes.push(Change::DeleteSlot(name));
                }
            }
            _ => return Err(VaultError::Tampered),
        }
        changes.push(Change::DeleteSlot(PENDING_EPOCH_SLOT));
        changes.push(Change::DeleteSlot(PENDING_REVOKE_SLOT));
        changes.push(Change::DeleteSlot(RECOVERY_PENDING_SLOT));
        for change in changes {
            match change {
                Change::Slot(name, data) => db::put_slot(connection, name, &data)?,
                Change::DeleteSlot(name) => db::delete_slot(connection, name)?,
                _ => return Err(VaultError::InvalidField),
            }
        }
        Ok(())
    }

    pub(super) fn swap_epoch(&mut self, mut state: EpochState) -> EpochState {
        std::mem::swap(&mut self.user_key, &mut state.user_key);
        std::mem::swap(&mut self.registry, &mut state.registry);
        std::mem::swap(&mut self.account, &mut state.account);
        std::mem::swap(&mut self.account_slot, &mut state.account_slot);
        std::mem::swap(&mut self.keyring, &mut state.keyring);
        std::mem::swap(&mut self.identity, &mut state.identity);
        std::mem::swap(&mut self.device, &mut state.device);
        std::mem::swap(&mut self.signer, &mut state.signer);
        std::mem::swap(&mut self.encryption, &mut state.encryption);
        std::mem::swap(&mut self.argon2, &mut state.argon2);
        std::mem::swap(&mut self.vaults, &mut state.vaults);
        std::mem::swap(&mut self.recovery_public, &mut state.recovery_public);
        std::mem::swap(&mut self.recovery_displayed, &mut state.recovery_displayed);
        state
    }

    fn verify_epoch(&self) -> Result<(), VaultError> {
        let connection = &self.connection;
        let entries = db::registry(connection)?;
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        if registry != self.registry || registry.user_key_id() != Some(self.user_key.user_key_id())
        {
            return Err(VaultError::Tampered);
        }
        let account_slot = db::slot(connection, ACCOUNT_SLOT)?.ok_or(VaultError::NotFound)?;
        let account = AccountState::open(&self.user_key, self.store, &account_slot)?;
        check_account(&registry, &account)?;
        if account != self.account || !bound_state_matches(connection, &account)? {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            &self.user_key,
            account.account,
            registry.epoch(),
            registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        check_account_keys(&registry, &keyring)?;
        let recovery_public = db::slot(connection, RECOVERY_PUBLIC_SLOT)?
            .map(|slot| open_recovery_public(&self.user_key, &keyring, &slot))
            .transpose()?;
        check_recovery(
            &registry,
            &keyring,
            recovery_public.as_ref(),
            db::slot(connection, RECOVERY_SLOT)?.as_deref(),
            None,
        )?;
        check_backup_auth(
            &self.user_key,
            &keyring,
            db::slot(connection, BACKUP_AUTH_SLOT)?.as_deref(),
            None,
        )?;
        if registry.active(self.device) != Some(self.signer.verifying_key()) {
            return Err(VaultError::UnknownSigner);
        }
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn adopt_epoch(
        &self,
        entries: &[Vec<u8>],
        own_device: DeviceId,
        dek: &SealingKey,
        blob: &[u8],
    ) -> Result<SymmetricKey, VaultError> {
        let registry = self.received_registry(&self.connection, entries)?;
        if registry.epoch() == self.registry.epoch() {
            return Err(VaultError::InvalidField);
        }
        let parsed = entries
            .iter()
            .map(|bytes| crate::registry::Entry::from_cbor(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let epoch_entry = parsed
            .iter()
            .rev()
            .find(|entry| matches!(entry.kind, EntryKind::Epoch { .. }))
            .ok_or(VaultError::InvalidField)?;
        let EntryKind::Epoch {
            user_key, sealed, ..
        } = &epoch_entry.kind
        else {
            return Err(VaultError::InvalidField);
        };
        let opened = open_rotation_blob(
            dek,
            blob,
            &ExpectedRotationBlob {
                account: registry.account(),
                epoch: registry.epoch(),
                device: own_device,
                blob_hash: sealed
                    .get(&own_device)
                    .copied()
                    .ok_or(VaultError::InvalidField)?,
                user_key_id: *user_key,
            },
        )?;
        let keyring = Keyring::open(
            &opened,
            registry.account(),
            registry.epoch(),
            registry.keyring().ok_or(VaultError::Tampered)?,
        )
        .map_err(|error| match error {
            VaultError::UnsupportedVersion => VaultError::UnsupportedVersion,
            _ => VaultError::Tampered,
        })?;
        check_account_keys(&registry, &keyring)?;
        if self
            .vaults
            .values()
            .any(|state| state.head.header().epoch != registry.epoch())
        {
            return Err(VaultError::RotationRequired);
        }
        Ok(opened)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn receive_rekey(
        &self,
        incoming: &[Commit],
        after: &[SealedRecord],
        after_tombstones: &BTreeMap<crate::ItemId, u64>,
    ) -> Result<(), VaultError> {
        let vault = incoming.first().ok_or(VaultError::NotFound)?.header().vault;
        let state = self.vaults.get(&vault).ok_or(VaultError::NotFound)?;
        let before = db::records(&self.connection)?
            .into_iter()
            .filter(|row| row.vault == vault)
            .map(|row| SealedRecord {
                item: row.item,
                version: row.version,
                wrapped_key: row.wrapped_key,
                envelope: row.envelope,
            })
            .collect::<Vec<_>>();
        let before_tombstones = tombstones_for(&self.connection, vault)?;
        let before_key = &state.key;
        let min_suite = state.head.header().min_suite;
        crate::commit::receive_commits(&self.registry, &state.head, incoming, &mut |commit| {
            let header = commit.header();
            if header.vault != vault {
                return Err(VaultError::InvalidField);
            }
            let after_key = open_vault_key(commit, self.registry.account(), &self.user_key)?;
            verify_rekey(
                vault,
                RekeyRecords {
                    key: before_key,
                    records: &before,
                    tombstones: &before_tombstones,
                },
                RekeyRecords {
                    key: &after_key,
                    records: after,
                    tombstones: after_tombstones,
                },
                &state.vault,
                &commit.open_meta(&after_key)?,
                min_suite,
            )?;
            let mut leaves = BTreeMap::new();
            for record in after {
                if leaves
                    .insert(
                        record.item,
                        (
                            record.version,
                            Some((
                                sha256(&record.envelope.to_cbor()),
                                sha256(&record.wrapped_key.to_cbor()),
                            )),
                        ),
                    )
                    .is_some()
                {
                    return Err(VaultError::InvalidField);
                }
            }
            for (item, version) in after_tombstones {
                if leaves.insert(*item, (*version, None)).is_some() {
                    return Err(VaultError::Tampered);
                }
            }
            let leaves = leaves
                .into_iter()
                .map(|(item, (version, live))| Leaf {
                    item,
                    version,
                    live,
                })
                .collect::<Vec<_>>();
            if header.records
                != (
                    leaves.len() as u64,
                    record_set_digest(vault, header.epoch, &leaves),
                )
            {
                return Err(VaultError::Tampered);
            }
            Ok(())
        })?;
        Ok(())
    }
}

fn tombstones_for(
    connection: &rusqlite::Connection,
    vault: VaultId,
) -> Result<BTreeMap<crate::ItemId, u64>, VaultError> {
    Ok(db::tombstones(connection)?
        .into_iter()
        .filter(|(row_vault, _, _)| *row_vault == vault)
        .map(|(_, item, version)| (item, version))
        .collect())
}

#[cfg(test)]
mod blob_vectors {
    use super::*;
    use obsidian_crypto::{KEY_LEN, SealingKey};

    fn array<const N: usize>(value: &serde_json::Value) -> [u8; N] {
        hex::decode(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        let seed = SymmetricKey::from_bytes([0x42; KEY_LEN]);
        let account = AccountId([0x0a; ID_LEN]);
        let device = DeviceId([0x22; ID_LEN]);
        let blob = seal_rotation_blob(
            &SealingKey::from_seed(&seed).unwrap().public_key(),
            account,
            3,
            device,
            &SymmetricKey::from_bytes([0x55; KEY_LEN]),
        )
        .unwrap();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "description": "Rotation blob: the new User Key HPKE-sealed in base mode (X-Wing KEM 0x647a, HKDF-SHA256, ChaCha20-Poly1305) to a device's DEK, info \"obsidian/v1/rotation-blob\", aad canonical CBOR {v, epoch, suite, device, account}; the blob is canonical CBOR {v, ct, enc, epoch, suite, device, account} and its SHA-256 is the device's blob_hash in the epoch entry's sealed list. HPKE sealing is randomised, so blob_hex is one fixed seal that must open to user_key_hex",
                "confirmed_by": "AAD and blob layout rebuilt by the standard-library CBOR encoder in spec/tools/check_vectors.py; the seal opened to user_key_hex by the RFC 9180 base-mode open in spec/tools/check_signatures.py, built on the Python cryptography package",
                "dek_seed_hex": hex::encode([0x42; KEY_LEN]),
                "user_key_hex": hex::encode([0x55; KEY_LEN]),
                "account_id_hex": hex::encode(account.0),
                "device_id_hex": hex::encode(device.0),
                "epoch": 3,
                "info": "obsidian/v1/rotation-blob",
                "aad_hex": hex::encode(rotation_blob_aad(account, 3, device)),
                "blob_hex": hex::encode(blob),
            }))
            .unwrap()
        );
    }

    #[test]
    fn the_shared_rotation_blob_opens_only_for_its_device_key() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/rotation-blob.json"
        ))
        .unwrap();
        let account = AccountId(array(&vectors["account_id_hex"]));
        let device = DeviceId(array(&vectors["device_id_hex"]));
        let epoch = vectors["epoch"].as_u64().unwrap();
        assert_eq!(
            vectors["info"].as_str().unwrap().as_bytes(),
            ROTATION_BLOB_INFO
        );
        assert_eq!(
            hex::encode(rotation_blob_aad(account, epoch, device)),
            vectors["aad_hex"].as_str().unwrap()
        );
        let blob = hex::decode(vectors["blob_hex"].as_str().unwrap()).unwrap();
        let recipient =
            SealingKey::from_seed(&SymmetricKey::from_bytes(array(&vectors["dek_seed_hex"])))
                .unwrap();
        let user_key = SymmetricKey::from_bytes(array(&vectors["user_key_hex"]));
        let expected = ExpectedRotationBlob {
            account,
            epoch,
            device,
            blob_hash: sha256(&blob),
            user_key_id: user_key.user_key_id(),
        };
        let opened = open_rotation_blob(&recipient, &blob, &expected).unwrap();
        assert_eq!(opened.user_key_id(), user_key.user_key_id());
        let other = SealingKey::from_seed(&SymmetricKey::from_bytes([0x43; KEY_LEN])).unwrap();
        assert!(open_rotation_blob(&other, &blob, &expected).is_err());
        let mut wrong = expected;
        wrong.user_key_id = [0x11; obsidian_crypto::KEY_LEN];
        assert_eq!(
            open_rotation_blob(&recipient, &blob, &wrong).err(),
            Some(VaultError::Tampered)
        );
        wrong.user_key_id = expected.user_key_id;
        wrong.blob_hash = [0x22; obsidian_crypto::KEY_LEN];
        assert_eq!(
            open_rotation_blob(&recipient, &blob, &wrong).err(),
            Some(VaultError::Tampered)
        );
        let mut wire: WireRotationBlob = decode_canonical(&blob, MAX_ROTATION_BLOB_LEN).unwrap();
        wire.v = FORMAT_VERSION + 1;
        let changed = encode(&wire);
        wrong.blob_hash = sha256(&changed);
        assert_eq!(
            open_rotation_blob(&recipient, &changed, &wrong).err(),
            Some(VaultError::UnsupportedVersion)
        );
        wire.v = FORMAT_VERSION;
        for suite in [1, Suite::Two.id() + 1] {
            wire.suite = suite;
            let changed = encode(&wire);
            wrong.blob_hash = sha256(&changed);
            assert_eq!(
                open_rotation_blob(&recipient, &changed, &wrong).err(),
                Some(VaultError::UnsupportedSuite)
            );
        }
        let classical_aad = encode(&WireRotationAad {
            v: FORMAT_VERSION,
            epoch,
            suite: 1,
            device: ByteArray::new(device.0),
            account: ByteArray::new(account.0),
        });
        let sealed = seal_key(
            &recipient.public_key(),
            ROTATION_BLOB_INFO,
            &classical_aad,
            &user_key,
        )
        .unwrap();
        wire.suite = Suite::Two.id();
        wire.ct = ByteArray::new(sealed.ciphertext);
        wire.enc = ByteArray::new(sealed.encapped);
        let relabelled = encode(&wire);
        wrong.blob_hash = sha256(&relabelled);
        assert!(open_rotation_blob(&recipient, &relabelled, &wrong).is_err());
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::store::RECOVERY_PENDING_SLOT;
    use crate::store::tests::{FixedKey, add_devices, fixture};
    use crate::{ItemId, Protection, RecordEdit};

    const PASSWORD: &[u8] = b"rotation master password";

    #[derive(Clone, Copy, Debug)]
    enum Kind {
        Device,
        Password,
        Both,
    }

    fn seeded(path: &std::path::Path, kind: Kind, key: &FixedKey) -> (VaultStore, RecoveryKey) {
        let mut store = match kind {
            Kind::Password => VaultStore::create(
                path,
                Protection::Password(PASSWORD, Argon2Profile::Constrained),
            ),
            Kind::Device | Kind::Both => VaultStore::create(path, Protection::Device(key)),
        }
        .unwrap();
        if matches!(kind, Kind::Both) {
            store
                .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
                .unwrap();
        }
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let personal = store.personal_vault();
        let work = store.create_vault("Work").unwrap();
        let folder = store.create_folder(work, "Clients", None).unwrap();
        for (vault, issuer) in [(personal, "GitHub"), (work, "Bank"), (personal, "Gone")] {
            let otp = obsidian_otp::OtpUri::parse(&format!(
                "otpauth://totp/{issuer}:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer={issuer}"
            ))
            .unwrap();
            let item = store
                .add_item(vault, crate::otp_item(&otp).unwrap())
                .unwrap();
            if issuer == "Bank" {
                store
                    .edit_item(vault, item, RecordEdit::Folder(Some(folder)))
                    .unwrap();
            }
            if issuer == "Gone" {
                store.trash_item(vault, item).unwrap();
                store.delete_forever(vault, item).unwrap();
            }
        }
        (store, recovery_key)
    }

    fn rotation<'a>(kind: Kind, key: &'a FixedKey, recovery_key: &'a RecoveryKey) -> Rotation<'a> {
        Rotation {
            recovery: RotationRecovery::Entered(recovery_key),
            device_key: match kind {
                Kind::Password => None,
                Kind::Device | Kind::Both => Some(key),
            },
            password: match kind {
                Kind::Device => None,
                Kind::Password | Kind::Both => Some(RotationPassword::Current(PASSWORD)),
            },
        }
    }

    fn snapshot(store: &VaultStore) -> Vec<(VaultId, ItemId, String, String)> {
        let mut entries: Vec<_> = store
            .vaults()
            .into_iter()
            .flat_map(|(vault, _)| {
                store
                    .items(vault)
                    .unwrap()
                    .into_iter()
                    .map(move |(item, entry)| {
                        (
                            vault,
                            item,
                            entry.item().title().to_owned(),
                            entry.otp().unwrap().to_uri().to_string(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        entries.sort();
        entries
    }

    fn assert_one_epoch(store: &VaultStore, epoch: u64) {
        assert_eq!(store.epoch(), epoch);
        assert_eq!(store.account.epoch, epoch);
        for state in store.vaults.values() {
            assert_eq!(state.head.header().epoch, epoch);
        }
    }

    fn unlocks<'a>(
        kind: Kind,
        key: &'a FixedKey,
        recovery_key: &'a RecoveryKey,
    ) -> Vec<Unlock<'a>> {
        let mut unlocks = vec![Unlock::RecoveryKey(recovery_key)];
        if !matches!(kind, Kind::Password) {
            unlocks.push(Unlock::Device(key));
        }
        if !matches!(kind, Kind::Device) {
            unlocks.push(Unlock::Password(PASSWORD));
        }
        unlocks
    }

    #[test]
    fn an_interrupted_rotation_leaves_one_epoch_and_finishes_later() {
        let key = FixedKey::fixed();
        for kind in [Kind::Device, Kind::Password, Kind::Both] {
            for stage in [Stage::Prepared, Stage::Written] {
                let fixture = fixture();
                let (mut store, recovery_key) = seeded(&fixture.path, kind, &key);
                let before = snapshot(&store);
                let device = store.device_id();
                let crash = fixture.directory.join("crash.sqlite");
                let copied = |at: Stage| {
                    if at == Stage::Written {
                        for suffix in ["", "-journal"] {
                            let from = format!("{}{suffix}", fixture.path.display());
                            if std::path::Path::new(&from).exists() {
                                std::fs::copy(&from, format!("{}{suffix}", crash.display()))
                                    .unwrap();
                            }
                        }
                    }
                    if at == stage {
                        Err(VaultError::Storage)
                    } else {
                        Ok(())
                    }
                };
                assert_eq!(
                    store
                        .rotate_with(&rotation(kind, &key, &recovery_key), None, None, copied)
                        .err(),
                    Some(VaultError::Storage),
                    "{kind:?} {stage:?}"
                );
                assert_eq!(snapshot(&store), before);
                assert_one_epoch(&store, 0);
                assert_eq!(store.device_id(), device);
                assert!(store.rotation_pending().unwrap());
                drop(store);
                if crash.exists() {
                    let opened =
                        VaultStore::unlock(&crash, Unlock::RecoveryKey(&recovery_key)).unwrap();
                    assert_one_epoch(&opened, 0);
                    assert_eq!(snapshot(&opened), before);
                }
                for unlock in unlocks(kind, &key, &recovery_key) {
                    let resumes = matches!(
                        (&unlock, kind),
                        (Unlock::Device(_), Kind::Device) | (Unlock::Password(_), Kind::Password)
                    );
                    let copy = fixture.directory.join("copy.sqlite");
                    let _ = std::fs::remove_file(&copy);
                    std::fs::copy(&fixture.path, &copy).unwrap();
                    let opened = VaultStore::unlock(&copy, unlock).unwrap();
                    assert_one_epoch(&opened, u64::from(resumes));
                    assert_eq!(opened.rotation_pending().unwrap(), !resumes);
                    assert_eq!(snapshot(&opened), before, "{kind:?} {stage:?}");
                }
                let mut store =
                    VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
                assert_one_epoch(&store, 0);
                drop(store);
                store = VaultStore::unlock(
                    &fixture.path,
                    unlocks(kind, &key, &recovery_key).pop().unwrap(),
                )
                .unwrap();
                let rotation = rotation(kind, &key, &recovery_key);
                store
                    .resume_rotation(rotation.device_key, rotation.password)
                    .unwrap();
                assert_one_epoch(&store, 1);
                assert!(!store.rotation_pending().unwrap());
                assert_ne!(store.device_id(), device);
                assert_eq!(store.active_devices(), [store.device_id()]);
                assert_eq!(snapshot(&store), before);
                drop(store);
                for unlock in unlocks(kind, &key, &recovery_key) {
                    let opened = VaultStore::unlock(&fixture.path, unlock).unwrap();
                    assert_one_epoch(&opened, 1);
                    assert_eq!(snapshot(&opened), before);
                }
            }
        }
    }

    #[test]
    fn a_rotation_replaces_every_key_and_the_old_keys_open_nothing_new() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        let old_file = fixture.directory.join("old.sqlite");
        std::fs::copy(&fixture.path, &old_file).unwrap();
        let before = db::records(&store.connection).unwrap();
        let old_user_key = store.user_key.user_key_id();
        store
            .rotate_keys(rotation(Kind::Both, &key, &recovery_key))
            .unwrap();
        assert_ne!(store.user_key.user_key_id(), old_user_key);
        let after = db::records(&store.connection).unwrap();
        assert_eq!(before.len(), after.len());
        for (old, new) in before.iter().zip(&after) {
            assert_eq!(
                (old.vault, old.item, old.version),
                (new.vault, new.item, new.version)
            );
            assert_ne!(old.envelope, new.envelope);
            assert_ne!(old.wrapped_key, new.wrapped_key);
            assert_eq!(new.wrapped_key.epoch(), old.wrapped_key.epoch() + 1);
        }
        let old = VaultStore::unlock(&old_file, Unlock::Password(PASSWORD)).unwrap();
        for row in &after {
            let state = &old.vaults[&row.vault];
            assert!(db::open_record(row, &state.key, 1).is_err());
        }
        for (vault, state) in &store.vaults {
            let wrapped = state.head.header().vault_key.clone().unwrap();
            assert!(state.head.header().rekey);
            assert_eq!(wrapped.vault(), *vault);
            assert!(
                wrapped
                    .open(account_of(store.registry.account()), &old.user_key)
                    .is_err()
            );
        }
        let personal = store.personal_vault();
        let written = store
            .add_item(
                personal,
                obsidian_model::Item::new(obsidian_model::ItemKind::Note, "written after").unwrap(),
            )
            .unwrap();
        let row = db::records(&store.connection)
            .unwrap()
            .into_iter()
            .find(|row| row.item == written)
            .unwrap();
        assert_eq!(row.wrapped_key.epoch(), store.epoch());
        let stale = &old.vaults[&personal].key;
        assert_eq!(
            stale.open_item_key(&row.wrapped_key, written).err(),
            Some(obsidian_keys::KeyError::WrongKey)
        );
        assert!(db::open_record(&row, stale, 1).is_err());
        assert!(db::open_record(&row, &store.vaults[&personal].key, 1).is_ok());
        assert!(
            Keyring::open(
                &old.user_key,
                store.registry.account(),
                1,
                store.registry.keyring().unwrap()
            )
            .is_err()
        );
        assert_eq!(old.active_devices(), [old.device_id()]);
        assert!(store.registry.active(old.device_id()).is_none());
    }

    #[test]
    fn a_store_with_only_a_device_key_confirms_a_revocation_key_by_typing_it_back() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let paired = add_devices(&mut store, 2);
        let first = store
            .revoke_device(
                paired[0],
                Unlock::Device(&key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        assert_eq!(
            store.confirm_recovery_key(),
            Err(VaultError::CredentialRequired)
        );
        assert_eq!(
            store.confirm_recovery_key_with(Unlock::Device(&key)),
            Err(VaultError::CredentialRequired)
        );
        assert!(
            store
                .confirm_recovery_key_with(Unlock::RecoveryKey(&recovery_key))
                .is_err()
        );
        assert!(
            store
                .confirm_recovery_key_with(Unlock::RecoveryKey(&RecoveryKey::generate().unwrap()))
                .is_err()
        );
        assert!(store.pending_recovery_key().unwrap().unwrap().encode() == first.encode());
        assert!(!store.recovery_key_displayed());
        store
            .confirm_recovery_key_with(Unlock::RecoveryKey(&first))
            .unwrap();
        assert!(store.recovery_key_displayed());
        assert!(store.pending_recovery_key().unwrap().is_none());

        store
            .set_master_password(PASSWORD, Argon2Profile::Constrained, Some(&key))
            .unwrap();
        let second = store
            .revoke_device(
                paired[1],
                Unlock::Device(&key),
                rotation(Kind::Both, &key, &first),
            )
            .unwrap();
        assert_eq!(
            store.confirm_recovery_key_with(Unlock::RecoveryKey(&second)),
            Err(VaultError::CredentialRequired)
        );
        assert!(store.pending_recovery_key().unwrap().unwrap().encode() == second.encode());
        store
            .confirm_recovery_key_with(Unlock::Password(PASSWORD))
            .unwrap();
        assert!(store.pending_recovery_key().unwrap().is_none());
    }

    #[test]
    fn revoking_a_device_replaces_the_recovery_key_and_holds_it_until_confirmed() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        let paired = add_devices(&mut store, 2);
        let made_by_the_app = RecoveryKey::generate().unwrap();
        let wrong = RecoveryKey::generate().unwrap();
        for (device, credential, rotation) in [
            (
                store.device_id(),
                Unlock::Device(&key),
                rotation(Kind::Both, &key, &recovery_key),
            ),
            (
                paired[0],
                Unlock::RecoveryKey(&wrong),
                rotation(Kind::Both, &key, &recovery_key),
            ),
            (
                paired[0],
                Unlock::Device(&key),
                Rotation {
                    recovery: RotationRecovery::Replace(&made_by_the_app),
                    ..rotation(Kind::Both, &key, &recovery_key)
                },
            ),
        ] {
            assert!(store.revoke_device(device, credential, rotation).is_err());
            assert!(!store.revocation_unfinished().unwrap());
            assert!(!store.rotation_pending().unwrap());
            assert!(store.pending_recovery_key().unwrap().is_none());
        }
        assert_eq!(store.epoch(), 0);
        assert_eq!(store.active_devices().len(), 3);
        let before = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        let first = store
            .revoke_device(
                paired[0],
                Unlock::Device(&key),
                rotation(Kind::Both, &key, &recovery_key),
            )
            .unwrap();
        assert!(first.encode() != recovery_key.encode());
        assert!(first.encode() != made_by_the_app.encode());
        assert!(store.pending_recovery_key().unwrap().unwrap().encode() == first.encode());
        assert!(!store.recovery_key_displayed());
        assert!(!store.revocation_unfinished().unwrap());
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        assert_eq!(
            store
                .create_backup(crate::BackupProtection::RecoveryKey, None)
                .err(),
            Some(VaultError::RecoveryKeyPending)
        );
        assert_eq!(
            store.discard_pending_recovery_key(),
            Err(VaultError::RecoveryKeyUnconfirmed)
        );
        assert_eq!(
            store.confirm_recovery_key(),
            Err(VaultError::CredentialRequired)
        );
        assert_eq!(
            store.confirm_recovery_key_with(Unlock::Device(&key)),
            Err(VaultError::CredentialRequired)
        );
        assert_eq!(
            store.confirm_recovery_key_with(Unlock::RecoveryKey(&first)),
            Err(VaultError::CredentialRequired)
        );
        assert!(
            store
                .confirm_recovery_key_with(Unlock::Password(b"not the master password"))
                .is_err()
        );
        assert!(store.pending_recovery_key().unwrap().unwrap().encode() == first.encode());
        let second = store
            .revoke_device(
                paired[1],
                Unlock::Device(&key),
                rotation(Kind::Both, &key, &first),
            )
            .unwrap();
        assert!(second.encode() != first.encode());
        assert!(store.pending_recovery_key().unwrap().unwrap().encode() == second.encode());
        assert!(store.reauthenticate(Unlock::RecoveryKey(&first)).is_err());
        store
            .rotate_keys(rotation(Kind::Both, &key, &second))
            .unwrap();
        assert_eq!(store.epoch(), 3);
        assert!(store.pending_recovery_key().unwrap().unwrap().encode() == second.encode());
        assert!(!store.recovery_key_displayed());
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        assert_eq!(
            store
                .create_backup(crate::BackupProtection::RecoveryKey, None)
                .err(),
            Some(VaultError::RecoveryKeyPending)
        );
        assert!(store.sync_state().is_ok());
        store
            .confirm_recovery_key_with(Unlock::Password(PASSWORD))
            .unwrap();
        assert!(store.recovery_key_displayed());
        assert!(store.pending_recovery_key().unwrap().is_none());
        assert_eq!(store.active_devices(), [store.device_id()]);
        let after = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        drop(store);
        let open = |backup: &[u8], key: &RecoveryKey| {
            crate::BackupFile::from_bytes(backup)
                .unwrap()
                .open(crate::BackupUnlock::RecoveryKey(key))
                .is_ok()
        };
        assert!(open(&before, &recovery_key));
        assert!(!open(&before, &second));
        assert!(open(&after, &second));
        assert!(!open(&after, &recovery_key));
        for old in [&recovery_key, &first] {
            assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(old)).is_err());
        }
        let mut recovered =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&second)).unwrap();
        assert_eq!(recovered.epoch(), 3);
        recovered.create_vault("After recovery").unwrap();
    }

    #[test]
    fn resuming_a_revocation_refuses_a_caller_made_recovery_key() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        let paired = add_devices(&mut store, 1)[0];
        assert_eq!(
            store
                .rotate_with(
                    &rotation(Kind::Both, &key, &recovery_key),
                    Some(paired),
                    None,
                    |stage| match stage {
                        Stage::Prepared => Err(VaultError::Storage),
                        Stage::Written => Ok(()),
                    },
                )
                .err(),
            Some(VaultError::Storage)
        );
        let made_by_the_app = RecoveryKey::generate().unwrap();
        assert_eq!(
            store
                .resume_with_keys(
                    Some(&key),
                    Some(RotationPassword::Current(PASSWORD)),
                    None,
                    Some(&made_by_the_app),
                )
                .err(),
            Some(VaultError::InvalidField)
        );
        assert!(store.revocation_unfinished().unwrap());
        assert!(store.active_devices().contains(&paired));
        store
            .resume_with_keys(
                Some(&key),
                Some(RotationPassword::Current(PASSWORD)),
                None,
                None,
            )
            .unwrap();
        assert!(!store.active_devices().contains(&paired));
        let replacement = store.pending_recovery_key().unwrap().unwrap();
        assert!(replacement.encode() != made_by_the_app.encode());
        assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&made_by_the_app)).is_err());
    }

    fn readable_recovery(
        user_key: &SymmetricKey,
        account: AccountId,
        last_epoch: u64,
        entries: &[Vec<u8>],
    ) -> Vec<(SealingPublicKey, Zeroizing<[u8; obsidian_crypto::KEY_LEN]>)> {
        entries
            .iter()
            .filter_map(
                |bytes| match crate::registry::Entry::from_cbor(bytes).unwrap().kind {
                    EntryKind::Keyring { keyring } | EntryKind::Epoch { keyring, .. } => {
                        Some(keyring)
                    }
                    _ => None,
                },
            )
            .flat_map(|keyring| {
                (0..=last_epoch)
                    .filter_map(move |epoch| Keyring::open(user_key, account, epoch, &keyring).ok())
            })
            .filter_map(|ring| {
                let auth = ring.backup_auth()?;
                Some((ring.recovery?.seal, auth))
            })
            .collect()
    }

    fn planted_backup(path: &std::path::Path) -> Zeroizing<Vec<u8>> {
        let mut attacker = VaultStore::create(
            path,
            Protection::Password(PASSWORD, Argon2Profile::Constrained),
        )
        .unwrap();
        let planted = attacker.personal_vault();
        let otp = obsidian_otp::OtpUri::parse(
            "otpauth://totp/Planted:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Planted",
        )
        .unwrap();
        attacker
            .add_item(planted, crate::otp_item(&otp).unwrap())
            .unwrap();
        crate::BackupFile::from_bytes(
            &attacker
                .create_backup(crate::BackupProtection::Password(PASSWORD), None)
                .unwrap(),
        )
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap()
        .to_cbor()
        .unwrap()
    }

    #[test]
    fn a_revoked_device_cannot_forge_a_backup_that_restores_with_the_new_recovery_key() {
        let key = FixedKey::fixed();
        let (victim, attacker) = (fixture(), fixture());
        let (mut store, recovery_key) = seeded(&victim.path, Kind::Device, &key);
        let paired = add_devices(&mut store, 1)[0];
        let before = victim.directory.join("before-revocation.sqlite");
        std::fs::copy(&victim.path, &before).unwrap();
        let replacement = store
            .revoke_device(
                paired,
                Unlock::Device(&key),
                Rotation {
                    recovery: RotationRecovery::None,
                    ..rotation(Kind::Device, &key, &recovery_key)
                },
            )
            .unwrap();
        let revoked = VaultStore::unlock(&before, Unlock::Device(&key)).unwrap();
        let new_auth = store.backup_auth().unwrap();
        let readable = readable_recovery(
            &revoked.user_key,
            store.registry.account(),
            store.epoch(),
            &db::registry(&store.connection).unwrap(),
        );
        assert!(!readable.is_empty());
        assert!(
            readable
                .iter()
                .all(|(_, auth)| auth.as_slice() != new_auth.as_slice())
        );
        let plaintext = planted_backup(&attacker.path);
        let items = snapshot(&store);
        for (public, auth) in &readable {
            let forged = crate::BackupFile::seal(
                &plaintext,
                Some(public),
                None,
                crate::store::unix_now(),
                Some(auth),
            )
            .unwrap()
            .to_bytes();
            let restored = crate::BackupFile::from_bytes(&forged)
                .unwrap()
                .open(crate::BackupUnlock::RecoveryKey(&replacement))
                .and_then(|contents| store.restore_backup(&contents));
            assert!(restored.is_err());
        }
        assert_eq!(snapshot(&store), items);
    }

    #[test]
    fn a_linked_revocation_stages_no_keyring_the_old_user_key_opens() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let paired = add_devices(&mut store, 1)[0];
        let replacement = RecoveryKey::generate().unwrap();
        let revocation = Rotation {
            recovery: RotationRecovery::Replace(&replacement),
            ..rotation(Kind::Device, &key, &recovery_key)
        };
        let seals = store.rotation_seals(&revocation).unwrap();
        store.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let staged = store.stage_epoch(&seals, 1, &BTreeSet::from([paired]), Some(&replacement));
        store.connection.execute_batch("ROLLBACK").unwrap();
        let (state, artifacts) = staged.unwrap();
        let account = store.registry.account();
        let new_auth = crate::backup::derive_backup_auth(&replacement);
        assert!(
            readable_recovery(&state.user_key, account, 1, &artifacts.entries)
                .iter()
                .any(|(_, auth)| auth.as_slice() == new_auth.as_slice())
        );
        assert!(
            readable_recovery(&store.user_key, account, 1, &artifacts.entries)
                .iter()
                .all(|(_, auth)| auth.as_slice() != new_auth.as_slice())
        );
    }

    #[test]
    fn a_recovery_key_signs_the_revocation_and_the_following_epoch() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let paired = add_devices(&mut store, 1)[0];
        let replacement = store
            .revoke_device(
                paired,
                Unlock::RecoveryKey(&recovery_key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        assert_eq!(store.epoch(), 1);
        assert!(!store.active_devices().contains(&paired));
        let revoke = db::registry(&store.connection)
            .unwrap()
            .iter()
            .map(|bytes| crate::registry::Entry::from_cbor(bytes).unwrap())
            .find(|entry| {
                matches!(
                    entry.kind,
                    EntryKind::RevokeDevice { device, .. } if device == paired
                )
            })
            .unwrap();
        assert_eq!(
            revoke.signer,
            Signer::Recovery(*recovery_key.recovery_id().as_bytes())
        );
        drop(store);
        let recovered =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&replacement)).unwrap();
        assert_eq!(recovered.epoch(), 1);
        assert!(!recovered.active_devices().contains(&paired));
    }

    #[test]
    fn a_recovery_replacement_waits_for_its_keys_and_keeps_the_old_key() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let replacement = RecoveryKey::generate().unwrap();
        assert_eq!(
            store
                .rotate_with(
                    &Rotation {
                        recovery: RotationRecovery::Replace(&replacement),
                        device_key: Some(&key),
                        password: None,
                    },
                    None,
                    None,
                    |stage| match stage {
                        Stage::Prepared => Err(VaultError::Storage),
                        Stage::Written => Ok(()),
                    },
                )
                .err(),
            Some(VaultError::Storage)
        );
        assert_eq!(store.epoch(), 0);
        drop(store);
        let store = VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        assert_eq!(store.epoch(), 0);
        drop(store);
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert_eq!(store.epoch(), 0);
        assert_eq!(
            store.resume_rotation(Some(&key), None).err(),
            Some(VaultError::CredentialRequired)
        );
        store
            .resume_with_keys(Some(&key), None, None, Some(&replacement))
            .unwrap();
        assert_eq!(store.epoch(), 1);
        assert!(store.recovery_key_displayed());
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).is_err());
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&replacement))
                .unwrap()
                .epoch(),
            1
        );
    }

    fn interrupted(
        store: &mut VaultStore,
        rotation: &Rotation<'_>,
        at: Stage,
        revoke: Option<DeviceId>,
    ) {
        let failing = |stage: Stage| {
            if stage == at {
                Err(VaultError::Storage)
            } else {
                Ok(())
            }
        };
        assert_eq!(
            store.rotate_with(rotation, revoke, None, failing).err(),
            Some(VaultError::Storage)
        );
        assert!(store.rotation_pending().unwrap());
    }

    fn plan(store: &VaultStore) -> Plan {
        Plan::from_cbor(
            &db::slot(&store.connection, PENDING_EPOCH_SLOT)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn the_pending_plan_records_intent_and_holds_no_key() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let paired = add_devices(&mut store, 1)[0];
        interrupted(
            &mut store,
            &rotation(Kind::Device, &key, &recovery_key),
            Stage::Prepared,
            Some(paired),
        );
        let bytes = db::slot(&store.connection, PENDING_EPOCH_SLOT)
            .unwrap()
            .unwrap();
        assert!(bytes.len() < 64);
        assert_eq!(
            Plan::from_cbor(&bytes).unwrap(),
            Plan {
                epoch: 1,
                reason: Reason::RevokeDevice,
                new_password: false,
            }
        );
        let replacement = RecoveryKey::generate().unwrap();
        interrupted(
            &mut store,
            &Rotation {
                recovery: RotationRecovery::Replace(&replacement),
                ..rotation(Kind::Device, &key, &recovery_key)
            },
            Stage::Written,
            None,
        );
        assert_eq!(plan(&store).reason, Reason::ReplaceRecoveryKey);
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Replace(&replacement),
                ..rotation(Kind::Device, &key, &recovery_key)
            })
            .unwrap();
        assert_eq!(store.epoch(), 1);
        drop(store);
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&replacement))
                .unwrap()
                .epoch(),
            1
        );
    }

    #[test]
    fn a_rotation_or_a_resume_refuses_a_password_that_does_not_open_the_store() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        let wrong = Rotation {
            password: Some(RotationPassword::Current(b"not the master password")),
            ..rotation(Kind::Both, &key, &recovery_key)
        };
        assert_eq!(
            store.rotate_keys(wrong).err(),
            Some(VaultError::Crypto(CryptoError::Decrypt))
        );
        assert!(!store.rotation_pending().unwrap());
        interrupted(
            &mut store,
            &rotation(Kind::Both, &key, &recovery_key),
            Stage::Written,
            None,
        );
        assert_eq!(
            store
                .resume_rotation(
                    Some(&key),
                    Some(RotationPassword::Current(b"not the master password"))
                )
                .err(),
            Some(VaultError::Crypto(CryptoError::Decrypt))
        );
        assert_eq!(store.epoch(), 0);
        store
            .resume_rotation(Some(&key), Some(RotationPassword::Current(PASSWORD)))
            .unwrap();
        assert_eq!(store.epoch(), 1);
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_ok());
    }

    #[test]
    fn a_leaked_password_rotation_never_resumes_with_the_old_password() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Password, &key);
        let fresh: &[u8] = b"a completely new master password";
        let leaked = Rotation {
            password: Some(RotationPassword::New(fresh, Argon2Profile::Constrained)),
            ..rotation(Kind::Password, &key, &recovery_key)
        };
        interrupted(&mut store, &leaked, Stage::Written, None);
        assert!(plan(&store).new_password);
        drop(store);
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
        assert_eq!(store.epoch(), 0);
        assert!(store.rotation_pending().unwrap());
        assert_eq!(
            store
                .resume_rotation(None, Some(RotationPassword::Current(PASSWORD)))
                .err(),
            Some(VaultError::PasswordChangeRequired)
        );
        store
            .resume_rotation(
                None,
                Some(RotationPassword::New(fresh, Argon2Profile::Constrained)),
            )
            .unwrap();
        assert_eq!(store.epoch(), 1);
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_err());
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::Password(fresh))
                .unwrap()
                .epoch(),
            1
        );
    }

    #[test]
    fn a_waiting_rotation_finishes_with_the_password_after_the_device_key_is_lost() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        interrupted(
            &mut store,
            &rotation(Kind::Both, &key, &recovery_key),
            Stage::Prepared,
            None,
        );
        let password = || Some(RotationPassword::Current(PASSWORD));
        assert_eq!(
            store.resume_rotation(None, password()).err(),
            Some(VaultError::CredentialRequired)
        );
        store
            .remove_device_key(&Unlock::Password(PASSWORD))
            .unwrap();
        store.resume_rotation(None, password()).unwrap();
        assert_eq!(store.epoch(), 1);
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Device(&key)).is_err());
        let store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
        assert!(!store.needs_device_enrolment());
        assert!(!store.rotation_pending().unwrap());
    }

    #[test]
    fn a_rotation_does_not_finish_while_a_recovery_key_waits_unconfirmed() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        interrupted(
            &mut store,
            &rotation(Kind::Device, &key, &recovery_key),
            Stage::Prepared,
            None,
        );
        store.hold_recovery_unconfirmed(&recovery_key).unwrap();
        assert_eq!(
            store.resume_rotation(Some(&key), None).err(),
            Some(VaultError::RecoveryKeyUnconfirmed)
        );
        assert_eq!(store.epoch(), 0);
        assert!(
            db::slot(&store.connection, RECOVERY_PENDING_SLOT)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_rotation_that_drops_the_password_asks_for_it_again() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        assert!(!store.master_password_needs_reentry());
        store
            .rotate_keys(Rotation {
                password: None,
                ..rotation(Kind::Both, &key, &recovery_key)
            })
            .unwrap();
        assert!(store.master_password_needs_reentry());
        drop(store);
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        assert!(store.master_password_needs_reentry());
        store
            .set_master_password(PASSWORD, Argon2Profile::Constrained, None)
            .unwrap();
        assert!(!store.master_password_needs_reentry());
        drop(store);
        assert!(
            !VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD))
                .unwrap()
                .master_password_needs_reentry()
        );
    }

    #[test]
    fn a_password_change_refuses_a_device_key_that_does_not_open_the_store() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, _) = seeded(&fixture.path, Kind::Both, &key);
        let other = FixedKey {
            key: SymmetricKey::from_bytes([8; 32]).derive(Purpose::KeyWrap),
        };
        let device = store.device_id();
        assert!(
            store
                .set_master_password(
                    b"another rotation master password",
                    Argon2Profile::Constrained,
                    Some(&other)
                )
                .is_err()
        );
        assert_eq!(store.device_id(), device);
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Device(&key)).is_ok());
        assert!(VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).is_ok());
    }

    #[test]
    fn plans_match_the_shared_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/pending-epoch.json"
        ))
        .unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let plan = Plan {
                epoch: case["epoch"].as_u64().unwrap(),
                reason: Reason::from_name(case["reason"].as_str().unwrap()).unwrap(),
                new_password: case["new_password"].as_bool().unwrap(),
            };
            let bytes = hex::decode(case["plan_hex"].as_str().unwrap()).unwrap();
            assert_eq!(plan.to_cbor(), bytes);
            assert_eq!(Plan::from_cbor(&bytes).unwrap(), plan);
        }
        for failure in vectors["decode_failures"].as_array().unwrap() {
            let bytes = hex::decode(failure["plan_hex"].as_str().unwrap()).unwrap();
            assert_eq!(
                Plan::from_cbor(&bytes).err().map(crate::tests::error_name),
                failure["error"].as_str(),
                "{}",
                failure["name"]
            );
        }
    }

    #[test]
    fn a_rotation_refuses_missing_or_wrong_credentials() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Both, &key);
        let other = FixedKey {
            key: SymmetricKey::from_bytes([8; 32]).derive(Purpose::KeyWrap),
        };
        let wrong = RecoveryKey::generate().unwrap();
        for (rotation, error) in [
            (
                Rotation {
                    device_key: None,
                    ..rotation(Kind::Both, &key, &recovery_key)
                },
                VaultError::CredentialRequired,
            ),
            (
                Rotation {
                    device_key: Some(&other),
                    ..rotation(Kind::Both, &key, &recovery_key)
                },
                VaultError::Crypto(CryptoError::Decrypt),
            ),
            (
                Rotation {
                    recovery: RotationRecovery::None,
                    ..rotation(Kind::Both, &key, &recovery_key)
                },
                VaultError::CredentialRequired,
            ),
            (
                Rotation {
                    recovery: RotationRecovery::Entered(&wrong),
                    ..rotation(Kind::Both, &key, &recovery_key)
                },
                VaultError::Crypto(CryptoError::Decrypt),
            ),
            (
                Rotation {
                    password: Some(RotationPassword::New(b"short", Argon2Profile::Constrained)),
                    ..rotation(Kind::Both, &key, &recovery_key)
                },
                VaultError::WeakPassword,
            ),
        ] {
            assert_eq!(store.rotate_keys(rotation).err(), Some(error));
            assert!(!store.rotation_pending().unwrap());
            assert_eq!(store.epoch(), 0);
        }
    }

    #[test]
    fn rotation_keeps_backup_auth_unless_the_recovery_key_changes() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Password, &key);
        let kept = store.backup_auth().unwrap();
        assert_eq!(kept, crate::backup::derive_backup_auth(&recovery_key));
        let before = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        store
            .rotate_keys(rotation(Kind::Password, &key, &recovery_key))
            .unwrap();
        assert_eq!(store.epoch(), 1);
        assert_eq!(store.backup_auth(), Some(kept.clone()));
        let still = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        for bytes in [&before, &still] {
            crate::BackupFile::from_bytes(bytes)
                .unwrap()
                .open(crate::BackupUnlock::RecoveryKey(&recovery_key))
                .unwrap();
        }
        let replacement = RecoveryKey::generate().unwrap();
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Replace(&replacement),
                device_key: None,
                password: Some(RotationPassword::Current(PASSWORD)),
            })
            .unwrap();
        let changed = store.backup_auth().unwrap();
        assert_ne!(changed, kept);
        assert_eq!(changed, crate::backup::derive_backup_auth(&replacement));
        crate::BackupFile::from_bytes(&before)
            .unwrap()
            .open(crate::BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
        assert!(
            crate::BackupFile::from_bytes(&before)
                .unwrap()
                .open(crate::BackupUnlock::RecoveryKey(&replacement))
                .is_err()
        );
        let after = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        crate::BackupFile::from_bytes(&after)
            .unwrap()
            .open(crate::BackupUnlock::RecoveryKey(&replacement))
            .unwrap();
        assert!(
            crate::BackupFile::from_bytes(&after)
                .unwrap()
                .open(crate::BackupUnlock::RecoveryKey(&recovery_key))
                .is_err()
        );
    }

    #[test]
    fn a_revocation_lists_every_attachment_until_each_is_resealed() {
        use crate::{Attachment, AttachmentId};
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let attach = |store: &mut VaultStore, vault, item, byte: u8| {
            let attachment =
                Attachment::new(AttachmentId([byte; ID_LEN]), "scan.pdf", 4, [byte; 32], 9)
                    .unwrap();
            store
                .edit_item(vault, item, RecordEdit::Attach(attachment))
                .unwrap();
        };
        let personal = store.personal_vault();
        let github = store.items(personal).unwrap()[0].0;
        let work = store
            .vaults()
            .into_iter()
            .map(|(vault, _)| vault)
            .find(|vault| *vault != personal)
            .unwrap();
        let bank = store.items(work).unwrap()[0].0;
        attach(&mut store, personal, github, 1);
        attach(&mut store, personal, github, 2);
        attach(&mut store, work, bank, 3);
        store.trash_item(work, bank).unwrap();
        store
            .rotate_keys(rotation(Kind::Device, &key, &recovery_key))
            .unwrap();
        assert!(store.reseal_plan().unwrap().is_none());
        let paired = add_devices(&mut store, 1)[0];
        store
            .revoke_device(
                paired,
                Unlock::Device(&key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        attach(&mut store, personal, github, 4);
        let plan = store.reseal_plan().unwrap().unwrap();
        let listed = [1, 2, 3].map(|byte| AttachmentId([byte; ID_LEN]));
        assert_eq!(
            plan.due
                .iter()
                .map(|(_, _, attachment)| attachment.id())
                .collect::<BTreeSet<_>>(),
            listed.into()
        );
        let (_, _, old) = plan
            .due
            .iter()
            .find(|(_, _, attachment)| attachment.id() == listed[0])
            .unwrap();
        let new = old.rekeyed(AttachmentId([5; ID_LEN])).unwrap();
        assert_eq!(
            (new.name(), new.size(), new.sha256(), new.added()),
            (old.name(), old.size(), old.sha256(), old.added())
        );
        let sealed = new.seal_chunk(0, b"scan").unwrap();
        assert_eq!(new.open_chunk(0, &sealed).unwrap().as_bytes(), b"scan");
        assert!(old.open_chunk(0, &sealed).is_err());
        assert!(
            new.open_chunk(0, &old.seal_chunk(0, b"scan").unwrap())
                .is_err()
        );
        assert_eq!(
            store
                .reseal_attachment(personal, github, AttachmentId([4; ID_LEN]), new.clone())
                .err(),
            Some(VaultError::InvalidField)
        );
        let copy = new.id();
        store
            .reseal_attachment(personal, github, old.id(), new)
            .unwrap();
        let held = store.item(personal, github).unwrap();
        assert!(held.attachment(old.id()).is_some() && held.attachment(copy).is_some());
        assert_eq!(
            store
                .reseal_attachment(
                    personal,
                    github,
                    old.id(),
                    old.rekeyed(AttachmentId([6; ID_LEN])).unwrap()
                )
                .err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(store.finish_reseal().err(), Some(VaultError::Stale));
        drop(store);
        let mut store = VaultStore::unlock(&fixture.path, Unlock::Device(&key)).unwrap();
        let plan = store.reseal_plan().unwrap().unwrap();
        assert_eq!(plan.due.len(), 2);
        assert_eq!(
            plan.swapped
                .iter()
                .map(|swap| (swap.vault, swap.item, swap.old, swap.new, swap.holds_old))
                .collect::<Vec<_>>(),
            [(personal, github, listed[0], copy, true)]
        );
        assert!(plan.stale.is_empty());
        store.abandon_reseal(personal, github, listed[0]).unwrap();
        let held = store.item(personal, github).unwrap();
        assert!(held.attachment(old.id()).is_some() && held.attachment(copy).is_none());
        let plan = store.reseal_plan().unwrap().unwrap();
        assert_eq!(plan.due.len(), 3);
        assert!(plan.swapped.is_empty());
        for (vault, item, old) in plan.due {
            let new = old
                .rekeyed(AttachmentId([old.id().0[0] + 0x10; ID_LEN]))
                .unwrap();
            store.reseal_attachment(vault, item, old.id(), new).unwrap();
            store.switch_reseal(vault, item, old.id()).unwrap();
            assert!(
                store
                    .item(vault, item)
                    .unwrap()
                    .attachment(old.id())
                    .is_none()
            );
        }
        let plan = store.reseal_plan().unwrap().unwrap();
        assert!(plan.due.is_empty());
        assert!(plan.swapped.iter().all(|swap| !swap.holds_old));
        store
            .edit_item(
                personal,
                github,
                RecordEdit::Detach(AttachmentId([0x12; ID_LEN])),
            )
            .unwrap();
        let plan = store.reseal_plan().unwrap().unwrap();
        assert_eq!(plan.stale, [listed[1]]);
        assert_eq!(plan.swapped.len(), 2);
        assert_eq!(
            store.switch_reseal(personal, github, listed[1]).err(),
            Some(VaultError::NotFound)
        );
        assert_eq!(store.finish_reseal().err(), Some(VaultError::Stale));
        for old in listed {
            store.retire_reseal(old).unwrap();
        }
        assert!(store.item(work, bank).unwrap().trashed().is_some());
        assert!(
            store
                .item(work, bank)
                .unwrap()
                .attachment(AttachmentId([0x13; ID_LEN]))
                .is_some()
        );
        store.finish_reseal().unwrap();
        assert!(store.reseal_plan().unwrap().is_none());
        drop(store);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Device(&key)).is_ok());
    }

    #[test]
    fn a_revocation_that_was_abandoned_leaves_the_reseal_list_to_the_next_one() {
        use crate::{Attachment, AttachmentId};
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let personal = store.personal_vault();
        let github = store.items(personal).unwrap()[0].0;
        let attachment =
            Attachment::new(AttachmentId([7; ID_LEN]), "scan.pdf", 4, [7; 32], 9).unwrap();
        store
            .edit_item(personal, github, RecordEdit::Attach(attachment))
            .unwrap();
        let abandoned = add_devices(&mut store, 1)[0];
        let listed = store.reseal_change(abandoned).unwrap();
        store.apply(vec![listed]).unwrap();
        store
            .rotate_keys(rotation(Kind::Device, &key, &recovery_key))
            .unwrap();
        assert!(store.active_devices().contains(&abandoned));
        assert!(store.reseal_plan().unwrap().is_none());
        let revoked = add_devices(&mut store, 1)[0];
        store
            .revoke_device(
                revoked,
                Unlock::Device(&key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        let plan = store.reseal_plan().unwrap().unwrap();
        assert_eq!(
            plan.due
                .iter()
                .map(|(_, _, held)| held.id())
                .collect::<Vec<_>>(),
            [AttachmentId([7; ID_LEN])]
        );
    }

    #[test]
    fn a_reminder_outlives_the_reseal_of_another_device_until_it_is_dismissed() {
        use crate::{Attachment, AttachmentId};
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let personal = store.personal_vault();
        let github = store.items(personal).unwrap()[0].0;
        let attach = |store: &mut VaultStore, byte| {
            let id = AttachmentId([byte; ID_LEN]);
            let attachment = Attachment::new(id, "scan.pdf", 4, [byte; 32], 9).unwrap();
            store
                .edit_item(personal, github, RecordEdit::Attach(attachment))
                .unwrap();
            id
        };
        let devices = add_devices(&mut store, 2);
        let (gone, left) = (devices[0], devices[1]);
        let listed = store.reseal_change(left).unwrap();
        store.apply(vec![listed]).unwrap();
        let first = attach(&mut store, 7);
        store
            .revoke_device(
                gone,
                Unlock::Device(&key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        let second = attach(&mut store, 8);
        assert_eq!(store.reseal_plan().unwrap().unwrap().due[0].2.id(), first);
        assert_eq!(store.finish_reseal().err(), Some(VaultError::Stale));
        store
            .edit_item(personal, github, RecordEdit::Detach(first))
            .unwrap();
        store.finish_reseal().unwrap();
        assert!(store.reseal_plan().unwrap().is_none());
        assert_eq!(store.unfinished_revocation(), Ok(Some(left)));
        let intent = store.listed_intent().unwrap();
        assert_eq!(intent.devices, [left].into());
        assert_eq!(intent.attachments, [second].into());

        store.dismiss_unfinished_revocation().unwrap();
        assert_eq!(store.unfinished_revocation(), Ok(None));
        store.dismiss_unfinished_revocation().unwrap();
        assert!(store.active_devices().contains(&left));
    }

    #[test]
    fn deleting_the_reseal_list_on_disk_is_detected() {
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let paired = add_devices(&mut store, 1)[0];
        store
            .revoke_device(
                paired,
                Unlock::Device(&key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        assert!(store.reseal_plan().unwrap().is_some());
        drop(store);
        let connection = rusqlite::Connection::open(&fixture.path).unwrap();
        db::delete_slot(&connection, crate::store::RESEAL_SLOT).unwrap();
        drop(connection);
        assert!(VaultStore::unlock(&fixture.path, Unlock::Device(&key)).is_err());
    }

    #[test]
    fn a_reseal_waits_for_the_revocation_and_gives_up_after_its_attempts() {
        use crate::store::PENDING_ROTATION_SLOT;
        use crate::{Attachment, AttachmentId, MAX_RESEAL_ATTEMPTS};
        let key = FixedKey::fixed();
        let fixture = fixture();
        let (mut store, recovery_key) = seeded(&fixture.path, Kind::Device, &key);
        let personal = store.personal_vault();
        let github = store.items(personal).unwrap()[0].0;
        let attachment =
            Attachment::new(AttachmentId([7; ID_LEN]), "scan.pdf", 4, [7; 32], 9).unwrap();
        store
            .edit_item(personal, github, RecordEdit::Attach(attachment))
            .unwrap();
        let paired = add_devices(&mut store, 1)[0];
        let listed = store.reseal_change(paired).unwrap();
        store.apply(vec![listed]).unwrap();
        assert!(store.reseal_plan().unwrap().is_none());
        store.finish_reseal().unwrap();
        assert_eq!(store.unfinished_revocation(), Ok(Some(paired)));
        store
            .revoke_device(
                paired,
                Unlock::Device(&key),
                rotation(Kind::Device, &key, &recovery_key),
            )
            .unwrap();
        assert_eq!(store.reseal_plan().unwrap().unwrap().due.len(), 1);
        store
            .apply(vec![Change::Slot(PENDING_ROTATION_SLOT, vec![0])])
            .unwrap();
        assert!(!store.can_edit_item(personal, github));
        for waiting in [
            store.reseal_plan().err(),
            store.dismiss_unfinished_revocation().err(),
        ] {
            assert_eq!(waiting, Some(VaultError::RevocationUnfinished));
        }
        store
            .apply(vec![Change::DeleteSlot(PENDING_ROTATION_SLOT)])
            .unwrap();
        assert!(store.can_edit_item(personal, github));
        let old = AttachmentId([7; ID_LEN]);
        for attempt in 1..=MAX_RESEAL_ATTEMPTS {
            assert_eq!(
                store.reseal_failed(old).unwrap(),
                attempt == MAX_RESEAL_ATTEMPTS
            );
        }
        let plan = store.reseal_plan().unwrap().unwrap();
        assert!(plan.due.is_empty());
        assert_eq!(plan.failed, 1);
        assert_eq!(store.finish_reseal().err(), Some(VaultError::Stale));
        store
            .edit_item(personal, github, RecordEdit::Detach(old))
            .unwrap();
        assert_eq!(store.reseal_plan().unwrap().unwrap().failed, 0);
        store.finish_reseal().unwrap();
        assert!(store.reseal_plan().unwrap().is_none());
    }
}
