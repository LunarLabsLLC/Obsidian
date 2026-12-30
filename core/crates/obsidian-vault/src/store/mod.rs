mod account;
mod anchor;
mod db;
mod device;
mod device_label;
mod emergency;
mod epoch;
mod identity;
mod import;
mod linked;
mod org_pin;
mod platform;
mod recent;
mod recovery;
mod recovery_confirmation;
mod reseal;
mod rotation;
mod security;
mod service_account;
mod service_pin;
mod sign_in;
mod sync;

pub use security::{BreachConsent, BreachScan, BreachSchedule};

pub use emergency::{EmergencyRelease, MAX_EMERGENCY_PINS, ReleasedVault};
pub use epoch::{PendingEpoch, StagedVault};
pub use import::{ImportEntry, ImportTarget};
pub use linked::{PendingIdentity, PreparedVault};
pub use org_pin::{
    ForgottenOwner, MAX_ORG_PINS, OrgRecoveryKeyTrust, OrgTrustError, OrgView, OwnerHandover,
    OwnerRestart, RestartedOwner, SavedOrg,
};
#[cfg(not(target_arch = "wasm32"))]
use platform::SystemClock;
pub use platform::{ByteStore, Clock, Monotonic};
pub use service_account::ServiceReader;
pub use service_pin::{MAX_SERVICE_PIN_LEN, ServicePin};
pub use sign_in::{
    SignInBehind, SignInIdentity, SignInReplaced, sign_in_identity_device, sign_in_identity_epoch,
};
pub(crate) use sync::WireSyncRecord;
pub use sync::{SyncRecord, SyncRecordState, SyncScope, SyncSigner, SyncState};

use anchor::AnchorHandle;
pub use anchor::{AnchorStamp, AnchorWarning, FreshnessAnchor};

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::sync::Arc;

use obsidian_crypto::{
    Argon2Profile, CryptoError, DeviceWrappingKey, Nonce, Purpose, RecoveryKey, SealingKey,
    SealingPublicKey, SigningKey, SubKey, Suite, SymmetricKey, VerifyingKey, sha256,
};
use rusqlite::Connection;

use serde_bytes::ByteArray;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::backup::derive_restored_vault_id;
use crate::cbor::encode;
use crate::commit::{
    Commit, CommitHeader, RecordChange, record_set_digest, verify_chain, verify_signer,
};
use crate::hlc::Hlc;
use crate::merge::{
    FieldClock, LiveRecord, MergeFlag, MetaDelta, MetaSides, OUTBOX_LIMIT, OutboxItem, Presence,
    Rebased, SentPush, VaultMeta, VaultOutbox, live_from_record, rebase, rerun_vault_delete,
    stamp_edit, vault_outbox_from_cbor, vault_outbox_to_cbor,
};
use crate::model::folder::{RecordKind, record_kind};
use crate::registry::{
    Entry as RegistryEntry, EntryKind, Hash, RecoveryInfo, Registry, Signer, Via,
};
use crate::store::account::{AccountState, Keyring, RecoveryPublic};
pub use crate::store::device_label::DeviceNaming;
pub(crate) use crate::store::device_label::LabelUse;
use crate::store::device_label::labels_to_drop;
use crate::store::identity::{Identity, StoredIdentity, store_from_cbor, store_to_cbor};
use crate::store::recovery::{RecoveryBlob, RecoverySlot};
pub use crate::store::recovery_confirmation::RecoverySetter;
pub use crate::store::reseal::{MAX_RESEAL_ATTEMPTS, ResealPlan, ResealSwap};
pub use crate::store::rotation::{Rotation, RotationPassword, RotationRecovery, RotationSeals};
use crate::{
    AccountId, DeviceId, Folder, ItemId, PasswordSlot, PasswordTarget, Record, RecordContext,
    RecordEdit, StoreId, Vault, VaultError, VaultIcon, VaultId, VaultKind, WrapContext, WrappedKey,
};
use obsidian_keys::{IdentityKeys, ItemKey, VaultKey, WrappedVaultKey};
use obsidian_model::Item;
use obsidian_security::Scores;

const DEVICE_SLOT: &str = "device";
const RECOVERY_SLOT: &str = "recovery";
const PASSWORD_SLOT: &str = "password";
const IDENTITY_SLOT: &str = "identity";
const STORE_SLOT: &str = "store";
const ACCOUNT_SLOT: &str = "account";
const RECOVERY_PUBLIC_SLOT: &str = "recovery-public";
const BACKUP_AUTH_SLOT: &str = "backup-auth";
const RECOVERY_DISPLAYED_SLOT: &str = "recovery-displayed";
const RECOVERY_PENDING_SLOT: &str = "recovery-pending";
const RECOVERY_CONFIRMED_SLOT: &str = "recovery-confirmed";
const PASSWORD_IDENTITY_SLOT: &str = "password-identity";
const PENDING_EPOCH_SLOT: &str = "pending-epoch";
const PENDING_REVOKE_SLOT: &str = "pending-revoke";
const ROTATION_BLOBS_SLOT: &str = "rotation-blobs";
const SYNC_SLOT: &str = "sync-checkpoint";
const ROOT_KEY_SLOT: &str = "account-root";
const PENDING_IDENTITY_SLOT: &str = "pending-identity";
const PENDING_VAULT_SLOT: &str = "pending-vault";
const PENDING_ROTATION_SLOT: &str = "pending-rotation";
const ROTATION_SENT_SLOT: &str = "pending-rotation-sent";
const DEVICE_OFF_SLOT: &str = "device-off";
const CARRIED_EPOCH_SLOT: &str = "epoch-blob";
const RESEAL_SLOT: &str = "attachment-reseal";
const EMERGENCY_PINS_SLOT: &str = "emergency-pins";
const EMERGENCY_KEYS_SLOT: &str = "emergency-keys";
const ORG_PINS_SLOT: &str = "org-pins";
const SIGN_IN_BEHIND_SLOT: &str = "sign-in-behind";
const BOUND_SLOTS: [&str; 24] = [
    DEVICE_SLOT,
    PASSWORD_SLOT,
    ROOT_KEY_SLOT,
    PASSWORD_IDENTITY_SLOT,
    RECOVERY_SLOT,
    RECOVERY_PUBLIC_SLOT,
    BACKUP_AUTH_SLOT,
    RECOVERY_DISPLAYED_SLOT,
    RECOVERY_PENDING_SLOT,
    RECOVERY_CONFIRMED_SLOT,
    IDENTITY_SLOT,
    PENDING_EPOCH_SLOT,
    PENDING_REVOKE_SLOT,
    ROTATION_BLOBS_SLOT,
    SYNC_SLOT,
    PENDING_IDENTITY_SLOT,
    PENDING_VAULT_SLOT,
    PENDING_ROTATION_SLOT,
    CARRIED_EPOCH_SLOT,
    RESEAL_SLOT,
    EMERGENCY_PINS_SLOT,
    EMERGENCY_KEYS_SLOT,
    ORG_PINS_SLOT,
    SIGN_IN_BEHIND_SLOT,
];
const OUTBOX_DIGEST: &str = "outbox";
const PERSONAL_NAME: &str = "Personal";
const ENROLMENT_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);

pub enum Protection<'a> {
    Device(&'a dyn DeviceWrappingKey),
    Password(&'a [u8], Argon2Profile),
    Account(AccountCredential<'a>, Argon2Profile),
}

pub enum Unlock<'a> {
    Device(&'a dyn DeviceWrappingKey),
    RecoveryKey(&'a RecoveryKey),
    Password(&'a [u8]),
    Account(AccountCredential<'a>),
}

impl Unlock<'_> {
    pub fn enrolment_via(credential: Option<&Self>) -> Via {
        match credential {
            Some(Self::Password(_) | Self::Account(_)) => Via::PasswordCredential,
            Some(Self::Device(_) | Self::RecoveryKey(_)) | None => Via::DeviceCredential,
        }
    }

    fn carried_slot(&self) -> Option<&'static str> {
        match self {
            Self::Device(_) => Some(DEVICE_SLOT),
            Self::Password(_) => Some(PASSWORD_SLOT),
            Self::Account(_) => Some(ROOT_KEY_SLOT),
            Self::RecoveryKey(_) => None,
        }
    }
}

pub struct ProvenCredential<'a> {
    unlock: Unlock<'a>,
    proof: Option<(Opened, CredentialState)>,
}

impl<'a> From<Unlock<'a>> for ProvenCredential<'a> {
    fn from(unlock: Unlock<'a>) -> Self {
        Self {
            unlock,
            proof: None,
        }
    }
}

#[derive(Clone, PartialEq)]
struct CredentialState {
    slot: &'static str,
    sealed: Option<Vec<u8>>,
    carried: Option<Vec<u8>>,
    user_key_id: Hash,
    identity: Option<(DeviceId, VerifyingKey)>,
}

pub struct CheckedMasterPassword<'a> {
    password: &'a [u8],
    profile: Argon2Profile,
    device_key: Option<&'a dyn DeviceWrappingKey>,
    state: CredentialState,
}

struct HeldIdentityKey {
    key: Arc<SubKey>,
    state: CredentialState,
    turns_off_device: bool,
}

#[derive(Clone, Copy)]
pub struct AccountCredential<'a> {
    pub secret_key: &'a obsidian_account::SecretKey,
    pub password: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockMethods {
    pub device: bool,
    pub recovery_key: bool,
    pub recovery_key_saved: bool,
    pub password: bool,
}

pub(crate) struct Sealed<T> {
    pub(crate) value: T,
    version: u64,
    key: ItemKey,
}

pub(crate) struct VaultState {
    pub(crate) vault: Vault,
    key: VaultKey,
    head: Commit,
    pub(crate) folders: BTreeMap<ItemId, Sealed<Folder>>,
    pub(crate) entries: BTreeMap<ItemId, Sealed<Record>>,
    tombstones: BTreeMap<ItemId, u64>,
}

impl VaultState {
    fn open_record(&mut self, row: &db::RecordRow) -> Result<(), VaultError> {
        let (key, plaintext) = db::open_record(row, &self.key, self.head.header().min_suite)?;
        match record_kind(plaintext.as_bytes())? {
            RecordKind::Item => {
                let value = Record::from_cbor(plaintext.as_bytes())?;
                self.entries.insert(
                    row.item,
                    Sealed {
                        value,
                        version: row.version,
                        key,
                    },
                );
            }
            RecordKind::Folder => {
                let value = Folder::from_cbor(plaintext.as_bytes())?;
                self.folders.insert(
                    row.item,
                    Sealed {
                        value,
                        version: row.version,
                        key,
                    },
                );
            }
        }
        Ok(())
    }
}

pub(crate) enum Change {
    Slot(&'static str, Vec<u8>),
    DeleteSlot(&'static str),
    Registry(Vec<u8>),
    Vault(VaultId, Vault),
    DeleteVault(VaultId),
    Item(VaultId, ItemId, Box<Record>),
    Folder(VaultId, ItemId, Folder),
    Delete(VaultId, ItemId),
    RestoredVault(VaultId, VaultId),
}

pub(crate) enum Fallback {
    Recovery(
        Box<SigningKey>,
        Hash,
        Box<SealingPublicKey>,
        Zeroizing<[u8; obsidian_crypto::KEY_LEN]>,
    ),
    Password,
}

struct Seals<'a> {
    device: Option<&'a dyn DeviceWrappingKey>,
    password: Option<&'a SubKey>,
}

struct Opened {
    user_key: SymmetricKey,
    session: Option<Identity>,
    password_identity: Option<Arc<SubKey>>,
    combined_slot: bool,
    carried: Option<&'static str>,
}

#[derive(Default)]
struct Staged {
    vault_keys: BTreeMap<VaultId, (VaultKey, WrappedVaultKey)>,
    metas: BTreeMap<VaultId, Vault>,
    heads: BTreeMap<VaultId, Commit>,
    changes: BTreeMap<VaultId, BTreeMap<ItemId, RecordChange>>,
    item_keys: BTreeMap<(VaultId, ItemId), ItemKey>,
    versions: BTreeMap<(VaultId, ItemId), u64>,
    tombstones: BTreeMap<(VaultId, ItemId), u64>,
    kinds: BTreeMap<(VaultId, ItemId), RecordKind>,
    entry_counts: BTreeMap<VaultId, usize>,
    outbox: BTreeMap<VaultId, VaultOutbox>,
}

pub type SentMarks = BTreeMap<ItemId, Option<u64>>;

pub struct UnansweredPush {
    pub commit: Vec<u8>,
    pub records: Vec<SyncRecord>,
    pub since: u64,
    pub until: u64,
    pub refused: bool,
}

pub struct VaultStore {
    connection: Connection,
    user_key: SymmetricKey,
    store: StoreId,
    identity: Option<(DeviceId, VerifyingKey)>,
    device: DeviceId,
    signer: SigningKey,
    encryption: SymmetricKey,
    registry: Registry,
    pending: Vec<Vec<u8>>,
    read_only: Option<VaultError>,
    read_only_breach_results: security::Results,
    enrolment_until: Option<(Monotonic, u64)>,
    keyring: Keyring,
    account: AccountState,
    account_slot: Option<Vec<u8>>,
    recovery_public: Option<SealingPublicKey>,
    recovery_displayed: bool,
    argon2: Option<Argon2Profile>,
    pub(crate) vaults: BTreeMap<VaultId, VaultState>,
    pub(crate) instance: [u8; crate::ID_LEN],
    pub(crate) revision: u64,
    anchor: Option<AnchorHandle>,
    anchor_warning: Option<AnchorWarning>,
    clock: Cell<Option<Hlc>>,
    pub(crate) scores: RefCell<Scores>,
    outbox: BTreeMap<VaultId, VaultOutbox>,
    authenticated_ms: Option<u64>,
    identity_rotated: bool,
    identity_landed: bool,
    held_identity_key: Option<HeldIdentityKey>,
    time: Arc<dyn Clock>,
    persisted: u64,
}

impl VaultStore {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn create(path: &Path, protection: Protection<'_>) -> Result<Self, VaultError> {
        Self::create_with(path, protection, None, Self::apply)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn create_anchored(
        path: &Path,
        protection: Protection<'_>,
        anchor: Arc<dyn FreshnessAnchor>,
    ) -> Result<Self, VaultError> {
        Self::create_with(path, protection, Some(anchor), Self::apply)
    }

    pub fn create_in(
        storage: &dyn ByteStore,
        time: Arc<dyn Clock>,
        protection: Protection<'_>,
    ) -> Result<Self, VaultError> {
        if storage.load()?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let (mut store, ()) = Self::create_on(
            || Ok((db::create_in_memory()?, ())),
            time,
            protection,
            None,
            Self::apply,
        )?;
        store.persist(storage)?;
        Ok(store)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn create_with(
        path: &Path,
        protection: Protection<'_>,
        anchor: Option<AnchorHandle>,
        apply: impl FnOnce(&mut Self, Vec<Change>) -> Result<(), VaultError>,
    ) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let (store, file) = Self::create_on(
            || db::create(path),
            Arc::new(SystemClock),
            protection,
            anchor,
            apply,
        )?;
        file.keep();
        Ok(store)
    }

    fn create_on<Guard>(
        open: impl FnOnce() -> Result<(Connection, Guard), VaultError>,
        time: Arc<dyn Clock>,
        protection: Protection<'_>,
        anchor: Option<AnchorHandle>,
        apply: impl FnOnce(&mut Self, Vec<Change>) -> Result<(), VaultError>,
    ) -> Result<(Self, Guard), VaultError> {
        let user_key = SymmetricKey::generate()?;
        let store = StoreId(crate::id::random_id()?);
        let account = AccountId(crate::id::random_id()?);
        let personal = VaultId(crate::id::random_id()?);
        let identity = Identity::generate()?;
        let keyring = Keyring::generate(None)?;
        let (registry, pending) = new_registry(
            account,
            &user_key,
            &keyring,
            (identity.device, &identity.signer),
            identity.encryption_public()?,
            personal,
            None,
        )?;
        let mut changes = vec![Change::Slot(STORE_SLOT, store_to_cbor(store))];
        let argon2 = match protection {
            Protection::Device(device_key) => {
                changes.push(device_slot(device_key, store, identity.parts(), &user_key)?);
                None
            }
            Protection::Password(password, profile) => {
                crate::keys::require_strength(password)?;
                let (slot, identity_key) = PasswordSlot::seal_deriving(
                    password,
                    profile,
                    PasswordTarget::UserKey,
                    &user_key,
                )?;
                changes.push(Change::Slot(PASSWORD_SLOT, slot.to_cbor()));
                changes.push(password_identity_slot(
                    &identity_key,
                    store,
                    identity.parts(),
                )?);
                Some(profile)
            }
            Protection::Account(credential, profile) => {
                crate::keys::require_strength(credential.password.as_bytes())?;
                let (slot, identity_key) =
                    account_root_slot(account, registry.epoch(), &user_key, credential, profile)?;
                changes.push(slot);
                changes.push(password_identity_slot(
                    &identity_key,
                    store,
                    identity.parts(),
                )?);
                Some(profile)
            }
        };
        changes.push(Change::Slot(
            IDENTITY_SLOT,
            StoredIdentity::to_cbor(identity.device),
        ));
        let Identity {
            device,
            signer,
            encryption,
        } = identity;
        let (connection, file) = open()?;
        let server = registry.server().to_owned();
        let receipt_key = registry.receipt_key();
        let mut vault_store = Self {
            connection,
            user_key,
            store,
            identity: Some((device, signer.verifying_key())),
            device,
            signer,
            encryption,
            account: AccountState {
                account,
                generation: 0,
                epoch: registry.epoch(),
                registry: (0, [0; obsidian_crypto::KEY_LEN]),
                suite_floor: registry.suite_floor(),
                vaults: BTreeMap::new(),
                slots: BTreeMap::new(),
                stale: BTreeSet::new(),
                password_reentry: false,
                restored: BTreeMap::new(),
                server,
                receipt_key,
            },
            registry,
            pending,
            read_only: None,
            read_only_breach_results: BTreeMap::new(),
            enrolment_until: None,
            keyring,
            account_slot: None,
            recovery_public: None,
            recovery_displayed: false,
            argon2,
            vaults: BTreeMap::new(),
            instance: crate::id::random_id()?,
            revision: 0,
            anchor,
            anchor_warning: None,
            clock: Cell::new(None),
            scores: RefCell::default(),
            outbox: BTreeMap::new(),
            authenticated_ms: None,
            identity_rotated: false,
            identity_landed: false,
            held_identity_key: None,
            time,
            persisted: 0,
        };
        changes.push(Change::Vault(
            personal,
            Vault::new(VaultKind::Personal, PERSONAL_NAME.to_owned(), 0)?,
        ));
        apply(&mut vault_store, changes)?;
        Ok((vault_store, file))
    }

    pub fn discard(self) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let path = self.connection.path().map(std::path::PathBuf::from);
            drop(self);
            if let Some(path) = path.filter(|path| !path.as_os_str().is_empty()) {
                db::remove(&path);
            }
        }
    }

    pub fn persist(&mut self, storage: &dyn ByteStore) -> Result<(), VaultError> {
        let changes = self.connection.total_changes();
        if changes == self.persisted {
            return Ok(());
        }
        storage.replace(&db::snapshot(&mut self.connection)?)?;
        self.persisted = changes;
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn unlock_methods(path: &Path) -> Result<UnlockMethods, VaultError> {
        let connection = db::open(path)?;
        Ok(UnlockMethods {
            device: db::slot(&connection, DEVICE_SLOT)?.is_some(),
            recovery_key: db::slot(&connection, RECOVERY_SLOT)?.is_some(),
            recovery_key_saved: db::slot(&connection, RECOVERY_SLOT)?.is_some()
                && db::slot(&connection, RECOVERY_DISPLAYED_SLOT)?.is_some(),
            password: db::slot(&connection, PASSWORD_SLOT)?.is_some(),
        })
    }

    pub fn requires_secret_key_in(storage: &dyn ByteStore) -> Result<bool, VaultError> {
        let bytes = storage.load()?.ok_or(VaultError::NotFound)?;
        let connection = db::open_bytes(&bytes)?;
        Ok(db::slot(&connection, ROOT_KEY_SLOT)?.is_some()
            && db::slot(&connection, PASSWORD_SLOT)?.is_none())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn account_id(path: &Path) -> Result<Option<obsidian_account::AccountId>, VaultError> {
        stored_account(&db::open(path)?)
    }

    pub fn account_id_in(
        storage: &dyn ByteStore,
    ) -> Result<Option<obsidian_account::AccountId>, VaultError> {
        let bytes = storage.load()?.ok_or(VaultError::NotFound)?;
        stored_account(&db::open_bytes(&bytes)?)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn unlock(path: &Path, unlock: Unlock<'_>) -> Result<Self, VaultError> {
        Self::unlock_with(
            db::open(path)?,
            Arc::new(SystemClock),
            unlock,
            None,
            Self::upgrade_identity,
        )
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn unlock_anchored(
        path: &Path,
        unlock: Unlock<'_>,
        anchor: Arc<dyn FreshnessAnchor>,
    ) -> Result<Self, VaultError> {
        Self::unlock_with(
            db::open(path)?,
            Arc::new(SystemClock),
            unlock,
            Some(anchor),
            Self::upgrade_identity,
        )
    }

    pub fn unlock_in(
        storage: &dyn ByteStore,
        time: Arc<dyn Clock>,
        unlock: Unlock<'_>,
    ) -> Result<Self, VaultError> {
        let bytes = storage.load()?.ok_or(VaultError::NotFound)?;
        let mut store = Self::unlock_with(
            db::open_bytes(&bytes)?,
            time,
            unlock,
            None,
            Self::upgrade_identity,
        )?;
        store.persist(storage)?;
        Ok(store)
    }

    fn unlock_with(
        connection: Connection,
        time: Arc<dyn Clock>,
        unlock: Unlock<'_>,
        anchor: Option<AnchorHandle>,
        upgrade: impl FnOnce(&mut Self, Seals<'_>) -> Result<(), VaultError>,
    ) -> Result<Self, VaultError> {
        let required = |name| db::slot(&connection, name)?.ok_or(VaultError::NotFound);
        let store = store_from_cbor(&required(STORE_SLOT)?)?;
        let identity_slot = db::slot(&connection, IDENTITY_SLOT)?;
        let password_slot = db::slot(&connection, PASSWORD_SLOT)?
            .map(|slot| PasswordSlot::from_cbor(&slot))
            .transpose()?;
        let password = match &unlock {
            Unlock::Password(password) => Some(*password),
            _ => None,
        };
        let account = match &unlock {
            Unlock::Account(credential) => Some(*credential),
            _ => None,
        };
        let (device_key, fallback) = match &unlock {
            Unlock::Device(device_key) => (Some(*device_key), None),
            Unlock::RecoveryKey(recovery_key) => (
                None,
                Some(Fallback::Recovery(
                    Box::new(recovery_key.signing_key()),
                    *recovery_key.recovery_id().as_bytes(),
                    Box::new(recovery_key.sealing_key()?.public_key()),
                    crate::backup::derive_backup_auth(recovery_key),
                )),
            ),
            Unlock::Password(_) | Unlock::Account(_) => (None, Some(Fallback::Password)),
        };
        let opened = open_user_key(&connection, store, &unlock)?;
        let carried = opened.carried;
        let mut vault_store = Self::open_unlocked(
            connection,
            time,
            store,
            identity_slot,
            password_slot,
            opened.user_key,
            opened.session,
            fallback,
        )
        .map_err(damage)?;
        vault_store.check_root_slot(&unlock)?;
        vault_store.anchor = anchor;
        vault_store.reconcile_anchor()?;
        if let Some(key) = &opened.password_identity
            && (db::slot(&vault_store.connection, PENDING_IDENTITY_SLOT)?.is_some()
                || vault_store.device_unlock_left_identity()?)
        {
            let turns_off = vault_store.device_off_marked()?;
            vault_store.hold_opened_key(key, &unlock, turns_off)?;
        }
        let writable = !vault_store
            .connection
            .is_readonly(rusqlite::MAIN_DB)
            .unwrap_or(true);
        if writable && vault_store.read_only.is_none() {
            let reseal = opened.combined_slot || vault_store.needs_identity_upgrade();
            let seals = match (device_key, &opened.password_identity) {
                (Some(device_key), _) if reseal => Some(Seals {
                    device: Some(device_key),
                    password: None,
                }),
                (None, Some(identity_key)) if reseal => Some(Seals {
                    device: None,
                    password: Some(identity_key),
                }),
                _ => None,
            };
            if let Some(seals) = seals
                && let Err(error) = upgrade(&mut vault_store, seals)
                && error != VaultError::RotationRequired
            {
                vault_store.read_only = Some(VaultError::NotEnrolled);
            }
            vault_store.finish_on_unlock(device_key, password, account)?;
            if let Some(name) = carried
                && vault_store.read_only.is_none()
            {
                vault_store.reseal_carried(name, &unlock)?;
            }
        }
        if vault_store.needs_device_enrolment() {
            vault_store.enrolment_until = Some((
                vault_store.time.monotonic() + ENROLMENT_WINDOW,
                vault_store
                    .unix_now()
                    .saturating_add(ENROLMENT_WINDOW.as_secs()),
            ));
        }
        Ok(vault_store)
    }

    fn needs_identity_upgrade(&self) -> bool {
        self.needs_device_enrolment()
            || self.registry.encryption_key(self.device) != public_of(&self.encryption)
    }

    fn upgrade_identity(&mut self, seals: Seals<'_>) -> Result<(), VaultError> {
        let via = if seals.password.is_some() {
            Via::PasswordCredential
        } else {
            Via::DeviceCredential
        };
        let resigned = self.resign_all();
        self.reseal(seals, via, false, resigned)
    }

    fn reseal(
        &mut self,
        seals: Seals<'_>,
        via: Via,
        rotate: bool,
        extra: Vec<Change>,
    ) -> Result<(), VaultError> {
        let mut registry = self.registry.clone();
        let (fresh, entries) = self.identity_changes(&mut registry, via, rotate)?;
        self.install_identity(seals, fresh, entries, extra)
    }

    fn install_identity(
        &mut self,
        seals: Seals<'_>,
        fresh: Option<Identity>,
        mut entries: Vec<Change>,
        mut extra: Vec<Change>,
    ) -> Result<(), VaultError> {
        let parts = fresh.as_ref().map_or(self.parts(), Identity::parts);
        let sealed = db::slot(&self.connection, IDENTITY_SLOT)?
            .map(|slot| StoredIdentity::from_cbor(&slot))
            .transpose()?
            .map(|identity| identity.device);
        let moved = sealed != Some(parts.0);
        let mut changes = Vec::new();
        if moved {
            if seals.password.is_none() && self.password_carried()? {
                return Err(VaultError::CredentialRequired);
            }
            changes.push(Change::DeleteSlot(CARRIED_EPOCH_SLOT));
        }
        match seals.device {
            Some(device_key) => {
                changes.push(device_slot(device_key, self.store, parts, &self.user_key)?)
            }
            None if moved && db::slot(&self.connection, DEVICE_SLOT)?.is_some() => {
                changes.push(Change::DeleteSlot(DEVICE_SLOT));
            }
            None => {}
        }
        match seals.password {
            Some(identity_key) => {
                changes.push(password_identity_slot(identity_key, self.store, parts)?);
            }
            None if moved && db::slot(&self.connection, PASSWORD_IDENTITY_SLOT)?.is_some() => {
                changes.push(Change::DeleteSlot(PASSWORD_IDENTITY_SLOT));
            }
            None => {}
        }
        if moved {
            changes.push(Change::Slot(
                IDENTITY_SLOT,
                StoredIdentity::to_cbor(parts.0),
            ));
        }
        changes.append(&mut entries);
        changes.append(&mut extra);
        self.apply_with_identity(changes, fresh)?;
        self.held_identity_key = None;
        Ok(())
    }

    fn parts(&self) -> (DeviceId, &SigningKey, &SymmetricKey) {
        (self.device, &self.signer, &self.encryption)
    }

    fn identity_changes(
        &self,
        registry: &mut Registry,
        via: Via,
        rotate: bool,
    ) -> Result<(Option<Identity>, Vec<Change>), VaultError> {
        if let Some(error) = self.read_only {
            return Err(error);
        }
        if self.identity_landed {
            let sealed =
                db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.ok_or(VaultError::NotFound)?;
            let (fresh, entries) = self.open_pending(&sealed)?;
            let mut changes: Vec<Change> = entries.into_iter().map(Change::Registry).collect();
            changes.push(Change::DeleteSlot(PENDING_IDENTITY_SLOT));
            return Ok((Some(fresh), changes));
        }
        if !rotate && registry.encryption_key(self.device) == public_of(&self.encryption) {
            return Ok((None, Vec::new()));
        }
        if self.syncs_registry()? {
            return if self.identity_rotated {
                Ok((None, Vec::new()))
            } else {
                Err(VaultError::RotationRequired)
            };
        }
        self.fresh_identity(registry, via)
    }

    pub(crate) fn is_synced(&self) -> bool {
        !self.registry.is_local() && self.account.slots.contains_key(SYNC_SLOT)
    }

    pub fn syncs_registry(&self) -> Result<bool, VaultError> {
        Ok(self.linked_server().is_some() && db::slot(&self.connection, SYNC_SLOT)?.is_some())
    }

    pub(crate) fn fresh_identity(
        &self,
        registry: &mut Registry,
        via: Via,
    ) -> Result<(Option<Identity>, Vec<Change>), VaultError> {
        let fresh = Identity::generate()?;
        let added = registry.append(
            EntryKind::AddDevice {
                device: fresh.device,
                key: fresh.signer.verifying_key(),
                encryption: Some(fresh.encryption_public()?),
                via,
                browser: false,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        let replaced = registry.append(
            EntryKind::ReplaceDevice {
                old: self.device,
                new: fresh.device,
                last: final_counters(&self.vaults, self.device),
            },
            Signer::Device(fresh.device),
            &[&fresh.signer, &self.signer],
        )?;
        Ok((
            Some(fresh),
            vec![Change::Registry(added), Change::Registry(replaced)],
        ))
    }

    fn apply_with_identity(
        &mut self,
        changes: Vec<Change>,
        fresh: Option<Identity>,
    ) -> Result<(), VaultError> {
        let previous_identity = self.identity.replace(match &fresh {
            Some(identity) => (identity.device, identity.signer.verifying_key()),
            None => (self.device, self.signer.verifying_key()),
        });
        let previous = fresh.map(|identity| {
            (
                std::mem::replace(&mut self.device, identity.device),
                std::mem::replace(&mut self.signer, identity.signer),
                std::mem::replace(&mut self.encryption, identity.encryption),
            )
        });
        let result = self.apply(changes);
        if result.is_err() {
            self.identity = previous_identity;
            if let Some((device, signer, encryption)) = previous {
                self.device = device;
                self.signer = signer;
                self.encryption = encryption;
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn open_unlocked(
        connection: Connection,
        time: Arc<dyn Clock>,
        store: StoreId,
        identity_slot: Option<Vec<u8>>,
        password_slot: Option<PasswordSlot>,
        user_key: SymmetricKey,
        session: Option<Identity>,
        fallback: Option<Fallback>,
    ) -> Result<Self, VaultError> {
        connection.execute_batch("BEGIN DEFERRED")?;
        let sealed_session = session.is_some();
        let Identity {
            device,
            signer,
            encryption,
        } = match session {
            Some(session) => session,
            None => Identity::generate()?,
        };
        let identity_device = identity_slot
            .as_deref()
            .and_then(|slot| StoredIdentity::from_cbor(slot).ok())
            .map(|identity| identity.device);
        let account_slot = db::slot(&connection, ACCOUNT_SLOT)?.ok_or(VaultError::NotFound)?;
        let account = AccountState::open(&user_key, store, &account_slot)?;
        let entries = db::registry(&connection)?;
        let mut registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        check_account(&registry, &account)?;
        if registry
            .user_key_id()
            .is_some_and(|id| id != user_key.user_key_id())
        {
            return Err(VaultError::Tampered);
        }
        if !bound_state_matches(&connection, &account)? {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            &user_key,
            account.account,
            registry.epoch(),
            registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        check_account_keys(&registry, &keyring)?;
        let recovery_public = db::slot(&connection, RECOVERY_PUBLIC_SLOT)?
            .map(|slot| open_recovery_public(&user_key, &keyring, &slot))
            .transpose()?;
        check_recovery(
            &registry,
            &keyring,
            recovery_public.as_ref(),
            db::slot(&connection, RECOVERY_SLOT)?.as_deref(),
            fallback.as_ref(),
        )?;
        check_backup_auth(
            &user_key,
            &keyring,
            db::slot(&connection, BACKUP_AUTH_SLOT)?.as_deref(),
            fallback.as_ref(),
        )?;
        let session_active = registry.active(device) == Some(signer.verifying_key());
        if sealed_session && !session_active && fallback.is_none() {
            return Err(VaultError::UnknownSigner);
        }
        let identity = if sealed_session && session_active {
            Some((device, signer.verifying_key()))
        } else {
            identity_device
                .and_then(|identity| registry.active(identity).map(|key| (identity, key)))
        };
        let (device, signer, encryption) = if sealed_session && !session_active {
            let fresh = Identity::generate()?;
            (fresh.device, fresh.signer, fresh.encryption)
        } else {
            (device, signer, encryption)
        };
        let recovery_displayed = match (
            &recovery_public,
            db::slot(&connection, RECOVERY_DISPLAYED_SLOT)?,
        ) {
            (Some(public), Some(slot)) => WrappedKey::from_cbor(&slot)
                .and_then(|sealed| {
                    sealed.open_bytes(
                        &user_key.derive(Purpose::KeyWrap),
                        &WrapContext::RecoveryKeyDisplayed,
                    )
                })
                .is_ok_and(|shown| *shown == sha256(&public.to_bytes())),
            _ => false,
        };
        let argon2 = match &password_slot {
            Some(slot) => Some(slot.profile()),
            None => db::slot(&connection, ROOT_KEY_SLOT)?.map(|slot| {
                obsidian_account::RootKeySlot::from_cbor(&slot)
                    .ok()
                    .and_then(|slot| slot.argon2_profile())
                    .unwrap_or(Argon2Profile::Constrained)
            }),
        };
        let mut vault_store = Self {
            connection,
            user_key,
            store,
            identity,
            device,
            signer,
            encryption,
            registry: registry.clone(),
            pending: Vec::new(),
            read_only: None,
            read_only_breach_results: BTreeMap::new(),
            enrolment_until: None,
            keyring,
            account,
            account_slot: Some(account_slot),
            recovery_public,
            recovery_displayed,
            argon2,
            vaults: BTreeMap::new(),
            instance: crate::id::random_id()?,
            revision: 0,
            anchor: None,
            anchor_warning: None,
            clock: Cell::new(None),
            scores: RefCell::default(),
            outbox: BTreeMap::new(),
            authenticated_ms: None,
            identity_rotated: false,
            identity_landed: false,
            held_identity_key: None,
            time,
            persisted: 0,
        };
        vault_store.load()?;
        if let Some(fallback) = &fallback
            && registry.active(device).is_none()
        {
            match fallback_enrolment(&mut registry, &vault_store, fallback) {
                Ok(entries) => {
                    vault_store.pending = entries;
                    vault_store.registry = registry;
                    vault_store.account.stale.insert(device);
                    vault_store
                        .account
                        .stale
                        .extend(identity.map(|(identity, _)| identity));
                }
                Err(VaultError::NotEnrolled | VaultError::TooLarge) => {
                    vault_store.read_only = Some(VaultError::NotEnrolled);
                }
                Err(error) => return Err(error),
            }
        }
        vault_store.connection.execute_batch("COMMIT")?;
        if vault_store.argon2.is_some_and(|argon2| {
            vault_store
                .vaults
                .values()
                .any(|state| argon2.is_weaker_than(state.head.header().argon2))
        }) {
            return Err(VaultError::Downgrade);
        }
        Ok(vault_store)
    }

    pub fn reauthenticate(&self, unlock: Unlock<'_>) -> Result<(), VaultError> {
        self.reauthenticated(&unlock).map(|_| ())
    }

    fn reauthenticated(&self, unlock: &Unlock<'_>) -> Result<Opened, VaultError> {
        let device = matches!(unlock, Unlock::Device(_));
        let recovery_auth = match unlock {
            Unlock::RecoveryKey(recovery_key) => {
                Some(crate::backup::derive_backup_auth(recovery_key))
            }
            _ => None,
        };
        let opened = open_user_key(&self.connection, self.store, unlock)?;
        self.check_root_slot(unlock)?;
        if opened.user_key.user_key_id() != self.user_key.user_key_id() {
            return Err(VaultError::Crypto(CryptoError::Decrypt));
        }
        if device
            && opened.session.as_ref().is_none_or(|session| {
                self.identity != Some((session.device, session.signer.verifying_key()))
            })
        {
            return Err(VaultError::UnknownSigner);
        }
        if let Some(derived) = recovery_auth
            && !self
                .keyring
                .backup_auth()
                .is_some_and(|auth| bool::from(auth.as_slice().ct_eq(derived.as_slice())))
        {
            return Err(VaultError::Tampered);
        }
        Ok(opened)
    }

    fn check_root_slot(&self, unlock: &Unlock<'_>) -> Result<(), VaultError> {
        let own = account_of(self.registry.account());
        if matches!(unlock, Unlock::Account(_)) && stored_account(&self.connection)? != Some(own) {
            return Err(VaultError::Tampered);
        }
        Ok(())
    }

    fn reauthenticated_current(&mut self, unlock: &Unlock<'_>) -> Result<Opened, VaultError> {
        if let Some(name) = unlock.carried_slot()
            && db::slot(&self.connection, CARRIED_EPOCH_SLOT)?.is_some()
        {
            let opened = open_credential_slot(&self.connection, self.store, unlock)?;
            if Self::carries_old_key(&self.connection, opened.user_key.user_key_id())? {
                if !bound_state_matches(&self.connection, &self.account)? {
                    return Err(VaultError::Tampered);
                }
                self.reseal_carried(name, unlock)?;
            }
        }
        self.reauthenticated(unlock)
    }

    pub fn prove<'a>(&mut self, unlock: Unlock<'a>) -> Result<ProvenCredential<'a>, VaultError> {
        let opened = self.reauthenticated_current(&unlock)?;
        let state = unlock
            .carried_slot()
            .map(|slot| self.credential_state(slot))
            .transpose()?;
        Ok(ProvenCredential {
            unlock,
            proof: state.map(|state| (opened, state)),
        })
    }

    fn credential_state(&self, slot: &'static str) -> Result<CredentialState, VaultError> {
        Ok(CredentialState {
            slot,
            sealed: db::slot(&self.connection, slot)?,
            carried: db::slot(&self.connection, CARRIED_EPOCH_SLOT)?,
            user_key_id: self.user_key.user_key_id(),
            identity: self.identity,
        })
    }

    fn still_proven(
        &self,
        proof: Option<(Opened, CredentialState)>,
    ) -> Result<Option<Opened>, VaultError> {
        Ok(match proof {
            Some((opened, state)) if self.credential_state(state.slot)? == state => Some(opened),
            _ => None,
        })
    }

    fn proven(&self, credential: ProvenCredential<'_>) -> Result<Opened, VaultError> {
        match self.still_proven(credential.proof)? {
            Some(opened) => Ok(opened),
            None => self.reauthenticated(&credential.unlock),
        }
    }

    fn proven_current(&mut self, credential: ProvenCredential<'_>) -> Result<Opened, VaultError> {
        match self.still_proven(credential.proof)? {
            Some(opened) => Ok(opened),
            None => self.reauthenticated_current(&credential.unlock),
        }
    }

    pub fn check_current(&self) -> Result<(), VaultError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Deferred,
        )?;
        let current = db::slot(&tx, ACCOUNT_SLOT)?;
        tx.commit()?;
        if current == self.account_slot {
            Ok(())
        } else {
            Err(VaultError::Stale)
        }
    }

    pub fn identity_keys(&self) -> Result<IdentityKeys, VaultError> {
        self.check_current()?;
        Keyring::open(
            &self.user_key,
            self.registry.account(),
            self.registry.epoch(),
            self.registry.keyring().ok_or(VaultError::Tampered)?,
        )?
        .identity_keys()
    }

    pub fn needs_device_enrolment(&self) -> bool {
        self.identity
            .is_none_or(|(device, _)| device != self.device)
    }

    fn load(&mut self) -> Result<(), VaultError> {
        let pinned: BTreeSet<VaultId> = self.account.vaults.keys().copied().collect();
        if pinned != self.registry.vaults().keys().copied().collect() {
            return Err(VaultError::Rollback);
        }
        if db::stored_vaults(&self.connection)?
            .iter()
            .any(|vault| !pinned.contains(vault))
        {
            return Err(VaultError::Tampered);
        }
        let mut verified = Vec::new();
        for (vault, pin) in &self.account.vaults {
            let commits = db::commits(&self.connection, *vault)?
                .iter()
                .map(|bytes| Commit::from_cbor(bytes))
                .collect::<Result<Vec<_>, _>>()?;
            let (genesis, head) = verify_chain(&self.registry, &commits, *pin, *pin)?;
            let header = head.header();
            if header.vault != *vault || Some(&header.kind) != self.registry.vaults().get(vault) {
                return Err(VaultError::InvalidField);
            }
            if header.epoch != self.registry.epoch() {
                return Err(VaultError::Tampered);
            }
            for commit in &commits {
                self.observe_hlc(commit.header().hlc);
                for change in &commit.header().changes {
                    self.observe_hlc(change.hlc);
                }
            }
            let keyed = commits
                .iter()
                .rev()
                .find(|commit| commit.header().vault_key.is_some())
                .unwrap_or(genesis);
            let leaves = db::leaves(&self.connection, *vault)?;
            if header.records
                != (
                    leaves.len() as u64,
                    record_set_digest(*vault, header.epoch, &leaves),
                )
            {
                return Err(VaultError::Tampered);
            }
            verified.push((*vault, keyed.clone(), head.clone()));
        }
        for (vault, keyed, head) in verified {
            let key = open_vault_key(&keyed, self.registry.account(), &self.user_key)?;
            self.vaults.insert(
                vault,
                VaultState {
                    vault: head.open_meta(&key)?,
                    key,
                    head,
                    folders: BTreeMap::new(),
                    entries: BTreeMap::new(),
                    tombstones: BTreeMap::new(),
                },
            );
        }
        if self.state(self.registry.personal())?.vault.kind() != VaultKind::Personal {
            return Err(VaultError::OrganisationVault);
        }
        for row in db::records(&self.connection)? {
            let state = self
                .vaults
                .get_mut(&row.vault)
                .ok_or(VaultError::NotFound)?;
            state.open_record(&row)?;
        }
        for (vault, item, version) in db::tombstones(&self.connection)? {
            self.vaults
                .get_mut(&vault)
                .ok_or(VaultError::NotFound)?
                .tombstones
                .insert(item, version);
        }
        self.outbox = open_outboxes(&self.connection, &self.user_key)?;
        self.authenticated_ms = db::authenticated_time(&self.connection)?;
        Ok(())
    }

    pub fn note_authenticated_time(&mut self, ms: u64) -> Result<(), VaultError> {
        self.check_current()?;
        let next = self.authenticated_ms.map_or(ms, |current| current.max(ms));
        if self.authenticated_ms == Some(next) {
            return Ok(());
        }
        db::put_authenticated_time(&self.connection, next)?;
        self.authenticated_ms = Some(next);
        Ok(())
    }

    pub fn authenticated_time(&self) -> Option<u64> {
        self.authenticated_ms
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn rebase_outbox(
        &self,
        vault: VaultId,
        snapshot: &BTreeMap<ItemId, Presence>,
        folders: &BTreeSet<ItemId>,
        remote_meta: &VaultMeta,
    ) -> Result<crate::merge::Rebased, VaultError> {
        let outbox = self.outbox.get(&vault);
        let current = match self.vaults.get(&vault) {
            Some(state) => VaultMeta::of(&state.vault, state.head.header().hlc),
            None => outbox
                .and_then(|outbox| outbox.meta.as_ref().map(|delta| delta.local.clone()))
                .ok_or(VaultError::NotFound)?,
        };
        let delete_vault = outbox.is_some_and(|outbox| outbox.delete_vault);
        let base = outbox
            .and_then(|outbox| outbox.meta.as_ref().map(|delta| delta.base.clone()))
            .unwrap_or_else(|| current.clone());
        let local = outbox
            .and_then(|outbox| outbox.meta.as_ref().map(|delta| delta.local.clone()))
            .unwrap_or_else(|| current.clone());
        let items = outbox
            .map(|outbox| outbox.items.clone())
            .unwrap_or_default();
        let fields = [&local.unknown, &remote_meta.unknown];
        let mut rebased = rebase(
            &items,
            snapshot,
            folders,
            MetaSides {
                base: &base,
                local: &local,
                remote: remote_meta,
                labels: &labels_to_drop(&self.registry, &fields, LabelUse::Active),
            },
            self.authenticated_ms,
        );
        if delete_vault {
            trash_surviving_entries(&mut rebased, self.unix_now());
        }
        Ok(rebased)
    }

    pub fn device_id(&self) -> DeviceId {
        self.device
    }

    pub(crate) fn is_account_store(&self) -> Result<bool, VaultError> {
        Ok(db::slot(&self.connection, ROOT_KEY_SLOT)?.is_some())
    }

    pub fn active_devices(&self) -> Vec<DeviceId> {
        self.registry.active_devices().collect()
    }

    pub fn current_device(&self, device: DeviceId) -> Option<DeviceId> {
        self.registry.current(device)
    }

    pub fn devices(&self) -> Vec<crate::ListedDevice> {
        self.registry.listed_devices()
    }

    pub fn set_device_key(
        &mut self,
        device_key: &dyn DeviceWrappingKey,
        credential: Option<Unlock<'_>>,
    ) -> Result<(), VaultError> {
        self.set_proven_device_key(device_key, credential.map(ProvenCredential::from))
    }

    pub fn prove_enrolment<'a>(
        &mut self,
        credential: Option<Unlock<'a>>,
    ) -> Result<Option<ProvenCredential<'a>>, VaultError> {
        match credential {
            Some(credential) => self.prove(credential).map(Some),
            None => self.check_enrolment_allowance().map(|()| None),
        }
    }

    fn check_enrolment_allowance(&self) -> Result<(), VaultError> {
        if !self.needs_device_enrolment()
            || self.enrolment_until.is_none_or(|(until, wall)| {
                self.time.monotonic() >= until || self.unix_now() >= wall
            })
        {
            return Err(VaultError::CredentialRequired);
        }
        Ok(())
    }

    pub fn set_proven_device_key(
        &mut self,
        device_key: &dyn DeviceWrappingKey,
        credential: Option<ProvenCredential<'_>>,
    ) -> Result<(), VaultError> {
        let enrolled = !self.needs_device_enrolment();
        let allowance = self.enrolment_until;
        let via = Unlock::enrolment_via(credential.as_ref().map(|proven| &proven.unlock));
        let opened = match credential {
            Some(credential) => Some(self.proven_current(credential)?),
            None => {
                self.check_enrolment_allowance()?;
                None
            }
        };
        let seals = Seals {
            device: Some(device_key),
            password: opened
                .as_ref()
                .and_then(|opened| opened.password_identity.as_deref()),
        };
        let enrolment = self.reseal(seals, via, enrolled, Vec::new());
        if enrolment.is_err() {
            self.enrolment_until = allowance;
        }
        enrolment
    }

    pub fn remove_device_key(&mut self, credential: &Unlock<'_>) -> Result<(), VaultError> {
        if matches!(credential, Unlock::Device(_)) {
            return Err(VaultError::CredentialRequired);
        }
        if !self.has_master_password()? && !self.is_account_store()? {
            return Err(VaultError::NoMasterPassword);
        }
        let opened = self.reauthenticated_current(credential)?;
        if db::slot(&self.connection, DEVICE_SLOT)?.is_none() {
            return Ok(());
        }
        let enrolled = !self.needs_device_enrolment();
        let mut turned_off = vec![Change::DeleteSlot(DEVICE_SLOT)];
        let waits = enrolled && self.rotation_waits()?;
        if waits {
            turned_off.push(Change::Slot(DEVICE_OFF_SLOT, self.device.0.to_vec()));
        }
        let Some(identity_key) = &opened.password_identity else {
            if enrolled
                && (db::slot(&self.connection, PASSWORD_IDENTITY_SLOT)?.is_none()
                    || self.carried_password_lost()?)
            {
                return Err(VaultError::NoMasterPassword);
            }
            return self.apply(turned_off);
        };
        if waits {
            turned_off.push(password_identity_slot(
                identity_key,
                self.store,
                self.parts(),
            )?);
            return self.apply(turned_off);
        }
        let seals = Seals {
            device: None,
            password: Some(identity_key),
        };
        let removed = self.reseal(seals, Via::PasswordCredential, enrolled, turned_off);
        if removed == Err(VaultError::RotationRequired) {
            self.hold_opened_key(identity_key, credential, true)?;
        }
        removed
    }

    pub fn identity_needs_sync(&self, rotate: bool) -> Result<bool, VaultError> {
        Ok(self.syncs_registry()?
            && (db::slot(&self.connection, PENDING_IDENTITY_SLOT)?.is_some()
                || (!self.identity_rotated
                    && (rotate
                        || self.registry.encryption_key(self.device)
                            != public_of(&self.encryption)))))
    }

    pub fn with_landed_identity<T>(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.identity_landed = true;
        let changed = change(self);
        self.identity_landed = false;
        changed
    }

    pub fn keep_password_identity(&mut self, password: &[u8]) -> Result<(), VaultError> {
        let opened = self.reauthenticated(&Unlock::Password(password))?;
        let current = opened
            .session
            .as_ref()
            .is_some_and(|session| session.device == self.device);
        let writable = !self
            .connection
            .is_readonly(rusqlite::MAIN_DB)
            .unwrap_or(true);
        if current || !writable || self.read_only.is_some() || self.needs_device_enrolment() {
            return Ok(());
        }
        let seals = Seals {
            device: None,
            password: opened.password_identity.as_deref(),
        };
        self.reseal(seals, Via::PasswordCredential, false, Vec::new())
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only.is_some()
    }

    fn check_profile(&self, profile: Argon2Profile) -> Result<(), VaultError> {
        if self
            .vaults
            .values()
            .any(|state| profile.is_weaker_than(state.head.header().argon2))
        {
            return Err(VaultError::Downgrade);
        }
        Ok(())
    }

    pub fn check_master_password<'a>(
        &self,
        password: &'a [u8],
        profile: Argon2Profile,
        device_key: Option<&'a dyn DeviceWrappingKey>,
    ) -> Result<CheckedMasterPassword<'a>, VaultError> {
        if self.is_account_store()? {
            return Err(VaultError::CredentialRequired);
        }
        crate::keys::require_strength(password)?;
        self.check_profile(profile)?;
        if self.has_master_password()? && db::slot(&self.connection, DEVICE_SLOT)?.is_some() {
            self.check_device_key(device_key.ok_or(VaultError::CredentialRequired)?)?;
        }
        Ok(CheckedMasterPassword {
            password,
            profile,
            device_key,
            state: self.credential_state(DEVICE_SLOT)?,
        })
    }

    pub fn set_master_password(
        &mut self,
        password: &[u8],
        profile: Argon2Profile,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<(), VaultError> {
        let checked = self.check_master_password(password, profile, device_key)?;
        self.set_checked_master_password(checked)
    }

    pub fn set_checked_master_password(
        &mut self,
        checked: CheckedMasterPassword<'_>,
    ) -> Result<(), VaultError> {
        let CheckedMasterPassword {
            password,
            profile,
            device_key,
            state,
        } = checked;
        if self.credential_state(DEVICE_SLOT)? != state {
            self.check_master_password(password, profile, device_key)?;
        }
        let rotate = self.has_master_password()?;
        let (slot, identity_key) = PasswordSlot::seal_deriving(
            password,
            profile,
            PasswordTarget::UserKey,
            &self.user_key,
        )?;
        let mut extra = vec![Change::Slot(PASSWORD_SLOT, slot.to_cbor())];
        extra.extend(self.resign_all());
        let seals = Seals {
            device: device_key.filter(|_| rotate),
            password: Some(&identity_key),
        };
        let previous = self.argon2.replace(profile);
        self.reseal(seals, Via::PasswordCredential, rotate, extra)
            .inspect_err(|_| self.argon2 = previous)?;
        self.identity_rotated = false;
        Ok(())
    }

    pub fn check_account_credential(
        &self,
        new: AccountCredential<'_>,
        profile: Argon2Profile,
    ) -> Result<(), VaultError> {
        if !self.is_account_store()? {
            return Err(VaultError::NotFound);
        }
        crate::keys::require_strength(new.password.as_bytes())?;
        self.check_profile(profile)
    }

    pub fn change_account_credential(
        &mut self,
        current: AccountCredential<'_>,
        new: AccountCredential<'_>,
        profile: Argon2Profile,
        device_key: Option<&dyn DeviceWrappingKey>,
    ) -> Result<(), VaultError> {
        self.check_account_credential(new, profile)?;
        self.reauthenticated(&Unlock::Account(current))?;
        if db::slot(&self.connection, DEVICE_SLOT)?.is_some() {
            self.check_device_key(device_key.ok_or(VaultError::CredentialRequired)?)?;
        }
        let linked = self.linked_server().is_some();
        if linked && !self.identity_rotated {
            return Err(VaultError::RotationRequired);
        }
        let (slot, identity_key) = account_root_slot(
            self.registry.account(),
            self.registry.epoch(),
            &self.user_key,
            new,
            profile,
        )?;
        let mut extra = vec![slot];
        extra.extend(self.resign_all());
        let seals = Seals {
            device: device_key,
            password: Some(&identity_key),
        };
        let previous = self.argon2.replace(profile);
        self.reseal(seals, Via::PasswordCredential, !linked, extra)
            .inspect_err(|_| self.argon2 = previous)?;
        self.identity_rotated = false;
        Ok(())
    }

    pub fn create_recovery_key(&mut self) -> Result<RecoveryKey, VaultError> {
        let recovery_key = RecoveryKey::generate()?;
        self.install_recovery_key(&recovery_key, false)?;
        Ok(recovery_key)
    }

    pub fn install_recovery_key(
        &mut self,
        recovery_key: &RecoveryKey,
        displayed: bool,
    ) -> Result<(), VaultError> {
        self.install_recovery(recovery_key, displayed, false)
    }

    pub fn install_pending_recovery_key(
        &mut self,
        recovery_key: &RecoveryKey,
    ) -> Result<(), VaultError> {
        if self.registry.epoch() > 0 {
            return Err(VaultError::InvalidField);
        }
        self.install_recovery(recovery_key, false, true)
    }

    #[cfg(test)]
    pub(crate) fn hold_recovery_unconfirmed(
        &mut self,
        recovery_key: &RecoveryKey,
    ) -> Result<(), VaultError> {
        let sealed = WrappedKey::wrap(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryKeyPending,
            recovery_key.key(),
        )?;
        self.apply(vec![Change::Slot(RECOVERY_PENDING_SLOT, sealed.to_cbor())])
    }

    pub fn pending_recovery_key(&self) -> Result<Option<RecoveryKey>, VaultError> {
        let Some(slot) = db::slot(&self.connection, RECOVERY_PENDING_SLOT)? else {
            return Ok(None);
        };
        let public = self.recovery_public.clone().ok_or(VaultError::Tampered)?;
        let recovery_key = RecoveryKey::from_key(WrappedKey::from_cbor(&slot)?.unwrap(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryKeyPending,
        )?);
        let expected_auth = crate::backup::derive_backup_auth(&recovery_key);
        let auth_matches = self
            .keyring
            .backup_auth()
            .is_some_and(|auth| bool::from(auth.as_slice().ct_eq(expected_auth.as_slice())));
        if recovery_key.sealing_key()?.public_key() != public || !auth_matches {
            return Err(VaultError::Tampered);
        }
        Ok(Some(recovery_key))
    }

    pub fn confirm_recovery_key(&mut self) -> Result<(), VaultError> {
        if self.revocation_key_waits()? {
            return Err(VaultError::CredentialRequired);
        }
        self.confirm_pending_recovery_key()
    }

    pub fn confirm_recovery_key_with(&mut self, credential: Unlock<'_>) -> Result<(), VaultError> {
        let confirms = match credential {
            Unlock::Password(_) | Unlock::Account(_) => true,
            Unlock::RecoveryKey(_) => !self.has_master_password()? && !self.is_account_store()?,
            Unlock::Device(_) => false,
        };
        if !confirms {
            return Err(VaultError::CredentialRequired);
        }
        self.reauthenticate(credential)?;
        self.confirm_pending_recovery_key()
    }

    fn revocation_key_waits(&self) -> Result<bool, VaultError> {
        Ok(self.registry.epoch() > 0 && self.recovery_key_waits()?)
    }

    pub(crate) fn recovery_key_waits(&self) -> Result<bool, VaultError> {
        Ok(db::slot(&self.connection, RECOVERY_PENDING_SLOT)?.is_some())
    }

    fn confirm_pending_recovery_key(&mut self) -> Result<(), VaultError> {
        let public = self
            .recovery_public
            .clone()
            .ok_or(VaultError::NoRecoveryKey)?;
        if db::slot(&self.connection, RECOVERY_PENDING_SLOT)?.is_none() {
            return Err(VaultError::NotFound);
        }
        let displayed = self.displayed_slot(&public)?;
        self.apply(vec![displayed, Change::DeleteSlot(RECOVERY_PENDING_SLOT)])?;
        self.recovery_displayed = true;
        Ok(())
    }

    pub fn discard_pending_recovery_key(&mut self) -> Result<(), VaultError> {
        if self.revocation_key_waits()? {
            return Err(VaultError::RecoveryKeyUnconfirmed);
        }
        self.apply(vec![Change::DeleteSlot(RECOVERY_PENDING_SLOT)])
    }

    fn install_recovery(
        &mut self,
        recovery_key: &RecoveryKey,
        displayed: bool,
        pending: bool,
    ) -> Result<(), VaultError> {
        let mut registry = self.registry.clone();
        let (changes, keyring, public) =
            self.recovery_changes(&mut registry, recovery_key, displayed, pending)?;
        self.apply(changes)?;
        self.keyring = keyring;
        self.recovery_public = Some(public);
        self.recovery_displayed = displayed;
        Ok(())
    }

    fn recovery_changes(
        &self,
        registry: &mut Registry,
        recovery_key: &RecoveryKey,
        displayed: bool,
        pending: bool,
    ) -> Result<(Vec<Change>, Keyring, SealingPublicKey), VaultError> {
        let public = recovery_key.sealing_key()?.public_key();
        let backup_auth = crate::backup::derive_backup_auth(recovery_key);
        let recovery_slot = RecoveryBlob::seal(
            &public,
            registry.account(),
            recovery_key.recovery_id().as_bytes(),
            registry.epoch(),
            &self.user_key,
        )?;
        let wrapping = self.user_key.derive(Purpose::KeyWrap);
        let sealed_public = WrappedKey::seal_bytes(
            &wrapping,
            &WrapContext::RecoveryPublicKey,
            &sha256(&public.to_bytes()),
        )?;
        let sealed_auth =
            WrappedKey::seal_bytes(&wrapping, &WrapContext::BackupAuth, &backup_auth)?;
        let recovery_signer = recovery_key.signing_key();
        let keyring = self.published_keyring()?.with_recovery(
            Some(RecoveryPublic {
                seal: public.clone(),
                sign: recovery_signer.verifying_key(),
            }),
            Some(backup_auth),
        )?;
        let set = registry.append(
            EntryKind::SetRecovery {
                recovery: Some(Box::new(RecoveryInfo {
                    id: *recovery_key.recovery_id().as_bytes(),
                    sign: recovery_signer.verifying_key(),
                    blob: sha256(&recovery_slot),
                })),
            },
            Signer::Device(self.device),
            &[&self.signer, &recovery_signer],
        )?;
        let ring = registry.append(
            EntryKind::Keyring {
                keyring: keyring.seal(&self.user_key, registry.account(), registry.epoch())?,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        let mut changes = vec![
            Change::Slot(RECOVERY_SLOT, recovery_slot),
            Change::Slot(RECOVERY_PUBLIC_SLOT, sealed_public.to_cbor()),
            Change::Slot(BACKUP_AUTH_SLOT, sealed_auth.to_cbor()),
            Change::Registry(set),
            Change::Registry(ring),
        ];
        if displayed {
            changes.push(self.displayed_slot(&public)?);
        }
        changes.push(if pending {
            Change::Slot(
                RECOVERY_PENDING_SLOT,
                sealed_pending_recovery(&self.user_key, recovery_key)?,
            )
        } else {
            Change::DeleteSlot(RECOVERY_PENDING_SLOT)
        });
        Ok((changes, keyring, public))
    }

    pub fn mark_recovery_key_displayed(&mut self) -> Result<(), VaultError> {
        let public = self
            .recovery_public
            .clone()
            .ok_or(VaultError::NoRecoveryKey)?;
        let slot = self.displayed_slot(&public)?;
        self.apply(vec![slot])?;
        self.recovery_displayed = true;
        Ok(())
    }

    pub fn recovery_key_displayed(&self) -> bool {
        self.recovery_displayed
    }

    pub fn require_confirmed_recovery_key(&self) -> Result<(), VaultError> {
        if self.revocation_key_waits()? {
            return Ok(());
        }
        let unconfirmed = self.recovery_public.is_some()
            && (!self.recovery_displayed
                || db::slot(&self.connection, RECOVERY_PENDING_SLOT)?.is_some());
        if unconfirmed {
            return Err(VaultError::RecoveryKeyUnconfirmed);
        }
        Ok(())
    }

    fn displayed_slot(&self, public: &SealingPublicKey) -> Result<Change, VaultError> {
        let sealed = WrappedKey::seal_bytes(
            &self.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryKeyDisplayed,
            &sha256(&public.to_bytes()),
        )?;
        Ok(Change::Slot(RECOVERY_DISPLAYED_SLOT, sealed.to_cbor()))
    }

    pub(crate) fn recovery_public(&self) -> Option<SealingPublicKey> {
        self.recovery_public.clone()
    }

    pub(crate) fn backup_auth(&self) -> Option<Zeroizing<[u8; obsidian_crypto::KEY_LEN]>> {
        self.keyring.backup_auth()
    }

    pub fn has_master_password(&self) -> Result<bool, VaultError> {
        Ok(db::slot(&self.connection, PASSWORD_SLOT)?.is_some())
    }

    pub fn personal_vault(&self) -> VaultId {
        self.registry.personal()
    }

    pub(crate) fn restored_vault_id(&self, backup: VaultId) -> Result<(VaultId, bool), VaultError> {
        if let Some(target) = self.account.restored.get(&backup)
            && self.vaults.contains_key(target)
        {
            return Ok((*target, true));
        }
        let key = self
            .published_keyring()?
            .restored_vault_key(&self.user_key)?;
        let target = derive_restored_vault_id(&key, backup, |id| self.registry.retired(id))?;
        Ok((target, false))
    }

    pub(crate) fn published_keyring(&self) -> Result<Keyring, VaultError> {
        let keyring = Keyring::open(
            &self.user_key,
            self.registry.account(),
            self.registry.epoch(),
            self.registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        check_account_keys(&self.registry, &keyring)?;
        Ok(keyring)
    }

    pub fn holds_restored_vault_key(&self) -> Result<bool, VaultError> {
        Ok(self.published_keyring()?.holds_restored_vault_key())
    }

    pub(crate) fn restored_vault_key_to_keep(
        &self,
        published: &Keyring,
    ) -> Result<Option<SubKey>, VaultError> {
        let key = published.restored_vault_key(&self.user_key)?;
        if published.holds_restored_vault_key() {
            return Ok(Some(key));
        }
        for (backup, target) in &self.account.restored {
            if self.vaults.contains_key(target)
                && derive_restored_vault_id(&key, *backup, |id| self.registry.retired(id))?
                    == *target
            {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    pub(crate) fn restored_vault_keyring(&self) -> Result<Option<Vec<u8>>, VaultError> {
        let published = self.published_keyring()?;
        if published.holds_restored_vault_key() {
            return Ok(None);
        }
        let key = published.restored_vault_key(&self.user_key)?;
        let keyring = published.keeping_restored_vault_key(&key)?.seal(
            &self.user_key,
            self.registry.account(),
            self.registry.epoch(),
        )?;
        self.registry
            .clone()
            .append(
                EntryKind::Keyring { keyring },
                Signer::Device(self.device),
                &[&self.signer],
            )
            .map(Some)
    }

    pub(crate) fn registry_vault_count(&self) -> usize {
        self.registry.vaults().len()
    }

    pub fn vaults(&self) -> Vec<(VaultId, &Vault)> {
        let mut vaults: Vec<_> = self
            .vaults
            .iter()
            .map(|(id, state)| (*id, &state.vault))
            .collect();
        vaults.sort_by_key(|(id, vault)| (vault.order(), *id));
        vaults
    }

    pub fn vault(&self, vault: VaultId) -> Option<&Vault> {
        self.vaults.get(&vault).map(|state| &state.vault)
    }

    pub fn create_vault(&mut self, name: &str) -> Result<VaultId, VaultError> {
        let id = VaultId(crate::id::random_id()?);
        let order = after_last(self.vaults.values().map(|state| state.vault.order()))?;
        self.apply(vec![Change::Vault(
            id,
            Vault::new(VaultKind::Personal, name.to_owned(), order)?,
        )])?;
        Ok(id)
    }

    pub fn rename_vault(&mut self, vault: VaultId, name: &str) -> Result<(), VaultError> {
        self.edit_vault(vault, Some(name), None)
    }

    pub fn edit_vault(
        &mut self,
        vault: VaultId,
        name: Option<&str>,
        icon: Option<VaultIcon>,
    ) -> Result<(), VaultError> {
        let mut updated = self.personal_state(vault)?.vault.clone();
        if let Some(name) = name {
            updated.set_name(name.to_owned())?;
        }
        if let Some(icon) = icon {
            let icon = (icon != self.default_icon(vault)).then_some(icon);
            updated =
                self.with_label_room(updated, LabelUse::Active, |vault| vault.set_icon(icon))?;
        }
        self.replace_vault(vault, updated)
    }

    pub fn vault_icon(&self, vault: VaultId) -> VaultIcon {
        self.vault(vault)
            .and_then(Vault::icon)
            .unwrap_or_else(|| self.default_icon(vault))
    }

    fn default_icon(&self, vault: VaultId) -> VaultIcon {
        if vault == self.personal_vault() {
            VaultIcon::Home
        } else {
            VaultIcon::Vault
        }
    }

    pub fn account_name(&self) -> Option<&str> {
        self.vault(self.personal_vault())?.account_name()
    }

    pub fn set_account_name(&mut self, name: Option<&str>) -> Result<(), VaultError> {
        let personal = self.personal_vault();
        let vault = self.personal_state(personal)?.vault.clone();
        let updated = self.with_label_room(vault, LabelUse::Active, |vault| {
            vault.set_account_name(name)
        })?;
        self.replace_vault(personal, updated)
    }

    fn replace_vault(&mut self, vault: VaultId, updated: Vault) -> Result<(), VaultError> {
        if self.state(vault)?.vault == updated {
            return Ok(());
        }
        self.apply(vec![Change::Vault(vault, updated)])
    }

    pub fn reorder_vault(&mut self, vault: VaultId, index: usize) -> Result<(), VaultError> {
        self.state(vault)?;
        let ids: Vec<VaultId> = self.vaults().into_iter().map(|(id, _)| id).collect();
        let changes = renumber(&ids, vault, index)
            .into_iter()
            .filter_map(|(id, order)| {
                let state = &self.vaults[&id];
                (state.vault.order() != order).then(|| {
                    let mut updated = state.vault.clone();
                    updated.set_order(order);
                    Change::Vault(id, updated)
                })
            })
            .collect();
        self.apply(changes)
    }

    pub fn delete_vault(&mut self, vault: VaultId, into_trash: bool) -> Result<(), VaultError> {
        let mut changes = self.moved_out(vault, into_trash, None)?;
        changes.push(Change::DeleteVault(vault));
        self.apply(changes)
    }

    pub fn empty_vault(&mut self, vault: VaultId, into_trash: bool) -> Result<(), VaultError> {
        let mut changes = self.moved_out(vault, into_trash, None)?;
        let state = self.personal_state(vault)?;
        changes.extend(
            state
                .entries
                .keys()
                .chain(state.folders.keys())
                .map(|id| Change::Delete(vault, *id)),
        );
        self.apply(changes)
    }

    fn moved_out(
        &self,
        vault: VaultId,
        into_trash: bool,
        only: Option<&BTreeSet<ItemId>>,
    ) -> Result<Vec<Change>, VaultError> {
        let personal = self.registry.personal();
        if vault == personal {
            return Err(VaultError::PersonalVault);
        }
        self.personal_state(personal)?;
        let state = self.personal_state(vault)?;
        let now = self.unix_now();
        let mut moved: Vec<_> = state
            .entries
            .iter()
            .filter(|(id, _)| only.is_none_or(|only| only.contains(id)))
            .collect();
        moved.sort_by_key(|(id, sealed)| (sealed.value.order(), **id));
        let mut changes = Vec::new();
        let mut order = self.next_entry_order(personal)?;
        for (item, sealed) in moved {
            let mut entry = sealed.value.duplicate()?;
            entry.apply(RecordEdit::Folder(None), now)?;
            entry.set_order(order);
            order = next_position(order)?;
            if into_trash && entry.trashed().is_none() {
                entry.set_trashed(Some(now));
            }
            entry.touch(now);
            let left_another_vault = self.outbox.values().any(|outbox| {
                let left = outbox.items.get(item);
                left.is_some_and(|item| matches!(item.local, Presence::Deleted))
            });
            let target = if only.is_none() || left_another_vault {
                self.free_id(personal, *item)?
            } else {
                ItemId(crate::id::random_id()?)
            };
            changes.push(Change::Item(personal, target, Box::new(entry)));
        }
        Ok(changes)
    }

    pub(crate) fn rescue_unsent(&mut self, next: &Registry) -> Result<(), VaultError> {
        let mut removed = self.vaults.iter();
        if removed.all(|(vault, _)| next.vaults().contains_key(vault)) {
            return Ok(());
        }
        let confirmed = self.sync_checkpoint()?;
        let mut changes = Vec::new();
        for (vault, state) in &self.vaults {
            if next.vaults().contains_key(vault) {
                continue;
            }
            let outbox = self.outbox.get(vault);
            let edited = |id: &ItemId| {
                let item = outbox.and_then(|outbox| outbox.items.get(id));
                item.is_some_and(|item| matches!(item.local, Presence::Live(_)))
            };
            let unsent: BTreeSet<ItemId> = state
                .entries
                .keys()
                .filter(|id| confirmed.receipt(*vault).is_none() || edited(id))
                .copied()
                .collect();
            if unsent.is_empty() {
                continue;
            }
            changes.extend(self.moved_out(*vault, false, Some(&unsent))?);
            changes.extend(unsent.iter().map(|id| Change::Delete(*vault, *id)));
        }
        self.apply(changes)
    }

    pub(crate) fn is_backed_up(&self, vault: VaultId, item: ItemId) -> bool {
        let waiting = self
            .outbox
            .get(&vault)
            .is_some_and(|outbox| outbox.items.contains_key(&item));
        !waiting
            && self
                .sync_checkpoint()
                .is_ok_and(|state| state.receipt(vault).is_some())
    }

    pub fn moved_items_into(&self, vault: VaultId, targets: &[VaultId]) -> bool {
        self.outbox.get(&vault).is_some_and(|outbox| {
            outbox.items.iter().any(|(id, item)| {
                matches!(item.local, Presence::Deleted)
                    && targets
                        .iter()
                        .filter_map(|target| self.vaults.get(target))
                        .any(|target| target.entries.contains_key(id))
            })
        })
    }

    pub(crate) fn holds_unsent(&self, vault: VaultId) -> bool {
        self.outbox.get(&vault).is_some_and(|outbox| {
            outbox
                .items
                .values()
                .any(|item| matches!(item.local, Presence::Live(_)))
        })
    }

    pub fn folders(&self, vault: VaultId) -> Result<Vec<(ItemId, &Folder)>, VaultError> {
        let mut folders: Vec<_> = self
            .state(vault)?
            .folders
            .iter()
            .map(|(id, sealed)| (*id, &sealed.value))
            .collect();
        folders.sort_by_key(|(id, folder)| (folder.order(), *id));
        Ok(folders)
    }

    pub fn create_folder(
        &mut self,
        vault: VaultId,
        name: &str,
        parent: Option<ItemId>,
    ) -> Result<ItemId, VaultError> {
        let state = self.personal_state(vault)?;
        self.check_parent(state, parent)?;
        let order = after_last(
            state
                .folders
                .values()
                .filter(|sealed| sealed.value.parent() == parent)
                .map(|sealed| sealed.value.order()),
        )?;
        let id = ItemId(crate::id::random_id()?);
        self.apply(vec![Change::Folder(
            vault,
            id,
            Folder::new(name.to_owned(), parent, order)?,
        )])?;
        Ok(id)
    }

    pub fn rename_folder(
        &mut self,
        vault: VaultId,
        folder: ItemId,
        name: &str,
    ) -> Result<(), VaultError> {
        let mut updated = self.folder(vault, folder)?.clone();
        updated.set_name(name.to_owned())?;
        self.apply(vec![Change::Folder(vault, folder, updated)])
    }

    pub fn move_folder(
        &mut self,
        vault: VaultId,
        folder: ItemId,
        parent: Option<ItemId>,
    ) -> Result<(), VaultError> {
        let state = self.personal_state(vault)?;
        let mut updated = self.folder(vault, folder)?.clone();
        self.check_parent(state, parent)?;
        let has_children = state
            .folders
            .values()
            .any(|sealed| sealed.value.parent() == Some(folder));
        if parent == Some(folder) || (parent.is_some() && has_children) {
            return Err(VaultError::FolderDepth);
        }
        updated.set_parent(parent);
        self.apply(vec![Change::Folder(vault, folder, updated)])
    }

    pub fn reorder_folder(
        &mut self,
        vault: VaultId,
        folder: ItemId,
        index: usize,
    ) -> Result<(), VaultError> {
        self.personal_state(vault)?;
        let parent = self.folder(vault, folder)?.parent();
        let siblings: Vec<ItemId> = self
            .folders(vault)?
            .into_iter()
            .filter(|(_, sibling)| sibling.parent() == parent)
            .map(|(id, _)| id)
            .collect();
        let mut changes = Vec::new();
        for (id, order) in renumber(&siblings, folder, index) {
            let current = self.folder(vault, id)?;
            if current.order() != order {
                let mut updated = current.clone();
                updated.set_order(order);
                changes.push(Change::Folder(vault, id, updated));
            }
        }
        self.apply(changes)
    }

    pub fn delete_folder(&mut self, vault: VaultId, folder: ItemId) -> Result<(), VaultError> {
        let state = self.personal_state(vault)?;
        self.folder(vault, folder)?;
        let mut changes: Vec<Change> = state
            .folders
            .iter()
            .filter(|(_, sealed)| sealed.value.parent() == Some(folder))
            .map(|(id, sealed)| {
                let mut child = sealed.value.clone();
                child.set_parent(None);
                Change::Folder(vault, *id, child)
            })
            .collect();
        changes.push(Change::Delete(vault, folder));
        self.apply(changes)
    }

    pub fn item(&self, vault: VaultId, item: ItemId) -> Result<&Record, VaultError> {
        self.state(vault)?
            .entries
            .get(&item)
            .map(|sealed| &sealed.value)
            .ok_or(VaultError::NotFound)
    }

    pub fn item_folder(&self, vault: VaultId, item: ItemId) -> Result<Option<ItemId>, VaultError> {
        let state = self.state(vault)?;
        Ok(self
            .item(vault, item)?
            .folder()
            .filter(|folder| state.folders.contains_key(folder)))
    }

    pub fn items(&self, vault: VaultId) -> Result<Vec<(ItemId, &Record)>, VaultError> {
        let mut items: Vec<_> = self
            .state(vault)?
            .entries
            .iter()
            .filter(|(_, sealed)| sealed.value.trashed().is_none())
            .map(|(id, sealed)| (*id, &sealed.value))
            .collect();
        items.sort_by_key(|(id, record)| (record.order(), *id));
        Ok(items)
    }

    pub fn add_item(&mut self, vault: VaultId, item: Item) -> Result<ItemId, VaultError> {
        self.personal_state(vault)?;
        let mut record = Record::new(item, self.unix_now());
        record.set_order(self.next_entry_order(vault)?);
        let id = ItemId(crate::id::random_id()?);
        self.apply(vec![Change::Item(vault, id, Box::new(record))])?;
        Ok(id)
    }

    pub fn import_items(
        &mut self,
        vault: VaultId,
        records: Vec<Record>,
        folder: Option<ItemId>,
        progress: &mut dyn FnMut(usize, usize),
    ) -> Result<Vec<ItemId>, VaultError> {
        self.personal_state(vault)?;
        if let Some(folder) = folder {
            self.folder(vault, folder)?;
        }
        let total = records.len();
        let now = self.unix_now();
        let mut order = self.next_entry_order(vault)?;
        let mut ids = Vec::with_capacity(total);
        let mut changes = Vec::with_capacity(total);
        for mut record in records {
            record.set_order(order);
            order = next_position(order)?;
            if folder.is_some() {
                record.apply(RecordEdit::Folder(folder), now)?;
            }
            let id = ItemId(crate::id::random_id()?);
            ids.push(id);
            changes.push(Change::Item(vault, id, Box::new(record)));
        }
        self.apply_reporting(changes, &mut |written| progress(written, total))?;
        Ok(ids)
    }

    pub fn can_edit_item(&self, vault: VaultId, item: ItemId) -> bool {
        !self.is_read_only()
            && !self.item_writes_blocked(false)
            && self.live_item(vault, item).is_ok()
    }

    fn item_writes_blocked(&self, landing_identity: bool) -> bool {
        (self.account.slots.contains_key(PENDING_IDENTITY_SLOT) && !landing_identity)
            || self.account.slots.contains_key(PENDING_ROTATION_SLOT)
    }

    pub fn edit_item(
        &mut self,
        vault: VaultId,
        item: ItemId,
        edit: RecordEdit,
    ) -> Result<(), VaultError> {
        if let RecordEdit::Folder(Some(folder)) = edit {
            self.folder(vault, folder)?;
        }
        let now = self.unix_now();
        self.update_item(vault, item, |record| record.apply(edit, now))
    }

    pub fn restore_revision(
        &mut self,
        vault: VaultId,
        item: ItemId,
        revision: usize,
    ) -> Result<(), VaultError> {
        let now = self.unix_now();
        self.update_item(vault, item, |record| record.restore_revision(revision, now))
    }

    pub fn reorder_item(
        &mut self,
        vault: VaultId,
        item: ItemId,
        index: usize,
    ) -> Result<(), VaultError> {
        self.live_item(vault, item)?;
        let ids: Vec<ItemId> = self.items(vault)?.into_iter().map(|(id, _)| id).collect();
        let mut changes = Vec::new();
        for (id, order) in renumber(&ids, item, index) {
            let record = self.item(vault, id)?;
            if record.order() != order {
                let mut updated = record.duplicate()?;
                updated.set_order(order);
                updated.touch(self.unix_now());
                changes.push(Change::Item(vault, id, Box::new(updated)));
            }
        }
        self.apply(changes)
    }

    pub fn move_item_to_vault(
        &mut self,
        vault: VaultId,
        item: ItemId,
        target: VaultId,
        folder: Option<ItemId>,
    ) -> Result<ItemId, VaultError> {
        self.personal_state(target)?;
        self.personal_state(vault)?;
        if let Some(folder) = folder {
            self.folder(target, folder)?;
        }
        let now = self.unix_now();
        let mut record = self.live_item(vault, item)?.duplicate()?;
        if vault == target {
            self.edit_item(vault, item, RecordEdit::Folder(folder))?;
            return Ok(item);
        }
        record.apply(RecordEdit::Folder(folder), now)?;
        record.set_order(self.next_entry_order(target)?);
        let moved = self.free_id(target, item)?;
        self.apply(vec![
            Change::Delete(vault, item),
            Change::Item(target, moved, Box::new(record)),
        ])?;
        Ok(moved)
    }

    pub fn set_favourite(
        &mut self,
        vault: VaultId,
        item: ItemId,
        favourite: bool,
    ) -> Result<(), VaultError> {
        let position = favourite
            .then(|| {
                after_last(
                    self.vaults
                        .values()
                        .flat_map(|state| state.entries.values())
                        .filter_map(|sealed| sealed.value.favourite()),
                )
            })
            .transpose()?;
        if self.live_item(vault, item)?.favourite().is_some() == favourite {
            return Ok(());
        }
        self.update_item(vault, item, |record| {
            record.set_favourite(position);
            Ok(())
        })
    }

    pub fn favourites(&self) -> Vec<(VaultId, ItemId)> {
        let mut favourites: Vec<_> = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, sealed)| (*vault, *item, &sealed.value))
            })
            .filter(|(_, _, record)| record.trashed().is_none())
            .filter_map(|(vault, item, record)| {
                record.favourite().map(|position| (position, vault, item))
            })
            .collect();
        favourites.sort();
        favourites
            .into_iter()
            .map(|(_, vault, item)| (vault, item))
            .collect()
    }

    pub fn reorder_favourite(
        &mut self,
        vault: VaultId,
        item: ItemId,
        index: usize,
    ) -> Result<(), VaultError> {
        if self.live_item(vault, item)?.favourite().is_none() {
            return Err(VaultError::NotFound);
        }
        let ids = self.favourites();
        let mut changes = Vec::new();
        for ((vault, item), position) in renumber(&ids, (vault, item), index) {
            let record = self.item(vault, item)?;
            if record.favourite() != Some(position) {
                let mut updated = record.duplicate()?;
                updated.set_favourite(Some(position));
                updated.touch(self.unix_now());
                changes.push(Change::Item(vault, item, Box::new(updated)));
            }
        }
        self.apply(changes)
    }

    pub fn trash_item(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        let now = self.unix_now();
        self.update_item(vault, item, |record| {
            record.set_trashed(Some(now));
            Ok(())
        })
    }

    pub fn restore_item(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        let mut record = self.trashed_item(vault, item)?.duplicate()?;
        record.set_trashed(None);
        record.touch(self.unix_now());
        self.apply(vec![Change::Item(vault, item, Box::new(record))])
    }

    pub fn delete_forever(&mut self, vault: VaultId, item: ItemId) -> Result<(), VaultError> {
        self.trashed_item(vault, item)?;
        self.apply(vec![Change::Delete(vault, item)])
    }

    pub fn delete_forever_selection(
        &mut self,
        selection: &[(VaultId, ItemId)],
    ) -> Result<(), VaultError> {
        let unique: BTreeSet<(VaultId, ItemId)> = selection.iter().copied().collect();
        for (vault, item) in &unique {
            self.trashed_item(*vault, *item)?;
        }
        self.apply(
            unique
                .into_iter()
                .map(|(vault, item)| Change::Delete(vault, item))
                .collect(),
        )
    }

    pub fn attachments_in_use(&self) -> BTreeSet<obsidian_model::AttachmentId> {
        self.vaults
            .values()
            .flat_map(|state| state.entries.values())
            .flat_map(|sealed| sealed.value.attachments())
            .map(crate::Attachment::id)
            .collect()
    }

    pub fn trash(&self) -> Vec<(VaultId, ItemId)> {
        let mut trashed: Vec<_> = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, sealed)| (*vault, *item, &sealed.value))
            })
            .filter_map(|(vault, item, record)| {
                record
                    .trashed()
                    .map(|when| (std::cmp::Reverse(when), vault, item))
            })
            .collect();
        trashed.sort();
        trashed
            .into_iter()
            .map(|(_, vault, item)| (vault, item))
            .collect()
    }

    pub fn search(&self, query: &str) -> Vec<(VaultId, ItemId)> {
        let query = query.trim().to_lowercase();
        self.vaults()
            .into_iter()
            .flat_map(|(vault, _)| {
                self.items(vault)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(_, record)| record.matches(&query))
                    .map(move |(item, _)| (vault, item))
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn insert_organisation_vault(
        &mut self,
        vault: VaultId,
        name: &str,
    ) -> Result<(), VaultError> {
        self.apply(vec![Change::Vault(
            vault,
            Vault::new(VaultKind::Organisation, name.to_owned(), 99)?,
        )])
    }

    pub(crate) fn state(&self, vault: VaultId) -> Result<&VaultState, VaultError> {
        self.vaults.get(&vault).ok_or(VaultError::NotFound)
    }

    fn personal_state(&self, vault: VaultId) -> Result<&VaultState, VaultError> {
        let state = self.state(vault)?;
        match state.vault.kind() {
            VaultKind::Personal => Ok(state),
            VaultKind::Organisation => Err(VaultError::OrganisationVault),
        }
    }

    fn folder(&self, vault: VaultId, folder: ItemId) -> Result<&Folder, VaultError> {
        self.state(vault)?
            .folders
            .get(&folder)
            .map(|sealed| &sealed.value)
            .ok_or(VaultError::NotFound)
    }

    fn check_parent(&self, state: &VaultState, parent: Option<ItemId>) -> Result<(), VaultError> {
        match parent {
            None => Ok(()),
            Some(parent) => match state.folders.get(&parent) {
                None => Err(VaultError::NotFound),
                Some(sealed) if sealed.value.parent().is_some() => Err(VaultError::FolderDepth),
                Some(_) => Ok(()),
            },
        }
    }

    pub(crate) fn live_item(&self, vault: VaultId, item: ItemId) -> Result<&Record, VaultError> {
        self.personal_state(vault)?;
        let entry = self.item(vault, item)?;
        match entry.trashed() {
            Some(_) => Err(VaultError::Trashed),
            None => Ok(entry),
        }
    }

    fn trashed_item(&self, vault: VaultId, item: ItemId) -> Result<&Record, VaultError> {
        self.personal_state(vault)?;
        let entry = self.item(vault, item)?;
        match entry.trashed() {
            Some(_) => Ok(entry),
            None => Err(VaultError::NotTrashed),
        }
    }

    pub(crate) fn update_item(
        &mut self,
        vault: VaultId,
        item: ItemId,
        change: impl FnOnce(&mut Record) -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        let mut entry = self.live_item(vault, item)?.duplicate()?;
        change(&mut entry)?;
        entry.touch(self.unix_now());
        self.apply(vec![Change::Item(vault, item, Box::new(entry))])
    }

    pub(crate) fn next_entry_order(&self, vault: VaultId) -> Result<u64, VaultError> {
        after_last(
            self.vaults
                .get(&vault)
                .into_iter()
                .flat_map(|state| state.entries.values())
                .map(|sealed| sealed.value.order()),
        )
    }

    fn free_id(&self, vault: VaultId, item: ItemId) -> Result<ItemId, VaultError> {
        let taken = self.vaults.get(&vault).is_some_and(|state| {
            state.entries.contains_key(&item) || state.folders.contains_key(&item)
        });
        if taken {
            Ok(ItemId(crate::id::random_id()?))
        } else {
            Ok(item)
        }
    }

    fn resign_all(&self) -> Vec<Change> {
        self.vaults
            .iter()
            .map(|(id, state)| Change::Vault(*id, state.vault.clone()))
            .collect()
    }

    pub fn pin_server(&mut self, url: &str, receipt_key: VerifyingKey) -> Result<(), VaultError> {
        let entry = {
            let mut registry = self.registry.clone();
            registry.append(
                EntryKind::Server {
                    url: url.to_owned(),
                    receipt_key,
                },
                Signer::Device(self.device),
                &[&self.signer],
            )?
        };
        self.apply(vec![Change::Registry(entry)])
    }

    pub(crate) fn apply(&mut self, changes: Vec<Change>) -> Result<(), VaultError> {
        self.apply_reporting(changes, &mut |_| {})
    }

    fn apply_reporting(
        &mut self,
        changes: Vec<Change>,
        progress: &mut dyn FnMut(usize),
    ) -> Result<(), VaultError> {
        if changes.is_empty() {
            return Ok(());
        }
        if let Some(error) = self.read_only {
            return Err(error);
        }
        if changes.iter().any(|change| match change {
            Change::DeleteVault(_) => true,
            Change::Vault(vault, _) => !self.registry.vaults().contains_key(vault),
            _ => false,
        }) && self.syncs_registry()?
        {
            return Err(VaultError::LinkedChange);
        }
        let landing = self.identity_landed
            && changes
                .iter()
                .any(|change| matches!(change, Change::DeleteSlot(PENDING_IDENTITY_SLOT)));
        if self.item_writes_blocked(landing)
            && changes.iter().any(|change| {
                !matches!(
                    change,
                    Change::Slot(..) | Change::DeleteSlot(_) | Change::Registry(_)
                )
            })
        {
            return Err(VaultError::RotationRequired);
        }
        self.enrolment_until = None;
        let mut staged = Staged::default();
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        let refiled: BTreeSet<VaultId> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Folder(vault, item, _) | Change::Delete(vault, item) => self
                    .vaults
                    .get(vault)
                    .is_some_and(|state| state.folders.contains_key(item))
                    .then_some(*vault),
                _ => None,
            })
            .collect();
        for vault in refiled {
            #[cfg(test)]
            if UNGUARDED.get() {
                continue;
            }
            if self.rekeyed_since_sync(&tx, vault)? {
                return Err(VaultError::RotationRequired);
            }
        }
        let mut registry = self.registry.clone();
        let mut entries = self.pending.clone();
        for change in &changes {
            match change {
                Change::Registry(entry) => {
                    registry.accept(&RegistryEntry::from_cbor(entry)?)?;
                    entries.push(entry.clone());
                }
                Change::Vault(vault, value) if !registry.vaults().contains_key(vault) => {
                    entries.push(registry.append(
                        EntryKind::VaultAdd {
                            vault: *vault,
                            kind: value.kind(),
                        },
                        Signer::Device(self.device),
                        &[&self.signer],
                    )?);
                }
                Change::DeleteVault(vault) => entries.push(registry.append(
                    EntryKind::VaultDelete { vault: *vault },
                    Signer::Device(self.device),
                    &[&self.signer],
                )?),
                _ => {}
            }
        }
        let registry = self.received_registry(&tx, &entries)?;
        if registry.epoch() != self.registry.epoch() {
            return Err(VaultError::InvalidField);
        }
        let first = if self.account_slot.is_some() {
            next_position(self.account.registry.0)?
        } else {
            0
        };
        for (seq, entry) in (first..).zip(&entries) {
            db::put_registry(&tx, seq, entry)?;
        }
        for (written, change) in (1..).zip(&changes) {
            self.write(&tx, change, &mut staged)?;
            progress(written);
        }
        let deleted: BTreeSet<VaultId> = changes
            .iter()
            .filter_map(|change| match change {
                Change::DeleteVault(vault) => Some(*vault),
                _ => None,
            })
            .collect();
        let touched: BTreeSet<VaultId> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Vault(vault, _)
                | Change::Item(vault, ..)
                | Change::Folder(vault, ..)
                | Change::Delete(vault, _) => Some(*vault),
                _ => None,
            })
            .filter(|vault| !deleted.contains(vault))
            .collect();
        for vault in touched {
            let commit = self.commit(&tx, &registry, &mut staged, vault)?;
            db::put_commit(&tx, vault, commit.header().seq, &commit.to_cbor())?;
            staged.heads.insert(vault, commit);
        }
        let mut account = self.account.clone();
        account
            .stale
            .retain(|device| registry.active(*device).is_some());
        account.pin_registry(&registry);
        account.epoch = registry.epoch();
        account.adopt_server(&registry);
        for vault in &deleted {
            account.vaults.remove(vault);
            account.restored.retain(|_, target| target != vault);
        }
        for change in &changes {
            if let Change::RestoredVault(backup, target) = change {
                account.restored.insert(*backup, *target);
            }
        }
        for (vault, head) in &staged.heads {
            account
                .vaults
                .insert(*vault, (head.header().seq, head.hash()));
        }
        if changes
            .iter()
            .any(|change| matches!(change, Change::Slot(PASSWORD_SLOT, _)))
        {
            account.password_reentry = false;
        }
        self.persist_outbox(&tx, &staged)?;
        let sealed = self.put_account(&tx, &mut account)?;
        tx.commit()?;
        self.revision = self.revision.wrapping_add(1);
        self.registry = registry;
        self.pending.clear();
        self.account = account;
        self.account_slot = Some(sealed);
        self.absorb(changes, staged);
        self.publish_anchor()
    }

    fn anchored_position(&self) -> Option<(u64, [u8; obsidian_crypto::KEY_LEN])> {
        self.account_slot
            .as_deref()
            .map(|slot| (self.account.generation, sha256(slot)))
    }

    fn announce_anchor(
        &self,
        current: Option<(u64, [u8; obsidian_crypto::KEY_LEN])>,
        generation: u64,
        next: &[u8; obsidian_crypto::KEY_LEN],
    ) -> Result<(), VaultError> {
        let Some(anchor) = self.anchor.as_ref() else {
            return Ok(());
        };
        let previous = match current {
            Some((current, digest)) => {
                let stamp = anchor.read(self.store)?;
                if anchor::standing(stamp, current, &digest) == anchor::Standing::Rollback {
                    return Err(VaultError::Rollback);
                }
                Some(digest)
            }
            None => None,
        };
        anchor.write(self.store, generation, anchor::announcement(previous, next))
    }

    pub fn anchor_warning(&self) -> Option<AnchorWarning> {
        self.anchor_warning
    }

    fn account_digest(&self) -> Result<[u8; obsidian_crypto::KEY_LEN], VaultError> {
        Ok(sha256(
            self.account_slot.as_deref().ok_or(VaultError::NotFound)?,
        ))
    }

    fn publish_anchor(&mut self) -> Result<(), VaultError> {
        self.settle_anchor().map(drop)
    }

    fn settle_anchor(&self) -> Result<Option<anchor::Standing>, VaultError> {
        let Some(anchor) = self.anchor.clone() else {
            return Ok(None);
        };
        let generation = self.account.generation;
        let digest = self.account_digest()?;
        let standing = anchor::standing(anchor.read(self.store)?, generation, &digest);
        match standing {
            anchor::Standing::Current | anchor::Standing::Withdrawn => {}
            anchor::Standing::Rollback => return Err(VaultError::Rollback),
            anchor::Standing::Missing | anchor::Standing::Announced => {
                anchor.write(self.store, generation, digest)?
            }
        }
        Ok(Some(standing))
    }

    fn reconcile_anchor(&mut self) -> Result<(), VaultError> {
        let missing = self.settle_anchor()? == Some(anchor::Standing::Missing);
        if missing && self.account.receipt_key.is_none() {
            self.anchor_warning = Some(AnchorWarning::Recreated);
        }
        Ok(())
    }

    pub(crate) fn received_registry(
        &self,
        connection: &Connection,
        entries: &[Vec<u8>],
    ) -> Result<Registry, VaultError> {
        let (mut registry, received) = match (self.pending.is_empty(), self.account_slot.is_some())
        {
            (true, true) => (self.registry.clone(), entries),
            (_, true) => (
                Registry::from_entries(db::registry(connection)?.iter().map(Vec::as_slice))?,
                entries,
            ),
            (_, false) => {
                let (genesis, rest) = entries.split_first().ok_or(VaultError::NotFound)?;
                (
                    Registry::from_entries([genesis.as_slice()].into_iter())?,
                    rest,
                )
            }
        };
        let received = received
            .iter()
            .map(|bytes| RegistryEntry::from_cbor(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        if received.iter().enumerate().any(|(index, entry)| {
            matches!(entry.kind, EntryKind::SetRecovery { .. })
                && entry.signer != Signer::Device(self.device)
                && !received[index..]
                    .iter()
                    .any(|later| matches!(later.kind, EntryKind::Epoch { .. }))
        }) {
            return Err(VaultError::InvalidField);
        }
        registry.receive(&received, &pinned_counters(&self.vaults))?;
        if registry.epoch() == self.registry.epoch() {
            let keyring = Keyring::open(
                &self.user_key,
                registry.account(),
                registry.epoch(),
                registry.keyring().ok_or(VaultError::Tampered)?,
            )
            .map_err(|error| match error {
                VaultError::UnsupportedVersion => VaultError::UnsupportedVersion,
                _ => VaultError::Tampered,
            })?;
            check_account_keys(&registry, &keyring)?;
        }
        Ok(registry)
    }

    fn commit(
        &self,
        connection: &Connection,
        registry: &Registry,
        staged: &mut Staged,
        vault: VaultId,
    ) -> Result<Commit, VaultError> {
        let changes = staged.changes.remove(&vault).unwrap_or_default();
        let state = self.vaults.get(&vault);
        let meta = staged
            .metas
            .get(&vault)
            .or(state.map(|state| &state.vault))
            .ok_or(VaultError::NotFound)?
            .clone();
        let previous = state.map(|state| &state.head);
        let mut header = CommitHeader::after(previous, vault, meta.kind(), self.device)?;
        header.registry = registry.head();
        header.epoch = registry.epoch();
        header.min_suite = header.min_suite.max(registry.suite_floor());
        header.argon2 = self.argon2.unwrap_or(header.argon2);
        if previous.is_none() {
            header.vault_key = Some(
                staged
                    .vault_keys
                    .get(&vault)
                    .ok_or(VaultError::NotFound)?
                    .1
                    .clone(),
            );
        }
        header.changes = changes.into_values().collect();
        let unchanged = state.is_some_and(|state| state.vault == meta);
        header.hlc = if unchanged {
            previous.ok_or(VaultError::NotFound)?.header().hlc
        } else {
            self.next_hlc()?
        };
        if !unchanged {
            let hlc = header.hlc;
            let local = VaultMeta::of(&meta, hlc);
            let carried = state.map(|state| VaultMeta::of(&state.vault, state.head.header().hlc));
            let outbox = self.staged_outbox(staged, vault);
            let base = outbox
                .meta
                .as_ref()
                .map(|delta| delta.base.clone())
                .or(carried)
                .unwrap_or_else(|| local.clone());
            outbox.meta = Some(MetaDelta { base, local });
        }
        let leaves = db::leaves(connection, vault)?;
        header.records = (
            leaves.len() as u64,
            record_set_digest(vault, header.epoch, &leaves),
        );
        let commit = Commit::seal(&self.signer, header, self.vault_key(staged, vault)?, &meta)?;
        match previous {
            Some(previous) => commit.check_follows(previous)?,
            None => commit.check_genesis()?,
        }
        verify_signer(registry, &commit)?;
        Ok(commit)
    }

    fn write(
        &self,
        connection: &Connection,
        change: &Change,
        staged: &mut Staged,
    ) -> Result<(), VaultError> {
        match change {
            Change::Slot(name, data) => db::put_slot(connection, name, data)?,
            Change::DeleteSlot(name) => db::delete_slot(connection, name)?,
            Change::Registry(_) | Change::RestoredVault(..) => {}
            Change::Vault(id, vault) => {
                if !self.vaults.contains_key(id) && !staged.vault_keys.contains_key(id) {
                    let epoch = self.registry.epoch();
                    let key = VaultKey::generate(*id, epoch)?;
                    let wrapped = key.wrap_for_user(
                        account_of(self.registry.account()),
                        epoch,
                        &self.user_key,
                    )?;
                    staged.vault_keys.insert(*id, (key, wrapped));
                }
                staged.metas.insert(*id, vault.clone());
            }
            Change::DeleteVault(id) => {
                let known = self
                    .vaults
                    .get(id)
                    .map_or(0, |state| state.entries.len() + state.folders.len());
                db::delete_vault(connection, *id, known)?;
                self.staged_outbox(staged, *id).delete_vault = true;
            }
            Change::Item(vault, item, entry) => self.write_record(
                connection,
                staged,
                *vault,
                *item,
                RecordKind::Item,
                &entry.to_cbor()?,
            )?,
            Change::Folder(vault, item, folder) => self.write_record(
                connection,
                staged,
                *vault,
                *item,
                RecordKind::Folder,
                &folder.to_cbor(),
            )?,
            Change::Delete(vault, item) => {
                let base = self.base_version(*vault, *item);
                let version = next_position(
                    staged
                        .versions
                        .get(&(*vault, *item))
                        .copied()
                        .unwrap_or(base),
                )?;
                db::delete_record(connection, *vault, *item, version)?;
                staged.versions.remove(&(*vault, *item));
                staged.kinds.remove(&(*vault, *item));
                staged.item_keys.remove(&(*vault, *item));
                staged.tombstones.insert((*vault, *item), version);
                let hlc = self.next_hlc()?;
                staged.changes.entry(*vault).or_default().insert(
                    *item,
                    RecordChange {
                        item: *item,
                        version,
                        base,
                        hlc,
                        put: None,
                    },
                );
                self.stage_delete(staged, *vault, *item)?;
            }
        }
        Ok(())
    }

    fn base_version(&self, vault: VaultId, item: ItemId) -> u64 {
        self.vaults.get(&vault).map_or(0, |state| {
            state
                .entries
                .get(&item)
                .map(|sealed| sealed.version)
                .or_else(|| state.folders.get(&item).map(|sealed| sealed.version))
                .or_else(|| state.tombstones.get(&item).copied())
                .unwrap_or(0)
        })
    }

    fn write_record(
        &self,
        connection: &Connection,
        staged: &mut Staged,
        vault: VaultId,
        item: ItemId,
        kind: RecordKind,
        plaintext: &[u8],
    ) -> Result<(), VaultError> {
        let state = self.vaults.get(&vault);
        let other_kind = state.is_some_and(|state| match kind {
            RecordKind::Item => state.folders.contains_key(&item),
            RecordKind::Folder => state.entries.contains_key(&item),
        });
        if other_kind
            || staged
                .kinds
                .get(&(vault, item))
                .is_some_and(|staged| *staged != kind)
        {
            return Err(VaultError::InvalidField);
        }
        let existing = state
            .filter(|_| !staged.tombstones.contains_key(&(vault, item)))
            .and_then(|state| match kind {
                RecordKind::Item => state.entries.get(&item).map(|sealed| &sealed.key),
                RecordKind::Folder => state.folders.get(&item).map(|sealed| &sealed.key),
            });
        if existing.is_none() && !staged.item_keys.contains_key(&(vault, item)) {
            if kind == RecordKind::Item {
                let count = staged
                    .entry_counts
                    .entry(vault)
                    .or_insert_with(|| state.map_or(0, |state| state.entries.len()));
                *count += 1;
                if *count > crate::MAX_VAULT_ITEMS {
                    return Err(VaultError::TooLarge);
                }
            }
            staged.item_keys.insert((vault, item), ItemKey::generate()?);
        }
        let base = self.base_version(vault, item);
        let version = next_position(
            staged
                .versions
                .get(&(vault, item))
                .or(staged.tombstones.get(&(vault, item)))
                .copied()
                .unwrap_or(base),
        )?;
        let item_key = match existing {
            Some(key) => key,
            None => staged
                .item_keys
                .get(&(vault, item))
                .ok_or(VaultError::NotFound)?,
        };
        let hashes = db::put_record(
            connection,
            &RecordContext {
                vault_id: vault,
                item_id: item,
                item_version: version,
            },
            self.vault_key(staged, vault)?,
            item_key,
            plaintext,
        )?;
        staged.versions.insert((vault, item), version);
        staged.kinds.insert((vault, item), kind);
        staged.tombstones.remove(&(vault, item));
        let hlc = self.next_hlc()?;
        staged.changes.entry(vault).or_default().insert(
            item,
            RecordChange {
                item,
                version,
                base,
                hlc,
                put: Some(hashes),
            },
        );
        if kind == RecordKind::Item {
            self.stage_entry(
                staged,
                vault,
                item,
                version,
                hlc,
                &Record::from_cbor(plaintext)?,
            )?;
        }
        Ok(())
    }

    fn staged_outbox<'a>(&'a self, staged: &'a mut Staged, vault: VaultId) -> &'a mut VaultOutbox {
        staged
            .outbox
            .entry(vault)
            .or_insert_with(|| self.outbox.get(&vault).cloned().unwrap_or_default())
    }

    fn stage_entry(
        &self,
        staged: &mut Staged,
        vault: VaultId,
        item: ItemId,
        version: u64,
        hlc: Hlc,
        entry: &Record,
    ) -> Result<(), VaultError> {
        if !self.is_synced() {
            return Ok(());
        }
        let previous = self.staged_outbox(staged, vault).items.get(&item).cloned();
        let sent = previous.as_ref().map(OutboxItem::sent_before_edit);
        let sent = sent.unwrap_or_default();
        let (base, local) = match previous {
            Some(slot) => {
                let base = match slot.base {
                    Some(base) => Some(base),
                    None => self.landed_ancestor(vault, item, live_hint(&slot.local))?,
                };
                let live = match &slot.local {
                    Presence::Live(before) => stamp_edit(before, entry, version, hlc)?,
                    Presence::Deleted => live_from_record(entry, version, FieldClock::at(hlc))?,
                };
                (base, Presence::Live(Box::new(live)))
            }
            None => {
                let base = self.landed_ancestor(vault, item, None)?;
                let local = match &base {
                    Some(before) => stamp_edit(before, entry, version, hlc)?,
                    None => live_from_record(entry, version, FieldClock::at(hlc))?,
                };
                (base, Presence::Live(Box::new(local)))
            }
        };
        self.staged_outbox(staged, vault)
            .items
            .insert(item, OutboxItem { base, local, sent });
        Ok(())
    }

    fn stage_delete(
        &self,
        staged: &mut Staged,
        vault: VaultId,
        item: ItemId,
    ) -> Result<(), VaultError> {
        if !self.is_synced() {
            return Ok(());
        }
        let existing = self.staged_outbox(staged, vault).items.get(&item).cloned();
        let sent = existing.as_ref().map(OutboxItem::sent_before_edit);
        let base = match existing {
            Some(slot) => match slot.base {
                Some(base) => Some(base),
                None => self.landed_ancestor(vault, item, live_hint(&slot.local))?,
            },
            None => self.landed_ancestor(vault, item, None)?,
        };
        self.staged_outbox(staged, vault).items.insert(
            item,
            OutboxItem {
                base,
                local: Presence::Deleted,
                sent: sent.unwrap_or_default(),
            },
        );
        Ok(())
    }

    fn landed_ancestor(
        &self,
        vault: VaultId,
        item: ItemId,
        hint: Option<&LiveRecord>,
    ) -> Result<Option<LiveRecord>, VaultError> {
        let Some(sealed) = self
            .vaults
            .get(&vault)
            .and_then(|state| state.entries.get(&item))
        else {
            return Ok(None);
        };
        let clock = match hint {
            Some(hint) => {
                let current = live_from_record(&sealed.value, sealed.version, hint.clock)?;
                if current.fields == hint.fields {
                    hint.clock
                } else {
                    self.field_clock_from_commits(vault, item)?
                }
            }
            None => self.field_clock_from_commits(vault, item)?,
        };
        Ok(Some(live_from_record(
            &sealed.value,
            sealed.version,
            clock,
        )?))
    }

    fn field_clock_from_commits(
        &self,
        vault: VaultId,
        item: ItemId,
    ) -> Result<FieldClock, VaultError> {
        let mut written = None;
        for bytes in db::commits(&self.connection, vault)? {
            let commit = Commit::from_cbor(&bytes)?;
            for change in &commit.header().changes {
                if change.item == item && change.put.is_some() {
                    written = Some(change.hlc);
                }
            }
        }
        written.map(FieldClock::at).ok_or(VaultError::NotFound)
    }

    fn sent_on(
        &self,
        connection: &Connection,
        vault: VaultId,
        base: u64,
    ) -> Result<Option<(Vec<u8>, &SentPush)>, VaultError> {
        let sent = self
            .outbox
            .get(&vault)
            .and_then(|out| out.sent_push.as_ref());
        let Some(sent) = sent else {
            return Ok(None);
        };
        let Some(commit) = db::commit_at(connection, vault, next_position(base)?)? else {
            return Ok(None);
        };
        Ok((Commit::from_cbor(&commit)?.hash() == sent.hash).then_some((commit, sent)))
    }

    pub fn unanswered_push(
        &self,
        vault: VaultId,
        base: u64,
    ) -> Result<Option<UnansweredPush>, VaultError> {
        let sent = self.sent_on(&self.connection, vault, base)?;
        Ok(sent.map(|(commit, sent)| UnansweredPush {
            commit,
            records: sent.records.clone(),
            since: sent.since,
            until: sent.until,
            refused: sent.refused,
        }))
    }

    pub fn mark_sent(
        &mut self,
        vault: VaultId,
        push: Option<(&[u8], &[SyncRecord])>,
        until: u64,
    ) -> Result<SentMarks, VaultError> {
        let mut outbox = self.outbox.get(&vault).cloned().unwrap_or_default();
        let mut marks = SentMarks::new();
        let mut repeated = false;
        if let Some((commit, records)) = push {
            let hash = Commit::from_cbor(commit)?.hash();
            let head = self.vaults.get(&vault).map(|state| state.head.hash());
            repeated = head != Some(hash);
            let earlier = outbox.sent_push.take().filter(|sent| sent.hash == hash);
            outbox.sent_push = Some(SentPush {
                hash,
                records: records.to_vec(),
                since: earlier.as_ref().map_or(until, |sent| sent.since),
                until: earlier.map_or(until, |sent| sent.until.max(until)),
                refused: false,
            });
        }
        if !repeated {
            for (id, item) in &mut outbox.items {
                if let Presence::Live(local) = &item.local
                    && item.sent.version != Some(local.version)
                {
                    marks.insert(*id, item.sent.version.replace(local.version));
                }
            }
        }
        if push.is_none() && !outbox.items.is_empty() {
            outbox.sent_until = outbox.sent_until.max(Some(until));
        }
        self.replace_outbox(vault, outbox)?;
        Ok(marks)
    }

    pub fn unmark_sent(&mut self, vault: VaultId, marks: SentMarks) -> Result<(), VaultError> {
        let mut outbox = self.outbox.get(&vault).cloned().unwrap_or_default();
        for (id, version) in marks {
            if let Some(item) = outbox.items.get_mut(&id) {
                item.sent.version = version;
            }
        }
        self.replace_outbox(vault, outbox)
    }

    pub fn awaits_first_upload(&mut self, vault: VaultId, latest: u64) -> Result<bool, VaultError> {
        let Some(outbox) = self.outbox.get(&vault) else {
            return Ok(false);
        };
        let Some(until) = outbox.sent_until else {
            return Ok(false);
        };
        if !outbox.holds_too_many_copies() {
            return Ok(false);
        }
        let mut outbox = outbox.clone();
        outbox.sent_until = Some(until.min(latest));
        self.replace_outbox(vault, outbox)?;
        Ok(true)
    }

    pub fn mark_refused(&mut self, vault: VaultId, earlier: Option<u64>) -> Result<(), VaultError> {
        self.settle_repeat(vault, earlier, true)
    }

    pub fn mark_full(&mut self, vault: VaultId, earlier: Option<u64>) -> Result<(), VaultError> {
        self.settle_repeat(vault, earlier, false)
    }

    fn settle_repeat(
        &mut self,
        vault: VaultId,
        earlier: Option<u64>,
        refused: bool,
    ) -> Result<(), VaultError> {
        let mut outbox = self.outbox.get(&vault).cloned().unwrap_or_default();
        outbox.sent_push = outbox.sent_push.zip(earlier).map(|(sent, until)| SentPush {
            until,
            refused,
            ..sent
        });
        self.replace_outbox(vault, outbox)
    }

    fn replace_outbox(&mut self, vault: VaultId, outbox: VaultOutbox) -> Result<(), VaultError> {
        if self.outbox.get(&vault).unwrap_or(&VaultOutbox::default()) == &outbox {
            return Ok(());
        }
        let mut staged = Staged::default();
        staged.outbox.insert(vault, outbox);
        let tx = rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        if db::slot(&tx, ACCOUNT_SLOT)? != self.account_slot {
            return Err(VaultError::Stale);
        }
        self.persist_outbox(&tx, &staged)?;
        let mut account = self.account.clone();
        let sealed = self.put_account(&tx, &mut account)?;
        tx.commit()?;
        self.account = account;
        self.account_slot = Some(sealed);
        self.absorb(Vec::new(), staged);
        self.publish_anchor()
    }

    fn put_account(
        &self,
        connection: &Connection,
        account: &mut AccountState,
    ) -> Result<Vec<u8>, VaultError> {
        account.generation = next_position(account.generation)?;
        account.slots = slot_digests(connection)?;
        let sealed = account.seal(&self.user_key, self.store)?;
        db::put_slot(connection, ACCOUNT_SLOT, &sealed)?;
        self.announce_anchor(
            self.anchored_position(),
            account.generation,
            &sha256(&sealed),
        )?;
        Ok(sealed)
    }

    fn persist_outbox(&self, connection: &Connection, staged: &Staged) -> Result<(), VaultError> {
        for (vault, outbox) in &staged.outbox {
            let plaintext = vault_outbox_to_cbor(outbox)?;
            let (nonce, data) = seal_outbox(&self.user_key, *vault, &plaintext)?;
            db::put_outbox(connection, *vault, nonce.as_bytes(), &data)?;
        }
        Ok(())
    }

    fn reseal_outboxes(&self, next: &SymmetricKey) -> Result<(), VaultError> {
        for db::OutboxRow { vault, nonce, data } in db::outbox_rows(&self.connection)? {
            let plain = open_outbox(&self.user_key, vault, &nonce, &data)?;
            let (nonce, sealed) = seal_outbox(next, vault, plain.as_bytes())?;
            db::put_outbox(&self.connection, vault, nonce.as_bytes(), &sealed)?;
        }
        Ok(())
    }

    fn vault_key<'a>(
        &'a self,
        staged: &'a Staged,
        vault: VaultId,
    ) -> Result<&'a VaultKey, VaultError> {
        self.vaults
            .get(&vault)
            .map(|state| &state.key)
            .or_else(|| staged.vault_keys.get(&vault).map(|(key, _)| key))
            .ok_or(VaultError::NotFound)
    }

    fn absorb(&mut self, changes: Vec<Change>, mut staged: Staged) {
        for change in changes {
            match change {
                Change::Slot(..)
                | Change::DeleteSlot(_)
                | Change::Registry(_)
                | Change::RestoredVault(..) => {}
                Change::Vault(id, vault) => {
                    if let Some((key, _)) = staged.vault_keys.remove(&id)
                        && let Some(head) = staged.heads.get(&id)
                    {
                        self.vaults.insert(
                            id,
                            VaultState {
                                vault,
                                key,
                                head: head.clone(),
                                folders: BTreeMap::new(),
                                entries: BTreeMap::new(),
                                tombstones: BTreeMap::new(),
                            },
                        );
                    } else if let Some(state) = self.vaults.get_mut(&id) {
                        state.vault = vault;
                    }
                }
                Change::DeleteVault(id) => {
                    self.vaults.remove(&id);
                }
                Change::Item(vault, item, entry) => {
                    let version = staged.versions.get(&(vault, item)).copied().unwrap_or(1);
                    let fresh = staged.item_keys.remove(&(vault, item));
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.tombstones.remove(&item);
                        insert(&mut state.entries, item, *entry, version, fresh);
                    }
                }
                Change::Folder(vault, item, folder) => {
                    let version = staged.versions.get(&(vault, item)).copied().unwrap_or(1);
                    let fresh = staged.item_keys.remove(&(vault, item));
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.tombstones.remove(&item);
                        insert(&mut state.folders, item, folder, version, fresh);
                    }
                }
                Change::Delete(vault, item) => {
                    if let Some(state) = self.vaults.get_mut(&vault) {
                        state.entries.remove(&item);
                        state.folders.remove(&item);
                        if let Some(version) = staged.tombstones.get(&(vault, item)) {
                            state.tombstones.insert(item, *version);
                        }
                    }
                }
            }
        }
        for (vault, head) in staged.heads {
            if let Some(state) = self.vaults.get_mut(&vault) {
                state.head = head;
            }
        }
        for (vault, outbox) in staged.outbox {
            self.outbox.insert(vault, outbox);
        }
    }
}

fn live_hint(local: &Presence) -> Option<&LiveRecord> {
    match local {
        Presence::Live(entry) => Some(entry),
        Presence::Deleted => None,
    }
}

fn trash_surviving_entries(rebased: &mut Rebased, now: u64) {
    let mut ids = Vec::new();
    let mut live = Vec::new();
    for (id, presence) in &rebased.entries {
        if let Presence::Live(entry) = presence {
            ids.push(*id);
            live.push((**entry).clone());
        }
    }
    let (moved, flagged) = rerun_vault_delete(&live, now);
    for (id, entry) in ids.into_iter().zip(moved) {
        if let Some(kind) = flagged {
            rebased.flags.push(MergeFlag { item: id, kind });
        }
        rebased.entries.insert(id, Presence::Live(Box::new(entry)));
    }
}

fn insert<T>(
    records: &mut BTreeMap<ItemId, Sealed<T>>,
    item: ItemId,
    value: T,
    version: u64,
    fresh: Option<ItemKey>,
) {
    match (records.get_mut(&item), fresh) {
        (Some(sealed), _) => {
            sealed.value = value;
            sealed.version = version;
        }
        (None, Some(key)) => {
            records.insert(
                item,
                Sealed {
                    value,
                    version,
                    key,
                },
            );
        }
        (None, None) => {}
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn remove_store_files(path: &Path) {
    db::remove(path);
}

#[cfg(feature = "fuzzing")]
pub(crate) fn decode_slot(selector: u8, bytes: &[u8], device_key: &dyn DeviceWrappingKey) -> bool {
    let ids = DeviceId([7; crate::ID_LEN]);
    let store = StoreId([9; crate::ID_LEN]);
    match selector % 7 {
        0 => device::open_keys(device_key, ids, store, bytes).is_ok(),
        1 => StoredIdentity::from_cbor(bytes).is_ok(),
        2 => AccountState::open(&SymmetricKey::from_bytes([3; 32]), store, bytes).is_ok(),
        3 => store_from_cbor(bytes).is_ok_and(|decoded| store_to_cbor(decoded) == bytes),
        4 => Identity::open_under_password(
            &SymmetricKey::from_bytes([0x70; 32]).derive(Purpose::PasswordIdentity),
            DeviceId([0xd0; crate::ID_LEN]),
            StoreId([0x5a; crate::ID_LEN]),
            bytes,
        )
        .is_ok(),
        5 => RecoveryBlob::from_cbor(bytes)
            .is_ok_and(|blob| blob.to_cbor() == bytes && RecoverySlot::from_cbor(bytes).is_ok()),
        _ => rotation::Plan::from_cbor(bytes).is_ok_and(|plan| plan.to_cbor() == bytes),
    }
}

fn pinned_counters(
    vaults: &BTreeMap<VaultId, VaultState>,
) -> BTreeMap<VaultId, BTreeMap<DeviceId, u64>> {
    vaults
        .iter()
        .map(|(vault, state)| (*vault, state.head.header().counters.clone()))
        .collect()
}

fn check_account_keys(registry: &Registry, keyring: &Keyring) -> Result<(), VaultError> {
    match registry.account_keys() {
        Some(published) if published != keyring.public_keys()? => Err(VaultError::Tampered),
        _ => Ok(()),
    }
}

pub(crate) fn new_registry(
    account: AccountId,
    user_key: &SymmetricKey,
    keyring: &Keyring,
    (device, signer): (DeviceId, &SigningKey),
    encryption: SealingPublicKey,
    personal: VaultId,
    recovery: Option<(RecoveryInfo, &SigningKey)>,
) -> Result<(Registry, Vec<Vec<u8>>), VaultError> {
    let mut keys = vec![signer];
    keys.extend(recovery.map(|(_, key)| key));
    let (mut registry, genesis) = Registry::genesis(
        account,
        EntryKind::Genesis {
            device,
            key: signer.verifying_key(),
            encryption: Some(encryption),
            personal,
            server: crate::registry::LOCAL_SERVER.to_owned(),
            recovery: recovery.map(|(info, _)| Box::new(info)),
            account_keys: Some(Box::new(keyring.public_keys()?)),
        },
        &keys,
    )?;
    let ring = registry.append(
        EntryKind::Keyring {
            keyring: keyring.seal(user_key, account, registry.epoch())?,
        },
        Signer::Device(device),
        &[signer],
    )?;
    Ok((registry, vec![genesis, ring]))
}

fn recovery_hold_ended(registry: &Registry) -> bool {
    registry.is_local()
}

fn fallback_enrolment(
    registry: &mut Registry,
    session: &VaultStore,
    fallback: &Fallback,
) -> Result<Vec<Vec<u8>>, VaultError> {
    let (device, signer, encryption) = session.parts();
    let entry = match fallback {
        Fallback::Recovery(recovery, id, _, _)
            if registry.recovery().is_some_and(|known| known.id == *id)
                && recovery_hold_ended(registry) =>
        {
            registry.append(
                EntryKind::AddDevice {
                    device,
                    key: signer.verifying_key(),
                    encryption: public_of(encryption),
                    via: Via::Recovery,
                    browser: false,
                },
                Signer::Recovery(*id),
                &[recovery],
            )?
        }
        _ => return Err(VaultError::NotEnrolled),
    };
    if !registry.within_cap() {
        return Err(VaultError::TooLarge);
    }
    Ok(vec![entry])
}

fn sealed_pending_recovery(
    user_key: &SymmetricKey,
    recovery_key: &RecoveryKey,
) -> Result<Vec<u8>, VaultError> {
    Ok(WrappedKey::wrap(
        &user_key.derive(Purpose::KeyWrap),
        &WrapContext::RecoveryKeyPending,
        recovery_key.key(),
    )?
    .to_cbor())
}

fn public_of(encryption: &SymmetricKey) -> Option<SealingPublicKey> {
    SealingKey::from_seed(encryption)
        .ok()
        .map(|key| key.public_key())
}

fn final_counters(
    vaults: &BTreeMap<VaultId, VaultState>,
    device: DeviceId,
) -> BTreeMap<VaultId, u64> {
    vaults
        .iter()
        .filter_map(|(vault, state)| {
            state
                .head
                .header()
                .counters
                .get(&device)
                .map(|counter| (*vault, *counter))
        })
        .collect()
}

fn check_account(registry: &Registry, account: &AccountState) -> Result<(), VaultError> {
    if registry.suite_floor() < account.suite_floor {
        return Err(VaultError::Downgrade);
    }
    if registry.account() != account.account
        || registry.epoch() != account.epoch
        || registry.server() != account.server
        || registry.receipt_key() != account.receipt_key
    {
        return Err(VaultError::Tampered);
    }
    match registry.head().0.cmp(&account.registry.0) {
        std::cmp::Ordering::Less => Err(VaultError::Rollback),
        std::cmp::Ordering::Equal if registry.head().1 == account.registry.1 => Ok(()),
        _ => Err(VaultError::Tampered),
    }
}

fn check_recovery(
    registry: &Registry,
    keyring: &Keyring,
    recovery_public: Option<&SealingPublicKey>,
    recovery_slot: Option<&[u8]>,
    fallback: Option<&Fallback>,
) -> Result<(), VaultError> {
    if let Some(Fallback::Recovery(signer, id, seal, _)) = fallback
        && (recovery_public.is_some_and(|public| *public != **seal)
            || keyring
                .recovery
                .as_ref()
                .is_some_and(|public| public.seal != **seal)
            || registry
                .recovery()
                .is_some_and(|info| info.id != *id || info.sign != signer.verifying_key()))
    {
        return Err(VaultError::Tampered);
    }
    let consistent = match (registry.recovery(), &keyring.recovery) {
        (Some(info), Some(public)) => {
            recovery_slot.map(sha256) == Some(info.blob)
                && recovery_slot
                    .and_then(|slot| RecoverySlot::from_cbor(slot).ok())
                    .is_some_and(|slot| slot.binds(registry.account(), registry.epoch()))
                && public.sign == info.sign
                && recovery_public == Some(&public.seal)
        }
        (None, None) => true,
        _ => false,
    };
    if consistent {
        Ok(())
    } else {
        Err(VaultError::Tampered)
    }
}

fn check_backup_auth(
    user_key: &SymmetricKey,
    keyring: &Keyring,
    slot: Option<&[u8]>,
    fallback: Option<&Fallback>,
) -> Result<(), VaultError> {
    let stored = match (keyring.backup_auth(), slot) {
        (Some(expected), Some(bytes)) => {
            let opened = WrappedKey::from_cbor(bytes)?
                .open_bytes(&user_key.derive(Purpose::KeyWrap), &WrapContext::BackupAuth)?;
            if !bool::from(opened.as_slice().ct_eq(expected.as_slice())) {
                return Err(VaultError::Tampered);
            }
            Some(expected)
        }
        (None, None) => None,
        _ => return Err(VaultError::Tampered),
    };
    if let Some(Fallback::Recovery(_, _, _, derived)) = fallback
        && !stored.is_some_and(|auth| bool::from(auth.as_slice().ct_eq(derived.as_slice())))
    {
        return Err(VaultError::Tampered);
    }
    Ok(())
}

fn slot_digests(connection: &Connection) -> Result<BTreeMap<String, Hash>, VaultError> {
    let mut digests = BTreeMap::new();
    for name in BOUND_SLOTS {
        if let Some(data) = db::slot(connection, name)? {
            digests.insert(name.to_owned(), sha256(&data));
        }
    }
    digests.insert(OUTBOX_DIGEST.to_owned(), outbox_digest(connection)?);
    Ok(digests)
}

fn outbox_digest(connection: &Connection) -> Result<Hash, VaultError> {
    let rows: Vec<(ByteArray<16>, serde_bytes::ByteBuf, serde_bytes::ByteBuf)> =
        db::outbox_rows(connection)?
            .into_iter()
            .map(|db::OutboxRow { vault, nonce, data }| {
                (
                    ByteArray::new(vault.0),
                    serde_bytes::ByteBuf::from(nonce),
                    serde_bytes::ByteBuf::from(data),
                )
            })
            .collect();
    Ok(sha256(&encode(&("obsidian/v1/outbox-digest", rows))))
}

fn bound_state_matches(
    connection: &Connection,
    account: &AccountState,
) -> Result<bool, VaultError> {
    let mut current = slot_digests(connection)?;
    if !account.slots.contains_key(OUTBOX_DIGEST) {
        current.remove(OUTBOX_DIGEST);
    }
    Ok(current == account.slots)
}

fn renumber<T: Copy + PartialEq>(ids: &[T], moved: T, index: usize) -> Vec<(T, u64)> {
    let mut ordered: Vec<T> = ids.iter().copied().filter(|id| *id != moved).collect();
    ordered.insert(index.min(ordered.len()), moved);
    ordered.into_iter().zip(0u64..).collect()
}

pub(crate) fn next_position(position: u64) -> Result<u64, VaultError> {
    position.checked_add(1).ok_or(VaultError::InvalidField)
}

pub(crate) fn after_last(positions: impl Iterator<Item = u64>) -> Result<u64, VaultError> {
    positions.max().map_or(Ok(0), next_position)
}

impl VaultStore {
    pub(crate) fn unix_now(&self) -> u64 {
        self.time.unix_millis().map_or(0, |millis| millis / 1000)
    }

    fn unix_now_ms(&self) -> Result<u64, VaultError> {
        self.time.unix_millis().ok_or(VaultError::InvalidField)
    }

    fn observe_hlc(&self, seen: Hlc) {
        if seen.device() != self.device {
            return;
        }
        match self.clock.get() {
            Some(current) if current >= seen => {}
            _ => self.clock.set(Some(seen)),
        }
    }

    fn next_hlc(&self) -> Result<Hlc, VaultError> {
        let now = self.unix_now_ms()?;
        let next = match self.clock.get() {
            Some(clock) if clock.device() == self.device => clock.tick(now, self.device)?,
            _ => Hlc::at(now, self.device),
        };
        self.clock.set(Some(next));
        Ok(next)
    }
}

#[cfg(test)]
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn outbox_aad(vault: VaultId) -> Vec<u8> {
    encode(&("obsidian/v1/outbox", ByteArray::new(vault.0)))
}

fn seal_outbox(
    user_key: &SymmetricKey,
    vault: VaultId,
    plaintext: &[u8],
) -> Result<(Nonce, Vec<u8>), VaultError> {
    let nonce = Nonce::generate()?;
    let key = user_key.derive(Purpose::VaultManifest);
    let data = obsidian_crypto::encrypt(&key, &nonce, &outbox_aad(vault), plaintext)?;
    Ok((nonce, data))
}

fn open_outbox(
    user_key: &SymmetricKey,
    vault: VaultId,
    nonce: &[u8],
    data: &[u8],
) -> Result<obsidian_crypto::Plaintext, VaultError> {
    if data.len() > OUTBOX_LIMIT + obsidian_crypto::TAG_LEN {
        return Err(VaultError::TooLarge);
    }
    let nonce = nonce
        .try_into()
        .map(Nonce::from_bytes)
        .map_err(|_| VaultError::Damaged)?;
    let key = user_key.derive(Purpose::VaultManifest);
    Ok(obsidian_crypto::decrypt(
        &key,
        &nonce,
        &outbox_aad(vault),
        data,
    )?)
}

fn open_outboxes(
    connection: &Connection,
    user_key: &SymmetricKey,
) -> Result<BTreeMap<VaultId, VaultOutbox>, VaultError> {
    let mut outbox = BTreeMap::new();
    for db::OutboxRow { vault, nonce, data } in db::outbox_rows(connection)? {
        let plain = open_outbox(user_key, vault, &nonce, &data)?;
        outbox.insert(vault, vault_outbox_from_cbor(plain.as_bytes())?);
    }
    Ok(outbox)
}

#[cfg(not(target_arch = "wasm32"))]
fn unix_now_ms() -> Result<u64, VaultError> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| VaultError::InvalidField)?
        .as_millis();
    u64::try_from(millis).map_err(|_| VaultError::InvalidField)
}

fn damage(error: VaultError) -> VaultError {
    match error {
        VaultError::Crypto(_)
        | VaultError::Malformed
        | VaultError::NonCanonical
        | VaultError::InvalidField
        | VaultError::TooLarge
        | VaultError::NotFound => VaultError::Damaged,
        other => other,
    }
}

fn open_recovery_public(
    user_key: &SymmetricKey,
    keyring: &Keyring,
    bytes: &[u8],
) -> Result<SealingPublicKey, VaultError> {
    let digest = WrappedKey::from_cbor(bytes)?.open_bytes(
        &user_key.derive(Purpose::KeyWrap),
        &WrapContext::RecoveryPublicKey,
    )?;
    keyring
        .recovery
        .as_ref()
        .map(|recovery| recovery.seal.clone())
        .filter(|seal| sha256(&seal.to_bytes()) == *digest)
        .ok_or(VaultError::Tampered)
}

pub(crate) fn account_of(account: AccountId) -> obsidian_account::AccountId {
    obsidian_account::AccountId(account.0)
}

pub(crate) fn open_vault_key(
    keyed: &Commit,
    account: AccountId,
    user_key: &SymmetricKey,
) -> Result<VaultKey, VaultError> {
    let header = keyed.header();
    let wrapped = header.vault_key.as_ref().ok_or(VaultError::InvalidField)?;
    if wrapped.vault() != header.vault || wrapped.epoch() != header.epoch {
        return Err(VaultError::Tampered);
    }
    Ok(wrapped.open(account_of(account), user_key)?)
}

fn stored_account(
    connection: &Connection,
) -> Result<Option<obsidian_account::AccountId>, VaultError> {
    db::slot(connection, ROOT_KEY_SLOT)?
        .map(|slot| {
            obsidian_account::RootKeySlot::from_cbor(&slot)
                .map(|slot| slot.account())
                .map_err(|_| VaultError::Damaged)
        })
        .transpose()
}

fn open_user_key(
    connection: &Connection,
    store: StoreId,
    unlock: &Unlock<'_>,
) -> Result<Opened, VaultError> {
    let mut opened = open_credential_slot(connection, store, unlock)?;
    if let Some(user_key) =
        VaultStore::carried_user_key(connection, &opened.user_key, opened.session.as_ref())?
    {
        opened.user_key = user_key;
        opened.carried = unlock.carried_slot();
    }
    Ok(opened)
}

fn open_credential_slot(
    connection: &Connection,
    store: StoreId,
    unlock: &Unlock<'_>,
) -> Result<Opened, VaultError> {
    let required = |name| db::slot(connection, name)?.ok_or(VaultError::NotFound);
    let identity = || -> Result<DeviceId, VaultError> {
        Ok(StoredIdentity::from_cbor(&required(IDENTITY_SLOT)?)?.device)
    };
    Ok(match unlock {
        Unlock::Device(device_key) => {
            let device = identity()?;
            let keys = device::open_keys(*device_key, device, store, &required(DEVICE_SLOT)?)?;
            let combined_slot = keys.encryption.is_none();
            Opened {
                user_key: keys.user_key,
                session: Some(Identity {
                    device,
                    signer: keys.signer,
                    encryption: match keys.encryption {
                        Some(encryption) => encryption,
                        None => SymmetricKey::generate()?,
                    },
                }),
                password_identity: None,
                combined_slot,
                carried: None,
            }
        }
        Unlock::RecoveryKey(recovery_key) => Opened {
            user_key: RecoverySlot::from_cbor(&required(RECOVERY_SLOT)?)?.open(recovery_key)?,
            session: None,
            password_identity: None,
            combined_slot: false,
            carried: None,
        },
        Unlock::Password(_) | Unlock::Account(_) => {
            let (user_key, identity_key) = match unlock {
                Unlock::Password(password) => PasswordSlot::from_cbor(&required(PASSWORD_SLOT)?)?
                    .open_deriving(password, PasswordTarget::UserKey)?,
                Unlock::Account(credential) => {
                    let slot = obsidian_account::RootKeySlot::from_cbor(&required(ROOT_KEY_SLOT)?)
                        .map_err(|_| VaultError::Damaged)?;
                    let (user_key, identity_root) = slot
                        .open_local_password_deriving(
                            slot.account(),
                            credential.secret_key,
                            credential.password,
                        )
                        .map_err(|_| VaultError::Crypto(CryptoError::Decrypt))?;
                    (user_key, identity_root.derive(Purpose::PasswordIdentity))
                }
                _ => return Err(VaultError::NotFound),
            };
            let session = db::slot(connection, PASSWORD_IDENTITY_SLOT)?
                .map(|sealed| {
                    identity()
                        .and_then(|device| {
                            Identity::open_under_password(&identity_key, device, store, &sealed)
                        })
                        .map_err(|_| VaultError::Tampered)
                })
                .transpose()?;
            Opened {
                user_key,
                session,
                password_identity: Some(Arc::new(identity_key)),
                combined_slot: false,
                carried: None,
            }
        }
    })
}

pub(crate) fn account_root_slot(
    account: AccountId,
    epoch: u64,
    user_key: &SymmetricKey,
    credential: AccountCredential<'_>,
    profile: Argon2Profile,
) -> Result<(Change, SubKey), VaultError> {
    let (slot, identity_root) = obsidian_account::RootKeySlot::seal_local_password_deriving(
        account_of(account),
        epoch,
        user_key,
        credential.secret_key,
        credential.password,
        profile,
    )
    .map_err(|_| VaultError::InvalidField)?;
    Ok((
        Change::Slot(ROOT_KEY_SLOT, slot.to_cbor()),
        identity_root.derive(Purpose::PasswordIdentity),
    ))
}

fn device_slot(
    device_key: &dyn DeviceWrappingKey,
    store: StoreId,
    (device, signer, encryption): (DeviceId, &SigningKey, &SymmetricKey),
    user_key: &SymmetricKey,
) -> Result<Change, VaultError> {
    let slot = device::seal_keys(device_key, device, store, user_key, signer, encryption)?;
    let round_trips = device::open_keys(device_key, device, store, &slot).is_ok_and(|opened| {
        opened.user_key.user_key_id() == user_key.user_key_id()
            && opened.signer.verifying_key() == signer.verifying_key()
            && opened
                .encryption
                .is_some_and(|opened| public_of(&opened) == public_of(encryption))
    });
    if !round_trips {
        return Err(VaultError::Crypto(CryptoError::DeviceKey));
    }
    Ok(Change::Slot(DEVICE_SLOT, slot))
}

fn password_identity_slot(
    identity_key: &SubKey,
    store: StoreId,
    parts: (DeviceId, &SigningKey, &SymmetricKey),
) -> Result<Change, VaultError> {
    Ok(Change::Slot(
        PASSWORD_IDENTITY_SLOT,
        crate::store::identity::seal_password_identity(
            identity_key,
            store,
            parts,
            obsidian_crypto::Nonce::generate()?,
        )?,
    ))
}

#[cfg(test)]
thread_local! {
    static UNGUARDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod crossing_key_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod first_upload_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod outbox_binding_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod passkey_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod sent_push_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod sent_version_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod receiver_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod rebase_folder_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod vault_unknown_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod device_label_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod strength_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    pub(super) struct Fixture {
        pub(super) directory: std::path::PathBuf,
        pub(super) path: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    pub(super) fn fixture() -> Fixture {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-store-{}",
            hex::encode(obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        Fixture { directory, path }
    }

    pub(super) struct FixedKey {
        pub(super) key: obsidian_crypto::SubKey,
    }

    impl FixedKey {
        pub(super) fn fixed() -> Self {
            Self {
                key: SymmetricKey::from_bytes([7; 32]).derive(Purpose::KeyWrap),
            }
        }
    }

    impl DeviceWrappingKey for FixedKey {
        fn kind(&self) -> obsidian_crypto::DeviceKeyKind {
            obsidian_crypto::DeviceKeyKind::Wrapping
        }

        fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
            let nonce = obsidian_crypto::Nonce::generate()?;
            let mut wrapped = nonce.as_bytes().to_vec();
            wrapped.extend(obsidian_crypto::encrypt(&self.key, &nonce, aad, key)?);
            Ok(wrapped)
        }

        fn unwrap(
            &self,
            aad: &[u8],
            wrapped: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            let (nonce, ciphertext) = wrapped
                .split_first_chunk::<{ obsidian_crypto::NONCE_LEN }>()
                .ok_or(CryptoError::DeviceKey)?;
            let plaintext = obsidian_crypto::decrypt(
                &self.key,
                &obsidian_crypto::Nonce::from_bytes(*nonce),
                aad,
                ciphertext,
            )?;
            Ok(zeroize::Zeroizing::new(plaintext.as_bytes().to_vec()))
        }
    }

    #[test]
    fn a_device_slot_planted_on_a_password_store_is_noticed() {
        let donor = fixture();
        let donor_key = FixedKey::fixed();
        drop(VaultStore::create(&donor.path, Protection::Device(&donor_key)).unwrap());
        let planted = db::slot(&db::open(&donor.path).unwrap(), DEVICE_SLOT)
            .unwrap()
            .unwrap();
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        store.create_vault("Work").unwrap();
        drop(store);
        db::put_slot(&db::open(&fixture.path).unwrap(), DEVICE_SLOT, &planted).unwrap();
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).err(),
            Some(VaultError::Tampered)
        );
        assert!(VaultStore::unlock(&fixture.path, Unlock::Device(&donor_key)).is_err());
    }

    #[test]
    fn a_device_rotation_works_at_exactly_the_device_cap() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        add_devices(&mut store, crate::registry::MAX_ACTIVE_DEVICES - 1);
        assert_eq!(
            store.registry.active_devices().count(),
            crate::registry::MAX_ACTIVE_DEVICES
        );
        let before = store.device;
        store
            .set_device_key(
                &FixedKey::fixed(),
                Some(Unlock::Password(b"correct horse battery")),
            )
            .unwrap();
        assert_ne!(store.device, before);
        assert!(store.registry.active(before).is_none());
        assert_eq!(
            store.registry.active_devices().count(),
            crate::registry::MAX_ACTIVE_DEVICES
        );
        drop(store);
        assert!(!unlock_with_password(&fixture.path).is_read_only());
    }

    #[test]
    fn a_recovery_enrolment_waits_for_the_hold_only_on_a_server_registry() {
        let identity = Identity::generate().unwrap();
        let registry = |server: &str| {
            Registry::genesis(
                AccountId([1; crate::ID_LEN]),
                EntryKind::Genesis {
                    device: identity.device,
                    key: identity.signer.verifying_key(),
                    encryption: Some(identity.encryption_public().unwrap()),
                    personal: VaultId([2; crate::ID_LEN]),
                    server: server.to_owned(),
                    recovery: None,
                    account_keys: None,
                },
                &[&identity.signer],
            )
            .unwrap()
            .0
        };
        assert!(recovery_hold_ended(&registry(
            crate::registry::LOCAL_SERVER
        )));
        assert!(!recovery_hold_ended(&registry("https://sync.example.com")));
    }

    #[test]
    fn pinning_a_server_keeps_the_chain_and_ends_the_local_hold() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let account = store.account.account;
        let head = store.registry.head();
        let key = SigningKey::from_seed(SymmetricKey::from_bytes([0x71; obsidian_crypto::KEY_LEN]))
            .verifying_key();
        let url = "https://sync.example.com/obsidian";
        store.pin_server(url, key).unwrap();
        assert_eq!(store.account.account, account);
        assert!(store.registry.head().0 > head.0);
        assert_eq!(store.registry.server(), url);
        assert_eq!(store.registry.receipt_key(), Some(key));
        assert_eq!(store.account.server, url);
        assert_eq!(store.account.receipt_key, Some(key));
        assert!(!recovery_hold_ended(&store.registry));
        let mut local = store.account.clone();
        local.server = crate::registry::LOCAL_SERVER.to_owned();
        local.receipt_key = None;
        assert_eq!(
            check_account(&store.registry, &local).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            store
                .pin_server("https://other.example/obsidian", key)
                .err(),
            Some(VaultError::InvalidField)
        );
        drop(store);
        let store = unlock_with_password(&fixture.path);
        assert_eq!(store.registry.server(), url);
        assert_eq!(store.account.receipt_key, Some(key));
        assert_eq!(check_account(&store.registry, &store.account), Ok(()));
    }

    #[test]
    fn an_empty_head_keeps_this_devices_hlc() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        let future = Hlc::new(9_000_000_000_000, 0, store.device);
        store.clock.set(Some(future));
        let first =
            otp("otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub");
        store.add_item(vault, first).unwrap();
        let stamped = newest_device_hlc(&store, vault);
        assert!(stamped > future);
        let unchanged = store.vaults.get(&vault).unwrap().vault.clone();
        store.apply(vec![Change::Vault(vault, unchanged)]).unwrap();
        let copied = db::commits(&store.connection, vault).unwrap();
        let copied = Commit::from_cbor(copied.last().unwrap()).unwrap();
        assert!(copied.header().changes.is_empty());
        assert!(copied.header().hlc < stamped);
        drop(store);

        let mut store = unlock_with_password(&fixture.path);
        let second =
            otp("otpauth://totp/GitLab:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitLab");
        store.add_item(vault, second).unwrap();
        let restored = newest_device_hlc(&store, vault);
        assert!(restored > stamped);
        store.rename_vault(vault, "Renamed").unwrap();
        let head = db::commits(&store.connection, vault).unwrap();
        let head = Commit::from_cbor(head.last().unwrap()).unwrap();
        assert!(head.header().changes.is_empty());
        let rename_hlc = head.header().hlc;
        assert!(rename_hlc > restored);
        drop(store);

        let mut store = unlock_with_password(&fixture.path);
        let third =
            otp("otpauth://totp/Code:luna?secret=KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU&issuer=Code");
        store.add_item(vault, third).unwrap();
        assert!(newest_device_hlc(&store, vault) > rename_hlc);
    }

    fn synced(store: &mut VaultStore) {
        let key = SigningKey::generate().unwrap();
        store
            .pin_server("https://example.test", key.verifying_key())
            .unwrap();
        let mut state = store.sync_checkpoint().unwrap();
        let receipt = crate::Receipt::sign(
            &key,
            "https://example.test",
            state.account(),
            state.device(),
            [0; crate::JTI_LEN],
            unix_now_ms().unwrap(),
            state.registry_head(),
            Vec::new(),
        )
        .unwrap()
        .to_cbor();
        store
            .persist_sync(&mut state, &receipt, SyncScope::Registration)
            .unwrap();
    }

    #[test]
    fn a_never_synced_store_stages_no_outbox_and_keeps_accepting_edits() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        let item = added(&mut store, vault);
        store
            .edit_item(vault, item, RecordEdit::Tags(vec!["Local".to_owned()]))
            .unwrap();
        store.rename_vault(vault, "Renamed").unwrap();
        store.trash_item(vault, item).unwrap();
        store.delete_forever(vault, item).unwrap();
        assert!(!store.is_synced());
        assert!(store.outbox.values().all(|outbox| outbox.items.is_empty()));
    }

    #[test]
    fn the_outbox_survives_unlock_and_a_future_remote_clock_does_not_win() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        synced(&mut store);
        let item = store
            .add_item(
                vault,
                otp("otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub")
            )
            .unwrap();
        store.rename_vault(vault, "Renamed").unwrap();
        let authenticated = store.authenticated_time().unwrap_or(1_700_000_000_000) + 1_000;
        store.note_authenticated_time(authenticated).unwrap();
        store.note_authenticated_time(authenticated - 1).unwrap();
        assert_eq!(store.authenticated_time(), Some(authenticated));
        drop(store);

        let store = unlock_with_password(&fixture.path);
        assert_eq!(store.authenticated_time(), Some(authenticated));
        let saved = store.outbox.get(&vault).unwrap();
        assert!(matches!(
            saved.items.get(&item),
            Some(OutboxItem {
                local: Presence::Live(_),
                ..
            })
        ));
        assert_eq!(saved.meta.as_ref().unwrap().local.name, "Renamed");
        let remote = VaultMeta {
            name: "Remote".to_owned(),
            order: 4,
            unknown: obsidian_model::UnknownFields::default(),
            hlc: Hlc::new(
                authenticated + 25 * 60 * 60 * 1000,
                0,
                DeviceId([0x44; crate::ID_LEN]),
            ),
        };
        let rebased = store
            .rebase_outbox(vault, &BTreeMap::new(), &BTreeSet::new(), &remote)
            .unwrap();
        assert!(matches!(
            rebased.entries.get(&item),
            Some(Presence::Live(_))
        ));
        assert_eq!(rebased.meta.name, "Renamed");
        assert_eq!(rebased.meta.order, 0);
    }

    #[test]
    fn a_rename_after_create_keeps_its_name_against_the_committed_entry() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        synced(&mut store);
        let item = added(&mut store, vault);
        let before = live_of(&store, vault, item);
        assert!(store.outbox[&vault].items[&item].base.is_none());
        store
            .edit_item(vault, item, RecordEdit::Tags(vec!["Local".to_owned()]))
            .unwrap();
        let slot = &store.outbox[&vault].items[&item];
        let base = slot.base.as_ref().expect("committed create");
        assert_eq!(base.fields.tags, before.fields.tags);
        assert_eq!(base.clock.tags, before.clock.tags);
        assert_ne!(base.clock.tags.ms(), 0);
        let Presence::Live(local) = &slot.local else {
            panic!("rename dropped the entry");
        };
        assert_eq!(local.fields.tags, ["Local"]);
        assert!(local.clock.tags > base.clock.tags);
        let rebased = store
            .rebase_outbox(
                vault,
                &BTreeMap::from([(item, Presence::Live(Box::new(before)))]),
                &BTreeSet::new(),
                &vault_meta(&store, vault),
            )
            .unwrap();
        let Presence::Live(merged) = &rebased.entries[&item] else {
            panic!("rename dropped");
        };
        assert_eq!(merged.fields.tags, ["Local"]);
    }

    #[test]
    fn a_delete_after_create_stays_deleted_against_the_committed_entry() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        synced(&mut store);
        let item = added(&mut store, vault);
        let before = live_of(&store, vault, item);
        store.trash_item(vault, item).unwrap();
        store.delete_forever(vault, item).unwrap();
        let slot = &store.outbox[&vault].items[&item];
        assert!(slot.base.is_some());
        assert!(matches!(slot.local, Presence::Deleted));
        let rebased = store
            .rebase_outbox(
                vault,
                &BTreeMap::from([(item, Presence::Live(Box::new(before)))]),
                &BTreeSet::new(),
                &vault_meta(&store, vault),
            )
            .unwrap();
        assert!(matches!(
            rebased.entries.get(&item),
            Some(Presence::Deleted)
        ));
        assert!(
            !rebased
                .flags
                .iter()
                .any(|flag| flag.kind == crate::merge::FlagKind::Revived)
        );
    }

    #[test]
    fn a_vault_base_uses_the_commit_clock_and_does_not_revive_on_an_older_remote() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        synced(&mut store);
        let item = added(&mut store, vault);
        let written = put_hlc(&store, vault, item);
        assert!(written.ms() > 1_700_000_000_000);
        store.outbox.get_mut(&vault).unwrap().items.remove(&item);
        store.trash_item(vault, item).unwrap();
        let base = store.outbox[&vault].items[&item]
            .base
            .clone()
            .expect("vault ancestor");
        assert_eq!(base.clock.tags, written);
        assert_eq!(base.clock.item, written);
        assert_eq!(base.clock.folder, written);
        store.delete_forever(vault, item).unwrap();
        let mut remote = base.clone();
        remote.clock = FieldClock::at(Hlc::at(1_700_000_000_000, DeviceId([0x44; crate::ID_LEN])));
        let rebased = store
            .rebase_outbox(
                vault,
                &BTreeMap::from([(item, Presence::Live(Box::new(remote)))]),
                &BTreeSet::new(),
                &vault_meta(&store, vault),
            )
            .unwrap();
        assert!(matches!(
            rebased.entries.get(&item),
            Some(Presence::Deleted)
        ));
        assert!(
            !rebased
                .flags
                .iter()
                .any(|flag| flag.kind == crate::merge::FlagKind::Revived)
        );
    }

    #[test]
    fn rebase_trashes_entries_added_after_a_vault_delete() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let client = store.create_vault("Calder").unwrap();
        store.delete_vault(client, true).unwrap();
        assert!(store.outbox.get(&client).unwrap().delete_vault);
        let entry = Record::new(
            otp("otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"),
            10,
        );
        let live = live_from_record(&entry, 1, FieldClock::at(Hlc::at(50, store.device))).unwrap();
        let item = ItemId([0xab; crate::ID_LEN]);
        let remote = VaultMeta {
            name: "Calder".to_owned(),
            order: 1,
            unknown: obsidian_model::UnknownFields::default(),
            hlc: Hlc::at(50, store.device),
        };
        let rebased = store
            .rebase_outbox(
                client,
                &BTreeMap::from([(item, Presence::Live(Box::new(live)))]),
                &BTreeSet::new(),
                &remote,
            )
            .unwrap();
        let Presence::Live(merged) = &rebased.entries[&item] else {
            panic!("added entry missing");
        };
        assert!(merged.fields.trashed.is_some());
        assert_eq!(merged.fields.folder, None);
        assert!(rebased.flags.iter().any(|flag| {
            flag.item == item && flag.kind == crate::merge::FlagKind::VaultItemsMoved
        }));
    }

    fn added(store: &mut VaultStore, vault: VaultId) -> ItemId {
        store
            .add_item(
                vault,
                otp("otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"),
            )
            .unwrap()
    }

    fn live_of(store: &VaultStore, vault: VaultId, item: ItemId) -> LiveRecord {
        match &store.outbox[&vault].items[&item].local {
            Presence::Live(entry) => (**entry).clone(),
            Presence::Deleted => panic!("entry was deleted"),
        }
    }

    fn vault_meta(store: &VaultStore, vault: VaultId) -> VaultMeta {
        let state = &store.vaults[&vault];
        VaultMeta::of(&state.vault, state.head.header().hlc)
    }

    fn put_hlc(store: &VaultStore, vault: VaultId, item: ItemId) -> Hlc {
        db::commits(&store.connection, vault)
            .unwrap()
            .iter()
            .map(|bytes| Commit::from_cbor(bytes).unwrap())
            .flat_map(|commit| commit.header().changes.clone())
            .filter(|change| change.item == item && change.put.is_some())
            .map(|change| change.hlc)
            .next_back()
            .unwrap()
    }

    fn otp(uri: &str) -> obsidian_model::Item {
        crate::otp_item(&otp_uri(uri)).unwrap()
    }

    fn otp_uri(uri: &str) -> obsidian_otp::OtpUri {
        obsidian_otp::OtpUri::parse(uri).unwrap()
    }

    fn newest_device_hlc(store: &VaultStore, vault: VaultId) -> Hlc {
        db::commits(&store.connection, vault)
            .unwrap()
            .iter()
            .map(|bytes| Commit::from_cbor(bytes).unwrap())
            .flat_map(|commit| commit.header().changes.clone())
            .map(|change| change.hlc)
            .filter(|hlc| hlc.device() == store.device)
            .max()
            .unwrap()
    }

    fn password() -> Protection<'static> {
        Protection::Password(b"correct horse battery", Argon2Profile::Constrained)
    }

    #[test]
    fn a_create_that_fails_after_the_file_exists_removes_it() {
        let fixture = fixture();
        assert_eq!(
            VaultStore::create_with(&fixture.path, password(), None, |_, _| {
                Err(VaultError::Storage)
            })
            .err(),
            Some(VaultError::Storage)
        );
        assert!(!fixture.path.exists());
        let panicked = std::panic::catch_unwind(|| {
            VaultStore::create_with(&fixture.path, password(), None, |_, _| panic!("injected"))
        });
        assert!(panicked.is_err());
        assert!(!fixture.path.exists());
        VaultStore::create(&fixture.path, password()).unwrap();
        assert!(fixture.path.exists());
        assert_eq!(
            VaultStore::create(&fixture.path, password()).err(),
            Some(VaultError::AlreadyExists)
        );
        assert!(fixture.path.exists());
    }

    #[test]
    fn an_import_writes_every_item_in_one_commit_and_reports_progress() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        added(&mut store, vault);
        let folder = store.create_folder(vault, "Work", None).unwrap();
        let commits = db::commits(&store.connection, vault).unwrap().len();
        let first = "otpauth://totp/Example:mira?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let mut reported = Vec::new();
        let imported = store
            .import_items(
                vault,
                vec![
                    Record::new(otp(first), 1),
                    Record::new(
                        otp("otpauth://totp/Other:mira?secret=KRSXG5CTMVRXEZLU&issuer=Other"),
                        1,
                    ),
                ],
                Some(folder),
                &mut |done, total| reported.push((done, total)),
            )
            .unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(reported, [(1, 2), (2, 2)]);
        assert_eq!(
            db::commits(&store.connection, vault).unwrap().len(),
            commits + 1
        );
        let items = store.items(vault).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(
            items
                .iter()
                .filter(|(_, record)| record.folder() == Some(folder))
                .count(),
            2
        );
        assert_eq!(
            store
                .import_items(
                    vault,
                    vec![Record::new(otp(first), 1)],
                    Some(ItemId([7; 16])),
                    &mut |_, _| {}
                )
                .err(),
            Some(VaultError::NotFound)
        );
    }

    #[test]
    fn an_import_past_the_item_limit_preserves_the_last_reopenable_batch() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        synced(&mut store);
        let secret = "JBSWY3DPEHPK3PXP".repeat(12);
        let batch = |start, end| {
            (start..end)
                .map(|index| {
                    let issuer = "i".repeat(obsidian_otp::MAX_TEXT_LEN);
                    let account =
                        format!("{index:05}{}", "a".repeat(obsidian_otp::MAX_TEXT_LEN - 5));
                    Record::new(
                        otp(&format!(
                            "otpauth://totp/{issuer}:{account}?secret={secret}"
                        )),
                        1,
                    )
                })
                .collect()
        };

        store
            .import_items(vault, batch(0, 32), None, &mut |_, _| {})
            .unwrap();
        drop(store);
        let mut store = VaultStore::unlock(&fixture.path, password_unlock()).unwrap();
        assert_eq!(store.items(vault).unwrap().len(), 32);
        let head = store.vaults[&vault].head.hash();
        assert_eq!(
            store
                .import_items(vault, batch(32, 10_100), None, &mut |_, _| {})
                .err(),
            Some(VaultError::TooLarge)
        );
        assert_eq!(store.vaults[&vault].head.hash(), head);
        assert_eq!(store.items(vault).unwrap().len(), 32);
        drop(store);
        let store = VaultStore::unlock(&fixture.path, password_unlock()).unwrap();
        assert_eq!(store.vaults[&vault].head.hash(), head);
        assert_eq!(store.items(vault).unwrap().len(), 32);
        assert_eq!(store.outbox[&vault].items.len(), 32);
    }

    #[test]
    fn a_large_import_on_a_synced_store_fits_the_outbox() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        synced(&mut store);
        let logins = (0..4_000)
            .map(|index| {
                let mut item = obsidian_model::Item::new(
                    obsidian_model::ItemKind::Login,
                    &format!("Login {index:04}"),
                )
                .unwrap();
                item.push(
                    obsidian_model::Field::text(
                        "Notes",
                        obsidian_model::FieldKind::Multiline,
                        &"n".repeat(2_500),
                    )
                    .unwrap(),
                )
                .unwrap();
                Record::new(item, 1)
            })
            .collect();
        let items = store
            .import_items(vault, logins, None, &mut |_, _| {})
            .unwrap();
        assert_eq!(items.len(), 4_000);
        assert_eq!(store.outbox[&vault].items.len(), 4_000);
        assert!(store.outbox[&vault].items[&items[0]].base.is_none());
        store
            .edit_item(vault, items[0], RecordEdit::Tags(vec!["Local".to_owned()]))
            .unwrap();
        assert!(store.outbox[&vault].items[&items[0]].base.is_some());
        drop(store);
        let store = VaultStore::unlock(&fixture.path, password_unlock()).unwrap();
        assert_eq!(store.items(vault).unwrap().len(), 4_000);
        assert_eq!(store.outbox[&vault].items.len(), 4_000);
    }

    #[test]
    fn discarding_a_new_store_removes_its_files() {
        let fixture = fixture();
        let store = VaultStore::create(&fixture.path, password()).unwrap();
        store.discard();
        assert!(!fixture.path.exists());
        VaultStore::create(&fixture.path, password()).unwrap();
    }

    #[test]
    fn no_organisation_vault_is_added_before_the_organisation_protocol_exists() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let organisation = VaultId([9; crate::ID_LEN]);
        assert_eq!(
            store
                .insert_organisation_vault(organisation, "Scala Studios")
                .err(),
            Some(VaultError::InvalidField)
        );
        drop(store);
        let store = unlock_with_password(&fixture.path);
        assert!(store.vault(organisation).is_none());
        assert_eq!(store.vaults().len(), 1);
    }

    #[test]
    fn password_unlocks_keep_one_identity_and_never_retire_other_machines() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let paired = add_devices(&mut store, 1)[0];
        let genesis = store.device;
        drop(store);
        for _ in 0..3 {
            let mut store = unlock_with_password(&fixture.path);
            store.create_vault("Work").unwrap();
            assert_eq!(store.device, genesis);
            assert!(!store.needs_device_enrolment());
            assert_eq!(store.registry.active_devices().count(), 2);
        }
        assert_eq!(unlock_with_password(&fixture.path).sync_ready(), Ok(()));
        let mut recovered =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        recovered.create_vault("Recovered").unwrap();
        assert_eq!(recovered.sync_ready(), Err(VaultError::RotationRequired));
        let session = recovered.device;
        assert!(recovered.needs_device_enrolment());
        assert!(recovered.registry.active(genesis).is_some());
        assert!(recovered.account.stale.contains(&session));
        drop(recovered);
        let store = unlock_with_password(&fixture.path);
        assert_eq!(store.device, genesis);
        assert!(store.registry.active(session).is_some());
        assert!(store.registry.active(paired).is_some());
        assert_eq!(store.registry.active_devices().count(), 3);
        drop(store);
        let before = std::fs::read(&fixture.path).unwrap();
        drop(unlock_with_password(&fixture.path));
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        let mut recovered =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        recovered.create_vault("Second").unwrap();
        let second = recovered.device;
        assert!(recovered.registry.active(session).is_some());
        assert_eq!(
            recovered.account.stale,
            BTreeSet::from([genesis, session, second])
        );
        drop(recovered);
        let mut store = unlock_with_password(&fixture.path);
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(&recovery_key),
                device_key: None,
                password: Some(RotationPassword::Current(b"correct horse battery")),
            })
            .unwrap();
        assert!(store.registry.active(session).is_none());
        assert!(store.registry.active(second).is_none());
        assert!(store.registry.active(paired).is_some());
        assert!(store.account.stale.is_empty());
        assert_eq!(store.sync_ready(), Ok(()));
        assert_eq!(store.registry.active_devices().count(), 2);
    }

    #[test]
    fn a_received_rekey_that_changes_plaintext_is_refused_before_any_write() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let vault = store.personal_vault();
        let otp = obsidian_otp::OtpUri::parse(
            "otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
        )
        .unwrap();
        store
            .add_item(vault, crate::otp_item(&otp).unwrap())
            .unwrap();
        let (device, signer) = paired_device(&mut store);
        let state = &store.vaults[&vault];
        let row = db::records(&store.connection)
            .unwrap()
            .into_iter()
            .find(|row| row.vault == vault)
            .unwrap();
        let (item_key, plaintext) =
            db::open_record(&row, &state.key, state.head.header().min_suite).unwrap();
        let mut changed = plaintext.as_bytes().to_vec();
        changed[0] ^= 0x01;
        let epoch = state.head.header().epoch + 1;
        let next_key = VaultKey::generate(vault, epoch).unwrap();
        let rewrapped = next_key.wrap_item_key(row.item, &item_key).unwrap();
        let wrapped_next = || {
            next_key
                .wrap_for_user(account_of(store.registry.account()), epoch, &store.user_key)
                .unwrap()
        };
        let record = |envelope: obsidian_keys::ItemRecord| crate::commit::SealedRecord {
            item: row.item,
            version: row.version,
            wrapped_key: rewrapped.clone(),
            envelope,
        };
        let commit = |records: &[crate::commit::SealedRecord], change: bool| {
            let mut header =
                CommitHeader::after(Some(&state.head), vault, state.vault.kind(), device).unwrap();
            header.rekey = true;
            header.epoch = epoch;
            header.registry = store.registry.head();
            header.vault_key = Some(wrapped_next());
            if change {
                header.changes.push(RecordChange {
                    item: row.item,
                    version: row.version,
                    base: row.version,
                    hlc: crate::hlc::Hlc::at(0, device),
                    put: None,
                });
            }
            let leaves = records
                .iter()
                .map(|record| crate::commit::Leaf {
                    item: record.item,
                    version: record.version,
                    live: Some((
                        sha256(&record.envelope.to_cbor()),
                        sha256(&record.wrapped_key.to_cbor()),
                    )),
                })
                .collect::<Vec<_>>();
            header.records = (
                leaves.len() as u64,
                record_set_digest(vault, header.epoch, &leaves),
            );
            Commit::seal(&signer, header, &next_key, &state.vault).unwrap()
        };
        let before = std::fs::read(&fixture.path).unwrap();
        let changed_again = record(
            item_key
                .seal(vault, row.item, row.version, &changed)
                .unwrap(),
        );
        assert_eq!(
            store
                .receive_rekey(
                    &[commit(std::slice::from_ref(&changed_again), true)],
                    &[changed_again],
                    &BTreeMap::new(),
                )
                .err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        let forged_commit = record(
            item_key
                .seal(vault, row.item, row.version, &changed)
                .unwrap(),
        );
        assert_eq!(
            store
                .receive_rekey(
                    &[commit(std::slice::from_ref(&forged_commit), false)],
                    &[forged_commit],
                    &BTreeMap::new(),
                )
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        let unchanged = record(row.envelope.clone());
        store
            .receive_rekey(
                &[commit(std::slice::from_ref(&unchanged), false)],
                &[unchanged],
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        let renamed = {
            let mut header =
                CommitHeader::after(Some(&state.head), vault, state.vault.kind(), device).unwrap();
            header.rekey = true;
            header.epoch = epoch;
            header.registry = store.registry.head();
            header.vault_key = Some(wrapped_next());
            let leaves = [crate::commit::Leaf {
                item: row.item,
                version: row.version,
                live: Some((
                    sha256(&row.envelope.to_cbor()),
                    sha256(&rewrapped.to_cbor()),
                )),
            }];
            header.records = (1, record_set_digest(vault, header.epoch, &leaves));
            let mut renamed_vault = state.vault.clone();
            renamed_vault
                .set_name("Renamed inside rekey".into())
                .unwrap();
            Commit::seal(&signer, header, &next_key, &renamed_vault).unwrap()
        };
        assert_eq!(
            store
                .receive_rekey(
                    &[renamed],
                    &[record(row.envelope.clone())],
                    &BTreeMap::new(),
                )
                .err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
    }

    #[test]
    fn an_adopted_epoch_is_checked_before_anything_is_stored() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let other_seed = SymmetricKey::generate().unwrap();
        let other_key = SealingKey::from_seed(&other_seed).unwrap();
        let other = DeviceId(crate::id::random_id().unwrap());
        let signing = SigningKey::generate().unwrap();
        let mut registry = store.registry.clone();
        let added = registry
            .append(
                EntryKind::AddDevice {
                    device: other,
                    key: signing.verifying_key(),
                    encryption: Some(other_key.public_key()),
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
        store.apply(vec![Change::Registry(added)]).unwrap();
        let next = SymmetricKey::generate().unwrap();
        let epoch = store.registry.epoch() + 1;
        let account = store.registry.account();
        let info = store.registry.recovery().unwrap();
        let public = store.recovery_public.clone().unwrap();
        let recovery = Some((
            RecoveryPublic {
                seal: public.clone(),
                sign: info.sign,
            },
            store.backup_auth().unwrap(),
        ));
        let real = Keyring::generate(recovery.clone()).unwrap();
        let junk = Keyring::generate(recovery).unwrap();
        let (real_uek, real_ask) = real.public_keys().unwrap();
        let (junk_uek, junk_ask) = junk.public_keys().unwrap();
        let blob = super::rotation::seal_rotation_blob(
            &other_key.public_key(),
            account,
            epoch,
            other,
            &next,
        )
        .unwrap();
        let recovery_blob = RecoveryBlob::seal(&public, account, &info.id, epoch, &next).unwrap();
        let sealed = BTreeMap::from([(other, sha256(&blob))]);
        let epoch_entry = |uek, ask, keyring| {
            store
                .registry
                .clone()
                .append(
                    EntryKind::Epoch {
                        user_key: next.user_key_id(),
                        uek,
                        ask,
                        keyring,
                        sealed: sealed.clone(),
                        recovery_blob: Some(sha256(&recovery_blob)),
                    },
                    Signer::Device(store.device),
                    &[&store.signer],
                )
                .unwrap()
        };
        let before = std::fs::read(&fixture.path).unwrap();
        let good = epoch_entry(
            real_uek.clone(),
            real_ask,
            real.seal(&next, account, epoch).unwrap(),
        );
        assert_eq!(
            store
                .adopt_epoch(std::slice::from_ref(&good), other, &other_key, &blob)
                .err(),
            Some(VaultError::RotationRequired)
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        let bad = epoch_entry(
            junk_uek,
            junk_ask,
            real.seal(&next, account, epoch).unwrap(),
        );
        assert_eq!(
            store.adopt_epoch(&[bad], other, &other_key, &blob).err(),
            Some(VaultError::Tampered)
        );
        let mut corrupted = real.seal(&next, account, epoch).unwrap();
        corrupted.ciphertext[0] ^= 1;
        let unsupported = account::tests::unsupported_keyring(
            &next,
            &WrapContext::AccountKeyring { account, epoch },
        );
        for (keyring, error) in [
            (corrupted, VaultError::Tampered),
            (unsupported, VaultError::UnsupportedVersion),
        ] {
            let entry = epoch_entry(real_uek.clone(), real_ask, keyring);
            assert_eq!(
                store.adopt_epoch(&[entry], other, &other_key, &blob).err(),
                Some(error)
            );
        }
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        assert_eq!(
            store.apply(vec![Change::Registry(good)]).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        drop(store);
        unlock_with_password(&fixture.path);
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    }

    #[test]
    fn apply_refuses_an_epoch_changing_batch_and_the_store_still_opens() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let (other, other_signer) = paired_device(&mut store);
        let next = SymmetricKey::generate().unwrap();
        let epoch = store.registry.epoch() + 1;
        let account = store.registry.account();
        let info = store.registry.recovery().unwrap();
        let public = store.recovery_public.clone().unwrap();
        let recovery = Some((
            RecoveryPublic {
                seal: public.clone(),
                sign: info.sign,
            },
            store.backup_auth().unwrap(),
        ));
        let recovery_blob = RecoveryBlob::seal(&public, account, &info.id, epoch, &next).unwrap();
        let blob_hash = [0x55; 32];
        let epoch_for = |registry: &mut Registry,
                         signer: DeviceId,
                         signing: &SigningKey,
                         ring: &Keyring,
                         sealed: BTreeMap<DeviceId, [u8; 32]>| {
            let (uek, ask) = ring.public_keys().unwrap();
            registry
                .append(
                    EntryKind::Epoch {
                        user_key: next.user_key_id(),
                        uek,
                        ask,
                        keyring: ring.seal(&next, account, epoch).unwrap(),
                        sealed,
                        recovery_blob: Some(sha256(&recovery_blob)),
                    },
                    Signer::Device(signer),
                    &[signing],
                )
                .unwrap()
        };
        let ring = Keyring::generate(recovery.clone()).unwrap();
        let mut foreign = store.registry.clone();
        let epoch_only = epoch_for(
            &mut foreign,
            other,
            &other_signer,
            &ring,
            BTreeMap::from([(store.device, blob_hash)]),
        );
        let mut revoked = store.registry.clone();
        let revoke = revoked
            .append(
                EntryKind::RevokeDevice {
                    device: other,
                    last: BTreeMap::new(),
                },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
        let revoke_then_epoch = epoch_for(
            &mut revoked,
            store.device,
            &store.signer,
            &Keyring::generate(recovery.clone()).unwrap(),
            BTreeMap::new(),
        );
        let unopenable = Keyring::generate(recovery).unwrap();
        let wrong = SymmetricKey::generate().unwrap();
        let (uek, ask) = unopenable.public_keys().unwrap();
        let mut junk_registry = store.registry.clone();
        let junk = junk_registry
            .append(
                EntryKind::Epoch {
                    user_key: wrong.user_key_id(),
                    uek,
                    ask,
                    keyring: unopenable.seal(&wrong, account, epoch).unwrap(),
                    sealed: BTreeMap::from([(store.device, blob_hash)]),
                    recovery_blob: Some(sha256(&recovery_blob)),
                },
                Signer::Device(other),
                &[&other_signer],
            )
            .unwrap();
        let before = std::fs::read(&fixture.path).unwrap();
        for batch in [
            vec![epoch_only],
            vec![revoke, revoke_then_epoch],
            vec![junk],
        ] {
            assert_eq!(
                store
                    .apply(batch.into_iter().map(Change::Registry).collect())
                    .err(),
                Some(VaultError::InvalidField)
            );
            assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
            assert_eq!(store.registry.epoch(), 0);
        }
        drop(store);
        unlock_with_password(&fixture.path);
        VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
    }

    pub(super) fn paired_device(store: &mut VaultStore) -> (DeviceId, SigningKey) {
        let device = DeviceId(crate::id::random_id().unwrap());
        let key = SigningKey::generate().unwrap();
        let mut registry = store.registry.clone();
        let entry = registry
            .append(
                EntryKind::AddDevice {
                    device,
                    key: key.verifying_key(),
                    encryption: public_of(&SymmetricKey::generate().unwrap()),
                    via: Via::Pairing,
                    browser: false,
                },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
        store.apply(vec![Change::Registry(entry)]).unwrap();
        (device, key)
    }

    fn replace(store: &VaultStore, new: (DeviceId, &SigningKey), cosign: bool) -> Vec<u8> {
        let mut signers = vec![new.1];
        if cosign {
            signers.push(&store.signer);
        }
        store.registry.signed_unchecked(
            EntryKind::ReplaceDevice {
                old: store.device,
                new: new.0,
                last: final_counters(&store.vaults, store.device),
            },
            Signer::Device(new.0),
            &signers,
        )
    }

    #[test]
    fn a_new_recovery_slot_is_an_hpke_seal_bound_to_the_account_and_epoch() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        let slot = db::slot(&store.connection, RECOVERY_SLOT).unwrap().unwrap();
        let RecoverySlot::Sealed(blob) = RecoverySlot::from_cbor(&slot).unwrap() else {
            panic!("the recovery slot is still a symmetric wrap");
        };
        assert_eq!((blob.account, blob.epoch), (store.registry.account(), 0));
        assert_eq!(
            blob.open(&recovery_key).unwrap().user_key_id(),
            store.user_key.user_key_id()
        );
        assert_eq!(
            store.registry.recovery().map(|info| info.blob),
            Some(sha256(&slot))
        );
    }

    #[test]
    fn a_device_retires_another_only_with_its_co_signature() {
        for wrote_after in [false, true] {
            let fixture = fixture();
            let mut store = VaultStore::create(&fixture.path, password()).unwrap();
            let (other, other_key) = paired_device(&mut store);
            if wrote_after {
                store.create_vault("Still in use").unwrap();
            }
            let takeover = replace(&store, (other, &other_key), false);
            assert_eq!(
                store.apply(vec![Change::Registry(takeover.clone())]).err(),
                Some(VaultError::UnknownSigner)
            );
            assert_eq!(
                store
                    .received_registry(&store.connection, &[takeover])
                    .err(),
                Some(VaultError::UnknownSigner)
            );
            assert!(store.registry.active(store.device).is_some());
            let consented = replace(&store, (other, &other_key), true);
            let retired = store.device;
            store.apply(vec![Change::Registry(consented)]).unwrap();
            assert!(store.registry.active(retired).is_none());
        }
    }

    #[test]
    fn a_pending_entry_is_checked_by_the_same_rules_as_a_received_one() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let (other, other_key) = paired_device(&mut store);
        store.create_vault("Still in use").unwrap();
        let takeover = replace(&store, (other, &other_key), false);
        store.pending = vec![takeover];
        store.device = other;
        store.signer = other_key;
        assert_eq!(
            store.create_vault("After").err(),
            Some(VaultError::UnknownSigner)
        );
    }

    #[test]
    fn a_restored_vault_id_is_private_and_mapped_once_it_is_here() {
        use crate::{BackupFile, BackupProtection, BackupUnlock};
        use serde_bytes::ByteArray;
        let source_fixture = fixture();
        let target_fixture = fixture();
        let mut source = VaultStore::create(&source_fixture.path, password()).unwrap();
        let work = source.create_vault("Work").unwrap();
        let backup_password = b"correct horse battery";
        let bytes = source
            .create_backup(BackupProtection::Password(backup_password), None)
            .unwrap();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::Password(backup_password))
            .unwrap();
        let mut target = VaultStore::create(&target_fixture.path, password()).unwrap();
        target.restore_backup(&contents).unwrap();
        let personal = target.personal_vault();
        let restored = target
            .vaults()
            .into_iter()
            .map(|(id, _)| id)
            .find(|id| *id != personal)
            .unwrap();
        let public = sha256(&crate::cbor::encode(&(
            "obsidian/v1/restored-vault",
            ByteArray::new(target.registry.account().0),
            ByteArray::new(work.0),
            0u64,
        )));
        assert_ne!(restored, work);
        assert_ne!(restored.0[..], public[..crate::ID_LEN]);
        assert_eq!(target.restored_vault_id(work).unwrap(), (restored, true));
        target.account.restored.clear();
        assert_eq!(target.restored_vault_id(work).unwrap(), (restored, false));
        let preview = target.preview_restore(&contents).unwrap();
        assert_eq!(preview.report().vaults_created, 0);
        assert!(preview.next_vault(&target).unwrap().is_none());
        target.apply_restore(preview).unwrap();
        assert_eq!(target.restored_vault_id(work).unwrap(), (restored, true));
        assert_eq!(target.vaults().len(), 2);
    }

    #[test]
    fn a_restore_without_its_mapping_after_user_key_rotations_adds_no_vaults() {
        use crate::{BackupFile, BackupProtection, BackupUnlock};
        let source_fixture = fixture();
        let target_fixture = fixture();
        let mut source = VaultStore::create(&source_fixture.path, password()).unwrap();
        source.create_vault("Work").unwrap();
        let backup_password = b"correct horse battery";
        let bytes = source
            .create_backup(BackupProtection::Password(backup_password), None)
            .unwrap();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::Password(backup_password))
            .unwrap();
        let mut target = VaultStore::create(&target_fixture.path, password()).unwrap();
        assert!(
            !target
                .published_keyring()
                .unwrap()
                .holds_restored_vault_key()
        );
        target.restore_backup(&contents).unwrap();
        assert!(
            target
                .published_keyring()
                .unwrap()
                .holds_restored_vault_key()
        );
        let restored = target.vaults().len();
        for epoch in 1..=2 {
            target
                .rotate_keys(Rotation {
                    recovery: RotationRecovery::None,
                    device_key: None,
                    password: Some(RotationPassword::Current(b"correct horse battery")),
                })
                .unwrap();
            drop(target);
            target = unlock_with_password(&target_fixture.path);
            assert_eq!(target.epoch(), epoch);
            target.account.restored.clear();
            let preview = target.preview_restore(&contents).unwrap();
            assert_eq!(preview.report().vaults_created, 0);
            assert!(preview.next_vault(&target).unwrap().is_none());
            target.apply_restore(preview).unwrap();
            assert_eq!(target.vaults().len(), restored);
        }
    }

    #[test]
    fn a_first_recovery_key_after_a_restore_keeps_the_restored_vault_key() {
        use crate::{BackupFile, BackupProtection, BackupUnlock};
        let source_fixture = fixture();
        let target_fixture = fixture();
        let mut source = VaultStore::create(&source_fixture.path, password()).unwrap();
        source.create_vault("Work").unwrap();
        let backup_password = b"correct horse battery";
        let bytes = source
            .create_backup(BackupProtection::Password(backup_password), None)
            .unwrap();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::Password(backup_password))
            .unwrap();
        let mut target = VaultStore::create(&target_fixture.path, password()).unwrap();
        target.restore_backup(&contents).unwrap();
        let restored = target.vaults().len();
        let recovery_key = RecoveryKey::generate().unwrap();
        target.install_recovery_key(&recovery_key, true).unwrap();
        assert!(
            target
                .published_keyring()
                .unwrap()
                .holds_restored_vault_key()
        );
        target
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Entered(&recovery_key),
                device_key: None,
                password: Some(RotationPassword::Current(b"correct horse battery")),
            })
            .unwrap();
        drop(target);
        target = unlock_with_password(&target_fixture.path);
        target.account.restored.clear();
        let preview = target.preview_restore(&contents).unwrap();
        assert_eq!(preview.report().vaults_created, 0);
        target.apply_restore(preview).unwrap();
        assert_eq!(target.vaults().len(), restored);
    }

    #[test]
    fn vaults_restored_before_the_key_was_kept_keep_their_ids_after_sign_up_and_rotation() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let backup = VaultId([0x5b; crate::ID_LEN]);
        let (target, _) = store.restored_vault_id(backup).unwrap();
        store
            .apply(vec![
                Change::Vault(
                    target,
                    Vault::new(VaultKind::Personal, "Work".to_owned(), 1).unwrap(),
                ),
                Change::RestoredVault(backup, target),
            ])
            .unwrap();
        assert!(
            !store
                .published_keyring()
                .unwrap()
                .holds_restored_vault_key()
        );
        let receipt_key = SigningKey::generate().unwrap().verifying_key();
        let state = store
            .prepare_server_pin("https://sync.example.com", receipt_key)
            .unwrap();
        let signed_up = Keyring::open(
            &store.user_key,
            state.registry.account(),
            state.registry.epoch(),
            state.registry.keyring().unwrap(),
        )
        .unwrap();
        assert!(signed_up.holds_restored_vault_key());
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::Current(b"correct horse battery")),
            })
            .unwrap();
        drop(store);
        store = unlock_with_password(&fixture.path);
        assert_eq!(store.epoch(), 1);
        assert!(
            store
                .published_keyring()
                .unwrap()
                .holds_restored_vault_key()
        );
        store.account.restored.clear();
        assert_eq!(store.restored_vault_id(backup).unwrap(), (target, false));
    }

    #[test]
    fn a_rotation_of_an_account_that_never_restored_a_vault_keeps_the_keyring_fields() {
        use crate::{BackupFile, BackupProtection, BackupUnlock};
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        store.create_vault("Work").unwrap();
        let backup_password = b"correct horse battery";
        let bytes = store
            .create_backup(BackupProtection::Password(backup_password), None)
            .unwrap();
        let contents = BackupFile::from_bytes(&bytes)
            .unwrap()
            .open(BackupUnlock::Password(backup_password))
            .unwrap();
        assert_eq!(store.restore_backup(&contents).unwrap().vaults_created, 0);
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::Current(b"correct horse battery")),
            })
            .unwrap();
        assert_eq!(store.epoch(), 1);
        assert!(
            !store
                .published_keyring()
                .unwrap()
                .holds_restored_vault_key()
        );
        let sealed = store.registry.keyring().unwrap();
        let plaintext = obsidian_crypto::decrypt(
            &store.user_key.derive(Purpose::AccountKeyring),
            &sealed.nonce,
            &WrapContext::AccountKeyring {
                account: store.registry.account(),
                epoch: store.registry.epoch(),
            }
            .aad(),
            &sealed.ciphertext,
        )
        .unwrap();
        let fields: ciborium::Value = ciborium::from_reader(plaintext.as_bytes()).unwrap();
        let names: Vec<&str> = fields
            .as_map()
            .unwrap()
            .iter()
            .map(|(name, _)| name.as_text().unwrap())
            .collect();
        assert_eq!(names, ["ask", "uek"]);
    }

    #[test]
    fn a_new_store_seals_its_identity_and_records_no_fallback_device() {
        let device_fixture = fixture();
        let device_key = FixedKey::fixed();
        let store =
            VaultStore::create(&device_fixture.path, Protection::Device(&device_key)).unwrap();
        assert!(store.account.stale.is_empty());
        assert!(!store.needs_device_enrolment());
        let password_fixture = fixture();
        let store = VaultStore::create(&password_fixture.path, password()).unwrap();
        assert!(store.account.stale.is_empty());
        assert!(!store.needs_device_enrolment());
        assert_eq!(
            store.registry.encryption_key(store.device),
            public_of(&store.encryption)
        );
        assert!(
            db::slot(&store.connection, PASSWORD_IDENTITY_SLOT)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_recovery_enrolment_at_the_device_cap_opens_read_only() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        add_devices(&mut store, crate::registry::MAX_ACTIVE_DEVICES - 1);
        drop(store);
        let before = std::fs::read(&fixture.path).unwrap();
        let mut store =
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        assert_eq!(store.vaults().len(), 1);
        assert_eq!(
            store.create_vault("Work").err(),
            Some(VaultError::NotEnrolled)
        );
        drop(store);
        assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
        unlock_with_password(&fixture.path)
            .create_vault("Work")
            .unwrap();
    }

    fn swapped_recovery_signer(
        store: &VaultStore,
        new_id: bool,
    ) -> (Registry, Keyring, Vec<Change>) {
        let other = RecoveryKey::from_key(SymmetricKey::from_bytes([7; 32])).signing_key();
        let current = store.registry.recovery().unwrap();
        let id = if new_id { [0x77; 32] } else { current.id };
        let mut registry = store.registry.clone();
        let set = registry
            .append(
                EntryKind::SetRecovery {
                    recovery: Some(Box::new(RecoveryInfo {
                        id,
                        sign: other.verifying_key(),
                        blob: current.blob,
                    })),
                },
                Signer::Device(store.device),
                &[&store.signer, &other],
            )
            .unwrap();
        let keyring = store
            .keyring
            .with_recovery(
                Some(RecoveryPublic {
                    seal: store.keyring.recovery.clone().unwrap().seal,
                    sign: other.verifying_key(),
                }),
                store.keyring.backup_auth(),
            )
            .unwrap();
        let ring = registry
            .append(
                EntryKind::Keyring {
                    keyring: keyring
                        .seal(&store.user_key, registry.account(), registry.epoch())
                        .unwrap(),
                },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
        (
            registry,
            keyring,
            vec![Change::Registry(set), Change::Registry(ring)],
        )
    }

    #[test]
    fn a_recovery_key_unlock_refuses_a_registry_that_names_another_recovery_signer() {
        for new_id in [false, true] {
            let fixture = fixture();
            let mut store = VaultStore::create(&fixture.path, password()).unwrap();
            let recovery_key = store.create_recovery_key().unwrap();
            let slot = db::slot(&store.connection, RECOVERY_SLOT).unwrap();
            let (registry, keyring, changes) = swapped_recovery_signer(&store, new_id);
            let fallback = Fallback::Recovery(
                Box::new(recovery_key.signing_key()),
                *recovery_key.recovery_id().as_bytes(),
                Box::new(recovery_key.sealing_key().unwrap().public_key()),
                crate::backup::derive_backup_auth(&recovery_key),
            );
            assert_eq!(
                check_recovery(
                    &registry,
                    &keyring,
                    store.recovery_public.as_ref(),
                    slot.as_deref(),
                    Some(&fallback),
                ),
                Err(VaultError::Tampered),
                "new id: {new_id}"
            );
            let before = std::fs::read(&fixture.path).unwrap();
            assert_eq!(
                store.apply(changes).err(),
                Some(VaultError::InvalidField),
                "new id: {new_id}"
            );
            drop(store);
            assert_eq!(std::fs::read(&fixture.path).unwrap(), before);
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).unwrap();
        }
    }

    fn planted_recovery_public(store: &VaultStore) -> Vec<Change> {
        let planted = RecoveryKey::from_key(SymmetricKey::from_bytes([6; 32]))
            .sealing_key()
            .unwrap()
            .public_key();
        let sealed = WrappedKey::seal_bytes(
            &store.user_key.derive(Purpose::KeyWrap),
            &WrapContext::RecoveryPublicKey,
            &sha256(&planted.to_bytes()),
        )
        .unwrap();
        let mut changes = vec![Change::Slot(RECOVERY_PUBLIC_SLOT, sealed.to_cbor())];
        if let Some(public) = store.keyring.recovery.clone() {
            let keyring = store
                .keyring
                .with_recovery(
                    Some(RecoveryPublic {
                        seal: planted,
                        sign: public.sign,
                    }),
                    store.keyring.backup_auth(),
                )
                .unwrap();
            changes.push(Change::Registry(
                store
                    .registry
                    .clone()
                    .append(
                        EntryKind::Keyring {
                            keyring: keyring
                                .seal(
                                    &store.user_key,
                                    store.registry.account(),
                                    store.registry.epoch(),
                                )
                                .unwrap(),
                        },
                        Signer::Device(store.device),
                        &[&store.signer],
                    )
                    .unwrap(),
            ));
        }
        changes
    }

    fn planted_backup_auth(
        store: &VaultStore,
        bogus: [u8; obsidian_crypto::KEY_LEN],
    ) -> Vec<Change> {
        let sealed = WrappedKey::seal_bytes(
            &store.user_key.derive(Purpose::KeyWrap),
            &WrapContext::BackupAuth,
            &bogus,
        )
        .unwrap();
        let keyring = store
            .keyring
            .with_recovery(store.keyring.recovery.clone(), Some(Zeroizing::new(bogus)))
            .unwrap();
        vec![
            Change::Slot(BACKUP_AUTH_SLOT, sealed.to_cbor()),
            Change::Registry(
                store
                    .registry
                    .clone()
                    .append(
                        EntryKind::Keyring {
                            keyring: keyring
                                .seal(
                                    &store.user_key,
                                    store.registry.account(),
                                    store.registry.epoch(),
                                )
                                .unwrap(),
                        },
                        Signer::Device(store.device),
                        &[&store.signer],
                    )
                    .unwrap(),
            ),
        ]
    }

    #[test]
    fn a_recovery_key_unlock_refuses_a_sealing_key_it_does_not_derive() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.apply(planted_recovery_public(&store)).unwrap();
        drop(store);
        assert!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).is_ok()
        );
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn a_recovery_key_unlock_refuses_a_backup_auth_it_does_not_derive() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store
            .apply(planted_backup_auth(
                &store,
                [0x42; obsidian_crypto::KEY_LEN],
            ))
            .unwrap();
        drop(store);
        let reopened =
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).unwrap();
        assert_eq!(
            reopened
                .reauthenticate(Unlock::RecoveryKey(&recovery_key))
                .err(),
            Some(VaultError::Tampered)
        );
        drop(reopened);
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn a_mismatched_missing_or_resealed_backup_auth_slot_is_refused() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        let auth = crate::backup::derive_backup_auth(&recovery_key);
        let original_slot = db::slot(&store.connection, BACKUP_AUTH_SLOT)
            .unwrap()
            .unwrap();
        let resealed = WrappedKey::seal_bytes(
            &store.user_key.derive(Purpose::KeyWrap),
            &WrapContext::BackupAuth,
            &auth,
        )
        .unwrap()
        .to_cbor();
        assert_ne!(resealed, original_slot);
        db::put_slot(&store.connection, BACKUP_AUTH_SLOT, &resealed).unwrap();
        drop(store);
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );
        let connection = db::open(&fixture.path).unwrap();
        db::put_slot(&connection, BACKUP_AUTH_SLOT, &original_slot).unwrap();
        drop(connection);

        let mut store = unlock_with_password(&fixture.path);
        let mismatched = WrappedKey::seal_bytes(
            &store.user_key.derive(Purpose::KeyWrap),
            &WrapContext::BackupAuth,
            &[0x99; obsidian_crypto::KEY_LEN],
        )
        .unwrap()
        .to_cbor();
        store
            .apply(vec![Change::Slot(BACKUP_AUTH_SLOT, mismatched)])
            .unwrap();
        drop(store);
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).err(),
            Some(VaultError::Tampered)
        );
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::RecoveryKey(&recovery_key)).err(),
            Some(VaultError::Tampered)
        );

        let deleted_path = fixture.directory.join("deleted.sqlite");
        let mut store = VaultStore::create(&deleted_path, password()).unwrap();
        let _ = store.create_recovery_key().unwrap();
        store
            .apply(vec![Change::DeleteSlot(BACKUP_AUTH_SLOT)])
            .unwrap();
        drop(store);
        assert_eq!(
            VaultStore::unlock(&deleted_path, Unlock::Password(b"correct horse battery")).err(),
            Some(VaultError::Tampered)
        );

        let extra_path = fixture.directory.join("extra.sqlite");
        let mut store = VaultStore::create(&extra_path, password()).unwrap();
        let extra = WrappedKey::seal_bytes(
            &store.user_key.derive(Purpose::KeyWrap),
            &WrapContext::BackupAuth,
            &[0x11; obsidian_crypto::KEY_LEN],
        )
        .unwrap()
        .to_cbor();
        store
            .apply(vec![Change::Slot(BACKUP_AUTH_SLOT, extra)])
            .unwrap();
        drop(store);
        assert_eq!(
            VaultStore::unlock(&extra_path, Unlock::Password(b"correct horse battery")).err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn a_discarded_pending_recovery_key_refuses_backups_until_it_is_displayed() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = RecoveryKey::generate().unwrap();
        store.install_pending_recovery_key(&recovery_key).unwrap();
        store.discard_pending_recovery_key().unwrap();
        assert!(store.pending_recovery_key().unwrap().is_none());
        assert!(!store.recovery_key_displayed());
        for protection in [
            crate::BackupProtection::RecoveryKey,
            crate::BackupProtection::RecoveryKeyAndPassword(b"correct horse battery"),
        ] {
            assert_eq!(
                store.create_backup(protection, None).err(),
                Some(VaultError::RecoveryKeyUnconfirmed)
            );
        }
        drop(store);
        let mut store = unlock_with_password(&fixture.path);
        assert_eq!(
            store
                .create_backup(crate::BackupProtection::RecoveryKey, None)
                .err(),
            Some(VaultError::RecoveryKeyUnconfirmed)
        );
        store.mark_recovery_key_displayed().unwrap();
        let shown = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        crate::BackupFile::from_bytes(&shown)
            .unwrap()
            .open(crate::BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
    }

    #[test]
    fn a_pending_recovery_key_installs_backup_auth_and_refuses_backups_until_confirmed() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let recovery_key = RecoveryKey::generate().unwrap();
        let expected_auth = crate::backup::derive_backup_auth(&recovery_key);
        store.install_pending_recovery_key(&recovery_key).unwrap();
        assert!(!store.recovery_key_displayed());
        assert!(store.pending_recovery_key().unwrap().is_some());
        assert_eq!(store.backup_auth(), Some(expected_auth.clone()));
        let slot_bytes = db::slot(&store.connection, BACKUP_AUTH_SLOT)
            .unwrap()
            .unwrap();
        let opened_slot = WrappedKey::from_cbor(&slot_bytes)
            .unwrap()
            .open_bytes(
                &store.user_key.derive(Purpose::KeyWrap),
                &WrapContext::BackupAuth,
            )
            .unwrap();
        assert_eq!(opened_slot, expected_auth);
        for protection in [
            crate::BackupProtection::RecoveryKey,
            crate::BackupProtection::RecoveryKeyAndPassword(b"correct horse battery"),
        ] {
            assert_eq!(
                store.create_backup(protection, None).err(),
                Some(VaultError::RecoveryKeyPending)
            );
        }
        drop(store);

        let mut store = unlock_with_password(&fixture.path);
        assert!(!store.recovery_key_displayed());
        assert_eq!(store.backup_auth(), Some(expected_auth));
        assert!(store.pending_recovery_key().unwrap().is_some());
        assert_eq!(
            store
                .create_backup(crate::BackupProtection::RecoveryKey, None)
                .err(),
            Some(VaultError::RecoveryKeyPending)
        );
        store.confirm_recovery_key().unwrap();
        let after_confirm = store
            .create_backup(crate::BackupProtection::RecoveryKey, None)
            .unwrap();
        crate::BackupFile::from_bytes(&after_confirm)
            .unwrap()
            .open(crate::BackupUnlock::RecoveryKey(&recovery_key))
            .unwrap();
        drop(store);

        let planted_path = fixture.directory.join("pending-planted.sqlite");
        let mut store = VaultStore::create(&planted_path, password()).unwrap();
        let pending_key = RecoveryKey::generate().unwrap();
        store.install_pending_recovery_key(&pending_key).unwrap();
        store
            .apply(planted_backup_auth(
                &store,
                [0x24; obsidian_crypto::KEY_LEN],
            ))
            .unwrap();
        drop(store);
        let reopened = unlock_with_password(&planted_path);
        assert_eq!(
            reopened.pending_recovery_key().err(),
            Some(VaultError::Tampered)
        );
    }

    #[test]
    fn sign_up_needs_room_for_entries_and_bytes_and_a_linked_store_does_not() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let held = db::registry(&store.connection).unwrap();
        let bytes: usize = held.iter().map(Vec::len).sum();
        let most = crate::MAX_REGISTRY_ENTRIES - crate::SIGN_UP_RESERVED_ENTRIES;
        let room = |store: &VaultStore, entries: usize, bytes: usize| {
            let tx = store.connection.unchecked_transaction().unwrap();
            for index in 0..entries {
                let len = bytes / entries + usize::from(index < bytes % entries);
                let seq = (held.len() + index) as u64;
                db::put_registry(&tx, seq, &vec![0; len]).unwrap();
            }
            let room = store.require_sign_up_room();
            tx.rollback().unwrap();
            room
        };
        let full = Err(VaultError::TooMuchHistory);
        let left = most - held.len();
        assert_eq!(room(&store, left, left), Ok(()));
        assert_eq!(room(&store, left + 1, left + 1), full);
        let spare = crate::MAX_SIGN_UP_BYTES - bytes;
        assert_eq!(room(&store, 200, spare), Ok(()));
        assert_eq!(room(&store, 200, spare + 1), full);

        let receipt_key = SigningKey::generate().unwrap().verifying_key();
        let linked = store.prepare_server_pin("https://sync.example.com", receipt_key);
        store.registry = linked.unwrap().registry;
        assert!(store.linked_server().is_some());
        assert_eq!(room(&store, left + 1, left + 1), Ok(()));
        assert_eq!(room(&store, 200, spare + 1), Ok(()));
    }

    #[test]
    fn a_pending_or_skipped_recovery_key_blocks_recovery_copies_and_re_keys() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let unconfirmed = Err(VaultError::RecoveryKeyUnconfirmed);
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        let recovery_key = RecoveryKey::generate().unwrap();
        store.install_pending_recovery_key(&recovery_key).unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        store.discard_pending_recovery_key().unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        drop(store);
        let mut store = unlock_with_password(&fixture.path);
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        assert_eq!(
            store.install_pending_recovery_key(&recovery_key).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(store.require_confirmed_recovery_key(), unconfirmed);
        drop(store);
        let other = fixture.directory.join("other.sqlite");
        let mut store = VaultStore::create(&other, password()).unwrap();
        let recovery_key = RecoveryKey::generate().unwrap();
        store.install_pending_recovery_key(&recovery_key).unwrap();
        store.confirm_recovery_key().unwrap();
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        assert_eq!(
            store.create_recovery_key().err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(store.require_confirmed_recovery_key(), Ok(()));
        drop(store);
        assert_eq!(
            unlock_with_password(&other).require_confirmed_recovery_key(),
            Ok(())
        );
    }

    fn unlock_with_password(path: &Path) -> VaultStore {
        VaultStore::unlock(path, Unlock::Password(b"correct horse battery")).unwrap()
    }

    pub(super) fn add_devices(store: &mut VaultStore, count: usize) -> Vec<DeviceId> {
        let mut registry = store.registry.clone();
        let mut changes = Vec::new();
        let mut added = Vec::new();
        for _ in 0..count {
            let device = DeviceId(crate::id::random_id().unwrap());
            let key = SigningKey::generate().unwrap();
            changes.push(Change::Registry(
                registry
                    .append(
                        EntryKind::AddDevice {
                            device,
                            key: key.verifying_key(),
                            encryption: public_of(&SymmetricKey::generate().unwrap()),
                            via: Via::Pairing,
                            browser: false,
                        },
                        Signer::Device(store.device),
                        &[&store.signer],
                    )
                    .unwrap(),
            ));
            added.push(device);
        }
        store.apply(changes).unwrap();
        added
    }

    #[test]
    fn the_account_state_is_sealed_and_bound_to_the_store() {
        let fixture = fixture();
        let store = VaultStore::create(
            &fixture.path,
            Protection::Password(b"plain test password", Argon2Profile::Constrained),
        )
        .unwrap();
        let personal = store.personal_vault();
        let sealed = db::slot(&store.connection, ACCOUNT_SLOT).unwrap().unwrap();
        for hidden in [&personal.0[..], &store.account.registry.1[..]] {
            assert!(!sealed.windows(hidden.len()).any(|window| window == hidden));
        }
        let opened = AccountState::open(&store.user_key, store.store, &sealed).unwrap();
        assert_eq!(opened, store.account);
        assert_eq!(opened.registry, store.registry.head());
        assert!(AccountState::open(&store.user_key, StoreId([0; crate::ID_LEN]), &sealed).is_err());
        let store_slot = db::slot(&store.connection, STORE_SLOT).unwrap().unwrap();
        assert_eq!(store_from_cbor(&store_slot).unwrap(), store.store);
        drop(store);
        let connection = db::open(&fixture.path).unwrap();
        let mut tampered = sealed.clone();
        let last = tampered.len() - 20;
        tampered[last] ^= 1;
        db::put_slot(&connection, ACCOUNT_SLOT, &tampered).unwrap();
        assert!(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"plain test password")).is_err()
        );
    }

    #[test]
    fn a_rolled_back_file_cannot_undo_a_revocation() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let revoked = add_devices(&mut store, 1)[0];
        drop(store);
        let rolled = fixture.directory.join("rolled.sqlite");
        std::fs::copy(&fixture.path, &rolled).unwrap();
        let mut store =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(store.anchor_warning().is_none());
        store
            .revoke_device(revoked, password_unlock(), revocation(&recovery_key))
            .unwrap();
        assert!(!store.active_devices().contains(&revoked));
        let anchored = anchor.only();
        drop(store);
        assert_eq!(
            VaultStore::unlock_anchored(&rolled, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(anchor.only(), anchored);
        let current =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(current.anchor_warning().is_none());
        assert!(!current.active_devices().contains(&revoked));
    }

    #[test]
    fn a_rolled_back_file_cannot_undo_a_recovery_key_replacement() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        let _ = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        drop(store);
        let rolled = fixture.directory.join("rolled.sqlite");
        std::fs::copy(&fixture.path, &rolled).unwrap();
        let mut store =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        let replacement = RecoveryKey::generate().unwrap();
        store
            .rotate_keys(Rotation {
                recovery: RotationRecovery::Replace(&replacement),
                device_key: None,
                password: Some(RotationPassword::Current(b"correct horse battery")),
            })
            .unwrap();
        drop(store);
        assert_eq!(
            VaultStore::unlock_anchored(&rolled, password_unlock(), anchor).err(),
            Some(VaultError::Rollback)
        );
    }

    #[test]
    fn a_missing_anchor_is_recreated_and_a_file_ahead_of_the_stamp_is_rollback() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let store = VaultStore::create(&fixture.path, password()).unwrap();
        drop(store);
        let opened =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert_eq!(opened.anchor_warning(), Some(AnchorWarning::Recreated));
        let behind = anchor.only();
        drop(opened);
        let again =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(again.anchor_warning().is_none());
        drop(again);
        let mut store =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        store
            .create_folder(store.personal_vault(), "Work", None)
            .unwrap();
        drop(store);
        let ahead = anchor.only();
        assert!(ahead.generation > behind.generation);
        anchor.replace(behind);
        assert_eq!(
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(anchor.only(), behind);
        anchor.replace(ahead);
        let mut mismatched = ahead;
        mismatched.digest[0] ^= 0xff;
        anchor.replace(mismatched);
        assert_eq!(
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(anchor.only(), mismatched);
        anchor.fail_reads(true);
        assert_eq!(
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Storage)
        );
        anchor.fail_reads(false);
        anchor.replace(ahead);
        let signing = SigningKey::generate().unwrap();
        let mut store =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        store
            .pin_server("https://sync.example.com", signing.verifying_key())
            .unwrap();
        drop(store);
        anchor.clear();
        let pinned =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(pinned.anchor_warning().is_none());
        assert_eq!(anchor.only().generation, pinned.account.generation);
    }

    #[test]
    fn an_unanchored_generation_walk_is_not_adopted() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let revoked = add_devices(&mut store, 1)[0];
        let signing = SigningKey::generate().unwrap();
        store
            .pin_server("https://sync.example.com", signing.verifying_key())
            .unwrap();
        drop(store);
        let rolled = fixture.directory.join("rolled.sqlite");
        std::fs::copy(&fixture.path, &rolled).unwrap();
        let mut store =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        store
            .revoke_device(revoked, password_unlock(), revocation(&recovery_key))
            .unwrap();
        assert!(!store.active_devices().contains(&revoked));
        let honest = store.account.generation;
        let anchored = anchor.only();
        drop(store);
        assert_eq!(
            VaultStore::unlock_anchored(&rolled, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(anchor.only(), anchored);
        let mut walked = VaultStore::unlock(&rolled, password_unlock()).unwrap();
        while walked.account.generation <= honest {
            let name = format!("Walk{}", walked.account.generation);
            walked
                .create_folder(walked.personal_vault(), &name, None)
                .unwrap();
        }
        assert!(walked.account.generation > honest);
        assert!(walked.active_devices().contains(&revoked));
        drop(walked);
        assert_eq!(
            VaultStore::unlock_anchored(&rolled, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(anchor.only(), anchored);
        let current =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(current.anchor_warning().is_none());
        assert!(!current.active_devices().contains(&revoked));
        assert_eq!(anchor.only(), anchored);
    }

    #[test]
    fn a_failed_publish_is_retried_without_adopting_another_file() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        let stamped = anchor.only();
        let fork = fixture.directory.join("fork.sqlite");
        std::fs::copy(&fixture.path, &fork).unwrap();
        anchor.fail_writes(true);
        assert_eq!(
            store
                .create_folder(store.personal_vault(), "Work", None)
                .err(),
            Some(VaultError::Storage)
        );
        let owed = store.account.generation;
        assert_eq!(owed, stamped.generation);
        assert_eq!(anchor.only(), stamped);
        drop(store);
        let mut walked = VaultStore::unlock(&fork, password_unlock()).unwrap();
        while walked.account.generation <= owed {
            let name = format!("Walk{}", walked.account.generation);
            walked
                .create_folder(walked.personal_vault(), &name, None)
                .unwrap();
        }
        drop(walked);
        anchor.fail_writes(false);
        assert_eq!(
            VaultStore::unlock_anchored(&fork, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        assert_eq!(anchor.only(), stamped);
        let opened =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert_eq!(opened.account.generation, owed);
        assert_eq!(anchor.only().generation, owed);
        assert!(opened.anchor_warning().is_none());
    }

    #[test]
    fn a_device_slot_removal_stopped_before_its_commit_leaves_every_unlock_method() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let device_key = FixedKey::fixed();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store
            .set_device_key(&device_key, Some(password_unlock()))
            .unwrap();
        let device = store.device_id();
        let credentials = || [password_unlock(), Unlock::RecoveryKey(&recovery_key)];
        anchor.fail_writes(true);
        for credential in credentials() {
            assert_eq!(
                store.remove_device_key(&credential).err(),
                Some(VaultError::Storage)
            );
            assert_eq!(store.device_id(), device);
        }
        drop(store);
        anchor.fail_writes(false);
        for unlock in credentials()
            .into_iter()
            .chain([Unlock::Device(&device_key)])
        {
            VaultStore::unlock_anchored(&fixture.path, unlock, anchor.clone()).unwrap();
        }
        let mut store =
            VaultStore::unlock_anchored(&fixture.path, Unlock::Device(&device_key), anchor)
                .unwrap();
        assert_eq!(store.device_id(), device);
        store.remove_device_key(&password_unlock()).unwrap();
    }

    #[test]
    fn finish_on_unlock_leaves_the_rotation_pending_after_a_failed_anchor_write() {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        let recovery_key = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
        let revoked = add_devices(&mut store, 1)[0];
        let signing = SigningKey::generate().unwrap();
        store
            .pin_server("https://sync.example.com", signing.verifying_key())
            .unwrap();
        let prepared = fixture.directory.join("prepared.sqlite");
        assert_eq!(
            store
                .rotate_with(&revocation(&recovery_key), Some(revoked), None, |stage| {
                    if stage == super::rotation::Stage::Prepared {
                        std::fs::copy(&fixture.path, &prepared).unwrap();
                        Err(VaultError::Storage)
                    } else {
                        Ok(())
                    }
                },)
                .err(),
            Some(VaultError::Storage)
        );
        assert!(store.active_devices().contains(&revoked));
        assert!(store.rotation_pending().unwrap());
        assert!(store.revocation_unfinished().unwrap());
        assert!(store.pending_recovery_key().unwrap().is_none());
        let prepared_stamp = anchor.only();
        drop(store);
        anchor.fail_writes(true);
        let unfinished =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(unfinished.rotation_pending().unwrap());
        assert!(unfinished.revocation_unfinished().unwrap());
        assert!(unfinished.active_devices().contains(&revoked));
        drop(unfinished);
        assert_eq!(anchor.only(), prepared_stamp);
        let recovered = VaultStore::unlock_anchored(
            &prepared,
            Unlock::RecoveryKey(&recovery_key),
            anchor.clone(),
        )
        .unwrap();
        assert!(recovered.active_devices().contains(&revoked));
        assert!(recovered.is_read_only());
        assert!(recovered.anchor_warning().is_none());
        assert_eq!(anchor.only(), prepared_stamp);
        drop(recovered);
        anchor.fail_writes(false);
        let mut finished =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(!finished.active_devices().contains(&revoked));
        assert!(!finished.rotation_pending().unwrap());
        assert!(anchor.only().generation > prepared_stamp.generation);
        let replacement = finished.pending_recovery_key().unwrap().unwrap();
        assert!(replacement.encode() != recovery_key.encode());
        assert!(!finished.recovery_key_displayed());
        assert!(!finished.revocation_unfinished().unwrap());
        assert!(finished.sync_state().is_ok());
        finished
            .confirm_recovery_key_with(Unlock::Password(b"correct horse battery"))
            .unwrap();
        drop(finished);
        assert!(
            VaultStore::unlock_anchored(
                &fixture.path,
                Unlock::RecoveryKey(&replacement),
                anchor.clone(),
            )
            .is_ok()
        );
        assert_eq!(
            VaultStore::unlock_anchored(
                &prepared,
                Unlock::RecoveryKey(&recovery_key),
                anchor.clone(),
            )
            .err(),
            Some(VaultError::Rollback)
        );
        assert!(anchor.only().generation > prepared_stamp.generation);
    }

    struct Interrupted {
        fixture: Fixture,
        anchor: Arc<MemoryAnchor>,
        older: std::path::PathBuf,
        previous: std::path::PathBuf,
        before: u64,
        after: u64,
    }

    fn interrupted_write(
        setup: impl FnOnce(&mut VaultStore),
        write: impl FnOnce(&mut VaultStore, &Arc<MemoryAnchor>) -> Result<(), VaultError>,
    ) -> Interrupted {
        let fixture = fixture();
        let anchor = MemoryAnchor::new();
        let mut store =
            VaultStore::create_anchored(&fixture.path, password(), anchor.clone()).unwrap();
        setup(&mut store);
        store
            .create_folder(store.personal_vault(), "Older", None)
            .unwrap();
        let older = fixture.directory.join("older.sqlite");
        std::fs::copy(&fixture.path, &older).unwrap();
        store
            .create_folder(store.personal_vault(), "Before", None)
            .unwrap();
        let previous = fixture.directory.join("previous.sqlite");
        std::fs::copy(&fixture.path, &previous).unwrap();
        let before = store.account.generation;
        assert_eq!(write(&mut store, &anchor).err(), Some(VaultError::Storage));
        let after = store.account.generation;
        drop(store);
        anchor.fail_writes(false);
        Interrupted {
            fixture,
            anchor,
            older,
            previous,
            before,
            after,
        }
    }

    fn unlocks_after_every_anchor_write_failed(interrupted: Interrupted) {
        let Interrupted {
            fixture,
            anchor,
            older,
            ..
        } = interrupted;
        assert_eq!(
            VaultStore::unlock_anchored(&older, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        let mut opened =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(opened.anchor_warning().is_none());
        assert_eq!(
            anchor.only(),
            AnchorStamp {
                generation: opened.account.generation,
                digest: opened.account_digest().unwrap(),
            }
        );
        opened
            .create_folder(opened.personal_vault(), "Later", None)
            .unwrap();
        assert_eq!(anchor.only().generation, opened.account.generation);
        drop(opened);
        assert_eq!(
            VaultStore::unlock_anchored(&older, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
    }

    fn unlocks_after_a_crash_between_commit_and_anchor_write(interrupted: Interrupted) {
        let Interrupted {
            fixture,
            anchor,
            older,
            previous,
            before,
            after,
        } = interrupted;
        assert!(after > before);
        assert_eq!(
            VaultStore::unlock_anchored(&older, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        let fork = fixture.directory.join("fork.sqlite");
        std::fs::copy(&previous, &fork).unwrap();
        let mut walked = VaultStore::unlock(&fork, password_unlock()).unwrap();
        walked
            .create_folder(walked.personal_vault(), "Fork", None)
            .unwrap();
        assert_eq!(walked.account.generation, before + 1);
        drop(walked);
        let pending = anchor.only();
        for _ in 0..2 {
            assert_eq!(
                VaultStore::unlock_anchored(&fork, password_unlock(), anchor.clone()).err(),
                Some(VaultError::Rollback)
            );
            assert_eq!(anchor.only(), pending);
            let mut walked = VaultStore::unlock(&fork, password_unlock()).unwrap();
            walked
                .create_folder(walked.personal_vault(), "Further", None)
                .unwrap();
        }
        let opened =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(opened.anchor_warning().is_none());
        assert_eq!(opened.account.generation, after);
        assert_eq!(
            anchor.only(),
            AnchorStamp {
                generation: after,
                digest: opened.account_digest().unwrap(),
            }
        );
        drop(opened);
        for rolled in [&previous, &older, &fork] {
            assert_eq!(
                VaultStore::unlock_anchored(rolled, password_unlock(), anchor.clone()).err(),
                Some(VaultError::Rollback)
            );
        }
        let mut again =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        again
            .create_folder(again.personal_vault(), "Later", None)
            .unwrap();
        assert_eq!(anchor.only().generation, after + 1);
    }

    fn unprepared(_: &mut VaultStore) {}

    fn folder_write(store: &mut VaultStore) -> Result<(), VaultError> {
        store
            .create_folder(store.personal_vault(), "Work", None)
            .map(drop)
    }

    fn rotation_write(
        store: &mut VaultStore,
        anchor: &Arc<MemoryAnchor>,
        lose: impl Fn(&MemoryAnchor),
    ) -> Result<(), VaultError> {
        let replacement = RecoveryKey::generate().unwrap();
        store.rotate_with(
            &Rotation {
                recovery: RotationRecovery::Replace(&replacement),
                device_key: None,
                password: Some(RotationPassword::Current(b"correct horse battery")),
            },
            None,
            None,
            |stage| {
                if stage == super::rotation::Stage::Prepared {
                    lose(anchor);
                }
                Ok(())
            },
        )
    }

    fn recovery_ready(store: &mut VaultStore) {
        let _ = store.create_recovery_key().unwrap();
        store.mark_recovery_key_displayed().unwrap();
    }

    fn sync_server() -> SigningKey {
        SigningKey::generate().unwrap()
    }

    fn sync_write(
        store: &mut VaultStore,
        key: &SigningKey,
        anchor: &MemoryAnchor,
        lose: impl Fn(&MemoryAnchor),
    ) -> Result<(), VaultError> {
        let mut state = store.sync_checkpoint().unwrap();
        let receipt = crate::Receipt::sign(
            key,
            "https://example.test",
            state.account(),
            state.device(),
            [0; crate::JTI_LEN],
            unix_now_ms().unwrap(),
            state.registry_head(),
            Vec::new(),
        )
        .unwrap()
        .to_cbor();
        lose(anchor);
        store.persist_sync(&mut state, &receipt, SyncScope::Registration)
    }

    fn every_write_lost(anchor: &MemoryAnchor) {
        anchor.fail_writes(true);
    }

    fn catch_up_lost(anchor: &MemoryAnchor) {
        anchor.fail_writes_after(1);
    }

    #[test]
    fn a_failed_anchor_write_on_an_edit_leaves_a_store_that_unlocks() {
        unlocks_after_every_anchor_write_failed(interrupted_write(unprepared, |store, anchor| {
            every_write_lost(anchor);
            folder_write(store)
        }));
    }

    #[test]
    fn a_crash_between_commit_and_anchor_write_on_an_edit_still_unlocks() {
        unlocks_after_a_crash_between_commit_and_anchor_write(interrupted_write(
            unprepared,
            |store, anchor| {
                catch_up_lost(anchor);
                folder_write(store)
            },
        ));
    }

    #[test]
    fn a_failed_anchor_write_on_a_rotation_leaves_a_store_that_unlocks() {
        unlocks_after_every_anchor_write_failed(interrupted_write(
            recovery_ready,
            |store, anchor| rotation_write(store, anchor, every_write_lost),
        ));
    }

    #[test]
    fn a_crash_between_commit_and_anchor_write_on_a_rotation_still_unlocks() {
        unlocks_after_a_crash_between_commit_and_anchor_write(interrupted_write(
            recovery_ready,
            |store, anchor| rotation_write(store, anchor, catch_up_lost),
        ));
    }

    #[test]
    fn a_failed_anchor_write_on_a_sync_leaves_a_store_that_unlocks() {
        let key = sync_server();
        unlocks_after_every_anchor_write_failed(interrupted_write(
            |store| {
                store
                    .pin_server("https://example.test", key.verifying_key())
                    .unwrap();
            },
            |store, anchor| sync_write(store, &key, anchor, every_write_lost),
        ));
    }

    #[test]
    fn a_crash_between_commit_and_anchor_write_on_a_sync_still_unlocks() {
        let key = sync_server();
        unlocks_after_a_crash_between_commit_and_anchor_write(interrupted_write(
            |store| {
                store
                    .pin_server("https://example.test", key.verifying_key())
                    .unwrap();
            },
            |store, anchor| sync_write(store, &key, anchor, catch_up_lost),
        ));
    }

    #[test]
    fn a_crash_after_the_announcement_before_the_commit_still_unlocks() {
        let Interrupted {
            fixture,
            anchor,
            older,
            previous,
            before,
            ..
        } = interrupted_write(unprepared, |store, anchor| {
            catch_up_lost(anchor);
            folder_write(store)
        });
        let abandoned = fixture.directory.join("abandoned.sqlite");
        std::fs::copy(&fixture.path, &abandoned).unwrap();
        std::fs::copy(&previous, &fixture.path).unwrap();
        let pending = anchor.only();
        assert_eq!(pending.generation, before + 1);
        assert_eq!(
            VaultStore::unlock_anchored(&older, password_unlock(), anchor.clone()).err(),
            Some(VaultError::Rollback)
        );
        let mut opened =
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).unwrap();
        assert!(opened.anchor_warning().is_none());
        assert_eq!(opened.account.generation, before);
        assert_eq!(anchor.only(), pending);
        opened
            .create_folder(opened.personal_vault(), "Later", None)
            .unwrap();
        assert_eq!(
            anchor.only(),
            AnchorStamp {
                generation: before + 1,
                digest: opened.account_digest().unwrap(),
            }
        );
        drop(opened);
        for rolled in [&previous, &abandoned] {
            assert_eq!(
                VaultStore::unlock_anchored(rolled, password_unlock(), anchor.clone()).err(),
                Some(VaultError::Rollback)
            );
        }
        assert!(
            VaultStore::unlock_anchored(&fixture.path, password_unlock(), anchor.clone()).is_ok()
        );
    }

    fn password_unlock() -> Unlock<'static> {
        Unlock::Password(b"correct horse battery")
    }

    fn revocation(recovery_key: &RecoveryKey) -> Rotation<'_> {
        Rotation {
            recovery: RotationRecovery::Entered(recovery_key),
            device_key: None,
            password: Some(RotationPassword::Current(b"correct horse battery")),
        }
    }

    struct MemoryAnchor {
        stamps: std::sync::Mutex<std::collections::BTreeMap<StoreId, AnchorStamp>>,
        reads_fail: std::sync::atomic::AtomicBool,
        writes_fail: std::sync::atomic::AtomicBool,
        writes_left: std::sync::Mutex<Option<usize>>,
    }

    impl MemoryAnchor {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                stamps: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                reads_fail: std::sync::atomic::AtomicBool::new(false),
                writes_fail: std::sync::atomic::AtomicBool::new(false),
                writes_left: std::sync::Mutex::new(None),
            })
        }

        fn only(&self) -> AnchorStamp {
            let stamps = self.stamps.lock().unwrap();
            assert_eq!(stamps.len(), 1);
            *stamps.values().next().unwrap()
        }

        fn replace(&self, stamp: AnchorStamp) {
            let mut stamps = self.stamps.lock().unwrap();
            let store = *stamps.keys().next().unwrap();
            stamps.insert(store, stamp);
        }

        fn clear(&self) {
            self.stamps.lock().unwrap().clear();
        }

        fn fail_reads(&self, fail: bool) {
            self.reads_fail
                .store(fail, std::sync::atomic::Ordering::SeqCst);
        }

        fn fail_writes(&self, fail: bool) {
            self.writes_fail
                .store(fail, std::sync::atomic::Ordering::SeqCst);
            *self.writes_left.lock().unwrap() = None;
        }

        fn fail_writes_after(&self, writes: usize) {
            *self.writes_left.lock().unwrap() = Some(writes);
        }
    }

    impl FreshnessAnchor for MemoryAnchor {
        fn read(&self, store: StoreId) -> Result<Option<AnchorStamp>, VaultError> {
            if self.reads_fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(VaultError::Storage);
            }
            Ok(self.stamps.lock().unwrap().get(&store).copied())
        }

        fn write(
            &self,
            store: StoreId,
            generation: u64,
            digest: [u8; obsidian_crypto::KEY_LEN],
        ) -> Result<(), VaultError> {
            if self.writes_fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(VaultError::Storage);
            }
            if let Some(left) = self.writes_left.lock().unwrap().as_mut() {
                if *left == 0 {
                    return Err(VaultError::Storage);
                }
                *left -= 1;
            }
            self.stamps
                .lock()
                .unwrap()
                .insert(store, AnchorStamp { generation, digest });
            Ok(())
        }
    }

    #[test]
    #[ignore]
    fn a_write_to_a_full_vault_costs() {
        let fixture = fixture();
        let mut store = VaultStore::create(&fixture.path, password()).unwrap();
        let personal = store.personal_vault();
        let changes = (0..crate::MAX_VAULT_ITEMS)
            .map(|index| {
                let otp = obsidian_otp::OtpUri::parse(&format!(
                    "otpauth://totp/Bulk:user{index}?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bulk"
                ))
                .unwrap();
                Change::Item(
                    personal,
                    ItemId(crate::id::random_id().unwrap()),
                    Box::new(Record::new(crate::otp_item(&otp).unwrap(), 0)),
                )
            })
            .collect();
        let started = std::time::Instant::now();
        store.apply(changes).unwrap();
        println!("one apply with 10000 entries: {:?}", started.elapsed());
        let started = std::time::Instant::now();
        store.rename_vault(personal, "Renamed").unwrap();
        println!("rename on a full vault: {:?}", started.elapsed());
        drop(store);
        let started = std::time::Instant::now();
        drop(
            VaultStore::unlock(&fixture.path, Unlock::Password(b"correct horse battery")).unwrap(),
        );
        println!("unlock of a full vault: {:?}", started.elapsed());
    }

    #[test]
    fn a_root_slot_that_names_another_account_is_refused() {
        let fixture = fixture();
        std::fs::create_dir_all(&fixture.directory).unwrap();
        let key = obsidian_account::SecretKey::from_bytes([0x31; 16]);
        let credential = AccountCredential {
            secret_key: &key,
            password: "correct horse battery staple",
        };
        let profile = Argon2Profile::Constrained;
        let mut store =
            VaultStore::create(&fixture.path, Protection::Account(credential, profile)).unwrap();
        let named = |store: &VaultStore, account| {
            let epoch = store.registry.epoch();
            let (slot, identity_key) =
                account_root_slot(account, epoch, &store.user_key, credential, profile).unwrap();
            let identity = password_identity_slot(&identity_key, store.store, store.parts());
            vec![slot, identity.unwrap()]
        };
        let own = named(&store, store.registry.account());
        let other = named(&store, AccountId([0x5a; 16]));
        store.apply(own).unwrap();
        assert_eq!(store.reauthenticate(Unlock::Account(credential)), Ok(()));
        store.apply(other).unwrap();
        let refused = Some(VaultError::Tampered);
        assert_eq!(
            store.reauthenticate(Unlock::Account(credential)).err(),
            refused
        );
        drop(store);
        assert_eq!(
            VaultStore::unlock(&fixture.path, Unlock::Account(credential)).err(),
            refused
        );
    }
}
