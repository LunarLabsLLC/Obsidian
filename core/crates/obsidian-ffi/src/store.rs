mod auth;
mod devices;
mod hosted;
mod items;
mod key_change;
mod organizations;
mod pairing;
mod releases;
mod security;
mod sync;

pub use devices::{DeviceJoin, DeviceView};
pub use hosted::{HostedAccount, HostedSignIn, built_in_server_url};
pub use items::{ItemFieldView, ItemSummary, ItemView, LoginInput, OpenedLogin};
pub use organizations::{HandoverState, OrganizationHandover};
pub use pairing::{PairedAccount, PairingOffer, PairingScan, pairing_accept, pairing_offer};
pub use security::{
    BreachConsentState, BreachCoverageView, BreachFindingView, BreachOutcome, BreachPlanView,
    BreachRunView, FlaggedItemView, SecurityCheck, SecurityEntryView, SecurityFindingView,
    SecurityReportView, SecurityReportWithBreachView,
};
pub use sync::{
    CheckedServer, SyncBreachSource, SyncMethod, SyncNowOutcome, SyncRequest, SyncResponse,
    SyncServerInfo, SyncSignupMode, SyncStatus, SyncTransport, SyncTransportError, VaultSyncStatus,
    check_server, sync_server_info,
};

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use sync::sync_status_of;

use data_encoding::HEXLOWER;
use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::{Argon2Profile, DeviceWrappingKey, RecoveryKey};
use obsidian_model::is_valid_display_text;
use obsidian_otp::MAX_TEXT_LEN;
use obsidian_vault::{
    AccountCredential, BackupContents, BackupFile, BackupOpenError, DeviceLabel, FieldTagger,
    ID_LEN, ItemId, ListedDevice, Protection, RestoreReport, Rotation, RotationPassword,
    RotationRecovery, Unlock, Vault, VaultError, VaultId, VaultKind, VaultStore, Via,
};

use crate::anchor::{AnchorWarning, FreshnessAnchor, PlatformAnchor};
use crate::device::PlatformKey;
use crate::{
    AccountCreated, AccountDeletionStatusView, AccountSignUpResult, BackupInfo, Credential,
    DeviceKey, EmergencyRequestView, FolderView, NewProtection, ObsidianError, PasswordProfile,
    PasswordStrength, ProtectionLevel, RecoveryClaimView, RecoveryKeyDisplay, RestoreItemView,
    RestoreOutcome, RestorePreview, RestoreSummary, SecretBytes, SignInBehind, SignInReplaced,
    UnlockMethods, VaultIcon, VaultView,
};

struct Session {
    store: VaultStore,
    fields: FieldTagger,
    generation: u64,
    protection: Option<ProtectionLevel>,
    new_recovery_key: Option<RecoveryKey>,
    pending_recovery_key: Option<RecoveryKey>,
    pending_restore: Option<PendingRestore>,
    restore_request: Option<u64>,
    listed_recoveries: BTreeSet<[u8; ID_LEN]>,
}

struct PendingRestore {
    ticket: String,
    created: u64,
    contents: BackupContents,
    preview: Option<obsidian_vault::RestorePreview>,
    failed_apply: Option<ObsidianError>,
}

impl Session {
    fn new(store: VaultStore, protection: Option<ProtectionLevel>) -> Result<Self, ObsidianError> {
        Ok(Self {
            store,
            fields: FieldTagger::new()?,
            generation: 0,
            protection,
            new_recovery_key: None,
            pending_recovery_key: None,
            pending_restore: None,
            restore_request: None,
            listed_recoveries: BTreeSet::new(),
        })
    }
}

struct Reads {
    vaults: Vec<VaultView>,
    account_name: Option<String>,
    folders: BTreeMap<String, Vec<FolderView>>,
    sync: SyncStatus,
}

enum State {
    Locked,
    Opening(u64),
    Open(Box<Session>),
    Busy(u64, Option<Box<Reads>>),
    Cancelled(u64),
}

#[derive(uniffi::Object)]
pub struct ObsidianStore {
    path: PathBuf,
    state: Mutex<State>,
    anchor: Mutex<Option<Arc<PlatformAnchor>>>,
    device_name: Mutex<Option<(String, i32)>>,
    breach_run: Mutex<()>,
    unlocked: AtomicBool,
    tickets: AtomicU64,
}

#[uniffi::export]
impl ObsidianStore {
    #[uniffi::constructor]
    pub fn new(path: String) -> Arc<Self> {
        Arc::new(Self {
            path: PathBuf::from(path),
            state: Mutex::new(State::Locked),
            anchor: Mutex::new(None),
            device_name: Mutex::new(None),
            breach_run: Mutex::new(()),
            unlocked: AtomicBool::new(false),
            tickets: AtomicU64::new(0),
        })
    }

    pub fn bind_anchor(&self, anchor: Arc<dyn FreshnessAnchor>) -> Result<(), ObsidianError> {
        let state = self.state();
        if !matches!(*state, State::Locked) {
            return Err(ObsidianError::AlreadyUnlocked);
        }
        *self
            .anchor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(PlatformAnchor::new(anchor));
        Ok(())
    }

    pub fn anchor_warning(&self) -> Result<Option<AnchorWarning>, ObsidianError> {
        self.with(|session| Ok(session.store.anchor_warning().map(AnchorWarning::from)))
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn account_id(&self) -> Result<Option<String>, ObsidianError> {
        Ok(VaultStore::account_id(&self.path)?.map(|id| hex(&id.0)))
    }

    pub fn create_account(
        &self,
        password: SecretBytes,
        profile: PasswordProfile,
    ) -> Result<AccountCreated, ObsidianError> {
        let mut created_account: Option<AccountCreated> = None;
        self.open_with(true, |_| {
            let password_text = password.text()?;
            let secret_key = SecretKey::generate().map_err(|_| ObsidianError::Internal)?;
            let store = self.new_store(Protection::Account(
                AccountCredential {
                    secret_key: &secret_key,
                    password: password_text,
                },
                argon2(profile),
            ))?;
            let mut created = NewStore(Some(store));
            let account = VaultStore::account_id(&self.path)?.ok_or(ObsidianError::Internal)?;
            let encoded = secret_key.encode(account);
            let recovery_key = RecoveryKey::generate()?;
            if let Some(store) = created.0.as_mut() {
                store.install_pending_recovery_key(&recovery_key)?;
            }
            let Some(store) = created.0.take() else {
                return Err(ObsidianError::Internal);
            };
            let mut session = Session::new(store, None)?;
            session.new_recovery_key = Some(recovery_key);
            created_account = Some(AccountCreated {
                account_id: hex(&account.0),
                secret_key: SecretBytes::from(encoded.as_bytes().to_vec()),
            });
            Ok(session)
        })?;
        created_account.ok_or(ObsidianError::Internal)
    }

    pub fn sign_up_server(
        &self,
        server_url: String,
        email: Option<String>,
        secret_key: SecretBytes,
        password: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<AccountSignUpResult, ObsidianError> {
        auth::sign_up(
            self, server_url, email, secret_key, password, transport, None,
        )
    }

    pub fn sign_in_server(
        &self,
        server_url: String,
        account_id: String,
        secret_key: SecretBytes,
        password: SecretBytes,
        profile: PasswordProfile,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<String, ObsidianError> {
        auth::sign_in(
            self,
            server_url,
            AccountId::parse(&account_id).ok_or(ObsidianError::InvalidInput)?,
            secret_key,
            password,
            profile,
            transport,
            None,
        )
    }

    pub fn account_deletion_status(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<AccountDeletionStatusView, ObsidianError> {
        auth::account_deletion_status(self, transport)
    }

    pub fn schedule_account_deletion(
        &self,
        secret_key: SecretBytes,
        password: SecretBytes,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<AccountDeletionStatusView, ObsidianError> {
        auth::schedule_account_deletion(self, secret_key, password, transport)
    }

    pub fn cancel_account_deletion(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        auth::cancel_account_deletion(self, transport)
    }

    pub fn unlock_methods(&self) -> Result<UnlockMethods, ObsidianError> {
        let methods = VaultStore::unlock_methods(&self.path)?;
        Ok(UnlockMethods {
            device_key: methods.device,
            recovery_key: methods.recovery_key,
            password: methods.password,
        })
    }

    pub fn create(&self, protection: NewProtection) -> Result<(), ObsidianError> {
        self.create_with(protection, true, |store, recovery_key| {
            store.install_recovery_key(recovery_key, false)
        })
    }

    pub fn create_with_pending_recovery_key(
        &self,
        protection: NewProtection,
    ) -> Result<(), ObsidianError> {
        self.create_with(protection, false, |store, recovery_key| {
            store.install_pending_recovery_key(recovery_key)
        })
    }

    pub fn pending_new_recovery_key(
        &self,
    ) -> Result<Option<Arc<RecoveryKeyDisplay>>, ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .pending_recovery_key()?
                .map(|recovery_key| RecoveryKeyDisplay::of(&recovery_key)))
        })
    }

    pub fn finish_new_recovery_key(&self, saved: bool) -> Result<(), ObsidianError> {
        self.with(|session| {
            if saved {
                session.store.confirm_recovery_key()?;
            } else {
                session.store.discard_pending_recovery_key()?;
            }
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn confirm_new_recovery_key(&self, password: SecretBytes) -> Result<(), ObsidianError> {
        self.with(|session| {
            if !session.store.has_master_password()? {
                return Err(ObsidianError::NoMasterPassword);
            }
            session
                .store
                .confirm_recovery_key_with(Unlock::Password(password.bytes()))?;
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn confirm_new_recovery_key_by_typing_it(
        &self,
        recovery_key: SecretBytes,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            let typed = recovery(&recovery_key)?;
            session
                .store
                .confirm_recovery_key_with(Unlock::RecoveryKey(&typed))?;
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn confirm_new_recovery_kit(
        &self,
        recovery_key: SecretBytes,
        secret_key: SecretBytes,
        password: SecretBytes,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            let typed = recovery(&recovery_key)?;
            let credential = Credential::Account {
                secret_key,
                password,
            };
            with_credential(&self.path, credential, |unlock| {
                session.store.confirm_typed_recovery_key(&typed, unlock)
            })?;
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn take_new_recovery_key(&self) -> Result<Option<Arc<RecoveryKeyDisplay>>, ObsidianError> {
        self.with(|session| {
            let Some(recovery_key) = session.new_recovery_key.take() else {
                return Ok(None);
            };
            if let Err(error) = session.store.mark_recovery_key_displayed() {
                session.new_recovery_key = Some(recovery_key);
                return Err(error.into());
            }
            Ok(Some(RecoveryKeyDisplay::of(&recovery_key)))
        })
    }

    pub fn recovery_key_displayed(&self) -> Result<bool, ObsidianError> {
        self.with(|session| Ok(session.store.recovery_key_displayed()))
    }

    pub fn unlock(&self, credential: Credential) -> Result<(), ObsidianError> {
        self.open_with(false, |_| {
            let (store, protection) =
                with_credential(&self.path, credential, |unlock| self.open_store(unlock))?;
            Session::new(store, protection)
        })
    }

    pub fn lock(&self) {
        self.close(&mut self.state());
    }

    pub fn is_locked(&self) -> bool {
        !self.unlocked.load(Ordering::SeqCst) || self.state.is_poisoned()
    }

    pub fn unlock_generation(&self) -> Result<u64, ObsidianError> {
        self.with(|session| Ok(session.generation))
    }

    pub fn needs_device_enrolment(&self) -> Result<bool, ObsidianError> {
        self.with(|session| Ok(session.store.needs_device_enrolment()))
    }

    pub fn device_protection(&self) -> Result<Option<ProtectionLevel>, ObsidianError> {
        self.with(|session| Ok(session.protection))
    }

    pub fn enrol_device(
        &self,
        key: DeviceKey,
        credential: Option<Credential>,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            let platform = PlatformKey::new(&key);
            let store = &mut session.store;
            let linked = store.identity_needs_sync(!store.needs_device_enrolment())?;
            let enrol = |store: &mut VaultStore, unlock: Option<Unlock<'_>>| match (
                linked,
                transport.as_deref(),
            ) {
                (true, Some(transport)) => {
                    let via = Unlock::enrolment_via(unlock.as_ref());
                    let proven = store.prove_enrolment(unlock)?;
                    if let Some(proven) = &proven {
                        store.hold_identity_key(proven);
                    }
                    self.over_sync(store, transport, |sync, client, store| {
                        sync.rotate_identity_then(client, store, via, |store| {
                            store.with_landed_identity(|store| {
                                store.set_proven_device_key(&platform, proven)
                            })
                        })
                    })
                }
                _ => Ok(store.set_device_key(&platform, unlock)?),
            };
            let enrolled = match credential {
                Some(credential) => {
                    require_hardware(session, &credential)?;
                    with_credential(&self.path, credential, |unlock| {
                        enrol(&mut session.store, Some(unlock))
                    })
                    .map(|_| ())
                }
                None => enrol(&mut session.store, None),
            };
            enrolled.map_err(|error| match platform.failure() {
                Some(reason) => ObsidianError::DeviceKey { reason },
                None => error,
            })?;
            session.protection = Some(platform.protection_level());
            Ok(())
        })
    }

    pub fn remove_device(
        &self,
        credential: Credential,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            let store = &mut session.store;
            with_credential(&self.path, credential, |unlock| {
                match (store.remove_device_key(&unlock), transport.as_deref()) {
                    (Err(VaultError::RotationRequired), Some(transport)) => {
                        self.over_sync(store, transport, |sync, client, store| {
                            sync.rotate_identity_then(
                                client,
                                store,
                                Via::PasswordCredential,
                                |store| {
                                    store.with_landed_identity(|store| {
                                        store.remove_device_key(&unlock)
                                    })
                                },
                            )
                        })
                    }
                    (Err(VaultError::RotationRequired), None) => Err(ObsidianError::SyncRequired),
                    (removed, _) => Ok(removed?),
                }
            })?;
            session.protection = None;
            Ok(())
        })
    }

    pub fn replace_recovery_key(
        &self,
        credential: Credential,
    ) -> Result<Arc<RecoveryKeyDisplay>, ObsidianError> {
        self.with_released(|session| {
            reauthenticate(&self.path, session, credential)?;
            let recovery_key = RecoveryKey::generate().map_err(ObsidianError::from)?;
            let display = RecoveryKeyDisplay::of(&recovery_key);
            session.pending_recovery_key = Some(recovery_key);
            Ok(display)
        })
    }

    pub fn confirm_recovery_key(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            if session.pending_recovery_key.is_some() {
                key_change::require_master_password(&session.store, password.is_some())?;
            }
            let recovery_key = session
                .pending_recovery_key
                .take()
                .ok_or(ObsidianError::NoPendingRecoveryKey)?;
            let platform = key.as_ref().map(PlatformKey::new);
            let rotated = session.store.rotate_keys(Rotation {
                recovery: RotationRecovery::Replace(&recovery_key),
                device_key: platform
                    .as_ref()
                    .map(|platform| platform as &dyn DeviceWrappingKey),
                password: password
                    .as_ref()
                    .map(|password| RotationPassword::Current(password.bytes())),
            });
            if let Err(error) = rotated {
                session.pending_recovery_key = Some(recovery_key);
                return Err(match platform.as_ref().and_then(PlatformKey::failure) {
                    Some(reason) => ObsidianError::DeviceKey { reason },
                    None => error.into(),
                });
            }
            session.new_recovery_key = None;
            Ok(())
        })
    }

    pub fn rotation_pending(&self) -> Result<bool, ObsidianError> {
        self.with(|session| Ok(session.store.rotation_pending()?))
    }

    pub fn revocation_unfinished(&self) -> Result<bool, ObsidianError> {
        self.with(|session| Ok(session.store.revocation_unfinished()?))
    }

    pub fn recovery_key_change_unfinished(&self) -> Result<bool, ObsidianError> {
        self.with(|session| Ok(session.store.pending_epoch_replaces_recovery_key()?))
    }

    pub fn unfinished_device_removal(&self) -> Result<Option<String>, ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .unfinished_revocation()?
                .map(|device| hex(&device.0)))
        })
    }

    pub fn dismiss_unfinished_device_removal(&self) -> Result<(), ObsidianError> {
        self.with(|session| Ok(session.store.dismiss_unfinished_revocation()?))
    }

    pub fn sign_in_behind(&self) -> Result<Option<SignInBehind>, ObsidianError> {
        self.with(|session| {
            Ok(session.store.sign_in_behind()?.map(|behind| SignInBehind {
                removed_device: behind.removed.map(|device| hex(&device.0)),
            }))
        })
    }

    pub fn dismiss_sign_in_behind(&self) -> Result<(), ObsidianError> {
        self.with(|session| Ok(session.store.set_sign_in_behind(None)?))
    }

    pub fn sign_in_replaced(&self) -> Result<Option<SignInReplaced>, ObsidianError> {
        self.with(|session| {
            let replaced = session.store.sign_in_replaced()?;
            Ok(replaced.map(|replaced| SignInReplaced {
                devices: replaced.devices.iter().map(|id| hex(&id.0)).collect(),
                removed: replaced.removed.iter().map(|id| hex(&id.0)).collect(),
            }))
        })
    }

    pub fn dismiss_sign_in_replaced(&self) -> Result<(), ObsidianError> {
        self.with(|session| Ok(session.store.dismiss_sign_in_replaced()?))
    }

    pub fn master_password_needs_reentry(&self) -> Result<bool, ObsidianError> {
        self.with(|session| Ok(session.store.master_password_needs_reentry()))
    }

    pub fn sync_ready(&self) -> Result<(), ObsidianError> {
        self.with(|session| Ok(session.store.sync_ready()?))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_device(
        &self,
        device_id: String,
        credential: Credential,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        recovery_key: Option<SecretBytes>,
        transport: Option<Arc<dyn SyncTransport>>,
        sign_in: Option<Arc<HostedSignIn>>,
    ) -> Result<Arc<RecoveryKeyDisplay>, ObsidianError> {
        let device = id(&device_id).map(obsidian_vault::DeviceId)?;
        let credentials = (credential, key, password, recovery_key);
        self.change_keys(Some(device), credentials, transport, sign_in)
    }

    pub fn replace_synced_recovery_key(
        &self,
        credential: Credential,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        transport: Arc<dyn SyncTransport>,
        sign_in: Option<Arc<HostedSignIn>>,
    ) -> Result<Arc<RecoveryKeyDisplay>, ObsidianError> {
        let credentials = (credential, key, password, None);
        self.change_keys(None, credentials, Some(transport), sign_in)
    }

    pub fn resume_rotation(
        &self,
        key: Option<DeviceKey>,
        password: Option<SecretBytes>,
        new_password_profile: Option<PasswordProfile>,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<(), ObsidianError> {
        self.with_released_write(|session| {
            let store = &session.store;
            if store.rotation_pending()? || store.pending_linked_epoch()?.is_some() {
                let given = password.is_some() && new_password_profile.is_none();
                key_change::require_master_password(store, given)?;
            }
            let platform = key.as_ref().map(PlatformKey::new);
            let device_key = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let password = password
                .as_ref()
                .map(|password| match new_password_profile {
                    Some(profile) => RotationPassword::New(password.bytes(), argon2(profile)),
                    None => RotationPassword::Current(password.bytes()),
                });
            let store = &mut session.store;
            let resumed = match (store.pending_linked_epoch()?, transport.as_deref()) {
                (Some(_), _) if VaultStore::account_id(&self.path)?.is_some() => {
                    Err(ObsidianError::MasterPasswordRequired)
                }
                (Some(_), Some(transport)) => {
                    let rotation = Rotation {
                        recovery: RotationRecovery::None,
                        device_key,
                        password,
                    };
                    store
                        .rotation_seals(&rotation)
                        .map_err(downgrade)
                        .and_then(|seals| {
                            self.over_sync(store, transport, |sync, client, store| {
                                sync.resume_key_rotation(client, store, &seals)
                            })
                        })
                        .map(drop)
                }
                (Some(_), None) => Err(ObsidianError::SyncRequired),
                (None, _) => store
                    .resume_rotation(device_key, password)
                    .map_err(ObsidianError::from),
            };
            resumed.map_err(
                |error| match platform.as_ref().and_then(PlatformKey::failure) {
                    Some(reason) => ObsidianError::DeviceKey { reason },
                    None => error,
                },
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_master_password(
        &self,
        credential: Credential,
        password: SecretBytes,
        profile: PasswordProfile,
        may_have_leaked: bool,
        recovery_key: Option<SecretBytes>,
        key: Option<DeviceKey>,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<(), ObsidianError> {
        if obsidian_vault::password_strength(password.bytes())
            < obsidian_vault::PasswordStrength::Strong
        {
            return Err(ObsidianError::PasswordTooWeak);
        }
        self.with_released_write(|session| {
            require_hardware(session, &credential)?;
            let recovered = may_have_leaked && recovery_key.is_some();
            let proves = !matches!(credential, Credential::Device { .. });
            key_change::require_master_password(&session.store, recovered || proves)?;
            let entered = recovery_key.as_ref().map(recovery).transpose()?;
            let platform = key.as_ref().map(PlatformKey::new);
            let extra = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let (set, _) =
                with_credential(&self.path, credential, |unlock| -> Result<_, VaultError> {
                    let (device_key, typed) = match &unlock {
                        Unlock::Device(key) => (Some(*key), None),
                        Unlock::RecoveryKey(recovery_key) => (extra, Some(*recovery_key)),
                        Unlock::Password(_) | Unlock::Account(_) => (extra, None),
                    };
                    let store = &mut session.store;
                    let proven = store.prove(unlock)?;
                    let rotation = Rotation {
                        recovery: match typed.or(entered.as_ref()) {
                            Some(recovery_key) => RotationRecovery::Entered(recovery_key),
                            None => RotationRecovery::None,
                        },
                        device_key,
                        password: Some(RotationPassword::New(password.bytes(), argon2(profile))),
                    };
                    let over = transport.as_deref().filter(|_| proves);
                    let linked = store.syncs_registry()?;
                    if !may_have_leaked {
                        let checked = match store.check_master_password(
                            password.bytes(),
                            argon2(profile),
                            device_key,
                        ) {
                            Ok(checked) => checked,
                            Err(refused) => return Ok(Err(downgrade(refused))),
                        };
                        if let Some(transport) = over {
                            match self.finish_waiting_change(store, transport, &rotation) {
                                Ok(false) => {}
                                finished => return Ok(finished.map(drop)),
                            }
                        }
                        let mut weaker = false;
                        let set = |store: &mut VaultStore| {
                            store
                                .set_checked_master_password(checked)
                                .inspect_err(|error| weaker = *error == VaultError::Downgrade)
                        };
                        let changed = match (
                            store.identity_needs_sync(store.has_master_password()?)?,
                            transport.as_deref(),
                        ) {
                            (true, Some(transport)) => {
                                store.hold_identity_key(&proven);
                                self.over_sync(store, transport, |sync, client, store| {
                                    sync.rotate_identity_then(
                                        client,
                                        store,
                                        Via::PasswordCredential,
                                        |store| store.with_landed_identity(set),
                                    )
                                })
                            }
                            _ => set(store).map_err(ObsidianError::from),
                        };
                        return Ok(match weaker {
                            true => Err(ObsidianError::NotAllowed),
                            false => changed,
                        });
                    }
                    Ok(match over.filter(|_| linked) {
                        Some(transport) => self.change_leaked_keys(store, transport, rotation),
                        None => store.rotate_keys(rotation).map_err(downgrade),
                    })
                })?;
            set.map_err(
                |error| match (error, platform.as_ref().and_then(PlatformKey::failure)) {
                    (ObsidianError::NotAllowed, _) => ObsidianError::NotAllowed,
                    (_, Some(reason)) => ObsidianError::DeviceKey { reason },
                    (other, None) => other,
                },
            )
        })
    }

    pub fn vaults(&self) -> Result<Vec<VaultView>, ObsidianError> {
        self.with_reads(
            |session| Ok(vault_views(session)),
            |reads| Ok(reads.vaults.clone()),
        )
    }

    pub fn account_name(&self) -> Result<Option<String>, ObsidianError> {
        self.with_reads(
            |session| Ok(session.store.account_name().map(str::to_owned)),
            |reads| Ok(reads.account_name.clone()),
        )
    }

    pub fn set_account_name(&self, name: Option<String>) -> Result<(), ObsidianError> {
        self.with(|session| {
            let name = name.as_deref().map(str::trim).filter(|it| !it.is_empty());
            Ok(session
                .store
                .set_account_name(name.map(display_name).transpose()?)?)
        })
    }

    pub fn create_vault(
        &self,
        name: String,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<String, ObsidianError> {
        let Some(transport) = transport else {
            return self.with(|session| Ok(hex(&session.store.create_vault(&name)?.0)));
        };
        self.with_released_write(|session| {
            let store = &mut session.store;
            let vault = if store.syncs_registry()? {
                self.over_sync(store, transport.as_ref(), |sync, client, store| {
                    sync.create_vault(client, store, &name)
                })?
            } else {
                store.create_vault(&name)?
            };
            Ok(hex(&vault.0))
        })
    }

    pub fn rename_vault(&self, vault_id: String, name: String) -> Result<(), ObsidianError> {
        self.with(|session| Ok(session.store.rename_vault(vault(&vault_id)?, &name)?))
    }

    pub fn edit_vault(
        &self,
        vault_id: String,
        name: String,
        icon: Option<VaultIcon>,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            let name = display_name(name.trim())?;
            Ok(session
                .store
                .edit_vault(vault(&vault_id)?, Some(name), icon.map(Into::into))?)
        })
    }

    pub fn reorder_vault(&self, vault_id: String, index: u32) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .reorder_vault(vault(&vault_id)?, position(index))?)
        })
    }

    pub fn delete_vault(
        &self,
        vault_id: String,
        entries_to_trash: bool,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<(), ObsidianError> {
        let id = vault(&vault_id)?;
        let Some(transport) = transport else {
            return self.with(|session| Ok(session.store.delete_vault(id, entries_to_trash)?));
        };
        self.with_released_write(|session| {
            let store = &mut session.store;
            if store.syncs_registry()? {
                self.over_sync(store, transport.as_ref(), |sync, client, store| {
                    sync.delete_vault(client, store, id, entries_to_trash)
                })
            } else {
                Ok(store.delete_vault(id, entries_to_trash)?)
            }
        })
    }

    pub fn folders(&self, vault_id: String) -> Result<Vec<FolderView>, ObsidianError> {
        self.with_reads(
            |session| folder_views(session, &vault_id),
            |reads| {
                reads
                    .folders
                    .get(&vault_id)
                    .cloned()
                    .ok_or(ObsidianError::NotFound)
            },
        )
    }

    pub fn create_folder(
        &self,
        vault_id: String,
        name: String,
        parent_id: Option<String>,
    ) -> Result<String, ObsidianError> {
        self.with(|session| {
            let folder = session.store.create_folder(
                vault(&vault_id)?,
                &name,
                parent_id.as_deref().map(item).transpose()?,
            )?;
            Ok(hex(&folder.0))
        })
    }

    pub fn rename_folder(
        &self,
        vault_id: String,
        folder_id: String,
        name: String,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .rename_folder(vault(&vault_id)?, item(&folder_id)?, &name)?)
        })
    }

    pub fn move_folder(
        &self,
        vault_id: String,
        folder_id: String,
        parent_id: Option<String>,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session.store.move_folder(
                vault(&vault_id)?,
                item(&folder_id)?,
                parent_id.as_deref().map(item).transpose()?,
            )?)
        })
    }

    pub fn reorder_folder(
        &self,
        vault_id: String,
        folder_id: String,
        index: u32,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session.store.reorder_folder(
                vault(&vault_id)?,
                item(&folder_id)?,
                position(index),
            )?)
        })
    }

    pub fn delete_folder(&self, vault_id: String, folder_id: String) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .delete_folder(vault(&vault_id)?, item(&folder_id)?)?)
        })
    }

    pub fn create_backup(&self) -> Result<Vec<u8>, ObsidianError> {
        self.with_released(|session| {
            session.store.require_confirmed_recovery_key()?;
            Ok(session
                .store
                .create_backup(obsidian_vault::BackupProtection::RecoveryKey, None)?)
        })
    }

    pub fn recovery_kit_id(&self) -> Result<Option<String>, ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .recovery_target()
                .map(|(_, id)| hex(id.as_bytes())))
        })
    }

    pub fn preview_restore(
        &self,
        file: Vec<u8>,
        recovery_key: SecretBytes,
    ) -> Result<RestorePreview, ObsidianError> {
        self.preview_restore_with(|| {
            Ok(obsidian_vault::open_backup(
                &file,
                &recovery(&recovery_key)?,
            )?)
        })
    }

    pub fn recount_restore(&self, ticket: String) -> Result<RestorePreview, ObsidianError> {
        self.with(|session| match &mut session.pending_restore {
            Some(pending) if pending.ticket == ticket => restore_preview(&session.store, pending),
            _ => Err(ObsidianError::NoPendingRestore),
        })
    }

    pub fn cancel_restore(&self) -> Result<(), ObsidianError> {
        self.with(|session| {
            session.pending_restore = None;
            session.restore_request = None;
            Ok(())
        })
    }

    pub fn apply_restore(
        &self,
        ticket: String,
        transport: Option<Arc<dyn SyncTransport>>,
    ) -> Result<RestoreSummary, ObsidianError> {
        let Some(transport) = transport else {
            return self.with(|session| apply_pending_restore(session, &ticket));
        };
        self.with_released_write(|session| {
            if !session.store.syncs_registry()? {
                return apply_pending_restore(session, &ticket);
            }
            let contents = match &session.pending_restore {
                Some(pending) if pending.ticket == ticket => match &pending.preview {
                    Some(preview) if !preview.outdated(&session.store) => &pending.contents,
                    _ => return Err(ObsidianError::RestoreOutdated),
                },
                _ => return Err(ObsidianError::NoPendingRestore),
            };
            let report = self.over_sync(
                &mut session.store,
                transport.as_ref(),
                |sync, client, store| sync.restore(client, store, contents),
            )?;
            session.pending_restore = None;
            Ok(summary(&report))
        })
    }
}

fn apply_pending_restore(
    session: &mut Session,
    ticket: &str,
) -> Result<RestoreSummary, ObsidianError> {
    let preview = {
        let pending = match &mut session.pending_restore {
            Some(pending) if pending.ticket == ticket => pending,
            _ => return Err(ObsidianError::NoPendingRestore),
        };
        if let Some(error) = pending.failed_apply {
            return Err(error);
        }
        pending.preview.take()
    };
    let Some(preview) = preview else {
        return Err(ObsidianError::NoPendingRestore);
    };
    match session.store.apply_restore(preview) {
        Ok(report) => {
            session.pending_restore = None;
            Ok(summary(&report))
        }
        Err(error) => {
            let error = ObsidianError::from(error);
            if let Some(pending) = &mut session.pending_restore {
                pending.failed_apply = Some(error);
            }
            Err(error)
        }
    }
}

impl ObsidianStore {
    fn state(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                self.close(&mut state);
                self.state.clear_poison();
                state
            }
        }
    }

    fn close(&self, state: &mut State) {
        self.unlocked.store(false, Ordering::SeqCst);
        *state = match *state {
            State::Opening(ticket) | State::Busy(ticket, _) | State::Cancelled(ticket) => {
                State::Cancelled(ticket)
            }
            State::Locked | State::Open(_) => State::Locked,
        };
    }

    fn settle(&self, state: &mut State) {
        self.unlocked.store(false, Ordering::SeqCst);
        *state = State::Locked;
    }

    fn ticket(&self) -> u64 {
        self.tickets.fetch_add(1, Ordering::SeqCst)
    }

    fn preview_restore_with(
        &self,
        open: impl FnOnce() -> Result<(BackupContents, u64), ObsidianError>,
    ) -> Result<RestorePreview, ObsidianError> {
        let request = self.ticket();
        let generation = self.with(|session| {
            session.pending_restore = None;
            session.restore_request = Some(request);
            Ok(session.generation)
        })?;
        let opened = open().and_then(|(contents, created)| {
            let ticket = hex(&obsidian_crypto::random_bytes::<16>()?);
            Ok((contents, created, ticket))
        });
        self.with(|session| {
            if session.generation != generation {
                return Err(ObsidianError::Locked);
            }
            if session.restore_request != Some(request) {
                return Err(ObsidianError::NoPendingRestore);
            }
            session.restore_request = None;
            let (contents, created, ticket) = opened?;
            let pending = session.pending_restore.insert(PendingRestore {
                ticket,
                created,
                contents,
                preview: None,
                failed_apply: None,
            });
            let preview = restore_preview(&session.store, pending);
            if preview.is_err() {
                session.pending_restore = None;
            }
            preview
        })
    }

    fn with<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, ObsidianError>,
    ) -> Result<T, ObsidianError> {
        let mut state = self.state();
        let result = match &mut *state {
            State::Open(session) => run(session),
            State::Busy(..) => return Err(ObsidianError::Busy),
            State::Locked | State::Opening(_) | State::Cancelled(_) => {
                return Err(ObsidianError::Locked);
            }
        };
        if matches!(result, Err(ObsidianError::Stale)) {
            self.close(&mut state);
        }
        result
    }

    fn with_reads<T>(
        &self,
        live: impl FnOnce(&mut Session) -> Result<T, ObsidianError>,
        parked: impl FnOnce(&Reads) -> Result<T, ObsidianError>,
    ) -> Result<T, ObsidianError> {
        let mut state = self.state();
        let result = match &mut *state {
            State::Open(session) => live(session),
            State::Busy(_, Some(reads)) => return parked(reads),
            State::Busy(_, None) => return Err(ObsidianError::Busy),
            State::Locked | State::Opening(_) | State::Cancelled(_) => {
                return Err(ObsidianError::Locked);
            }
        };
        if matches!(result, Err(ObsidianError::Stale)) {
            self.close(&mut state);
        }
        result
    }

    fn with_released<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, ObsidianError>,
    ) -> Result<T, ObsidianError> {
        self.release(false, |session, _| run(session))
    }

    fn with_released_write<T>(
        &self,
        run: impl FnOnce(&mut Session) -> Result<T, ObsidianError>,
    ) -> Result<T, ObsidianError> {
        self.release(true, |session, _| run(session))
    }

    fn release<T>(
        &self,
        committed: bool,
        run: impl FnOnce(&mut Session, u64) -> Result<T, ObsidianError>,
    ) -> Result<T, ObsidianError> {
        let ticket = self.ticket();
        let _release = Release {
            store: self,
            ticket,
        };
        let mut session = {
            let mut state = self.state();
            let parked = match &*state {
                State::Open(session) => reads(session).ok().map(Box::new),
                _ => None,
            };
            match std::mem::replace(&mut *state, State::Busy(ticket, parked)) {
                State::Open(session) => session,
                other => {
                    let error = match other {
                        State::Busy(..) => ObsidianError::Busy,
                        _ => ObsidianError::Locked,
                    };
                    *state = other;
                    return Err(error);
                }
            }
        };
        let result = run(&mut session, ticket);
        let mut state = self.state();
        if !matches!(*state, State::Busy(current, _) if current == ticket) {
            drop(session);
            return if committed {
                result
            } else {
                result.and(Err(ObsidianError::Locked))
            };
        }
        if matches!(result, Err(ObsidianError::Stale)) {
            self.settle(&mut state);
        } else {
            *state = State::Open(session);
        }
        result
    }

    fn open_with(
        &self,
        discard_on_cancel: bool,
        open: impl FnOnce(u64) -> Result<Session, ObsidianError>,
    ) -> Result<(), ObsidianError> {
        let ticket = self.ticket();
        let _release = Release {
            store: self,
            ticket,
        };
        {
            let mut state = self.state();
            match *state {
                State::Locked => *state = State::Opening(ticket),
                State::Opening(_) | State::Cancelled(_) => return Err(ObsidianError::Busy),
                State::Open(_) | State::Busy(..) => return Err(ObsidianError::AlreadyUnlocked),
            }
        }
        let result = open(ticket);
        let mut state = self.state();
        if !matches!(*state, State::Opening(current) if current == ticket) {
            return match result {
                Ok(session) => {
                    if discard_on_cancel {
                        session.store.discard();
                    }
                    Err(ObsidianError::Locked)
                }
                Err(error) => Err(error),
            };
        }
        match result {
            Ok(mut session) => {
                session.generation = ticket;
                *state = State::Open(Box::new(session));
                self.unlocked.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(error) => {
                self.settle(&mut state);
                Err(error)
            }
        }
    }

    fn create_with(
        &self,
        protection: NewProtection,
        show_once: bool,
        install: impl FnOnce(&mut VaultStore, &RecoveryKey) -> Result<(), VaultError>,
    ) -> Result<(), ObsidianError> {
        self.open_with(true, |_| {
            let (store, protection) = match protection {
                NewProtection::Device { key } => {
                    let platform = PlatformKey::new(&key);
                    let store = self
                        .new_store(Protection::Device(&platform))
                        .map_err(|error| device_error(&platform, error))?;
                    (store, Some(platform.protection_level()))
                }
                NewProtection::Password { password, profile } => {
                    let store =
                        self.new_store(Protection::Password(password.bytes(), argon2(profile)))?;
                    (store, None)
                }
            };
            let mut created = NewStore(Some(store));
            let recovery_key = RecoveryKey::generate()?;
            if let Some(store) = created.0.as_mut() {
                install(store, &recovery_key)?;
            }
            let store = created.0.take().ok_or(ObsidianError::Internal)?;
            let mut session = Session::new(store, protection)?;
            if show_once {
                session.new_recovery_key = Some(recovery_key);
            }
            Ok(session)
        })
    }

    fn bound_anchor(&self) -> Option<Arc<dyn obsidian_vault::FreshnessAnchor>> {
        self.anchor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .map(|anchor| anchor as Arc<dyn obsidian_vault::FreshnessAnchor>)
    }

    fn device_name(&self) -> MutexGuard<'_, Option<(String, i32)>> {
        self.device_name
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn name_new_device(&self, store: &mut VaultStore) -> Result<(), VaultError> {
        let device = self.device_name();
        let device = device
            .as_ref()
            .map(|(name, offset)| (name.as_str(), *offset));
        let (name, offset) = device.unzip();
        store.settle_device_labels(name, offset).map(drop)
    }

    fn open_store(&self, unlock: Unlock<'_>) -> Result<VaultStore, VaultError> {
        match self.bound_anchor() {
            Some(anchor) => VaultStore::unlock_anchored(&self.path, unlock, anchor),
            None => VaultStore::unlock(&self.path, unlock),
        }
    }

    fn new_store(&self, protection: Protection<'_>) -> Result<VaultStore, VaultError> {
        match self.bound_anchor() {
            Some(anchor) => VaultStore::create_anchored(&self.path, protection, anchor),
            None => VaultStore::create(&self.path, protection),
        }
    }
}

#[uniffi::export]
pub fn inspect_backup(file: Vec<u8>) -> Result<BackupInfo, ObsidianError> {
    let backup = BackupFile::from_bytes(&file).map_err(|_| BackupOpenError::Unopened)?;
    Ok(BackupInfo {
        recovery_key: backup.has_recovery_slot(),
        password: backup.has_password_slot(),
    })
}

#[uniffi::export]
pub fn generate_password(
    length: u32,
    uppercase: bool,
    digits: bool,
    symbols: bool,
) -> Result<SecretBytes, ObsidianError> {
    if !(8..=64).contains(&length) {
        return Err(ObsidianError::InvalidInput);
    }
    let options = obsidian_generator::PasswordOptions {
        length: length as usize,
        uppercase,
        digits,
        symbols,
        ..Default::default()
    };
    let password = obsidian_generator::password(&options).map_err(|error| match error {
        obsidian_generator::GeneratorError::Crypto(error) => error.into(),
        _ => ObsidianError::InvalidInput,
    })?;
    Ok(SecretBytes::from(password.as_bytes().to_vec()))
}

#[uniffi::export]
pub fn password_strength(password: SecretBytes) -> PasswordStrength {
    match obsidian_vault::password_strength(password.bytes()) {
        obsidian_vault::PasswordStrength::Weak => PasswordStrength::Weak,
        obsidian_vault::PasswordStrength::Fair => PasswordStrength::Fair,
        obsidian_vault::PasswordStrength::Strong => PasswordStrength::Strong,
        obsidian_vault::PasswordStrength::VeryStrong => PasswordStrength::VeryStrong,
    }
}

fn argon2(profile: PasswordProfile) -> Argon2Profile {
    match profile {
        PasswordProfile::Standard => Argon2Profile::Standard,
        PasswordProfile::Constrained => Argon2Profile::Constrained,
    }
}

fn restore_preview(
    store: &VaultStore,
    pending: &mut PendingRestore,
) -> Result<RestorePreview, ObsidianError> {
    pending.failed_apply = None;
    pending.preview = None;
    let preview = store.preview_restore(&pending.contents)?;
    let result = RestorePreview {
        ticket: pending.ticket.clone(),
        created_unix_seconds: pending.created,
        adds_vaults_to_server: store.restore_adds_vaults_to_server(&preview)?,
        summary: summary(preview.report()),
    };
    pending.preview = Some(preview);
    Ok(result)
}

fn summary(report: &RestoreReport) -> RestoreSummary {
    RestoreSummary {
        vaults_created: count(report.vaults_created),
        folders_created: count(report.folders_created),
        added: count(report.added),
        added_in_trash: count(report.added_in_trash),
        duplicates: count(report.duplicates),
        items: report
            .items
            .iter()
            .map(|item| RestoreItemView {
                vault_id: hex(&item.vault.0),
                vault_name: item.vault_name.clone(),
                folder_name: item.folder_name.clone(),
                title: item.title.clone(),
                outcome: match item.outcome {
                    obsidian_vault::RestoreOutcome::Added => RestoreOutcome::Added,
                    obsidian_vault::RestoreOutcome::AlreadyHere => RestoreOutcome::AlreadyHere,
                },
                matches: item.matches.iter().map(|id| hex(&id.0)).collect(),
            })
            .collect(),
    }
}

fn with_credential<T, E>(
    path: &std::path::Path,
    credential: Credential,
    run: impl FnOnce(Unlock<'_>) -> Result<T, E>,
) -> Result<(T, Option<ProtectionLevel>), ObsidianError>
where
    ObsidianError: From<E>,
{
    match credential {
        Credential::Device { key } => {
            let platform = PlatformKey::new(&key);
            let value =
                run(Unlock::Device(&platform)).map_err(|error| match platform.failure() {
                    Some(reason) => ObsidianError::DeviceKey { reason },
                    None => ObsidianError::from(error),
                })?;
            Ok((value, Some(platform.protection_level())))
        }
        Credential::RecoveryKey { recovery_key } => {
            Ok((run(Unlock::RecoveryKey(&recovery(&recovery_key)?))?, None))
        }
        Credential::Password { password } => Ok((run(Unlock::Password(password.bytes()))?, None)),
        Credential::Account {
            secret_key,
            password,
        } => {
            let account = VaultStore::account_id(path)?.ok_or(ObsidianError::WrongCredential)?;
            let parsed = SecretKey::parse(secret_key.text()?.trim(), account)
                .map_err(|_| ObsidianError::WrongCredential)?;
            let password_text = password.text()?;
            Ok((
                run(Unlock::Account(AccountCredential {
                    secret_key: &parsed,
                    password: password_text,
                }))?,
                None,
            ))
        }
    }
}

fn downgrade(error: VaultError) -> ObsidianError {
    match error {
        VaultError::Downgrade => ObsidianError::NotAllowed,
        other => other.into(),
    }
}

fn reauthenticate(
    path: &std::path::Path,
    session: &Session,
    credential: Credential,
) -> Result<(), ObsidianError> {
    require_hardware(session, &credential)?;
    with_credential(path, credential, |unlock| {
        session.store.reauthenticate(unlock)
    })
    .map(|_| ())
}

fn require_hardware(session: &Session, credential: &Credential) -> Result<(), ObsidianError> {
    if let Credential::Device { key } = credential
        && (!session.protection.is_some_and(ProtectionLevel::is_hardware)
            || !PlatformKey::new(key).protection_level().is_hardware())
    {
        return Err(ObsidianError::CredentialTooWeak);
    }
    Ok(())
}

fn device_error(platform: &PlatformKey<'_>, error: VaultError) -> ObsidianError {
    match platform.failure() {
        Some(reason) => ObsidianError::DeviceKey { reason },
        None => error.into(),
    }
}

fn recovery(text: &SecretBytes) -> Result<RecoveryKey, ObsidianError> {
    Ok(RecoveryKey::parse(text.text()?)?)
}

fn vault(text: &str) -> Result<VaultId, ObsidianError> {
    id(text).map(VaultId)
}

fn item(text: &str) -> Result<ItemId, ObsidianError> {
    id(text).map(ItemId)
}

fn id(text: &str) -> Result<[u8; ID_LEN], ObsidianError> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ObsidianError::InvalidInput)
}

fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}

fn position(index: u32) -> usize {
    usize::try_from(index).unwrap_or(usize::MAX)
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn display_name(name: &str) -> Result<&str, ObsidianError> {
    if is_valid_display_text(name) {
        Ok(name)
    } else if name.is_empty() {
        Err(ObsidianError::InvalidInput)
    } else if name.len() > MAX_TEXT_LEN {
        Err(ObsidianError::NameTooLong)
    } else {
        Err(ObsidianError::NameNotAllowed)
    }
}

struct NewStore(Option<VaultStore>);

impl Drop for NewStore {
    fn drop(&mut self) {
        if let Some(store) = self.0.take() {
            store.discard();
        }
    }
}

fn vault_views(session: &Session) -> Vec<VaultView> {
    session
        .store
        .vaults()
        .into_iter()
        .map(|(id, vault)| vault_view(id, vault, session.store.personal_vault()))
        .collect()
}

fn vault_view(id: VaultId, vault: &Vault, personal: VaultId) -> VaultView {
    VaultView {
        id: hex(&id.0),
        name: vault.name().to_owned(),
        personal: id == personal,
        icon: vault.icon().map(Into::into),
        organisation: vault.kind() == VaultKind::Organisation,
    }
}

fn folder_views(session: &Session, vault_id: &str) -> Result<Vec<FolderView>, ObsidianError> {
    Ok(session
        .store
        .folders(vault(vault_id)?)?
        .into_iter()
        .map(|(id, folder)| FolderView {
            id: hex(&id.0),
            vault_id: vault_id.to_owned(),
            name: folder.name().to_owned(),
            parent_id: folder.parent().map(|parent| hex(&parent.0)),
        })
        .collect())
}

fn reads(session: &Session) -> Result<Reads, ObsidianError> {
    let vaults = vault_views(session);
    let mut folders = BTreeMap::new();
    for view in &vaults {
        folders.insert(view.id.clone(), folder_views(session, &view.id)?);
    }
    Ok(Reads {
        vaults,
        account_name: session.store.account_name().map(str::to_owned),
        folders,
        sync: sync_status_of(session)?,
    })
}

struct Release<'a> {
    store: &'a ObsidianStore,
    ticket: u64,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        let mut state = self.store.state();
        if matches!(
            *state,
            State::Busy(ticket, _) | State::Opening(ticket) | State::Cancelled(ticket)
                if ticket == self.ticket
        ) {
            self.store.settle(&mut state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_previews_cannot_finish_after_cancel_or_reunlock() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-ffi-restore-request-{}",
            HEXLOWER.encode(&obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        let store = ObsidianStore::new(path.to_string_lossy().into_owned());
        let password = || b"correct horse battery".to_vec().into();
        store
            .create(NewProtection::Password {
                password: password(),
                profile: PasswordProfile::Constrained,
            })
            .unwrap();
        let error = store.preview_restore_with(|| {
            store.cancel_restore().unwrap();
            Err(ObsidianError::BackupUnopened)
        });
        assert_eq!(error.err(), Some(ObsidianError::NoPendingRestore));

        let error = store.preview_restore_with(|| {
            store.lock();
            store
                .unlock(Credential::Password {
                    password: password(),
                })
                .unwrap();
            Err(ObsidianError::BackupUnopened)
        });
        assert_eq!(error.err(), Some(ObsidianError::Locked));
        assert!(!store.is_locked());
        store.lock();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn only_an_organisation_vault_is_marked_as_one() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-ffi-unit-{}",
            HEXLOWER.encode(&obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        let store = ObsidianStore::new(path.to_string_lossy().into_owned());
        store.create(password()).unwrap();
        store.create_vault("Work".to_owned(), None).unwrap();
        let own = store.vaults().unwrap();
        assert_eq!(own.len(), 2);
        assert!(own.iter().all(|vault| !vault.organisation));
        let shared = Vault::organisation("Shared").unwrap();
        let view = vault_view(VaultId([9; ID_LEN]), &shared, VaultId([1; ID_LEN]));
        assert!(view.organisation);
        assert!(!view.personal);
        store.lock();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_failed_create_leaves_no_session_and_no_store() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-ffi-unit-{}",
            HEXLOWER.encode(&obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        let store = ObsidianStore::new(path.to_string_lossy().into_owned());
        let protection = || NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        };
        assert_eq!(
            store
                .create_with(protection(), true, |_, _| Err(VaultError::Storage))
                .err(),
            Some(ObsidianError::Storage)
        );
        assert!(store.is_locked());
        assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
        assert!(!path.exists());
        store.create(protection()).unwrap();
        assert!(!store.is_locked());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_panic_while_opening_leaves_the_store_locked_and_usable() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-ffi-unit-{}",
            HEXLOWER.encode(&obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        let path = directory.join("vault.sqlite");
        let store = ObsidianStore::new(path.to_string_lossy().into_owned());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.create_with(
                NewProtection::Password {
                    password: b"correct horse battery".to_vec().into(),
                    profile: PasswordProfile::Constrained,
                },
                true,
                |_, _| panic!("injected"),
            )
        }));
        assert!(panicked.is_err());
        assert!(store.is_locked());
        assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
        assert!(!path.exists());
        store.create(password()).unwrap();
        assert!(!store.is_locked());
        assert!(store.vaults().is_ok());
        let _ = std::fs::remove_dir_all(directory);
    }

    fn password() -> NewProtection {
        NewProtection::Password {
            password: b"correct horse battery".to_vec().into(),
            profile: PasswordProfile::Constrained,
        }
    }

    #[test]
    fn a_panic_under_the_session_lock_fails_closed() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-ffi-unit-{}",
            HEXLOWER.encode(&obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        let store = ObsidianStore::new(
            directory
                .join("vault.sqlite")
                .to_string_lossy()
                .into_owned(),
        );
        store.create(password()).unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.with(|_| -> Result<(), ObsidianError> { panic!("injected") })
        }));
        assert!(panicked.is_err());
        assert!(store.is_locked());
        assert_eq!(store.vaults().err(), Some(ObsidianError::Locked));
        assert!(!store.state.is_poisoned());
        assert!(store.is_locked());
        store
            .unlock(Credential::Password {
                password: b"correct horse battery".to_vec().into(),
            })
            .unwrap();
        assert!(!store.is_locked());
        assert!(store.vaults().is_ok());
        let _ = std::fs::remove_dir_all(directory);
    }
}
