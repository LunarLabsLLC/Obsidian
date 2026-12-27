use obsidian_sync::KeyChange;
use obsidian_sync::hosted::HOSTED_SERVER;
use obsidian_vault::DeviceId;

use super::*;

type Credentials = (
    Credential,
    Option<DeviceKey>,
    Option<SecretBytes>,
    Option<SecretBytes>,
);

impl ObsidianStore {
    pub(super) fn change_keys(
        &self,
        revoke: Option<DeviceId>,
        (credential, key, password, recovery_key): Credentials,
        transport: Option<Arc<dyn SyncTransport>>,
        sign_in: Option<Arc<HostedSignIn>>,
    ) -> Result<Arc<RecoveryKeyDisplay>, ObsidianError> {
        self.with_released_write(|session| {
            require_hardware(session, &credential)?;
            let entered = recovery_key.as_ref().map(recovery).transpose()?;
            let platform = key.as_ref().map(PlatformKey::new);
            let extra = platform
                .as_ref()
                .map(|platform| platform as &dyn DeviceWrappingKey);
            let linked = session.store.syncs_registry()?;
            let account = VaultStore::account_id(&self.path)?.filter(|_| linked);
            if account.is_some() && !matches!(credential, Credential::Account { .. }) {
                return Err(ObsidianError::MasterPasswordRequired);
            }
            let replacement = match revoke {
                Some(_) => None,
                None if linked => Some(session.store.next_recovery_key()?),
                None => return Err(ObsidianError::NotAllowed),
            };
            let changed = with_credential(&self.path, credential, |unlock| {
                let (device_key, typed) = match &unlock {
                    Unlock::Device(key) => (Some(*key), None),
                    Unlock::RecoveryKey(recovery_key) => (extra, Some(*recovery_key)),
                    Unlock::Password(_) | Unlock::Account(_) => (extra, None),
                };
                let rotation = Rotation {
                    recovery: match (&replacement, typed.or(entered.as_ref())) {
                        (Some(replacement), _) => RotationRecovery::Replace(replacement),
                        (None, Some(recovery_key)) => RotationRecovery::Entered(recovery_key),
                        (None, None) => RotationRecovery::None,
                    },
                    device_key,
                    password: password
                        .as_ref()
                        .map(|password| RotationPassword::Current(password.bytes())),
                };
                if let (Some(account), Unlock::Account(credential)) = (account, &unlock) {
                    return self.change_account_keys(
                        &mut session.store,
                        transport.as_deref().ok_or(ObsidianError::SyncRequired)?,
                        (account, sign_in.as_deref()),
                        KeyChange {
                            credential: *credential,
                            recovery: rotation.recovery,
                            device_key,
                            revoke,
                            ticket: None,
                        },
                    );
                }
                match (revoke.filter(|_| !linked), transport.as_deref()) {
                    (Some(device), _) => {
                        Ok(session.store.revoke_device(device, unlock, rotation)?)
                    }
                    (None, None) => Err(ObsidianError::SyncRequired),
                    (None, Some(transport)) => self.change_keys_over_sync(
                        &mut session.store,
                        transport,
                        revoke,
                        unlock,
                        rotation,
                    ),
                }
            })
            .map(|(recovery_key, _)| RecoveryKeyDisplay::of(&recovery_key))
            .map_err(
                |error| match platform.as_ref().and_then(PlatformKey::failure) {
                    Some(reason) => ObsidianError::DeviceKey { reason },
                    None => error,
                },
            );
            if matches!(
                changed,
                Ok(_)
                    | Err(ObsidianError::PasswordChangedElsewhere
                        | ObsidianError::RecoveryKeyReplacedElsewhere)
            ) {
                session.pending_recovery_key = None;
                session.new_recovery_key = None;
            }
            changed
        })
    }

    fn change_account_keys(
        &self,
        store: &mut VaultStore,
        transport: &dyn SyncTransport,
        (account, sign_in): (AccountId, Option<&HostedSignIn>),
        change: KeyChange<'_>,
    ) -> Result<RecoveryKey, ObsidianError> {
        let ticket = match (store.linked_server() == Some(HOSTED_SERVER), sign_in) {
            (true, Some(sign_in)) => Some(sign_in.confirmed(account)?),
            (true, None) => return Err(ObsidianError::SignInOver),
            (false, Some(_)) => return Err(ObsidianError::InvalidInput),
            (false, None) => None,
        };
        let change = KeyChange {
            ticket: ticket.as_deref(),
            ..change
        };
        let changed = self.over_sync(store, transport, |sync, client, store| {
            sync.change_account_keys(client, store, &change)
        });
        if changed.is_ok()
            && let Some(sign_in) = sign_in
        {
            sign_in.cancel();
        }
        match changed {
            Ok(()) => new_recovery_key(
                store,
                match change.revoke {
                    Some(_) => ObsidianError::DeviceAlreadyRemoved,
                    None => ObsidianError::Tampered,
                },
            ),
            Err(ObsidianError::DeviceAlreadyRemoved) if store.recovery_key_set_elsewhere() => {
                Err(ObsidianError::RecoveryKeyReplacedElsewhere)
            }
            Err(error) => Err(error),
        }
    }
}

pub(super) fn new_recovery_key(
    store: &VaultStore,
    missing: ObsidianError,
) -> Result<RecoveryKey, ObsidianError> {
    store
        .pending_recovery_key()?
        .ok_or(match store.recovery_key_set_elsewhere() {
            true => ObsidianError::RecoveryKeyReplacedElsewhere,
            false => missing,
        })
}
