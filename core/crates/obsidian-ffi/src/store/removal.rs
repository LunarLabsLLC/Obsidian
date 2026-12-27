use obsidian_sync::KeyChange;
use obsidian_sync::hosted::HOSTED_SERVER;

use super::*;

impl ObsidianStore {
    pub(super) fn remove_from_account(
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
        let removed = self.over_sync(store, transport, |sync, client, store| {
            sync.change_account_keys(client, store, &change)
        });
        if removed.is_ok()
            && let Some(sign_in) = sign_in
        {
            sign_in.cancel();
        }
        match removed {
            Ok(()) => new_recovery_key(store, ObsidianError::DeviceAlreadyRemoved),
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
