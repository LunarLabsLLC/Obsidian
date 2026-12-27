use super::*;
use crate::ID_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoverySetter {
    pub device: DeviceId,
    pub key: VerifyingKey,
    pub recovery: Hash,
}

impl VaultStore {
    pub fn confirm_typed_recovery_key(
        &mut self,
        typed: &RecoveryKey,
        credential: Unlock<'_>,
    ) -> Result<(), VaultError> {
        let pending = self.pending_recovery_key()?.ok_or(VaultError::NotFound)?;
        if typed.recovery_id() != pending.recovery_id() {
            return Err(VaultError::RecoveryKeyMismatch);
        }
        self.confirm_recovery_key_with(credential)
    }

    pub fn recovery_key_confirmed(&self) -> Result<bool, VaultError> {
        if !self.recovery_displayed || self.recovery_key_waits()? {
            return Ok(false);
        }
        if !self.recovery_key_set_elsewhere() {
            return Ok(true);
        }
        let recorded = self.recorded_confirmation()?.map(|(_, recovery)| recovery);
        Ok(recorded.is_some() && recorded == self.registry.recovery().map(|info| info.id))
    }

    pub fn recovery_key_set_elsewhere(&self) -> bool {
        let setter = self.registry.recovery_setter();
        !self.registry.is_local() && setter.is_some_and(|setter| setter != self.device)
    }

    pub fn unsettled_recovery_setter(&self) -> Result<Option<RecoverySetter>, VaultError> {
        let (false, Some(device), Some(info)) = (
            self.registry.is_local(),
            self.registry.recovery_setter(),
            self.registry.recovery(),
        ) else {
            return Ok(None);
        };
        let Some(key) = self.registry.active(device) else {
            return Ok(None);
        };
        let confirmed = self.recovery_key_confirmed()?;
        let settled = match device == self.device {
            true => !confirmed || self.recorded_confirmation()? == Some((device, info.id)),
            false => confirmed,
        };
        Ok((!settled).then_some(RecoverySetter {
            device,
            key,
            recovery: info.id,
        }))
    }

    pub fn record_recovery_confirmation(
        &mut self,
        setter: &RecoverySetter,
    ) -> Result<(), VaultError> {
        if self.unsettled_recovery_setter()?.as_ref() != Some(setter) {
            return Err(VaultError::InvalidField);
        }
        let slot = [setter.device.0.as_slice(), &setter.recovery].concat();
        self.apply(vec![Change::Slot(RECOVERY_CONFIRMED_SLOT, slot)])
    }

    fn recorded_confirmation(&self) -> Result<Option<(DeviceId, Hash)>, VaultError> {
        let Some(slot) = db::slot(&self.connection, RECOVERY_CONFIRMED_SLOT)? else {
            return Ok(None);
        };
        let (device, recovery) = slot
            .split_first_chunk::<ID_LEN>()
            .ok_or(VaultError::Malformed)?;
        let recovery = recovery.try_into().map_err(|_| VaultError::Malformed)?;
        Ok(Some((DeviceId(*device), recovery)))
    }
}
