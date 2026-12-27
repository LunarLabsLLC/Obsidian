use super::*;
use crate::DeviceLabel;

impl VaultStore {
    pub fn device_label(&self, device: DeviceId) -> DeviceLabel {
        let labelled = self.vault(self.personal_vault()).and_then(|vault| {
            let mut lineage = self.registry.lineage(device).into_iter();
            lineage.find_map(|id| vault.device_label(id))
        });
        labelled.unwrap_or_default()
    }

    pub fn set_device_label(
        &mut self,
        device: DeviceId,
        label: &DeviceLabel,
    ) -> Result<(), VaultError> {
        let text = label.to_text()?;
        let lineage = self.registry.lineage(device);
        let mut listed = self.devices();
        let known = listed.iter().find(|it| lineage.contains(&it.device));
        let device = known.ok_or(VaultError::NotFound)?.device;
        let personal = self.personal_vault();
        let mut updated = self.personal_state(personal)?.vault.clone();
        let clear = |vault: &mut Vault, device| {
            let mut lineage = self.registry.lineage(device).into_iter();
            lineage.try_for_each(|id| vault.set_device_label(id, None))
        };
        clear(&mut updated, device)?;
        listed.retain(|it| it.revoked.is_some());
        listed.sort_by_key(|it| it.revoked);
        let mut removed = listed.into_iter();
        while let Err(error) = updated.set_device_label(device, text.as_deref()) {
            let oldest = removed.next().ok_or(error)?;
            clear(&mut updated, oldest.device)?;
        }
        self.replace_vault(personal, updated)
    }
}
