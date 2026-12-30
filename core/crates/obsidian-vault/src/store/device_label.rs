use super::*;
use crate::DeviceLabel;
use crate::model::device_label;
use obsidian_model::{UnknownFields, date_of};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNaming {
    Named,
    NotNamedYet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LabelUse {
    Hidden,
    Removed(u64),
    Active,
}

pub(super) fn labels_to_drop(
    registry: &Registry,
    fields: &[&UnknownFields],
    up_to: LabelUse,
) -> Vec<String> {
    let keys: BTreeSet<_> = fields
        .iter()
        .flat_map(|fields| fields.keys())
        .filter(|key| key.starts_with(device_label::KEY_PREFIX))
        .collect();
    let listed = registry.listed_devices();
    let used = |key: &str| {
        let lineage = registry.lineage(device_label::device_of(key)?);
        let shown = lineage
            .iter()
            .map(|id| device_label::key(*id))
            .find(|key| keys.contains(key.as_str()));
        let device = listed.iter().find(|it| it.device == lineage[0])?;
        (shown? == key).then(|| device.revoked.map_or(LabelUse::Active, LabelUse::Removed))
    };
    let mut labels: Vec<_> = keys
        .iter()
        .map(|key| (used(key).unwrap_or(LabelUse::Hidden), *key))
        .filter(|(used, _)| *used <= up_to)
        .collect();
    labels.sort_unstable();
    labels.into_iter().map(|(_, key)| key.to_owned()).collect()
}

impl VaultStore {
    pub fn device_label(&self, device: DeviceId) -> DeviceLabel {
        self.first_label(self.registry.lineage(device))
    }

    pub fn continued_device_label(&self, device: DeviceId) -> DeviceLabel {
        self.first_label(self.registry.renewals(device))
    }

    fn first_label(&self, devices: Vec<DeviceId>) -> DeviceLabel {
        self.vault(self.personal_vault())
            .and_then(|vault| devices.into_iter().find_map(|id| vault.device_label(id)))
            .unwrap_or_default()
    }

    pub fn set_device_label(
        &mut self,
        device: DeviceId,
        label: &DeviceLabel,
    ) -> Result<(), VaultError> {
        let text = label.to_text()?;
        let lineage = self.registry.lineage(device);
        let latest = lineage[0];
        if self.devices().iter().all(|it| it.device != latest) {
            return Err(VaultError::NotFound);
        }
        let personal = self.personal_vault();
        let mut vault = self.personal_state(personal)?.vault.clone();
        for id in lineage {
            vault.set_device_label(id, None)?;
        }
        let updated = self.with_label_room(vault, LabelUse::Removed(u64::MAX), |vault| {
            vault.set_device_label(latest, text.as_deref())
        })?;
        self.replace_vault(personal, updated)
    }

    pub fn settle_device_labels(
        &mut self,
        system_name: Option<&str>,
        added_now_at_offset: Option<i32>,
    ) -> Result<DeviceNaming, VaultError> {
        let this = self.device_id();
        if !self.item_writes_blocked(false) {
            let personal = self.personal_vault();
            let current = &self.personal_state(personal)?.vault;
            let shuts_out_old_versions = current.unknown().keys().next().is_some();
            let mut kept = current.clone();
            for removed in self.devices().iter().filter(|it| it.revoked.is_some()) {
                for id in self.registry.lineage(removed.device) {
                    kept.set_device_label(id, None)?;
                }
            }
            self.replace_vault(personal, kept)?;
            let label = self.device_label(this);
            if let Some(name) = system_name
                && label.name.is_none()
                && (shuts_out_old_versions || self.active_devices() == [this])
            {
                let today = |offset| date_of(self.unix_now().cast_signed() + i64::from(offset));
                let label = DeviceLabel {
                    name: Some(name.to_owned()),
                    added_on: label.added_on.or_else(|| added_now_at_offset.map(today)),
                };
                match self.set_device_label(this, &label) {
                    Ok(()) | Err(VaultError::TooLarge | VaultError::InvalidField) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(match self.device_label(this).name {
            Some(_) => DeviceNaming::Named,
            None => DeviceNaming::NotNamedYet,
        })
    }

    pub(crate) fn with_label_room(
        &self,
        mut vault: Vault,
        up_to: LabelUse,
        edit: impl Fn(&mut Vault) -> Result<(), VaultError>,
    ) -> Result<Vault, VaultError> {
        let mut labels = labels_to_drop(&self.registry, &[vault.unknown()], up_to).into_iter();
        while let Err(error) = edit(&mut vault) {
            let unknown = vault
                .unknown()
                .with_text(&labels.next().ok_or(error)?, None)?;
            vault = vault.with_unknown(unknown);
        }
        Ok(vault)
    }
}
