use super::*;

const MAX_UTC_OFFSET_SECONDS: u32 = 14 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceJoin {
    Pairing,
    Recovery,
    PasswordCredential,
    DeviceCredential,
}

impl From<Via> for DeviceJoin {
    fn from(via: Via) -> Self {
        match via {
            Via::Pairing => Self::Pairing,
            Via::Recovery => Self::Recovery,
            Via::PasswordCredential => Self::PasswordCredential,
            Via::DeviceCredential => Self::DeviceCredential,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceView {
    pub device_id: String,
    pub this_device: bool,
    pub joined_by: Option<DeviceJoin>,
    pub added_at_entry: u64,
    pub removed_at_entry: Option<u64>,
    pub name: Option<String>,
    pub added_on: Option<String>,
}

#[uniffi::export]
impl ObsidianStore {
    pub fn use_device_name(
        &self,
        name: String,
        utc_offset_seconds: i32,
    ) -> Result<(), ObsidianError> {
        if utc_offset_seconds.unsigned_abs() > MAX_UTC_OFFSET_SECONDS {
            return Err(ObsidianError::InvalidInput);
        }
        *self.device_name() = Some((name, utc_offset_seconds));
        Ok(())
    }

    pub fn devices(&self) -> Result<Vec<DeviceView>, ObsidianError> {
        self.with(|session| {
            let this = session.store.device_id();
            Ok(session
                .store
                .devices()
                .into_iter()
                .map(|listed| {
                    let label = session.store.device_label(listed.device);
                    DeviceView {
                        device_id: hex(&listed.device.0),
                        this_device: listed.device == this,
                        joined_by: listed.joined.map(Into::into),
                        added_at_entry: listed.added,
                        removed_at_entry: listed.revoked,
                        name: label.name,
                        added_on: label.added_on,
                    }
                })
                .collect())
        })
    }
}
