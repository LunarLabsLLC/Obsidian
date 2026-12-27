use super::*;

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
    pub sign_in_entry: bool,
    pub joined_by: Option<DeviceJoin>,
    pub added_at_entry: u64,
    pub removed_at_entry: Option<u64>,
}

#[uniffi::export]
impl ObsidianStore {
    pub fn devices(&self) -> Result<Vec<DeviceView>, ObsidianError> {
        self.with(|session| {
            let this = session.store.device_id();
            Ok(session
                .store
                .devices()
                .into_iter()
                .map(|listed| DeviceView {
                    device_id: hex(&listed.device.0),
                    this_device: listed.device == this,
                    sign_in_entry: listed.sign_in_identity,
                    joined_by: listed.joined.map(Into::into),
                    added_at_entry: listed.added,
                    removed_at_entry: listed.revoked,
                })
                .collect())
        })
    }
}
