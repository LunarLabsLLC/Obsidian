use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::{DeviceId, ID_LEN, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Hlc {
    ms: u64,
    logical: u32,
    device: DeviceId,
}

impl Hlc {
    pub(crate) fn new(ms: u64, logical: u32, device: DeviceId) -> Self {
        Self {
            ms,
            logical,
            device,
        }
    }

    pub(crate) fn at(ms: u64, device: DeviceId) -> Self {
        Self::new(ms, 0, device)
    }

    pub(crate) fn ms(self) -> u64 {
        self.ms
    }

    pub(crate) fn device(self) -> DeviceId {
        self.device
    }

    pub(crate) fn tick(self, now_ms: u64, device: DeviceId) -> Result<Self, VaultError> {
        if device != self.device {
            return Err(VaultError::InvalidField);
        }
        let ms = now_ms.max(self.ms);
        let logical = if ms == self.ms {
            self.logical
                .checked_add(1)
                .ok_or(VaultError::InvalidField)?
        } else {
            0
        };
        Ok(Self {
            ms,
            logical,
            device,
        })
    }

    pub(crate) fn wire(self) -> WireHlc {
        WireHlc {
            ms: self.ms,
            device: ByteArray::new(self.device.0),
            logical: u64::from(self.logical),
        }
    }

    pub(crate) fn from_wire(wire: WireHlc) -> Result<Self, VaultError> {
        Ok(Self {
            ms: wire.ms,
            logical: u32::try_from(wire.logical).map_err(|_| VaultError::InvalidField)?,
            device: DeviceId(wire.device.into_array()),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct WireHlc {
    pub(crate) ms: u64,
    pub(crate) device: ByteArray<ID_LEN>,
    pub(crate) logical: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: DeviceId = DeviceId([0x11; ID_LEN]);
    const OTHER: DeviceId = DeviceId([0x22; ID_LEN]);

    #[test]
    fn ordering_is_milliseconds_then_logical_then_device() {
        let earlier = Hlc::new(5, 9, OTHER);
        let later_logical = Hlc::new(5, 10, DEVICE);
        let later_ms = Hlc::new(6, 0, DEVICE);
        let same_time_lower_device = Hlc::new(6, 0, DEVICE);
        let same_time_higher_device = Hlc::new(6, 0, OTHER);
        assert!(earlier < later_logical);
        assert!(later_logical < later_ms);
        assert!(same_time_lower_device < same_time_higher_device);
    }

    #[test]
    fn an_hlc_that_overflows_or_names_another_device_is_refused() {
        let full = Hlc::new(5, u32::MAX, DEVICE);
        assert_eq!(full.tick(5, DEVICE).err(), Some(VaultError::InvalidField));
        assert_eq!(full.tick(4, DEVICE).err(), Some(VaultError::InvalidField));
        assert_eq!(full.tick(6, DEVICE).unwrap(), Hlc::new(6, 0, DEVICE));
        assert_eq!(
            Hlc::at(1, DEVICE).tick(2, OTHER).err(),
            Some(VaultError::InvalidField)
        );
        let overflowed = WireHlc {
            ms: 5,
            device: ByteArray::new(DEVICE.0),
            logical: u64::from(u32::MAX) + 1,
        };
        assert_eq!(
            Hlc::from_wire(overflowed).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            Hlc::from_wire(Hlc::new(5, u32::MAX, DEVICE).wire())
                .unwrap()
                .logical,
            u32::MAX
        );
    }
}
