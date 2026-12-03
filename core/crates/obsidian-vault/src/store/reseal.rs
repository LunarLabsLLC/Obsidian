use std::collections::BTreeSet;

use obsidian_model::AttachmentId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use super::{Change, RESEAL_SLOT, VaultStore, db};
use crate::cbor::{decode_canonical, encode};
use crate::{
    Attachment, DeviceId, FORMAT_VERSION, ID_LEN, ItemId, RecordEdit, VaultError, VaultId,
};

const MAX_RESEAL_LEN: usize = 512 * 1024;

#[derive(Debug, Default, PartialEq, Eq)]
struct ResealIntent {
    devices: BTreeSet<DeviceId>,
    attachments: BTreeSet<AttachmentId>,
}

#[derive(Serialize, Deserialize)]
struct WireReseal {
    v: u64,
    devices: Vec<ByteArray<ID_LEN>>,
    attachments: Vec<ByteArray<ID_LEN>>,
}

impl ResealIntent {
    fn to_cbor(&self) -> Vec<u8> {
        encode(&WireReseal {
            v: FORMAT_VERSION,
            devices: self.devices.iter().map(|id| ByteArray::new(id.0)).collect(),
            attachments: self
                .attachments
                .iter()
                .map(|id| ByteArray::new(id.0))
                .collect(),
        })
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireReseal = decode_canonical(bytes, MAX_RESEAL_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        Ok(Self {
            devices: wire
                .devices
                .into_iter()
                .map(|id| DeviceId(id.into_array()))
                .collect(),
            attachments: wire
                .attachments
                .into_iter()
                .map(|id| AttachmentId(id.into_array()))
                .collect(),
        })
    }
}

pub struct ResealPlan {
    pub retired: BTreeSet<AttachmentId>,
    pub due: Vec<(VaultId, ItemId, Attachment)>,
}

impl VaultStore {
    fn reseal_intent(&self) -> Result<Option<ResealIntent>, VaultError> {
        db::slot(&self.connection, RESEAL_SLOT)?
            .map(|bytes| ResealIntent::from_cbor(&bytes))
            .transpose()
    }

    pub(super) fn reseal_change(&self, revoked: DeviceId) -> Result<Change, VaultError> {
        let mut intent = self.reseal_intent()?.unwrap_or_default();
        intent.devices.insert(revoked);
        intent.attachments.extend(self.attachments_in_use());
        Ok(Change::Slot(RESEAL_SLOT, intent.to_cbor()))
    }

    pub fn reseal_plan(&self) -> Result<Option<ResealPlan>, VaultError> {
        let Some(intent) = self.reseal_intent()? else {
            return Ok(None);
        };
        if intent
            .devices
            .iter()
            .any(|device| self.registry.active(*device).is_some())
        {
            return Ok(None);
        }
        let due = self
            .vaults
            .iter()
            .flat_map(|(vault, state)| {
                state
                    .entries
                    .iter()
                    .map(move |(item, sealed)| (*vault, *item, &sealed.value))
            })
            .flat_map(|(vault, item, record)| {
                record
                    .attachments()
                    .iter()
                    .filter(|attachment| intent.attachments.contains(&attachment.id()))
                    .map(move |attachment| (vault, item, attachment.clone()))
            })
            .collect();
        Ok(Some(ResealPlan {
            retired: intent.attachments,
            due,
        }))
    }

    pub fn replace_attachment(
        &mut self,
        vault: VaultId,
        item: ItemId,
        old: AttachmentId,
        new: Attachment,
    ) -> Result<(), VaultError> {
        self.personal_state(vault)?;
        let mut entry = self.item(vault, item)?.duplicate()?;
        entry.apply(RecordEdit::Replace(old, new), self.unix_now())?;
        self.apply(vec![Change::Item(vault, item, Box::new(entry))])
    }

    pub fn finish_reseal(&mut self) -> Result<(), VaultError> {
        match self.reseal_plan()? {
            Some(plan) if plan.due.is_empty() => self.apply(vec![Change::DeleteSlot(RESEAL_SLOT)]),
            Some(_) => Err(VaultError::Stale),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_intent_round_trips_and_refuses_other_versions() {
        let intent = ResealIntent {
            devices: [DeviceId([1; ID_LEN])].into(),
            attachments: [AttachmentId([2; ID_LEN]), AttachmentId([3; ID_LEN])].into(),
        };
        assert_eq!(ResealIntent::from_cbor(&intent.to_cbor()).unwrap(), intent);
        let other = encode(&WireReseal {
            v: FORMAT_VERSION + 1,
            devices: Vec::new(),
            attachments: Vec::new(),
        });
        assert_eq!(
            ResealIntent::from_cbor(&other),
            Err(VaultError::UnsupportedVersion)
        );
    }
}
