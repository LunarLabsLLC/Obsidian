use std::collections::{BTreeMap, BTreeSet};

use obsidian_model::AttachmentId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use super::{Change, PENDING_EPOCH_SLOT, PENDING_ROTATION_SLOT, RESEAL_SLOT, VaultStore, db};
use crate::cbor::{decode_canonical, encode};
use crate::{
    Attachment, DeviceId, FORMAT_VERSION, ID_LEN, ItemId, Record, RecordEdit, VaultError, VaultId,
};

const MAX_RESEAL_LEN: usize = 1024 * 1024;
pub const MAX_RESEAL_ATTEMPTS: u64 = 3;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ResealIntent {
    pub(super) devices: BTreeSet<DeviceId>,
    pub(super) attachments: BTreeSet<AttachmentId>,
    swaps: BTreeMap<AttachmentId, AttachmentId>,
    failures: BTreeMap<AttachmentId, u64>,
}

#[derive(Serialize, Deserialize)]
struct WireReseal {
    v: u64,
    devices: Vec<ByteArray<ID_LEN>>,
    attachments: Vec<ByteArray<ID_LEN>>,
    swaps: Vec<(ByteArray<ID_LEN>, ByteArray<ID_LEN>)>,
    failures: Vec<(ByteArray<ID_LEN>, u64)>,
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
            swaps: self
                .swaps
                .iter()
                .map(|(old, new)| (ByteArray::new(old.0), ByteArray::new(new.0)))
                .collect(),
            failures: self
                .failures
                .iter()
                .map(|(id, count)| (ByteArray::new(id.0), *count))
                .collect(),
        })
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireReseal = decode_canonical(bytes, MAX_RESEAL_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let id = |bytes: ByteArray<ID_LEN>| AttachmentId(bytes.into_array());
        Ok(Self {
            devices: wire
                .devices
                .into_iter()
                .map(|bytes| DeviceId(bytes.into_array()))
                .collect(),
            attachments: wire.attachments.into_iter().map(id).collect(),
            swaps: wire
                .swaps
                .into_iter()
                .map(|(old, new)| (id(old), id(new)))
                .collect(),
            failures: wire
                .failures
                .into_iter()
                .map(|(bytes, count)| (id(bytes), count))
                .collect(),
        })
    }

    fn given_up(&self, id: AttachmentId) -> bool {
        self.failures
            .get(&id)
            .is_some_and(|count| *count >= MAX_RESEAL_ATTEMPTS)
    }
}

pub struct ResealSwap {
    pub vault: VaultId,
    pub item: ItemId,
    pub old: AttachmentId,
    pub new: AttachmentId,
    pub holds_old: bool,
}

pub struct ResealPlan {
    pub due: Vec<(VaultId, ItemId, Attachment)>,
    pub swapped: Vec<ResealSwap>,
    pub stale: Vec<AttachmentId>,
    pub failed: usize,
}

impl VaultStore {
    fn reseal_intent(&self) -> Result<Option<ResealIntent>, VaultError> {
        db::slot(&self.connection, RESEAL_SLOT)?
            .map(|bytes| ResealIntent::from_cbor(&bytes))
            .transpose()
    }

    pub fn unfinished_revocation(&self) -> Result<Option<DeviceId>, VaultError> {
        Ok(self.reseal_intent()?.and_then(|intent| {
            intent
                .devices
                .into_iter()
                .find_map(|device| self.registry.current(device))
        }))
    }

    pub fn pending_revocation(&self) -> Result<Option<DeviceId>, VaultError> {
        let (Some(pending), Some(intent)) = (self.pending_linked_epoch()?, self.reseal_intent()?)
        else {
            return Ok(None);
        };
        let next = self.received_registry(&self.connection, pending.entries())?;
        Ok(intent.devices.into_iter().find(|device| {
            self.registry.active(*device).is_some() && next.active(*device).is_none()
        }))
    }

    pub fn dismiss_unfinished_revocation(&mut self) -> Result<(), VaultError> {
        if self.rotation_waits()? {
            return Err(VaultError::RevocationUnfinished);
        }
        match self.abandoned_reseal_change()? {
            Some(change) => self.apply(vec![change]),
            None => Ok(()),
        }
    }

    pub(super) fn rotation_waits(&self) -> Result<bool, VaultError> {
        Ok(db::slot(&self.connection, PENDING_ROTATION_SLOT)?.is_some()
            || db::slot(&self.connection, PENDING_EPOCH_SLOT)?.is_some())
    }

    pub(super) fn listed_intent(&self) -> Result<ResealIntent, VaultError> {
        self.reseal_intent()?.ok_or(VaultError::NotFound)
    }

    pub(super) fn reseal_change(&self, revoked: DeviceId) -> Result<Change, VaultError> {
        let mut intent = self.reseal_intent()?.unwrap_or_default();
        intent.devices.insert(revoked);
        intent.attachments.extend(self.attachments_in_use());
        intent.failures.clear();
        Ok(Change::Slot(RESEAL_SLOT, intent.to_cbor()))
    }

    fn records(&self) -> impl Iterator<Item = (VaultId, ItemId, &Record)> {
        self.vaults.iter().flat_map(|(vault, state)| {
            state
                .entries
                .iter()
                .map(move |(item, sealed)| (*vault, *item, &sealed.value))
        })
    }

    pub(super) fn abandoned_reseal_change(&self) -> Result<Option<Change>, VaultError> {
        let Some(mut intent) = self.reseal_intent()? else {
            return Ok(None);
        };
        let kept: BTreeSet<DeviceId> = intent
            .devices
            .iter()
            .copied()
            .filter(|device| self.registry.current(*device).is_none())
            .collect();
        if kept.len() == intent.devices.len() {
            return Ok(None);
        }
        if kept.is_empty() && intent.swaps.is_empty() {
            return Ok(Some(Change::DeleteSlot(RESEAL_SLOT)));
        }
        intent.devices = kept;
        Ok(Some(Change::Slot(RESEAL_SLOT, intent.to_cbor())))
    }

    pub fn reseal_plan(&self) -> Result<Option<ResealPlan>, VaultError> {
        let Some(intent) = self.reseal_intent()? else {
            return Ok(None);
        };
        if self.rotation_waits()? {
            return Err(VaultError::RevocationUnfinished);
        }
        let active = |device: &DeviceId| self.registry.current(*device).is_some();
        if !intent.devices.is_empty() && intent.devices.iter().all(active) {
            return Ok(None);
        }
        let mut plan = ResealPlan {
            due: Vec::new(),
            swapped: Vec::new(),
            stale: Vec::new(),
            failed: 0,
        };
        for (old, new) in &intent.swaps {
            let holder = self
                .records()
                .find(|(_, _, record)| record.attachment(*new).is_some());
            match holder {
                Some((vault, item, record)) => plan.swapped.push(ResealSwap {
                    vault,
                    item,
                    old: *old,
                    new: *new,
                    holds_old: record.attachment(*old).is_some(),
                }),
                None => plan.stale.push(*old),
            }
        }
        for (vault, item, record) in self.records() {
            for attachment in record.attachments() {
                let id = attachment.id();
                if !intent.attachments.contains(&id) || intent.swaps.contains_key(&id) {
                    continue;
                }
                if intent.given_up(id) {
                    plan.failed += 1;
                } else {
                    plan.due.push((vault, item, attachment.clone()));
                }
            }
        }
        Ok(Some(plan))
    }

    fn edit_reseal(
        &mut self,
        vault: VaultId,
        item: ItemId,
        intent: &ResealIntent,
        edit: impl FnOnce(&mut Record, u64) -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        self.personal_state(vault)?;
        let mut entry = self.item(vault, item)?.duplicate()?;
        edit(&mut entry, self.unix_now())?;
        self.apply(vec![
            Change::Item(vault, item, Box::new(entry)),
            Change::Slot(RESEAL_SLOT, intent.to_cbor()),
        ])
    }

    pub fn reseal_attachment(
        &mut self,
        vault: VaultId,
        item: ItemId,
        old: AttachmentId,
        new: Attachment,
    ) -> Result<(), VaultError> {
        let mut intent = self.listed_intent()?;
        if !intent.attachments.contains(&old)
            || intent.swaps.contains_key(&old)
            || self.item(vault, item)?.attachment(old).is_none()
        {
            return Err(VaultError::InvalidField);
        }
        intent.swaps.insert(old, new.id());
        self.edit_reseal(vault, item, &intent, |record, now| {
            record.add_attachment_copy(new, now)
        })
    }

    pub fn switch_reseal(
        &mut self,
        vault: VaultId,
        item: ItemId,
        old: AttachmentId,
    ) -> Result<(), VaultError> {
        let intent = self.listed_intent()?;
        let new = *intent.swaps.get(&old).ok_or(VaultError::NotFound)?;
        let record = self.item(vault, item)?;
        if record.attachment(new).is_none() {
            return Err(VaultError::NotFound);
        }
        if record.attachment(old).is_none() {
            return Ok(());
        }
        self.edit_reseal(vault, item, &intent, |record, now| {
            record.apply(RecordEdit::Detach(old), now)
        })
    }

    pub fn abandon_reseal(
        &mut self,
        vault: VaultId,
        item: ItemId,
        old: AttachmentId,
    ) -> Result<(), VaultError> {
        let mut intent = self.listed_intent()?;
        let new = intent.swaps.remove(&old).ok_or(VaultError::NotFound)?;
        let record = self.item(vault, item)?;
        if record.attachment(old).is_none() {
            return Err(VaultError::InvalidField);
        }
        if record.attachment(new).is_none() {
            return self.apply(vec![Change::Slot(RESEAL_SLOT, intent.to_cbor())]);
        }
        self.edit_reseal(vault, item, &intent, |record, now| {
            record.apply(RecordEdit::Detach(new), now)
        })
    }

    pub fn retire_reseal(&mut self, old: AttachmentId) -> Result<(), VaultError> {
        let mut intent = self.listed_intent()?;
        if intent.swaps.remove(&old).is_none() {
            return Ok(());
        }
        self.apply(vec![Change::Slot(RESEAL_SLOT, intent.to_cbor())])
    }

    pub fn reseal_failed(&mut self, old: AttachmentId) -> Result<bool, VaultError> {
        let mut intent = self.listed_intent()?;
        let count = intent.failures.entry(old).or_insert(0);
        *count = count.saturating_add(1);
        let given_up = intent.given_up(old);
        self.apply(vec![Change::Slot(RESEAL_SLOT, intent.to_cbor())])?;
        Ok(given_up)
    }

    pub fn finish_reseal(&mut self) -> Result<(), VaultError> {
        match self.reseal_plan()? {
            Some(plan)
                if plan.due.is_empty()
                    && plan.swapped.is_empty()
                    && plan.stale.is_empty()
                    && plan.failed == 0 =>
            {
                let mut left = self.listed_intent()?;
                left.devices
                    .retain(|device| self.registry.current(*device).is_some());
                if left.devices.is_empty() {
                    return self.apply(vec![Change::DeleteSlot(RESEAL_SLOT)]);
                }
                left.attachments = self.attachments_in_use();
                left.failures.clear();
                self.apply(vec![Change::Slot(RESEAL_SLOT, left.to_cbor())])
            }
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
            swaps: [(AttachmentId([2; ID_LEN]), AttachmentId([4; ID_LEN]))].into(),
            failures: [(AttachmentId([3; ID_LEN]), 2)].into(),
        };
        assert_eq!(ResealIntent::from_cbor(&intent.to_cbor()).unwrap(), intent);
        assert!(!intent.given_up(AttachmentId([3; ID_LEN])));
        let other = encode(&WireReseal {
            v: FORMAT_VERSION + 1,
            devices: Vec::new(),
            attachments: Vec::new(),
            swaps: Vec::new(),
            failures: Vec::new(),
        });
        assert_eq!(
            ResealIntent::from_cbor(&other),
            Err(VaultError::UnsupportedVersion)
        );
    }
}
