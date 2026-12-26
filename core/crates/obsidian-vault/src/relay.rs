use std::collections::{BTreeMap, BTreeSet};

use obsidian_crypto::{SealingPublicKey, VerifyingKey, sha256};

use crate::commit::{Commit, CommitHeader, Leaf, record_set_digest, verify_signer};
use crate::registry::{Entry, EntryKind, Hash, Registry, Signer, Via};
use crate::{
    AccountId, DeviceId, ItemId, SyncRecord, SyncRecordState, VaultError, VaultId, VaultKind,
};
use obsidian_keys::{Fingerprint, ItemRecord, WrappedItemKey};

pub const MAX_HLC_LEAD_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("the commit does not follow the current vault head")]
    HeadMoved,
    #[error("the commit was made at an older key epoch")]
    EpochRequired,
    #[error("this registry or commit change is not accepted by the server yet")]
    Unsupported,
    #[error(transparent)]
    Invalid(#[from] VaultError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayDevice {
    pub id: DeviceId,
    pub key: VerifyingKey,
    pub active: bool,
    pub browser: bool,
}

#[derive(Debug, Clone)]
pub struct RelayRegistry {
    registry: Registry,
}

impl RelayRegistry {
    pub fn register(entries: &[Vec<u8>]) -> Result<(Self, DeviceId), RelayError> {
        let (first, rest) = entries.split_first().ok_or(VaultError::InvalidField)?;
        let mut registry = Registry::from_entries(std::iter::once(first.as_slice()))?;
        let decoded = rest
            .iter()
            .map(|entry| Entry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let mut start = 0;
        for (index, entry) in decoded.iter().enumerate() {
            if index + 1 == decoded.len() || matches!(entry.kind, EntryKind::Epoch { .. }) {
                registry.receive(&decoded[start..=index], &BTreeMap::new())?;
                start = index + 1;
            }
        }
        let last = decoded.last().ok_or(VaultError::InvalidField)?;
        let (EntryKind::Server { .. }, Signer::Device(signer)) = (&last.kind, last.signer) else {
            return Err(VaultError::InvalidField.into());
        };
        let checked = Self { registry };
        checked.refuse_organisation_vaults()?;
        Ok((checked, signer))
    }

    pub fn from_stored(entries: &[Vec<u8>]) -> Result<Self, RelayError> {
        Ok(Self {
            registry: Registry::from_entries(entries.iter().map(Vec::as_slice))?,
        })
    }

    pub fn extend_stored(&mut self, entries: &[Vec<u8>]) -> Result<(), RelayError> {
        self.registry
            .accept_stored(entries.iter().map(Vec::as_slice))?;
        Ok(())
    }

    pub fn removes(entries: &[Vec<u8>]) -> Result<bool, RelayError> {
        for entry in entries {
            if matches!(
                Entry::from_cbor(entry)?.kind,
                EntryKind::RevokeDevice { .. } | EntryKind::VaultDelete { .. }
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn append(&mut self, entries: &[Vec<u8>], heads: &[&[u8]]) -> Result<(), RelayError> {
        let decoded = entries
            .iter()
            .map(|entry| Entry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        if decoded.is_empty() {
            return Err(VaultError::InvalidField.into());
        }
        if !decoded.iter().all(|entry| {
            matches!(
                entry.kind,
                EntryKind::AddDevice { .. }
                    | EntryKind::ReplaceDevice { .. }
                    | EntryKind::VaultAdd { .. }
                    | EntryKind::VaultDelete { .. }
            )
        }) {
            return Err(RelayError::Unsupported);
        }
        self.receive(&decoded, heads)
    }

    fn receive(&mut self, decoded: &[Entry], heads: &[&[u8]]) -> Result<(), RelayError> {
        let (seq, prev) = self.registry.head();
        let first = &decoded[0];
        if first.seq != seq.saturating_add(1) || first.prev != prev {
            return Err(RelayError::HeadMoved);
        }
        let pins = heads
            .iter()
            .map(|head| {
                let header = Commit::from_cbor(head)?.header().clone();
                Ok((header.vault, header.counters))
            })
            .collect::<Result<BTreeMap<_, _>, VaultError>>()?;
        let mut next = self.registry.clone();
        next.receive(decoded, &pins)?;
        let checked = Self { registry: next };
        checked.refuse_organisation_vaults()?;
        *self = checked;
        Ok(())
    }

    pub fn rotate(
        &mut self,
        entries: &[Vec<u8>],
        heads: &[&[u8]],
    ) -> Result<RotatedEpoch, RelayError> {
        let decoded = entries
            .iter()
            .map(|entry| Entry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        if !decoded.iter().all(|entry| {
            matches!(
                entry.kind,
                EntryKind::AddDevice { .. }
                    | EntryKind::ReplaceDevice { .. }
                    | EntryKind::RevokeDevice { .. }
                    | EntryKind::SetRecovery { recovery: Some(_) }
                    | EntryKind::Keyring { .. }
                    | EntryKind::Epoch { .. }
            )
        }) {
            return Err(RelayError::Unsupported);
        }
        let mut epochs = decoded.iter().filter_map(|entry| match &entry.kind {
            EntryKind::Epoch {
                sealed,
                recovery_blob,
                ..
            } => Some((sealed.clone(), *recovery_blob)),
            _ => None,
        });
        let (Some((sealed, recovery)), None) = (epochs.next(), epochs.next()) else {
            return Err(VaultError::InvalidField.into());
        };
        let (seq, prev) = self.registry.head();
        if decoded[0].seq != seq.saturating_add(1) || decoded[0].prev != prev {
            return Err(RelayError::HeadMoved);
        }
        let pins = heads
            .iter()
            .map(|head| {
                let header = Commit::from_cbor(head)?.header().clone();
                Ok((header.vault, header.counters))
            })
            .collect::<Result<BTreeMap<_, _>, VaultError>>()?;
        let mut next = self.registry.clone();
        next.receive(&decoded, &pins)?;
        if next.epoch() != self.registry.epoch().saturating_add(1)
            || next.recovery().map(|info| info.blob) != recovery
        {
            return Err(VaultError::InvalidField.into());
        }
        let checked = Self { registry: next };
        checked.refuse_organisation_vaults()?;
        *self = checked;
        Ok(RotatedEpoch {
            epoch: self.registry.epoch(),
            sealed,
            recovery,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.registry.epoch()
    }

    pub fn recovery(&self) -> Option<(Hash, VerifyingKey)> {
        self.registry.recovery().map(|info| (info.id, info.sign))
    }

    pub fn recovery_setter(&self) -> Option<DeviceId> {
        self.registry.recovery_setter()
    }

    pub fn recovered_devices(entries: &[Vec<u8>]) -> Result<Vec<DeviceId>, RelayError> {
        let mut devices = Vec::new();
        for entry in entries {
            if let EntryKind::AddDevice {
                device,
                via: Via::Recovery,
                ..
            } = Entry::from_cbor(entry)?.kind
            {
                devices.push(device);
            }
        }
        Ok(devices)
    }

    pub fn paired_by(
        entries: &[Vec<u8>],
        paired: DeviceId,
    ) -> Result<Option<DeviceId>, RelayError> {
        for entry in entries.iter().rev() {
            let entry = Entry::from_cbor(entry)?;
            if let (EntryKind::AddDevice { device, via, .. }, Signer::Device(signer)) =
                (&entry.kind, entry.signer)
                && *device == paired
            {
                return Ok((*via == Via::Pairing).then_some(signer));
            }
        }
        Ok(None)
    }

    pub fn is_active(&self, device: DeviceId) -> bool {
        self.registry.active(device).is_some()
    }

    pub fn add_vault(&mut self, vault: VaultId, entries: &[Vec<u8>]) -> Result<(), RelayError> {
        let decoded = entries
            .iter()
            .map(|entry| Entry::from_cbor(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let added = match decoded.as_slice() {
            [added] => added,
            [keyring, added] if matches!(keyring.kind, EntryKind::Keyring { .. }) => added,
            _ => return Err(VaultError::InvalidField.into()),
        };
        match added.kind {
            EntryKind::VaultAdd { vault: id, .. } if id == vault => {}
            _ => return Err(VaultError::InvalidField.into()),
        }
        self.receive(&decoded, &[])
    }

    fn refuse_organisation_vaults(&self) -> Result<(), RelayError> {
        if self
            .registry
            .vaults()
            .values()
            .any(|kind| *kind == VaultKind::Organisation)
        {
            return Err(RelayError::Unsupported);
        }
        Ok(())
    }

    pub fn account(&self) -> AccountId {
        self.registry.account()
    }

    pub fn head(&self) -> (u64, Hash) {
        self.registry.head()
    }

    pub fn server(&self) -> &str {
        self.registry.server()
    }

    pub fn receipt_key(&self) -> Option<VerifyingKey> {
        self.registry.receipt_key()
    }

    pub fn account_keys(&self) -> Option<(SealingPublicKey, VerifyingKey)> {
        self.registry.account_keys()
    }

    pub fn replaced_identity(&self, fingerprint: Fingerprint) -> bool {
        let published = self.registry.identity_history();
        published.contains(&fingerprint) && published.last() != Some(&fingerprint)
    }

    pub fn succeeds_identity(&self, replaced: Fingerprint, next: Fingerprint) -> bool {
        let published = self.registry.identity_history();
        match published.iter().position(|known| *known == replaced) {
            Some(at) => published[at + 1..].contains(&next),
            None => published.last() == Some(&next),
        }
    }

    pub fn account_key_at(
        &self,
        at: (u64, Hash),
    ) -> Result<Option<(SealingPublicKey, VerifyingKey)>, RelayError> {
        Ok(self.registry.account_key_at(at)?)
    }

    pub fn vaults(&self) -> impl Iterator<Item = VaultId> + '_ {
        self.registry.vaults().keys().copied()
    }

    pub fn devices(&self) -> impl Iterator<Item = RelayDevice> + '_ {
        self.registry
            .device_keys()
            .map(|(id, key, active, browser)| RelayDevice {
                id,
                key,
                active,
                browser,
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedEpoch {
    pub epoch: u64,
    pub sealed: BTreeMap<DeviceId, Hash>,
    pub recovery: Option<Hash>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayLeaf {
    pub item: ItemId,
    pub version: u64,
    pub live: Option<(Hash, Hash)>,
}

impl From<RelayLeaf> for Leaf {
    fn from(leaf: RelayLeaf) -> Self {
        Self {
            item: leaf.item,
            version: leaf.version,
            live: leaf.live,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCommit {
    pub seq: u64,
    pub hash: Hash,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedWrite {
    pub commits: Vec<RelayCommit>,
    pub records: Vec<RelayLeaf>,
}

pub struct CommitWrite<'a> {
    pub vault: VaultId,
    pub head: Option<&'a [u8]>,
    pub stored: &'a BTreeMap<ItemId, RelayLeaf>,
    pub history: &'a [Vec<u8>],
    pub commit: &'a [u8],
    pub records: &'a [SyncRecord],
    pub now_ms: u64,
}

impl CommitWrite<'_> {
    pub fn check(&self, registry: &RelayRegistry) -> Result<AcceptedWrite, RelayError> {
        let registry = &registry.registry;
        let kind = *registry
            .vaults()
            .get(&self.vault)
            .ok_or(VaultError::NotFound)?;
        let head = self.head.map(Commit::from_cbor).transpose()?;
        let incoming = Commit::from_cbor(self.commit)?;
        if let Some(head) = &head {
            let header = incoming.header();
            if Some(header.seq) != head.header().seq.checked_add(1) || header.prev != head.hash() {
                return Err(RelayError::HeadMoved);
            }
            if !self.history.is_empty() {
                return Err(VaultError::InvalidField.into());
            }
        }
        let mut chain = self
            .history
            .iter()
            .map(|bytes| Commit::from_cbor(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        chain.push(incoming);
        let mut leaves: BTreeMap<ItemId, Leaf> = self
            .stored
            .iter()
            .map(|(item, leaf)| (*item, (*leaf).into()))
            .collect();
        let mut previous = head.as_ref();
        let mut changed = BTreeSet::new();
        let mut unknown = BTreeSet::new();
        let deadline = self.now_ms.saturating_add(MAX_HLC_LEAD_MS);
        for commit in &chain {
            let header = commit.header();
            if header.vault != self.vault || header.kind != kind {
                return Err(VaultError::InvalidField.into());
            }
            if header.rekey && head.is_some() {
                return Err(RelayError::Unsupported);
            }
            match previous {
                Some(previous) => commit.check_follows(previous)?,
                None => commit.check_genesis()?,
            }
            verify_signer(registry, commit)?;
            if header.hlc.ms() > deadline || header.changes.iter().any(|c| c.hlc.ms() > deadline) {
                return Err(VaultError::InvalidField.into());
            }
            if header.rekey {
                unknown = leaves
                    .values()
                    .filter(|leaf| leaf.live.is_some())
                    .map(|leaf| leaf.item)
                    .collect();
                changed.retain(|item| !unknown.contains(item));
            }
            for change in &header.changes {
                unknown.remove(&change.item);
                let before = leaves.get(&change.item);
                let version = before.map_or(0, |leaf| leaf.version);
                if change.base != version
                    || change.version <= version
                    || (before.is_none() && change.put.is_none())
                {
                    return Err(VaultError::Rollback.into());
                }
                leaves.insert(
                    change.item,
                    Leaf {
                        item: change.item,
                        version: change.version,
                        live: change.put,
                    },
                );
                changed.insert(change.item);
            }
            if unknown.is_empty() {
                check_record_set(self.vault, header, &leaves)?;
            }
            previous = Some(commit);
        }
        let last = chain.last().ok_or(VaultError::InvalidField)?.header();
        if last.epoch != registry.epoch() {
            return Err(RelayError::EpochRequired);
        }
        if last.min_suite < registry.suite_floor() {
            return Err(VaultError::Downgrade.into());
        }
        let mut provided = BTreeSet::new();
        let mut records = Vec::with_capacity(self.records.len());
        for record in self.records {
            let leaf = record_leaf(record, self.vault, last.epoch, last.min_suite)?;
            if !provided.insert(record.item) {
                return Err(VaultError::Tampered.into());
            }
            if unknown.remove(&record.item) {
                if leaves.get(&record.item).map(|stored| stored.version) != Some(leaf.version)
                    || leaf.live.is_none()
                {
                    return Err(VaultError::Tampered.into());
                }
                leaves.insert(record.item, leaf);
                changed.insert(record.item);
            } else if !changed.contains(&record.item) || leaves.get(&record.item) != Some(&leaf) {
                return Err(VaultError::Tampered.into());
            }
            records.push(RelayLeaf {
                item: leaf.item,
                version: leaf.version,
                live: leaf.live,
            });
        }
        if provided != changed || !unknown.is_empty() {
            return Err(VaultError::Tampered.into());
        }
        check_record_set(self.vault, last, &leaves)?;
        let start = match &head {
            Some(head) => head.header().seq + 1,
            None => 0,
        };
        let commits = chain
            .iter()
            .zip(start..)
            .zip(self.history.iter().map(Vec::as_slice).chain([self.commit]))
            .map(|((commit, seq), bytes)| {
                if commit.header().seq != seq {
                    return Err(VaultError::InvalidField);
                }
                Ok(RelayCommit {
                    seq,
                    hash: commit.hash(),
                    bytes: bytes.to_vec(),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(AcceptedWrite { commits, records })
    }
}

impl CommitWrite<'_> {
    pub fn check_rekey(&self, registry: &RelayRegistry) -> Result<AcceptedWrite, RelayError> {
        let registry = &registry.registry;
        let kind = *registry
            .vaults()
            .get(&self.vault)
            .ok_or(VaultError::NotFound)?;
        let head = Commit::from_cbor(self.head.ok_or(VaultError::InvalidField)?)?;
        let incoming = Commit::from_cbor(self.commit)?;
        let header = incoming.header();
        if Some(header.seq) != head.header().seq.checked_add(1) || header.prev != head.hash() {
            return Err(RelayError::HeadMoved);
        }
        if !self.history.is_empty()
            || header.vault != self.vault
            || header.kind != kind
            || !header.rekey
            || !header.changes.is_empty()
            || header.hlc.ms() > self.now_ms.saturating_add(MAX_HLC_LEAD_MS)
        {
            return Err(VaultError::InvalidField.into());
        }
        incoming.check_follows(&head)?;
        verify_signer(registry, &incoming)?;
        if header.epoch != registry.epoch() {
            return Err(RelayError::EpochRequired);
        }
        if header.min_suite < registry.suite_floor() {
            return Err(VaultError::Downgrade.into());
        }
        let mut leaves: BTreeMap<ItemId, Leaf> = self
            .stored
            .iter()
            .map(|(item, leaf)| (*item, (*leaf).into()))
            .collect();
        let live: BTreeSet<ItemId> = self
            .stored
            .values()
            .filter(|leaf| leaf.live.is_some())
            .map(|leaf| leaf.item)
            .collect();
        let mut provided = BTreeSet::new();
        let mut records = Vec::with_capacity(self.records.len());
        for record in self.records {
            let leaf = record_leaf(record, self.vault, header.epoch, header.min_suite)?;
            let stored = self.stored.get(&record.item).ok_or(VaultError::Tampered)?;
            if leaf.live.is_none()
                || stored.live.is_none()
                || stored.version != leaf.version
                || !provided.insert(record.item)
            {
                return Err(VaultError::Tampered.into());
            }
            leaves.insert(record.item, leaf);
            records.push(RelayLeaf {
                item: leaf.item,
                version: leaf.version,
                live: leaf.live,
            });
        }
        let set: Vec<_> = leaves.values().copied().collect();
        if provided != live
            || header.records
                != (
                    set.len() as u64,
                    record_set_digest(self.vault, header.epoch, &set),
                )
        {
            return Err(VaultError::Tampered.into());
        }
        Ok(AcceptedWrite {
            commits: vec![RelayCommit {
                seq: header.seq,
                hash: incoming.hash(),
                bytes: self.commit.to_vec(),
            }],
            records,
        })
    }
}

fn check_record_set(
    vault: VaultId,
    header: &CommitHeader,
    leaves: &BTreeMap<ItemId, Leaf>,
) -> Result<(), VaultError> {
    let set: Vec<_> = leaves.values().copied().collect();
    if header.records
        != (
            set.len() as u64,
            record_set_digest(vault, header.epoch, &set),
        )
    {
        return Err(VaultError::Tampered);
    }
    Ok(())
}

fn record_leaf(
    record: &SyncRecord,
    vault: VaultId,
    epoch: u64,
    min_suite: u64,
) -> Result<Leaf, VaultError> {
    let live = match &record.state {
        SyncRecordState::Live {
            envelope,
            wrapped_key,
        } => {
            if ItemRecord::from_cbor(envelope)?.suite().id() < min_suite {
                return Err(VaultError::Downgrade);
            }
            let wrapped = WrappedItemKey::from_cbor(wrapped_key)?;
            if wrapped.vault() != vault || wrapped.item() != record.item || wrapped.epoch() != epoch
            {
                return Err(VaultError::InvalidField);
            }
            Some((sha256(envelope), sha256(wrapped_key)))
        }
        SyncRecordState::Deleted => None,
    };
    if record.version == 0 {
        return Err(VaultError::InvalidField);
    }
    Ok(Leaf {
        item: record.item,
        version: record.version,
        live,
    })
}

pub fn commit_counters(bytes: &[u8]) -> Result<Vec<(DeviceId, u64)>, VaultError> {
    Ok(Commit::from_cbor(bytes)?
        .header()
        .counters
        .iter()
        .map(|(device, counter)| (*device, *counter))
        .collect())
}

pub fn commit_counter(bytes: &[u8], device: DeviceId) -> Result<u64, VaultError> {
    Ok(Commit::from_cbor(bytes)?
        .header()
        .counters
        .get(&device)
        .copied()
        .unwrap_or(0))
}
