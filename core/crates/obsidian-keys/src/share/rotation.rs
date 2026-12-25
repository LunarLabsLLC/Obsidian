use std::collections::{BTreeSet, HashSet};

use obsidian_account::AccountId;
use obsidian_model::{ID_LEN, ItemId, VaultId};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{decode_canonical, encode};
use crate::{
    FORMAT_VERSION, IdentityKeys, IssuerHead, ItemKey, ItemRecord, KeyError, MembershipChange,
    MembershipEntry, MembershipLog, ShareGrant, VaultKey, VerifiedIdentity, WrappedItemKey,
};

const MAX_JOB_LEN: usize = 512 * 1024;

pub struct Rotation {
    pub key: VaultKey,
    pub grants: Vec<ShareGrant>,
    pub job: RekeyJob,
    pub entries: Vec<MembershipEntry>,
}

impl Rotation {
    pub fn revoke(
        log: &mut MembershipLog,
        current: &VaultKey,
        removed: &[AccountId],
        remaining: &[VerifiedIdentity],
        sender: (&IdentityKeys, &VerifiedIdentity),
        head: IssuerHead,
        items: impl IntoIterator<Item = ItemId>,
    ) -> Result<Self, KeyError> {
        if current.vault() != log.vault() || current.epoch() != log.epoch() {
            return Err(KeyError::WrongKey);
        }
        if removed.is_empty() {
            return Err(KeyError::InvalidMembership);
        }
        let epoch = current
            .epoch()
            .checked_add(1)
            .ok_or(KeyError::InvalidMembership)?;
        let mut next = log.clone();
        let entries = removed
            .iter()
            .map(|member| MembershipChange::Remove { member: *member })
            .chain([MembershipChange::Epoch { epoch }])
            .map(|change| next.issue_at(change, sender, head))
            .collect::<Result<Vec<_>, _>>()?;
        let accounts: HashSet<_> = remaining.iter().map(VerifiedIdentity::account).collect();
        let expected: HashSet<_> = next
            .members()
            .map(|(account, _)| account)
            .filter(|account| *account != sender.1.account())
            .collect();
        if accounts.len() != remaining.len() || accounts != expected {
            return Err(KeyError::InvalidMembership);
        }
        let key = VaultKey::generate(current.vault(), epoch)?;
        let grants = remaining
            .iter()
            .map(|member| {
                let role = next
                    .role(member.account())
                    .ok_or(KeyError::InvalidMembership)?;
                ShareGrant::seal(&key, role, sender, member)
            })
            .collect::<Result<_, _>>()?;
        *log = next;
        Ok(Self {
            job: RekeyJob::new(current.vault(), current.epoch(), epoch, items),
            key,
            grants,
            entries,
        })
    }
}

pub struct RekeyedItem {
    pub version: u64,
    pub wrapped_key: WrappedItemKey,
    pub record: ItemRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyJob {
    vault: VaultId,
    from: u64,
    to: u64,
    pub(crate) pending: BTreeSet<ItemId>,
    pub(crate) done: BTreeSet<ItemId>,
}

impl RekeyJob {
    pub fn new(
        vault: VaultId,
        from: u64,
        to: u64,
        items: impl IntoIterator<Item = ItemId>,
    ) -> Self {
        Self {
            vault,
            from,
            to,
            pending: items.into_iter().collect(),
            done: BTreeSet::new(),
        }
    }

    pub fn vault(&self) -> VaultId {
        self.vault
    }

    pub fn from_epoch(&self) -> u64 {
        self.from
    }

    pub fn to_epoch(&self) -> u64 {
        self.to
    }

    pub fn pending(&self) -> impl Iterator<Item = ItemId> + '_ {
        self.pending.iter().copied()
    }

    pub fn progress(&self) -> (usize, usize) {
        (self.done.len(), self.done.len() + self.pending.len())
    }

    pub fn is_complete(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn forget(&mut self, item: ItemId) -> bool {
        self.pending.remove(&item)
    }

    pub fn rekey(
        &mut self,
        old: &VaultKey,
        new: &VaultKey,
        item: ItemId,
        version: u64,
        wrapped: &WrappedItemKey,
        record: &ItemRecord,
    ) -> Result<RekeyedItem, KeyError> {
        if old.vault() != self.vault
            || new.vault() != self.vault
            || old.epoch() != self.from
            || new.epoch() != self.to
        {
            return Err(KeyError::WrongKey);
        }
        if !self.pending.contains(&item) {
            return Err(KeyError::NotPending);
        }
        let plaintext = old
            .open_item_key(wrapped, item)?
            .open(record, self.vault, item, version)?;
        let next = version.checked_add(1).ok_or(KeyError::Malformed)?;
        let fresh = ItemKey::generate()?;
        let rekeyed = RekeyedItem {
            version: next,
            record: fresh.seal(self.vault, item, next, plaintext.as_bytes())?,
            wrapped_key: new.wrap_item_key(item, &fresh)?,
        };
        self.pending.remove(&item);
        self.done.insert(item);
        Ok(rekeyed)
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        let ids = |set: &BTreeSet<ItemId>| set.iter().map(|id| ByteArray::new(id.0)).collect();
        encode(&WireJob {
            v: FORMAT_VERSION,
            to: self.to,
            done: ids(&self.done),
            from: self.from,
            vault: ByteArray::new(self.vault.0),
            pending: ids(&self.pending),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireJob = decode_canonical(bytes, MAX_JOB_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(KeyError::UnsupportedVersion);
        }
        let ids = |list: Vec<ByteArray<ID_LEN>>| -> Result<BTreeSet<ItemId>, KeyError> {
            let ids: Vec<_> = list.into_iter().map(|id| ItemId(id.into_array())).collect();
            if ids.windows(2).all(|pair| pair[0] < pair[1]) {
                Ok(ids.into_iter().collect())
            } else {
                Err(KeyError::Malformed)
            }
        };
        let (pending, done) = (ids(wire.pending)?, ids(wire.done)?);
        if !pending.is_disjoint(&done) || wire.to <= wire.from {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            vault: VaultId(wire.vault.into_array()),
            from: wire.from,
            to: wire.to,
            pending,
            done,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireJob {
    v: u64,
    to: u64,
    done: Vec<ByteArray<ID_LEN>>,
    from: u64,
    vault: ByteArray<ID_LEN>,
    pending: Vec<ByteArray<ID_LEN>>,
}
