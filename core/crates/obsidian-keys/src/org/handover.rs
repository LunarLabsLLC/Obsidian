use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use super::{OrgPolicy, OrgRoster};
use crate::cbor::{decode_canonical, encode};
use crate::{
    DirectoryEntry, FORMAT_VERSION, IdentityKeys, KeyError, OrgRecoveryKeyStatement,
    OrgRecoveryPublic,
};

const MAX_OWNER_HANDOVER_LEN: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgOwnerHandover {
    entry: DirectoryEntry,
    policy: OrgPolicy,
    recovery_key: Option<OrgRecoveryKeyStatement>,
}

impl OrgOwnerHandover {
    pub fn sign(
        roster: &OrgRoster,
        policy: &OrgPolicy,
        held: Option<&OrgRecoveryKeyStatement>,
        carried: Option<&OrgRecoveryPublic>,
        (current, next): (&IdentityKeys, &IdentityKeys),
    ) -> Result<Self, KeyError> {
        let entry = roster.owner_key().rotate(current, next)?;
        let signer = (next, &entry);
        let handover = Self {
            policy: policy.advance(policy.rules, signer)?,
            recovery_key: carried
                .map(|key| {
                    let seq = OrgRecoveryKeyStatement::next_seq(held).ok_or(KeyError::Malformed)?;
                    OrgRecoveryKeyStatement::sign(key, seq, signer)
                })
                .transpose()?,
            entry,
        };
        roster.hand_over(policy, held, &handover)?;
        Ok(handover)
    }

    pub fn entry(&self) -> &DirectoryEntry {
        &self.entry
    }

    pub fn policy(&self) -> &OrgPolicy {
        &self.policy
    }

    pub fn recovery_key(&self) -> Option<&OrgRecoveryKeyStatement> {
        self.recovery_key.as_ref()
    }

    pub fn admitted_by(
        &self,
        roster: &OrgRoster,
        policy: &OrgPolicy,
        held: Option<&OrgRecoveryKeyStatement>,
    ) -> bool {
        roster.hand_over(policy, held, self).is_ok()
    }

    pub fn settles_recovery_key(&self, held: Option<&OrgRecoveryKeyStatement>) -> bool {
        self.recovery_key
            .as_ref()
            .is_some_and(|key| OrgRecoveryKeyStatement::next_seq(held) == Some(key.seq()))
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireHandover {
            v: FORMAT_VERSION,
            entry: ByteBuf::from(self.entry.to_cbor()),
            policy: ByteBuf::from(self.policy.to_cbor()),
            recovery_key: self
                .recovery_key
                .as_ref()
                .map(|statement| ByteBuf::from(statement.to_cbor())),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireHandover = decode_canonical(bytes, MAX_OWNER_HANDOVER_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(KeyError::UnsupportedVersion);
        }
        Ok(Self {
            entry: DirectoryEntry::from_cbor(&wire.entry)?,
            policy: OrgPolicy::from_cbor(&wire.policy)?,
            recovery_key: wire
                .recovery_key
                .map(|statement| OrgRecoveryKeyStatement::from_cbor(&statement))
                .transpose()?,
        })
    }
}

impl OrgRoster {
    pub fn hand_over(
        &self,
        policy: &OrgPolicy,
        held: Option<&OrgRecoveryKeyStatement>,
        handover: &OrgOwnerHandover,
    ) -> Result<Self, KeyError> {
        self.admits_policy(policy)?;
        let (mut handovers, mut restarts) = (self.handovers.clone(), self.restarts.clone());
        restarts
            .last_mut()
            .map_or(&mut handovers, |restarted| &mut restarted.handovers)
            .push(handover.entry.clone());
        let next = Self::chained(
            self.genesis.clone(),
            self.owner.clone(),
            handovers,
            restarts,
        )?;
        next.admits_policy(&handover.policy)?;
        policy.check_next(&handover.policy)?;
        if policy.rules != handover.policy.rules {
            return Err(KeyError::PolicyMismatch);
        }
        if let Some(held) = held {
            self.admits_recovery_key(held)?;
        }
        if let Some(carried) = &handover.recovery_key {
            next.admits_recovery_key(carried)?;
            if OrgRecoveryKeyStatement::next_seq(held) != Some(carried.seq()) {
                return Err(KeyError::WrongKey);
            }
        }
        Ok(next)
    }
}

#[derive(Serialize, Deserialize)]
struct WireHandover {
    v: u64,
    entry: ByteBuf,
    policy: ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_key: Option<ByteBuf>,
}
