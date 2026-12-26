use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, sha256};
use obsidian_model::ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use super::{OrgId, OrgPolicy, OrgRoster, check_owner_keys};
use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    DirectoryEntry, FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError,
    OrgRecoveryPublic,
};

pub const ORG_OWNER_RESTART_LABEL: &str = "obsidian/v1/org-owner-restart";
pub const ORG_OWNER_RESTART_KIND: &str = "org-owner-restart";
pub const MAX_ORG_OWNER_RESTARTS: usize = 32;
const MAX_STATEMENT_LEN: usize = 1024;
const MAX_OWNER_RESTART_LEN: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RestartStatement {
    org: OrgId,
    signer: AccountId,
    signer_fp: Fingerprint,
    policy_hash: [u8; KEY_LEN],
    replaced_fp: Fingerprint,
    roster_hash: [u8; KEY_LEN],
    ended_ork_fp: Option<Fingerprint>,
    signature: Signature,
}

impl RestartStatement {
    fn sign(
        roster: &OrgRoster,
        policy: &OrgPolicy,
        ended: Option<&OrgRecoveryPublic>,
        (keys, entry): (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        check_owner_keys(keys, entry)?;
        let mut statement = Self {
            org: roster.org(),
            signer: entry.account(),
            signer_fp: entry.fingerprint(),
            policy_hash: policy.hash(),
            replaced_fp: roster.owner_key().fingerprint(),
            roster_hash: sha256(&roster.to_cbor()),
            ended_ork_fp: ended.map(OrgRecoveryPublic::fingerprint),
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        statement.signature = keys.signing().sign(&labelled(
            ORG_OWNER_RESTART_LABEL,
            &encode(&statement.wire(false)),
        ));
        Ok(statement)
    }

    fn check(&self, before: &OrgRoster, entry: &DirectoryEntry) -> Result<(), KeyError> {
        if self.org != before.org() {
            return Err(KeyError::WrongOrganization);
        }
        if self.signer != entry.account() || self.signer_fp != entry.fingerprint() {
            return Err(KeyError::WrongSender);
        }
        if self.replaced_fp != before.owner_key().fingerprint()
            || self.roster_hash != sha256(&before.to_cbor())
        {
            return Err(KeyError::KeyChanged);
        }
        entry.keys().ask().verify(
            &labelled(ORG_OWNER_RESTART_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        Ok(())
    }

    fn wire(&self, signed: bool) -> WireStatement {
        WireStatement {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_OWNER_RESTART_KIND.to_owned(),
            suite: Suite::Two.id(),
            signer: ByteArray::new(self.signer.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            signer_fp: ByteArray::new(self.signer_fp.0),
            policy_hash: ByteArray::new(self.policy_hash),
            replaced_fp: ByteArray::new(self.replaced_fp.0),
            roster_hash: ByteArray::new(self.roster_hash),
            ended_ork_fp: self.ended_ork_fp.map(|key| ByteArray::new(key.0)),
        }
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireStatement = decode_canonical(bytes, MAX_STATEMENT_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_OWNER_RESTART_KIND {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            signer: AccountId(wire.signer.into_array()),
            signer_fp: Fingerprint(wire.signer_fp.into_array()),
            policy_hash: wire.policy_hash.into_array(),
            replaced_fp: Fingerprint(wire.replaced_fp.into_array()),
            roster_hash: wire.roster_hash.into_array(),
            ended_ork_fp: wire.ended_ork_fp.map(|key| Fingerprint(key.into_array())),
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RestartedOwner {
    pub(super) owner: DirectoryEntry,
    statement: RestartStatement,
    pub(super) handovers: Vec<DirectoryEntry>,
}

impl RestartedOwner {
    pub(super) fn check(&self, before: &OrgRoster) -> Result<(), KeyError> {
        if self.owner.account() != before.owner() {
            return Err(KeyError::AccountMismatch);
        }
        if self.owner.seq() != 1 {
            return Err(KeyError::Malformed);
        }
        if self.owner.suite() < before.owner_key().suite() {
            return Err(KeyError::Downgrade);
        }
        self.statement.check(before, &self.owner)
    }

    pub(super) fn ended_recovery_key(&self) -> Option<Fingerprint> {
        self.statement.ended_ork_fp
    }

    pub(super) fn wire(&self) -> WireRestarted {
        WireRestarted {
            owner: ByteBuf::from(self.owner.to_cbor()),
            restart: ByteBuf::from(encode(&self.statement.wire(true))),
            handovers: self
                .handovers
                .iter()
                .map(|entry| ByteBuf::from(entry.to_cbor()))
                .collect(),
        }
    }

    pub(super) fn from_wire(wire: &WireRestarted) -> Result<Self, KeyError> {
        Ok(Self {
            owner: DirectoryEntry::from_cbor(&wire.owner)?,
            statement: RestartStatement::from_cbor(&wire.restart)?,
            handovers: super::read_entries(&wire.handovers)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgOwnerRestart {
    entry: DirectoryEntry,
    policy: OrgPolicy,
    statement: RestartStatement,
}

impl OrgOwnerRestart {
    pub fn sign(
        roster: &OrgRoster,
        policy: &OrgPolicy,
        recovery_key: Option<&OrgRecoveryPublic>,
        next: &IdentityKeys,
    ) -> Result<Self, KeyError> {
        let entry = DirectoryEntry::first(roster.owner(), next);
        let signer = (next, &entry);
        let restart = Self {
            policy: policy.advance(policy.rules, signer)?,
            statement: RestartStatement::sign(roster, policy, recovery_key, signer)?,
            entry,
        };
        roster.restart(policy, recovery_key, &restart)?;
        Ok(restart)
    }

    pub fn entry(&self) -> &DirectoryEntry {
        &self.entry
    }

    pub fn policy(&self) -> &OrgPolicy {
        &self.policy
    }

    pub fn admitted_by(
        &self,
        roster: &OrgRoster,
        policy: &OrgPolicy,
        recovery_key: Option<&OrgRecoveryPublic>,
    ) -> bool {
        roster.restart(policy, recovery_key, self).is_ok()
    }

    pub fn is_newest_in(&self, roster: &OrgRoster) -> bool {
        roster.restarts.last().is_some_and(|last| {
            last.owner == self.entry
                && last.statement == self.statement
                && last.handovers.is_empty()
        })
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireRestart {
            v: FORMAT_VERSION,
            entry: ByteBuf::from(self.entry.to_cbor()),
            policy: ByteBuf::from(self.policy.to_cbor()),
            restart: ByteBuf::from(encode(&self.statement.wire(true))),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireRestart = decode_canonical(bytes, MAX_OWNER_RESTART_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(KeyError::UnsupportedVersion);
        }
        Ok(Self {
            entry: DirectoryEntry::from_cbor(&wire.entry)?,
            policy: OrgPolicy::from_cbor(&wire.policy)?,
            statement: RestartStatement::from_cbor(&wire.restart)?,
        })
    }
}

impl OrgRoster {
    pub fn restart(
        &self,
        policy: &OrgPolicy,
        recovery_key: Option<&OrgRecoveryPublic>,
        restart: &OrgOwnerRestart,
    ) -> Result<Self, KeyError> {
        self.admits_policy(policy)?;
        let mut restarts = self.restarts.clone();
        restarts.push(RestartedOwner {
            owner: restart.entry.clone(),
            statement: restart.statement.clone(),
            handovers: Vec::new(),
        });
        let next = Self::chained(
            self.genesis.clone(),
            self.owner.clone(),
            self.handovers.clone(),
            restarts,
        )?;
        next.admits_policy(&restart.policy)?;
        if restart.statement.policy_hash != policy.hash() {
            return Err(KeyError::PolicyOutOfOrder);
        }
        policy.check_next(&restart.policy)?;
        if policy.rules != restart.policy.rules {
            return Err(KeyError::PolicyMismatch);
        }
        if restart.statement.ended_ork_fp != recovery_key.map(OrgRecoveryPublic::fingerprint) {
            return Err(KeyError::WrongKey);
        }
        Ok(next)
    }
}

#[derive(Serialize, Deserialize)]
struct WireStatement {
    v: u64,
    org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    kind: String,
    suite: u64,
    signer: ByteArray<ACCOUNT_ID_LEN>,
    sig_alg: u64,
    signer_fp: ByteArray<FINGERPRINT_LEN>,
    policy_hash: ByteArray<KEY_LEN>,
    replaced_fp: ByteArray<FINGERPRINT_LEN>,
    roster_hash: ByteArray<KEY_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended_ork_fp: Option<ByteArray<FINGERPRINT_LEN>>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct WireRestarted {
    owner: ByteBuf,
    restart: ByteBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    handovers: Vec<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
struct WireRestart {
    v: u64,
    entry: ByteBuf,
    policy: ByteBuf,
    restart: ByteBuf,
}
