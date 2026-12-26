use std::collections::HashSet;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, random_bytes, sha256,
};
use obsidian_model::ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

mod handover;
mod restart;

pub use handover::OrgOwnerHandover;
pub use restart::{
    MAX_ORG_OWNER_RESTARTS, ORG_OWNER_RESTART_KIND, ORG_OWNER_RESTART_LABEL, OrgOwnerRestart,
};

use restart::{RestartedOwner, WireRestarted};

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    DirectoryEntry, FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, IdentityPublic,
    KeyError, OrgRecoveryKeyStatement, Pin, Trust, VerifiedIdentity,
};

pub const ORG_GENESIS_LABEL: &str = "obsidian/v1/org-genesis";
pub const ORG_POLICY_LABEL: &str = "obsidian/v1/org-policy";
pub const MAX_ORG_NAME_LEN: usize = 128;
pub const MAX_ORG_OWNER_HANDOVERS: usize = 255;
const MAX_ORG_GENESIS_LEN: usize = 4096;
const MAX_ORG_ROSTER_LEN: usize = 512 * 1024;
const MAX_ORG_POLICY_LEN: usize = 512;
const MAX_ORG_CREATION_LEN: usize = MAX_ORG_GENESIS_LEN + MAX_ORG_POLICY_LEN + 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OrgId(pub [u8; ID_LEN]);

impl OrgId {
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(random_bytes()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OrgGenesis {
    org: OrgId,
    name: String,
    owner: AccountId,
    owner_fp: Fingerprint,
    signature: Signature,
}

impl OrgGenesis {
    fn wire(&self, signed: bool) -> WireGenesis {
        WireGenesis {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            name: self.name.clone(),
            owner: ByteArray::new(self.owner.0),
            suite: Suite::Two.id(),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            owner_fp: ByteArray::new(self.owner_fp.0),
        }
    }

    fn from_wire(wire: WireGenesis) -> Result<Self, KeyError> {
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        check_name(&wire.name)?;
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            name: wire.name,
            owner: AccountId(wire.owner.into_array()),
            owner_fp: Fingerprint(wire.owner_fp.into_array()),
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }

    fn check(&self, owner: AccountId, keys: &IdentityPublic) -> Result<(), KeyError> {
        if self.owner != owner || self.owner_fp != keys.fingerprint() {
            return Err(KeyError::WrongSender);
        }
        keys.ask().verify(
            &labelled(ORG_GENESIS_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRoster {
    genesis: OrgGenesis,
    owner: DirectoryEntry,
    handovers: Vec<DirectoryEntry>,
    restarts: Vec<RestartedOwner>,
}

impl OrgRoster {
    pub fn create(
        org: OrgId,
        name: &str,
        owner: (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        let (keys, entry) = owner;
        check_owner_keys(keys, entry)?;
        check_name(name)?;
        let mut genesis = OrgGenesis {
            org,
            name: name.to_owned(),
            owner: entry.account(),
            owner_fp: entry.fingerprint(),
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        genesis.signature = keys
            .signing()
            .sign(&labelled(ORG_GENESIS_LABEL, &encode(&genesis.wire(false))));
        Ok(Self {
            genesis,
            owner: entry.clone(),
            handovers: Vec::new(),
            restarts: Vec::new(),
        })
    }

    fn chained(
        genesis: OrgGenesis,
        owner: DirectoryEntry,
        handovers: Vec<DirectoryEntry>,
        restarts: Vec<RestartedOwner>,
    ) -> Result<Self, KeyError> {
        let later_keys = restarts.iter().fold(handovers.len(), |keys, restarted| {
            keys + 1 + restarted.handovers.len()
        });
        if later_keys > MAX_ORG_OWNER_HANDOVERS || restarts.len() > MAX_ORG_OWNER_RESTARTS {
            return Err(KeyError::TooLarge);
        }
        genesis.check(owner.account(), owner.keys())?;
        let mut seen = HashSet::new();
        let mut roster = Self {
            genesis,
            owner,
            handovers,
            restarts: Vec::new(),
        };
        check_chain(&roster.owner_keys(), &mut seen)?;
        for restarted in restarts {
            restarted.check(&roster)?;
            roster.restarts.push(restarted);
            check_chain(&roster.owner_keys(), &mut seen)?;
        }
        Ok(roster)
    }

    fn owner_keys(&self) -> Vec<DirectoryEntry> {
        let (owner, handovers) = match self.restarts.last() {
            Some(restarted) => (&restarted.owner, &restarted.handovers),
            None => (&self.owner, &self.handovers),
        };
        std::iter::once(owner).chain(handovers).cloned().collect()
    }

    pub fn owner_key(&self) -> &DirectoryEntry {
        match self.restarts.last() {
            Some(restarted) => restarted.handovers.last().unwrap_or(&restarted.owner),
            None => self.handovers.last().unwrap_or(&self.owner),
        }
    }

    pub fn names_owner_key(&self, fingerprint: Fingerprint) -> bool {
        let restarted = self
            .restarts
            .iter()
            .flat_map(|restarted| std::iter::once(&restarted.owner).chain(&restarted.handovers));
        std::iter::once(&self.owner)
            .chain(&self.handovers)
            .chain(restarted)
            .any(|entry| entry.fingerprint() == fingerprint)
    }

    pub fn was_restarted(&self) -> bool {
        !self.restarts.is_empty()
    }

    pub fn restarted_since(&self, fingerprint: Fingerprint) -> bool {
        self.names_owner_key(fingerprint)
            && !self
                .owner_keys()
                .iter()
                .any(|entry| entry.fingerprint() == fingerprint)
    }

    fn ended_recovery_keys(&self) -> Vec<Fingerprint> {
        self.restarts
            .iter()
            .filter_map(RestartedOwner::ended_recovery_key)
            .collect()
    }

    pub fn org(&self) -> OrgId {
        self.genesis.org
    }

    pub fn owner(&self) -> AccountId {
        self.genesis.owner
    }

    pub fn verify(&self, org: OrgId, owner: &Pin) -> Result<VerifiedRoster, KeyError> {
        if self.genesis.org != org {
            return Err(KeyError::WrongOrganization);
        }
        let (pin, identity, trust) = owner.check(&self.owner_keys())?;
        Ok(VerifiedRoster {
            org,
            name: self.genesis.name.clone(),
            owner: identity,
            pin,
            trust,
            ended_recovery_keys: self.ended_recovery_keys(),
        })
    }

    pub fn verify_out_of_band(
        &self,
        org: OrgId,
        owner: &Fingerprint,
    ) -> Result<VerifiedRoster, KeyError> {
        let chain = self.owner_keys();
        let compared = chain
            .iter()
            .find(|entry| entry.fingerprint() == *owner)
            .ok_or(KeyError::KeyChanged)?;
        self.verify(org, &Pin::verified_out_of_band(compared, owner)?.0)
    }

    pub fn admits_recovery_key(&self, statement: &OrgRecoveryKeyStatement) -> Result<(), KeyError> {
        let owner = self.owner_key();
        statement.check(self.genesis.org, owner.account(), owner.keys())?;
        statement.check_not_ended(&self.ended_recovery_keys())
    }

    pub fn admits_policy(&self, policy: &OrgPolicy) -> Result<(), KeyError> {
        let owner = self.owner_key();
        policy.check(self.genesis.org, owner.account(), owner.keys())
    }

    pub fn admits_policy_update(
        &self,
        current: &OrgPolicy,
        next: &OrgPolicy,
    ) -> Result<(), KeyError> {
        self.admits_policy(current)?;
        self.admits_policy(next)?;
        current.check_next(next)
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire())
    }

    fn wire(&self) -> WireRoster {
        WireRoster {
            v: FORMAT_VERSION,
            owner: ByteBuf::from(self.owner.to_cbor()),
            genesis: ByteBuf::from(encode(&self.genesis.wire(true))),
            restarts: self.restarts.iter().map(RestartedOwner::wire).collect(),
            handovers: self
                .handovers
                .iter()
                .map(|entry| ByteBuf::from(entry.to_cbor()))
                .collect(),
        }
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        Self::from_wire(decode_canonical(bytes, MAX_ORG_ROSTER_LEN)?)
    }

    fn from_wire(wire: WireRoster) -> Result<Self, KeyError> {
        if wire.v != FORMAT_VERSION {
            return Err(KeyError::UnsupportedVersion);
        }
        let owner = DirectoryEntry::from_cbor(&wire.owner)?;
        let genesis = OrgGenesis::from_wire(decode_canonical(&wire.genesis, MAX_ORG_GENESIS_LEN)?)?;
        let restarts = wire
            .restarts
            .iter()
            .map(RestartedOwner::from_wire)
            .collect::<Result<_, _>>()?;
        Self::chained(genesis, owner, read_entries(&wire.handovers)?, restarts)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRoster {
    org: OrgId,
    name: String,
    owner: VerifiedIdentity,
    pin: Pin,
    trust: Trust,
    ended_recovery_keys: Vec<Fingerprint>,
}

impl VerifiedRoster {
    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn owner(&self) -> &VerifiedIdentity {
        &self.owner
    }

    pub fn owner_pin(&self) -> Pin {
        self.pin
    }

    pub fn trust(&self) -> Trust {
        self.trust
    }

    pub(crate) fn ended_recovery_keys(&self) -> &[Fingerprint] {
        &self.ended_recovery_keys
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRules {
    pub mfa_required: bool,
    pub external_sharing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgPolicy {
    org: OrgId,
    seq: u64,
    prev_hash: Option<[u8; KEY_LEN]>,
    signer: AccountId,
    signer_fp: Fingerprint,
    rules: PolicyRules,
    signature: Signature,
}

impl OrgPolicy {
    pub fn sign(
        org: OrgId,
        seq: u64,
        rules: PolicyRules,
        signer: (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        if seq != 1 {
            return Err(KeyError::Malformed);
        }
        Self::sign_inner(org, seq, None, rules, signer)
    }

    pub fn sign_update(
        org: OrgId,
        seq: u64,
        prev_hash: [u8; KEY_LEN],
        rules: PolicyRules,
        signer: (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        if seq < 2 {
            return Err(KeyError::Malformed);
        }
        Self::sign_inner(org, seq, Some(prev_hash), rules, signer)
    }

    pub fn advance(
        &self,
        rules: PolicyRules,
        signer: (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        let seq = self.seq.checked_add(1).ok_or(KeyError::Malformed)?;
        Self::sign_update(self.org, seq, self.hash(), rules, signer)
    }

    fn sign_inner(
        org: OrgId,
        seq: u64,
        prev_hash: Option<[u8; KEY_LEN]>,
        rules: PolicyRules,
        signer: (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        let (keys, entry) = signer;
        check_owner_keys(keys, entry)?;
        let mut policy = Self {
            org,
            seq,
            prev_hash,
            signer: entry.account(),
            signer_fp: entry.fingerprint(),
            rules,
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        policy.signature = keys
            .signing()
            .sign(&labelled(ORG_POLICY_LABEL, &encode(&policy.wire(false))));
        Ok(policy)
    }

    pub fn verify(&self, roster: &VerifiedRoster) -> Result<PolicyRules, KeyError> {
        self.check(roster.org, roster.owner.account(), roster.owner.keys())?;
        Ok(self.rules)
    }

    pub fn verify_next(
        &self,
        roster: &VerifiedRoster,
        next: &OrgPolicy,
    ) -> Result<PolicyRules, KeyError> {
        self.check(roster.org, roster.owner.account(), roster.owner.keys())?;
        next.check(roster.org, roster.owner.account(), roster.owner.keys())?;
        self.check_next(next)?;
        Ok(next.rules)
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn rules(&self) -> PolicyRules {
        self.rules
    }

    pub fn prev_hash(&self) -> Option<[u8; KEY_LEN]> {
        self.prev_hash
    }

    pub fn hash(&self) -> [u8; KEY_LEN] {
        sha256(&self.to_cbor())
    }

    fn check(&self, org: OrgId, signer: AccountId, keys: &IdentityPublic) -> Result<(), KeyError> {
        if self.org != org {
            return Err(KeyError::WrongOrganization);
        }
        if self.signer != signer || self.signer_fp != keys.fingerprint() {
            return Err(KeyError::WrongSender);
        }
        keys.ask().verify(
            &labelled(ORG_POLICY_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        Ok(())
    }

    fn check_next(&self, next: &OrgPolicy) -> Result<(), KeyError> {
        if next.org != self.org {
            return Err(KeyError::WrongOrganization);
        }
        if next.seq <= self.seq {
            return Err(KeyError::StalePolicy);
        }
        if self.seq.checked_add(1) != Some(next.seq) || next.prev_hash != Some(self.hash()) {
            return Err(KeyError::PolicyOutOfOrder);
        }
        Ok(())
    }

    fn wire(&self, signed: bool) -> WirePolicy {
        WirePolicy {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            seq: self.seq,
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            suite: Suite::Two.id(),
            signer: ByteArray::new(self.signer.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            prev_hash: self.prev_hash.map(ByteArray::new),
            signer_fp: ByteArray::new(self.signer_fp.0),
            mfa_required: self.rules.mfa_required,
            external_sharing: self.rules.external_sharing,
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WirePolicy = decode_canonical(bytes, MAX_ORG_POLICY_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        let prev_hash = wire.prev_hash.map(ByteArray::into_array);
        let shape = match wire.seq {
            0 => false,
            1 => prev_hash.is_none(),
            _ => prev_hash.is_some(),
        };
        if !shape {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            seq: wire.seq,
            prev_hash,
            signer: AccountId(wire.signer.into_array()),
            signer_fp: Fingerprint(wire.signer_fp.into_array()),
            rules: PolicyRules {
                mfa_required: wire.mfa_required,
                external_sharing: wire.external_sharing,
            },
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgCreation {
    roster: OrgRoster,
    policy: OrgPolicy,
}

impl OrgCreation {
    pub fn new(roster: OrgRoster, policy: OrgPolicy) -> Result<Self, KeyError> {
        if policy.seq != 1
            || policy.prev_hash.is_some()
            || !roster.handovers.is_empty()
            || !roster.restarts.is_empty()
        {
            return Err(KeyError::Malformed);
        }
        roster.admits_policy(&policy)?;
        Ok(Self { roster, policy })
    }

    pub fn roster(&self) -> &OrgRoster {
        &self.roster
    }

    pub fn policy(&self) -> &OrgPolicy {
        &self.policy
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&WireCreation {
            v: FORMAT_VERSION,
            policy: ByteBuf::from(self.policy.to_cbor()),
            roster: ByteBuf::from(self.roster.to_cbor()),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireCreation = decode_canonical(bytes, MAX_ORG_CREATION_LEN)?;
        if wire.v != FORMAT_VERSION {
            return Err(KeyError::UnsupportedVersion);
        }
        Self::new(
            OrgRoster::from_cbor(&wire.roster)?,
            OrgPolicy::from_cbor(&wire.policy)?,
        )
    }
}

fn check_owner_keys(keys: &IdentityKeys, entry: &DirectoryEntry) -> Result<(), KeyError> {
    if keys.public_at(entry.suite()) != *entry.keys() {
        return Err(KeyError::WrongSender);
    }
    Ok(())
}

fn check_chain(chain: &[DirectoryEntry], seen: &mut HashSet<Fingerprint>) -> Result<(), KeyError> {
    let first = chain.first().ok_or(KeyError::Malformed)?;
    Pin::trust_on_first_use(first)?.0.check(chain)?;
    let mut expected = Some(first.seq());
    for entry in chain {
        if Some(entry.seq()) != expected || !seen.insert(entry.fingerprint()) {
            return Err(KeyError::Malformed);
        }
        expected = entry.seq().checked_add(1);
    }
    Ok(())
}

fn read_entries(entries: &[ByteBuf]) -> Result<Vec<DirectoryEntry>, KeyError> {
    entries
        .iter()
        .map(|entry| DirectoryEntry::from_cbor(entry))
        .collect()
}

fn check_name(name: &str) -> Result<(), KeyError> {
    if name.trim().is_empty() || name.len() > MAX_ORG_NAME_LEN || name.chars().any(char::is_control)
    {
        return Err(KeyError::Malformed);
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct WireGenesis {
    v: u64,
    org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    name: String,
    owner: ByteArray<ACCOUNT_ID_LEN>,
    suite: u64,
    sig_alg: u64,
    owner_fp: ByteArray<FINGERPRINT_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireRoster {
    v: u64,
    owner: ByteBuf,
    genesis: ByteBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restarts: Vec<WireRestarted>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    handovers: Vec<ByteBuf>,
}

#[derive(Serialize, Deserialize)]
struct WirePolicy {
    v: u64,
    org: ByteArray<ID_LEN>,
    seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    suite: u64,
    signer: ByteArray<ACCOUNT_ID_LEN>,
    sig_alg: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_hash: Option<ByteArray<KEY_LEN>>,
    signer_fp: ByteArray<FINGERPRINT_LEN>,
    mfa_required: bool,
    external_sharing: bool,
}

#[derive(Serialize, Deserialize)]
struct WireCreation {
    v: u64,
    policy: ByteBuf,
    roster: ByteBuf,
}
