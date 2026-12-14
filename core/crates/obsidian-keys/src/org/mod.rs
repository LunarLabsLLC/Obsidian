use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, random_bytes};
use obsidian_model::ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    DirectoryEntry, FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, IdentityPublic,
    KeyError, Pin, Trust, VerifiedIdentity,
};

pub const ORG_GENESIS_LABEL: &str = "obsidian/v1/org-genesis";
pub const ORG_POLICY_LABEL: &str = "obsidian/v1/org-policy";
pub const MAX_ORG_NAME_LEN: usize = 128;
const MAX_ORG_ROSTER_LEN: usize = 4096;
const MAX_ORG_POLICY_LEN: usize = 512;
const MAX_ORG_CREATION_LEN: usize = MAX_ORG_ROSTER_LEN + MAX_ORG_POLICY_LEN + 64;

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
        })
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
        let (pin, identity, trust) = owner.check(std::slice::from_ref(&self.owner))?;
        self.genesis.check(identity.account(), identity.keys())?;
        Ok(VerifiedRoster {
            org,
            name: self.genesis.name.clone(),
            owner: identity,
            pin,
            trust,
        })
    }

    pub fn admits_policy(&self, policy: &OrgPolicy) -> Result<(), KeyError> {
        policy.check(self.genesis.org, self.owner.account(), self.owner.keys())
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire())
    }

    fn wire(&self) -> WireRoster {
        WireRoster {
            v: FORMAT_VERSION,
            owner: ByteBuf::from(self.owner.to_cbor()),
            genesis: ByteBuf::from(encode(&self.genesis.wire(true))),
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
        let genesis = OrgGenesis::from_wire(decode_canonical(&wire.genesis, MAX_ORG_ROSTER_LEN)?)?;
        genesis.check(owner.account(), owner.keys())?;
        Ok(Self { genesis, owner })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRoster {
    org: OrgId,
    name: String,
    owner: VerifiedIdentity,
    pin: Pin,
    trust: Trust,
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
        let (keys, entry) = signer;
        check_owner_keys(keys, entry)?;
        if seq == 0 {
            return Err(KeyError::Malformed);
        }
        let mut policy = Self {
            org,
            seq,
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

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn seq(&self) -> u64 {
        self.seq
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

    fn wire(&self, signed: bool) -> WirePolicy {
        WirePolicy {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            seq: self.seq,
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            suite: Suite::Two.id(),
            signer: ByteArray::new(self.signer.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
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
        if wire.seq == 0 {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            seq: wire.seq,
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
        if policy.seq != 1 {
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
