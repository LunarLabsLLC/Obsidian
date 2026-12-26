use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    KEY_LEN, SEALING_PUBLIC_KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, sha256,
};
use obsidian_model::ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_header, check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    DirectoryEntry, FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, IdentityPublic,
    KeyError, OrgId, VerifiedRoster,
};

use super::{ORG_RECOVERY_KEY_STATEMENT_KIND, ORG_RECOVERY_KEY_STATEMENT_LABEL, OrgRecoveryPublic};

const MAX_ORK_STATEMENT_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryKeyStatement {
    key: OrgRecoveryPublic,
    seq: u64,
    signer: AccountId,
    signer_fp: Fingerprint,
    signature: Signature,
}

impl OrgRecoveryKeyStatement {
    pub fn sign(
        key: &OrgRecoveryPublic,
        seq: u64,
        owner: (&IdentityKeys, &DirectoryEntry),
    ) -> Result<Self, KeyError> {
        let (keys, entry) = owner;
        if keys.public_at(entry.suite()) != *entry.keys() {
            return Err(KeyError::WrongSender);
        }
        if seq == 0 {
            return Err(KeyError::Malformed);
        }
        let mut statement = Self {
            key: key.clone(),
            seq,
            signer: entry.account(),
            signer_fp: entry.fingerprint(),
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        statement.signature = keys.signing().sign(&labelled(
            ORG_RECOVERY_KEY_STATEMENT_LABEL,
            &encode(&statement.wire(false)),
        ));
        Ok(statement)
    }

    pub fn verify(&self, roster: &VerifiedRoster) -> Result<&OrgRecoveryPublic, KeyError> {
        let owner = roster.owner();
        self.check(roster.org(), owner.account(), owner.keys())?;
        self.check_not_ended(roster.ended_recovery_keys())?;
        Ok(&self.key)
    }

    pub(crate) fn check_not_ended(&self, ended: &[Fingerprint]) -> Result<(), KeyError> {
        if ended.contains(&self.key.fingerprint()) {
            return Err(KeyError::WrongKey);
        }
        Ok(())
    }

    pub(crate) fn check(
        &self,
        org: OrgId,
        owner: AccountId,
        keys: &IdentityPublic,
    ) -> Result<(), KeyError> {
        if self.key.org() != org {
            return Err(KeyError::WrongOrganization);
        }
        if self.signer != owner || self.signer_fp != keys.fingerprint() {
            return Err(KeyError::WrongSender);
        }
        keys.ask().verify(
            &labelled(ORG_RECOVERY_KEY_STATEMENT_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        Ok(())
    }

    pub fn key(&self) -> &OrgRecoveryPublic {
        &self.key
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn next_seq(current: Option<&Self>) -> Option<u64> {
        current.map_or(Some(1), |current| current.seq.checked_add(1))
    }

    pub fn hash(&self) -> [u8; KEY_LEN] {
        sha256(&self.to_cbor())
    }

    pub(crate) fn wire(&self, signed: bool) -> WireOrgRecoveryKeyStatement {
        WireOrgRecoveryKeyStatement {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.key.org().0),
            seq: self.seq,
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_KEY_STATEMENT_KIND.to_owned(),
            suite: self.key.suite(),
            signer: ByteArray::new(self.signer.0),
            ork_pub: ByteArray::new(self.key.to_bytes()),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            signer_fp: ByteArray::new(self.signer_fp.0),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryKeyStatement = decode_canonical(bytes, MAX_ORK_STATEMENT_LEN)?;
        check_header(wire.v, wire.suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_KEY_STATEMENT_KIND || wire.seq == 0 {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            key: OrgRecoveryPublic::from_bytes(
                OrgId(wire.org.into_array()),
                wire.ork_pub.into_array(),
                wire.suite,
            )?,
            seq: wire.seq,
            signer: AccountId(wire.signer.into_array()),
            signer_fp: Fingerprint(wire.signer_fp.into_array()),
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishedOrgRecoveryKey {
    Signed(OrgRecoveryKeyStatement),
    Unsigned(OrgRecoveryPublic),
}

impl PublishedOrgRecoveryKey {
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        match OrgRecoveryPublic::from_cbor(bytes) {
            Ok(key) => Ok(Self::Unsigned(key)),
            Err(_) => OrgRecoveryKeyStatement::from_cbor(bytes).map(Self::Signed),
        }
    }

    pub fn key(&self) -> &OrgRecoveryPublic {
        match self {
            Self::Signed(statement) => statement.key(),
            Self::Unsigned(key) => key,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireOrgRecoveryKeyStatement {
    pub(crate) v: u64,
    pub(crate) org: ByteArray<ID_LEN>,
    pub(crate) seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) suite: u64,
    pub(crate) signer: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) ork_pub: ByteArray<SEALING_PUBLIC_KEY_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) signer_fp: ByteArray<FINGERPRINT_LEN>,
}
