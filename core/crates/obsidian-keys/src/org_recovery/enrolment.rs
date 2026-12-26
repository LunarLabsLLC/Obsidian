use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    ENCAPPED_KEY_LEN, KEY_LEN, SIGNATURE_LEN, SealedKey, Signature, SignatureAlgorithm, Suite,
    SymmetricKey, WRAPPED_KEY_LEN, random_bytes, seal_key,
};
use obsidian_model::ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError, OrgId, VerifiedIdentity,
};

use super::{
    ORG_RECOVERY_ENROLMENT_KIND, ORG_RECOVERY_ENROLMENT_LABEL, ORG_RECOVERY_REVOCATION_KIND,
    ORG_RECOVERY_REVOCATION_LABEL, OrgRecoveryAuthorization, OrgRecoveryKey, OrgRecoveryPublic,
    check_identity_keys, check_suite_bounds, check_suite_headers,
};

const MAX_ORG_RECOVERY_ENROLMENT_LEN: usize = 2048;
const MAX_ORG_RECOVERY_REVOCATION_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OrgRecoveryEnrolmentId(pub [u8; ID_LEN]);

impl OrgRecoveryEnrolmentId {
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(random_bytes()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryEnrolment {
    id: OrgRecoveryEnrolmentId,
    org: OrgId,
    member: AccountId,
    member_fp: Fingerprint,
    ork_fp: Fingerprint,
    policy_digest: [u8; KEY_LEN],
    user_epoch: u64,
    suite: u64,
    min_suite: u64,
    sealed_uk: SealedKey,
    signature: Signature,
}

impl OrgRecoveryEnrolment {
    pub fn enrol(
        id: OrgRecoveryEnrolmentId,
        ork: &OrgRecoveryPublic,
        policy_digest: [u8; KEY_LEN],
        user_epoch: u64,
        user_key: &SymmetricKey,
        member: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite.max(ork.suite()).max(member.1.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        Self::enrol_at(
            id,
            ork,
            policy_digest,
            user_epoch,
            user_key,
            member,
            (suite, suite),
        )
    }

    pub(crate) fn enrol_at(
        id: OrgRecoveryEnrolmentId,
        ork: &OrgRecoveryPublic,
        policy_digest: [u8; KEY_LEN],
        user_epoch: u64,
        user_key: &SymmetricKey,
        member: (&IdentityKeys, &VerifiedIdentity),
        (suite, min_suite): (u64, u64),
    ) -> Result<Self, KeyError> {
        check_suite_bounds(suite, min_suite)?;
        if user_epoch == 0 {
            return Err(KeyError::Malformed);
        }
        let (member_keys, member_identity) = member;
        check_identity_keys(member_keys, member_identity, KeyError::WrongSender)?;
        let mut enrolment = Self {
            id,
            org: ork.org(),
            member: member_identity.account(),
            member_fp: member_identity.fingerprint(),
            ork_fp: ork.fingerprint(),
            policy_digest,
            user_epoch,
            suite,
            min_suite,
            sealed_uk: SealedKey {
                encapped: [0; ENCAPPED_KEY_LEN],
                ciphertext: [0; WRAPPED_KEY_LEN],
            },
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        enrolment.sealed_uk = seal_key(
            ork.sealing_key(),
            ORG_RECOVERY_ENROLMENT_LABEL.as_bytes(),
            &enrolment.aad(),
            user_key,
        )?;
        enrolment.signature = member_keys.signing().sign(&labelled(
            ORG_RECOVERY_ENROLMENT_LABEL,
            &encode(&enrolment.wire(false)),
        ));
        Ok(enrolment)
    }

    pub fn revoke(
        &self,
        member: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<OrgRecoveryRevocation, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite
            .max(self.suite)
            .max(self.min_suite)
            .max(member.1.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        self.revoke_at(member, (suite, suite))
    }

    pub(crate) fn revoke_at(
        &self,
        member: (&IdentityKeys, &VerifiedIdentity),
        (suite, min_suite): (u64, u64),
    ) -> Result<OrgRecoveryRevocation, KeyError> {
        check_suite_bounds(suite, min_suite)?;
        let (member_keys, member_identity) = member;
        if member_identity.account() != self.member
            || member_identity.fingerprint() != self.member_fp
        {
            return Err(KeyError::WrongSender);
        }
        check_identity_keys(member_keys, member_identity, KeyError::WrongSender)?;
        let mut revocation = OrgRecoveryRevocation {
            enrolment_id: self.id,
            org: self.org,
            member: member_identity.account(),
            member_fp: member_identity.fingerprint(),
            ork_fp: self.ork_fp,
            suite,
            min_suite,
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        revocation.signature = member_keys.signing().sign(&labelled(
            ORG_RECOVERY_REVOCATION_LABEL,
            &encode(&revocation.wire(false)),
        ));
        Ok(revocation)
    }

    pub fn verify(
        &self,
        org: OrgId,
        ork: &OrgRecoveryPublic,
        member: &VerifiedIdentity,
        expected_policy_digest: &[u8; KEY_LEN],
    ) -> Result<(), KeyError> {
        self.verify_with_floor(org, ork, member, expected_policy_digest, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        org: OrgId,
        ork: &OrgRecoveryPublic,
        member: &VerifiedIdentity,
        expected_policy_digest: &[u8; KEY_LEN],
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if self.org != org || ork.org() != org {
            return Err(KeyError::WrongOrganization);
        }
        if self.ork_fp != ork.fingerprint() {
            return Err(KeyError::WrongKey);
        }
        if &self.policy_digest != expected_policy_digest {
            return Err(KeyError::PolicyMismatch);
        }
        self.verify_signature(member)?;
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(ork.suite())
            .max(member.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn verify_signature(&self, member: &VerifiedIdentity) -> Result<(), KeyError> {
        if member.account() != self.member || member.fingerprint() != self.member_fp {
            return Err(KeyError::WrongSender);
        }
        member.keys().ask().verify(
            &labelled(ORG_RECOVERY_ENROLMENT_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        Ok(())
    }

    pub fn id(&self) -> OrgRecoveryEnrolmentId {
        self.id
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn member(&self) -> AccountId {
        self.member
    }

    pub fn member_fingerprint(&self) -> Fingerprint {
        self.member_fp
    }

    pub fn ork_fingerprint(&self) -> Fingerprint {
        self.ork_fp
    }

    pub fn policy_digest(&self) -> &[u8; KEY_LEN] {
        &self.policy_digest
    }

    pub fn user_epoch(&self) -> u64 {
        self.user_epoch
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub(crate) fn aad(&self) -> Vec<u8> {
        encode(&EnrolmentAad {
            v: FORMAT_VERSION,
            id: ByteArray::new(self.id.0),
            org: ByteArray::new(self.org.0),
            kind: ORG_RECOVERY_ENROLMENT_KIND,
            label: ORG_RECOVERY_ENROLMENT_LABEL,
            suite: self.suite,
            member: ByteArray::new(self.member.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            member_fp: ByteArray::new(self.member_fp.0),
            min_suite: self.min_suite,
            user_epoch: self.user_epoch,
            policy_digest: ByteArray::new(self.policy_digest),
        })
    }

    pub(crate) fn wire(&self, signed: bool) -> WireOrgRecoveryEnrolment {
        WireOrgRecoveryEnrolment {
            v: FORMAT_VERSION,
            ct: ByteArray::new(self.sealed_uk.ciphertext),
            id: ByteArray::new(self.id.0),
            enc: ByteArray::new(self.sealed_uk.encapped),
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_ENROLMENT_KIND.to_owned(),
            suite: self.suite,
            member: ByteArray::new(self.member.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            member_fp: ByteArray::new(self.member_fp.0),
            min_suite: self.min_suite,
            user_epoch: self.user_epoch,
            policy_digest: ByteArray::new(self.policy_digest),
        }
    }

    #[cfg(test)]
    pub(crate) fn resign(&mut self, keys: &IdentityKeys) {
        self.signature = keys.signing().sign(&labelled(
            ORG_RECOVERY_ENROLMENT_LABEL,
            &encode(&self.wire(false)),
        ));
    }

    #[cfg(test)]
    pub(crate) fn set_user_epoch(&mut self, user_epoch: u64) {
        self.user_epoch = user_epoch;
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryEnrolment =
            decode_canonical(bytes, MAX_ORG_RECOVERY_ENROLMENT_LEN)?;
        check_suite_headers(wire.v, wire.suite, wire.min_suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_ENROLMENT_KIND || wire.user_epoch == 0 {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            id: OrgRecoveryEnrolmentId(wire.id.into_array()),
            org: OrgId(wire.org.into_array()),
            member: AccountId(wire.member.into_array()),
            member_fp: Fingerprint(wire.member_fp.into_array()),
            ork_fp: Fingerprint(wire.ork_fp.into_array()),
            policy_digest: wire.policy_digest.into_array(),
            user_epoch: wire.user_epoch,
            suite: wire.suite,
            min_suite: wire.min_suite,
            sealed_uk: SealedKey {
                encapped: wire.enc.into_array(),
                ciphertext: wire.ct.into_array(),
            },
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryRevocation {
    enrolment_id: OrgRecoveryEnrolmentId,
    org: OrgId,
    member: AccountId,
    member_fp: Fingerprint,
    ork_fp: Fingerprint,
    suite: u64,
    min_suite: u64,
    signature: Signature,
}

impl OrgRecoveryRevocation {
    pub fn verify(&self, org: OrgId, member: &VerifiedIdentity) -> Result<(), KeyError> {
        self.verify_with_floor(org, member, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        org: OrgId,
        member: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if self.org != org {
            return Err(KeyError::WrongOrganization);
        }
        if member.account() != self.member || member.fingerprint() != self.member_fp {
            return Err(KeyError::WrongSender);
        }
        member.keys().ask().verify(
            &labelled(ORG_RECOVERY_REVOCATION_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        let floor = suite_floor.max(Suite::Two.id()).max(member.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn revokes(&self, enrolment: &OrgRecoveryEnrolment) -> bool {
        self.enrolment_id == enrolment.id
            && self.org == enrolment.org
            && self.member == enrolment.member
            && self.ork_fp == enrolment.ork_fp
    }

    pub fn enrolment_id(&self) -> OrgRecoveryEnrolmentId {
        self.enrolment_id
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn member(&self) -> AccountId {
        self.member
    }

    pub fn member_fingerprint(&self) -> Fingerprint {
        self.member_fp
    }

    pub fn ork_fingerprint(&self) -> Fingerprint {
        self.ork_fp
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub(crate) fn wire(&self, signed: bool) -> WireOrgRecoveryRevocation {
        WireOrgRecoveryRevocation {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_REVOCATION_KIND.to_owned(),
            suite: self.suite,
            member: ByteArray::new(self.member.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            member_fp: ByteArray::new(self.member_fp.0),
            min_suite: self.min_suite,
            enrolment_id: ByteArray::new(self.enrolment_id.0),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryRevocation =
            decode_canonical(bytes, MAX_ORG_RECOVERY_REVOCATION_LEN)?;
        check_suite_headers(wire.v, wire.suite, wire.min_suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_REVOCATION_KIND {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            enrolment_id: OrgRecoveryEnrolmentId(wire.enrolment_id.into_array()),
            org: OrgId(wire.org.into_array()),
            member: AccountId(wire.member.into_array()),
            member_fp: Fingerprint(wire.member_fp.into_array()),
            ork_fp: Fingerprint(wire.ork_fp.into_array()),
            suite: wire.suite,
            min_suite: wire.min_suite,
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

pub struct RecoveredUserKey {
    account: AccountId,
    user_epoch: u64,
    key: SymmetricKey,
}

impl RecoveredUserKey {
    pub fn account(&self) -> AccountId {
        self.account
    }

    pub fn user_epoch(&self) -> u64 {
        self.user_epoch
    }

    pub fn key(&self) -> &SymmetricKey {
        &self.key
    }

    pub fn into_key(self) -> SymmetricKey {
        self.key
    }
}

impl OrgRecoveryKey {
    pub fn recover_user_key(
        &self,
        enrolment: Option<&OrgRecoveryEnrolment>,
        revocations: &[OrgRecoveryRevocation],
        member: &VerifiedIdentity,
        expected_policy_digest: &[u8; KEY_LEN],
        authorization: &OrgRecoveryAuthorization,
        now: u64,
    ) -> Result<RecoveredUserKey, KeyError> {
        self.recover_user_key_with_floor(
            enrolment,
            revocations,
            member,
            expected_policy_digest,
            authorization,
            now,
            Suite::Two.id(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn recover_user_key_with_floor(
        &self,
        enrolment: Option<&OrgRecoveryEnrolment>,
        revocations: &[OrgRecoveryRevocation],
        member: &VerifiedIdentity,
        expected_policy_digest: &[u8; KEY_LEN],
        authorization: &OrgRecoveryAuthorization,
        now: u64,
        suite_floor: u64,
    ) -> Result<RecoveredUserKey, KeyError> {
        let enrolment = enrolment.ok_or(KeyError::NotEnrolled)?;
        if enrolment.org() != self.org() || authorization.org() != self.org() {
            return Err(KeyError::WrongOrganization);
        }
        if enrolment.ork_fingerprint() != self.fingerprint()
            || authorization.ork_fingerprint() != self.fingerprint()
        {
            return Err(KeyError::WrongKey);
        }
        if enrolment.policy_digest() != expected_policy_digest
            || authorization.policy_digest() != expected_policy_digest
        {
            return Err(KeyError::PolicyMismatch);
        }
        if enrolment.member() != member.account()
            || enrolment.member_fingerprint() != member.fingerprint()
            || authorization.member() != member.account()
            || authorization.member_fingerprint() != member.fingerprint()
        {
            return Err(KeyError::WrongSender);
        }
        if enrolment.id() != authorization.enrolment_id() {
            return Err(KeyError::WrongKey);
        }
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(self.suite())
            .max(member.keys().suite())
            .max(authorization.min_suite());
        enrolment.verify_with_floor(
            self.org(),
            self.public(),
            member,
            expected_policy_digest,
            floor,
        )?;
        for revocation in revocations {
            revocation.verify_with_floor(self.org(), member, floor)?;
            if revocation.revokes(enrolment) {
                return Err(KeyError::EnrolmentRevoked);
            }
        }
        authorization.require_hold_elapsed(now)?;
        let key = self.sealing().open_key(
            ORG_RECOVERY_ENROLMENT_LABEL.as_bytes(),
            &enrolment.aad(),
            &enrolment.sealed_uk,
        )?;
        Ok(RecoveredUserKey {
            account: enrolment.member,
            user_epoch: enrolment.user_epoch,
            key,
        })
    }
}

#[derive(Serialize)]
struct EnrolmentAad {
    v: u64,
    id: ByteArray<ID_LEN>,
    org: ByteArray<ID_LEN>,
    kind: &'static str,
    label: &'static str,
    suite: u64,
    member: ByteArray<ACCOUNT_ID_LEN>,
    ork_fp: ByteArray<FINGERPRINT_LEN>,
    member_fp: ByteArray<FINGERPRINT_LEN>,
    min_suite: u64,
    user_epoch: u64,
    policy_digest: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireOrgRecoveryEnrolment {
    pub(crate) v: u64,
    pub(crate) ct: ByteArray<WRAPPED_KEY_LEN>,
    pub(crate) id: ByteArray<ID_LEN>,
    pub(crate) enc: ByteArray<ENCAPPED_KEY_LEN>,
    pub(crate) org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) suite: u64,
    pub(crate) member: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) ork_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) member_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) min_suite: u64,
    pub(crate) user_epoch: u64,
    pub(crate) policy_digest: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireOrgRecoveryRevocation {
    pub(crate) v: u64,
    pub(crate) org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) suite: u64,
    pub(crate) member: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) ork_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) member_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) min_suite: u64,
    pub(crate) enrolment_id: ByteArray<ID_LEN>,
}
