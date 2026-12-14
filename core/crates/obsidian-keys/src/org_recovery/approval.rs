use std::collections::{BTreeMap, BTreeSet};

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{
    KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, Suite, random_bytes, sha256,
};
use obsidian_model::ID_LEN;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{check_signature_algorithm, decode_canonical, encode, labelled};
use crate::{
    FINGERPRINT_LEN, FORMAT_VERSION, Fingerprint, IdentityKeys, KeyError, OrgId, VerifiedIdentity,
};

use super::{
    MAX_RECOVERY_ADMINS, ORG_RECOVERY_APPROVAL_KIND, ORG_RECOVERY_APPROVAL_LABEL,
    ORG_RECOVERY_REQUEST_KIND, ORG_RECOVERY_REQUEST_LABEL, OrgRecoveryEnrolment,
    OrgRecoveryEnrolmentId, check_hold_duration, check_identity_keys, check_suite_bounds,
    check_suite_headers,
};

const MAX_ORG_RECOVERY_REQUEST_LEN: usize = 768;
const MAX_ORG_RECOVERY_APPROVAL_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OrgRecoveryRequestId(pub [u8; ID_LEN]);

impl OrgRecoveryRequestId {
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self(random_bytes()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAdminRoster {
    org: OrgId,
    admins: BTreeMap<[u8; ACCOUNT_ID_LEN], VerifiedIdentity>,
}

impl RecoveryAdminRoster {
    pub fn new(
        org: OrgId,
        admins: impl IntoIterator<Item = VerifiedIdentity>,
    ) -> Result<Self, KeyError> {
        let mut map = BTreeMap::new();
        for admin in admins {
            if map.len() >= MAX_RECOVERY_ADMINS {
                return Err(KeyError::TooLarge);
            }
            if map.insert(admin.account().0, admin).is_some() {
                return Err(KeyError::DuplicateRecoveryAdmin);
            }
        }
        if map.is_empty() {
            return Err(KeyError::EmptyRecoveryRoster);
        }
        Ok(Self { org, admins: map })
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn len(&self) -> usize {
        self.admins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.admins.is_empty()
    }

    pub fn is_single_admin(&self) -> bool {
        self.admins.len() == 1
    }

    pub fn required_approvals(&self) -> usize {
        if self.admins.len() == 1 { 1 } else { 2 }
    }

    pub fn contains(&self, account: AccountId) -> bool {
        self.admins.contains_key(&account.0)
    }

    pub fn get(&self, account: AccountId) -> Option<&VerifiedIdentity> {
        self.admins.get(&account.0)
    }

    pub fn max_suite(&self) -> u64 {
        self.admins
            .values()
            .map(|admin| admin.keys().suite())
            .max()
            .unwrap_or(Suite::Two.id())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryRequest {
    id: OrgRecoveryRequestId,
    org: OrgId,
    member: AccountId,
    member_fp: Fingerprint,
    enrolment_id: OrgRecoveryEnrolmentId,
    ork_fp: Fingerprint,
    policy_digest: [u8; KEY_LEN],
    hold_secs: u64,
    created_at: u64,
    requester: AccountId,
    requester_fp: Fingerprint,
    suite: u64,
    min_suite: u64,
    signature: Signature,
}

impl OrgRecoveryRequest {
    pub fn create(
        id: OrgRecoveryRequestId,
        enrolment: &OrgRecoveryEnrolment,
        hold_secs: u64,
        created_at: u64,
        requester: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite
            .max(enrolment.suite())
            .max(enrolment.min_suite())
            .max(requester.1.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        Self::create_at(
            id,
            enrolment,
            hold_secs,
            created_at,
            requester,
            (suite, suite),
        )
    }

    pub(crate) fn create_at(
        id: OrgRecoveryRequestId,
        enrolment: &OrgRecoveryEnrolment,
        hold_secs: u64,
        created_at: u64,
        requester: (&IdentityKeys, &VerifiedIdentity),
        (suite, min_suite): (u64, u64),
    ) -> Result<Self, KeyError> {
        check_suite_bounds(suite, min_suite)?;
        check_hold_duration(hold_secs)?;
        if created_at == 0 {
            return Err(KeyError::Malformed);
        }
        let (requester_keys, requester_identity) = requester;
        check_identity_keys(requester_keys, requester_identity, KeyError::WrongSender)?;
        let mut request = Self {
            id,
            org: enrolment.org(),
            member: enrolment.member(),
            member_fp: enrolment.member_fingerprint(),
            enrolment_id: enrolment.id(),
            ork_fp: enrolment.ork_fingerprint(),
            policy_digest: *enrolment.policy_digest(),
            hold_secs,
            created_at,
            requester: requester_identity.account(),
            requester_fp: requester_identity.fingerprint(),
            suite,
            min_suite,
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        request.signature = requester_keys.signing().sign(&labelled(
            ORG_RECOVERY_REQUEST_LABEL,
            &encode(&request.wire(false)),
        ));
        Ok(request)
    }

    pub fn digest(&self) -> [u8; KEY_LEN] {
        sha256(&self.to_cbor())
    }

    pub fn verify(&self, org: OrgId, requester: &VerifiedIdentity) -> Result<(), KeyError> {
        self.verify_with_floor(org, requester, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        org: OrgId,
        requester: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if self.org != org {
            return Err(KeyError::WrongOrganization);
        }
        check_hold_duration(self.hold_secs)?;
        if self.created_at == 0 {
            return Err(KeyError::Malformed);
        }
        if requester.account() != self.requester || requester.fingerprint() != self.requester_fp {
            return Err(KeyError::WrongSender);
        }
        requester.keys().ask().verify(
            &labelled(ORG_RECOVERY_REQUEST_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(requester.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn id(&self) -> OrgRecoveryRequestId {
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

    pub fn enrolment_id(&self) -> OrgRecoveryEnrolmentId {
        self.enrolment_id
    }

    pub fn ork_fingerprint(&self) -> Fingerprint {
        self.ork_fp
    }

    pub fn policy_digest(&self) -> &[u8; KEY_LEN] {
        &self.policy_digest
    }

    pub fn hold_secs(&self) -> u64 {
        self.hold_secs
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn requester(&self) -> AccountId {
        self.requester
    }

    pub fn requester_fingerprint(&self) -> Fingerprint {
        self.requester_fp
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub(crate) fn wire(&self, signed: bool) -> WireOrgRecoveryRequest {
        WireOrgRecoveryRequest {
            v: FORMAT_VERSION,
            id: ByteArray::new(self.id.0),
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_REQUEST_KIND.to_owned(),
            suite: self.suite,
            member: ByteArray::new(self.member.0),
            ork_fp: ByteArray::new(self.ork_fp.0),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            hold_secs: self.hold_secs,
            member_fp: ByteArray::new(self.member_fp.0),
            min_suite: self.min_suite,
            requester: ByteArray::new(self.requester.0),
            created_at: self.created_at,
            enrolment_id: ByteArray::new(self.enrolment_id.0),
            requester_fp: ByteArray::new(self.requester_fp.0),
            policy_digest: ByteArray::new(self.policy_digest),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryRequest = decode_canonical(bytes, MAX_ORG_RECOVERY_REQUEST_LEN)?;
        check_suite_headers(wire.v, wire.suite, wire.min_suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_REQUEST_KIND || wire.created_at == 0 {
            return Err(KeyError::Malformed);
        }
        check_hold_duration(wire.hold_secs)?;
        Ok(Self {
            id: OrgRecoveryRequestId(wire.id.into_array()),
            org: OrgId(wire.org.into_array()),
            member: AccountId(wire.member.into_array()),
            member_fp: Fingerprint(wire.member_fp.into_array()),
            enrolment_id: OrgRecoveryEnrolmentId(wire.enrolment_id.into_array()),
            ork_fp: Fingerprint(wire.ork_fp.into_array()),
            policy_digest: wire.policy_digest.into_array(),
            hold_secs: wire.hold_secs,
            created_at: wire.created_at,
            requester: AccountId(wire.requester.into_array()),
            requester_fp: Fingerprint(wire.requester_fp.into_array()),
            suite: wire.suite,
            min_suite: wire.min_suite,
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryApproval {
    org: OrgId,
    request_id: OrgRecoveryRequestId,
    request_digest: [u8; KEY_LEN],
    approver: AccountId,
    approver_fp: Fingerprint,
    approved_at: u64,
    suite: u64,
    min_suite: u64,
    signature: Signature,
}

impl OrgRecoveryApproval {
    pub fn approve(
        request: &OrgRecoveryRequest,
        approved_at: u64,
        approver: (&IdentityKeys, &VerifiedIdentity),
    ) -> Result<Self, KeyError> {
        let suite = Suite::Two.id();
        let floor = suite
            .max(request.suite())
            .max(request.min_suite())
            .max(approver.1.keys().suite());
        if suite < floor {
            return Err(KeyError::Downgrade);
        }
        Self::approve_at(request, approved_at, approver, (suite, suite))
    }

    pub(crate) fn approve_at(
        request: &OrgRecoveryRequest,
        approved_at: u64,
        approver: (&IdentityKeys, &VerifiedIdentity),
        (suite, min_suite): (u64, u64),
    ) -> Result<Self, KeyError> {
        check_suite_bounds(suite, min_suite)?;
        if approved_at == 0 {
            return Err(KeyError::Malformed);
        }
        if approved_at < request.created_at() {
            return Err(KeyError::ClockRollback);
        }
        let (approver_keys, approver_identity) = approver;
        check_identity_keys(approver_keys, approver_identity, KeyError::WrongSender)?;
        let mut approval = Self {
            org: request.org(),
            request_id: request.id(),
            request_digest: request.digest(),
            approver: approver_identity.account(),
            approver_fp: approver_identity.fingerprint(),
            approved_at,
            suite,
            min_suite,
            signature: Signature::from_bytes([0; SIGNATURE_LEN]),
        };
        approval.signature = approver_keys.signing().sign(&labelled(
            ORG_RECOVERY_APPROVAL_LABEL,
            &encode(&approval.wire(false)),
        ));
        Ok(approval)
    }

    pub fn verify(
        &self,
        request: &OrgRecoveryRequest,
        approver: &VerifiedIdentity,
    ) -> Result<(), KeyError> {
        self.verify_with_floor(request, approver, Suite::Two.id())
    }

    pub fn verify_with_floor(
        &self,
        request: &OrgRecoveryRequest,
        approver: &VerifiedIdentity,
        suite_floor: u64,
    ) -> Result<(), KeyError> {
        if self.org != request.org() {
            return Err(KeyError::WrongOrganization);
        }
        if self.request_id != request.id() || self.request_digest != request.digest() {
            return Err(KeyError::RequestDigestMismatch);
        }
        if self.approved_at == 0 {
            return Err(KeyError::Malformed);
        }
        if self.approved_at < request.created_at() {
            return Err(KeyError::ClockRollback);
        }
        if approver.account() != self.approver || approver.fingerprint() != self.approver_fp {
            return Err(KeyError::WrongSender);
        }
        approver.keys().ask().verify(
            &labelled(ORG_RECOVERY_APPROVAL_LABEL, &encode(&self.wire(false))),
            &self.signature,
        )?;
        let floor = suite_floor
            .max(Suite::Two.id())
            .max(request.min_suite())
            .max(approver.keys().suite());
        if self.suite < floor || self.min_suite < floor || self.min_suite > self.suite {
            return Err(KeyError::Downgrade);
        }
        Ok(())
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn request_id(&self) -> OrgRecoveryRequestId {
        self.request_id
    }

    pub fn request_digest(&self) -> &[u8; KEY_LEN] {
        &self.request_digest
    }

    pub fn approver(&self) -> AccountId {
        self.approver
    }

    pub fn approver_fingerprint(&self) -> Fingerprint {
        self.approver_fp
    }

    pub fn approved_at(&self) -> u64 {
        self.approved_at
    }

    pub fn suite(&self) -> u64 {
        self.suite
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    pub(crate) fn wire(&self, signed: bool) -> WireOrgRecoveryApproval {
        WireOrgRecoveryApproval {
            v: FORMAT_VERSION,
            org: ByteArray::new(self.org.0),
            sig: signed.then(|| ByteArray::new(self.signature.to_bytes())),
            kind: ORG_RECOVERY_APPROVAL_KIND.to_owned(),
            suite: self.suite,
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            approver: ByteArray::new(self.approver.0),
            min_suite: self.min_suite,
            request_id: ByteArray::new(self.request_id.0),
            approved_at: self.approved_at,
            approver_fp: ByteArray::new(self.approver_fp.0),
            request_digest: ByteArray::new(self.request_digest),
        }
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, KeyError> {
        let wire: WireOrgRecoveryApproval = decode_canonical(bytes, MAX_ORG_RECOVERY_APPROVAL_LEN)?;
        check_suite_headers(wire.v, wire.suite, wire.min_suite)?;
        check_signature_algorithm(wire.sig_alg)?;
        if wire.kind != ORG_RECOVERY_APPROVAL_KIND || wire.approved_at == 0 {
            return Err(KeyError::Malformed);
        }
        Ok(Self {
            org: OrgId(wire.org.into_array()),
            request_id: OrgRecoveryRequestId(wire.request_id.into_array()),
            request_digest: wire.request_digest.into_array(),
            approver: AccountId(wire.approver.into_array()),
            approver_fp: Fingerprint(wire.approver_fp.into_array()),
            approved_at: wire.approved_at,
            suite: wire.suite,
            min_suite: wire.min_suite,
            signature: Signature::from_bytes(wire.sig.ok_or(KeyError::Malformed)?.into_array()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgRecoveryAuthorization {
    org: OrgId,
    request_id: OrgRecoveryRequestId,
    request_digest: [u8; KEY_LEN],
    member: AccountId,
    member_fp: Fingerprint,
    enrolment_id: OrgRecoveryEnrolmentId,
    ork_fp: Fingerprint,
    policy_digest: [u8; KEY_LEN],
    hold_secs: u64,
    hold_started_at: u64,
    hold_ends_at: u64,
    approvers: Vec<AccountId>,
    single_admin_flagged: bool,
    min_suite: u64,
}

impl OrgRecoveryAuthorization {
    pub fn verify(
        request: &OrgRecoveryRequest,
        approvals: &[OrgRecoveryApproval],
        roster: &RecoveryAdminRoster,
        policy_hold_secs: u64,
    ) -> Result<Self, KeyError> {
        Self::verify_with_floor(
            request,
            approvals,
            roster,
            policy_hold_secs,
            Suite::Two.id(),
        )
    }

    pub fn verify_with_floor(
        request: &OrgRecoveryRequest,
        approvals: &[OrgRecoveryApproval],
        roster: &RecoveryAdminRoster,
        policy_hold_secs: u64,
        suite_floor: u64,
    ) -> Result<Self, KeyError> {
        if request.org() != roster.org() {
            return Err(KeyError::WrongOrganization);
        }
        check_hold_duration(policy_hold_secs)?;
        check_hold_duration(request.hold_secs())?;
        if request.hold_secs() < policy_hold_secs {
            return Err(KeyError::InvalidHoldDuration);
        }
        let requester_identity = roster
            .get(request.requester())
            .ok_or(KeyError::NotRecoveryAdmin)?;
        let floor = suite_floor.max(Suite::Two.id()).max(roster.max_suite());
        request.verify_with_floor(roster.org(), requester_identity, floor)?;
        if approvals.len() > roster.len() {
            return Err(KeyError::TooLarge);
        }
        let mut seen = BTreeSet::new();
        let mut approvers = Vec::with_capacity(approvals.len());
        let mut hold_started_at = 0u64;
        let mut min_suite = request.min_suite();
        for approval in approvals {
            let approver_identity = roster
                .get(approval.approver())
                .ok_or(KeyError::NotRecoveryAdmin)?;
            approval.verify_with_floor(request, approver_identity, floor)?;
            if !seen.insert(approval.approver().0) {
                return Err(KeyError::DuplicateApproval);
            }
            approvers.push(approval.approver());
            hold_started_at = hold_started_at.max(approval.approved_at());
            min_suite = min_suite.max(approval.min_suite());
        }
        if seen.len() < roster.required_approvals() {
            return Err(KeyError::InsufficientApprovals);
        }
        let hold_ends_at = hold_started_at
            .checked_add(request.hold_secs())
            .ok_or(KeyError::InvalidHoldDuration)?;
        Ok(Self {
            org: request.org(),
            request_id: request.id(),
            request_digest: request.digest(),
            member: request.member(),
            member_fp: request.member_fingerprint(),
            enrolment_id: request.enrolment_id(),
            ork_fp: request.ork_fingerprint(),
            policy_digest: *request.policy_digest(),
            hold_secs: request.hold_secs(),
            hold_started_at,
            hold_ends_at,
            approvers,
            single_admin_flagged: roster.is_single_admin(),
            min_suite,
        })
    }

    pub fn require_hold_elapsed(&self, now: u64) -> Result<(), KeyError> {
        if now == 0 || now < self.hold_started_at {
            return Err(KeyError::ClockRollback);
        }
        if now < self.hold_ends_at {
            return Err(KeyError::HoldNotElapsed);
        }
        Ok(())
    }

    pub fn org(&self) -> OrgId {
        self.org
    }

    pub fn request_id(&self) -> OrgRecoveryRequestId {
        self.request_id
    }

    pub fn request_digest(&self) -> &[u8; KEY_LEN] {
        &self.request_digest
    }

    pub fn member(&self) -> AccountId {
        self.member
    }

    pub fn member_fingerprint(&self) -> Fingerprint {
        self.member_fp
    }

    pub fn enrolment_id(&self) -> OrgRecoveryEnrolmentId {
        self.enrolment_id
    }

    pub fn ork_fingerprint(&self) -> Fingerprint {
        self.ork_fp
    }

    pub fn policy_digest(&self) -> &[u8; KEY_LEN] {
        &self.policy_digest
    }

    pub fn hold_secs(&self) -> u64 {
        self.hold_secs
    }

    pub fn hold_started_at(&self) -> u64 {
        self.hold_started_at
    }

    pub fn hold_ends_at(&self) -> u64 {
        self.hold_ends_at
    }

    pub fn approvers(&self) -> &[AccountId] {
        &self.approvers
    }

    pub fn single_admin_flagged(&self) -> bool {
        self.single_admin_flagged
    }

    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireOrgRecoveryRequest {
    pub(crate) v: u64,
    pub(crate) id: ByteArray<ID_LEN>,
    pub(crate) org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) suite: u64,
    pub(crate) member: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) ork_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) sig_alg: u64,
    pub(crate) hold_secs: u64,
    pub(crate) member_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) min_suite: u64,
    pub(crate) requester: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) created_at: u64,
    pub(crate) enrolment_id: ByteArray<ID_LEN>,
    pub(crate) requester_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) policy_digest: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireOrgRecoveryApproval {
    pub(crate) v: u64,
    pub(crate) org: ByteArray<ID_LEN>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sig: Option<ByteArray<SIGNATURE_LEN>>,
    pub(crate) kind: String,
    pub(crate) suite: u64,
    pub(crate) sig_alg: u64,
    pub(crate) approver: ByteArray<ACCOUNT_ID_LEN>,
    pub(crate) min_suite: u64,
    pub(crate) request_id: ByteArray<ID_LEN>,
    pub(crate) approved_at: u64,
    pub(crate) approver_fp: ByteArray<FINGERPRINT_LEN>,
    pub(crate) request_digest: ByteArray<KEY_LEN>,
}
