mod approval;
mod enrolment;
mod key;
mod statement;

use obsidian_crypto::KEY_LEN;

use crate::cbor::check_header;
use crate::{FORMAT_VERSION, IdentityKeys, KeyError, OrgPolicy, VerifiedIdentity};

pub use approval::{
    OrgRecoveryApproval, OrgRecoveryAuthorization, OrgRecoveryRequest, OrgRecoveryRequestId,
    RecoveryAdminRoster,
};
pub use enrolment::{
    OrgRecoveryEnrolment, OrgRecoveryEnrolmentId, OrgRecoveryRevocation, RecoveredUserKey,
};
#[cfg(test)]
pub(crate) use enrolment::{WireOrgRecoveryEnrolment, WireOrgRecoveryRevocation};
pub use key::{OrgRecoveryKey, OrgRecoveryPublic, OrgRecoveryShare, SealedOrgVaultKey};
#[cfg(test)]
pub(crate) use statement::WireOrgRecoveryKeyStatement;
pub use statement::{OrgRecoveryKeyStatement, PublishedOrgRecoveryKey};

pub const MIN_ORG_RECOVERY_HOLD_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_ORG_RECOVERY_HOLD_SECS: u64 = MIN_ORG_RECOVERY_HOLD_SECS;
pub const MAX_ORG_RECOVERY_HOLD_SECS: u64 = 365 * 24 * 60 * 60;
pub const MAX_RECOVERY_ADMINS: usize = 64;

pub const ORG_RECOVERY_KEY_KIND: &str = "org-recovery-key";
pub const ORG_RECOVERY_KEY_STATEMENT_LABEL: &str = "obsidian/v1/org-recovery-key-statement";
pub const ORG_RECOVERY_KEY_STATEMENT_KIND: &str = "org-recovery-key-statement";
pub const ORG_RECOVERY_SHARE_LABEL: &str = "obsidian/v1/org-recovery-share";
pub const ORG_RECOVERY_SHARE_KIND: &str = "org-recovery-share";
pub const ORG_RECOVERY_VAULT_LABEL: &str = "obsidian/v1/org-recovery-vault";
pub const ORG_RECOVERY_VAULT_KIND: &str = "org-recovery-vault";
pub const ORG_RECOVERY_ENROLMENT_LABEL: &str = "obsidian/v1/org-recovery-enrolment";
pub const ORG_RECOVERY_ENROLMENT_KIND: &str = "org-recovery-enrolment";
pub const ORG_RECOVERY_REVOCATION_LABEL: &str = "obsidian/v1/org-recovery-revocation";
pub const ORG_RECOVERY_REVOCATION_KIND: &str = "org-recovery-revocation";
pub const ORG_RECOVERY_REQUEST_LABEL: &str = "obsidian/v1/org-recovery-request";
pub const ORG_RECOVERY_REQUEST_KIND: &str = "org-recovery-request";
pub const ORG_RECOVERY_APPROVAL_LABEL: &str = "obsidian/v1/org-recovery-approval";
pub const ORG_RECOVERY_APPROVAL_KIND: &str = "org-recovery-approval";

pub fn org_policy_digest(policy: &OrgPolicy) -> [u8; KEY_LEN] {
    policy.hash()
}

pub(super) fn check_identity_keys(
    keys: &IdentityKeys,
    identity: &VerifiedIdentity,
    mismatch: KeyError,
) -> Result<(), KeyError> {
    if keys.public_at(identity.keys().suite()) != *identity.keys() {
        return Err(mismatch);
    }
    Ok(())
}

pub(super) fn check_suite_bounds(suite: u64, min_suite: u64) -> Result<(), KeyError> {
    check_suite_headers(FORMAT_VERSION, suite, min_suite)
}

pub(super) fn check_suite_headers(
    version: u64,
    suite: u64,
    min_suite: u64,
) -> Result<(), KeyError> {
    check_header(version, suite)?;
    check_header(version, min_suite)?;
    if min_suite > suite {
        return Err(KeyError::Downgrade);
    }
    Ok(())
}

pub(super) fn check_hold_duration(hold_secs: u64) -> Result<(), KeyError> {
    if !(MIN_ORG_RECOVERY_HOLD_SECS..=MAX_ORG_RECOVERY_HOLD_SECS).contains(&hold_secs) {
        return Err(KeyError::InvalidHoldDuration);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ciborium::Value;
    use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
    use obsidian_crypto::{CryptoError, Suite, SymmetricKey, seal_key};
    use obsidian_model::{ID_LEN, VaultId};

    use super::*;
    use crate::cbor::{TEST_SUITE, encode};
    use crate::{DirectoryEntry, FINGERPRINT_LEN, Fingerprint, OrgId, Pin, VaultKey};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    fn person(byte: u8) -> (IdentityKeys, VerifiedIdentity) {
        let account = AccountId([byte; ACCOUNT_ID_LEN]);
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &keys);
        let (_, identity, _) = Pin::trust_on_first_use(&entry).unwrap();
        (keys, identity)
    }

    fn raised(byte: u8) -> (IdentityKeys, VerifiedIdentity) {
        let account = AccountId([byte; ACCOUNT_ID_LEN]);
        let old = IdentityKeys::generate().unwrap();
        let new = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(account, &old)
            .rotate_at(&old, &new, TEST_SUITE)
            .unwrap();
        let entry = DirectoryEntry::from_cbor(&entry.to_cbor()).unwrap();
        let (_, identity, _) = Pin::trust_on_first_use(&entry).unwrap();
        (new, identity)
    }

    fn assert_canonical_cbor_map_order(bytes: &[u8]) {
        fn check_value(value: &Value) {
            match value {
                Value::Map(entries) => {
                    let mut prev: Option<(usize, &str)> = None;
                    for (key, nested) in entries {
                        let text = key.as_text().unwrap();
                        let current = (text.len(), text);
                        if let Some(previous) = prev {
                            assert!(
                                previous < current,
                                "non-canonical key order: {previous:?} >= {current:?}"
                            );
                        }
                        prev = Some(current);
                        check_value(nested);
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        check_value(item);
                    }
                }
                _ => {}
            }
        }
        let value: Value = ciborium::from_reader(bytes).unwrap();
        check_value(&value);
    }

    #[test]
    fn all_org_recovery_wire_encodings_follow_canonical_key_order() {
        let org = OrgId([0x10; ID_LEN]);
        let (owner, owner_id) = person(1);
        let (admin, admin_id) = person(2);
        let (member, member_id) = person(3);
        let ork = OrgRecoveryKey::generate(org).unwrap();
        let share = ork
            .seal_admin_share((&owner, &owner_id), &admin_id)
            .unwrap();
        let vault_key = VaultKey::generate(VaultId([0x40; ID_LEN]), 1).unwrap();
        let sealed_vault = ork
            .public()
            .seal_org_vault(&vault_key, (&owner, &owner_id))
            .unwrap();
        let policy = [0xaa; KEY_LEN];
        let uk = SymmetricKey::generate().unwrap();
        let enrolment = OrgRecoveryEnrolment::enrol(
            OrgRecoveryEnrolmentId([0x50; ID_LEN]),
            ork.public(),
            policy,
            1,
            &uk,
            (&member, &member_id),
        )
        .unwrap();
        let revocation = enrolment.revoke((&member, &member_id)).unwrap();
        let request = OrgRecoveryRequest::create(
            OrgRecoveryRequestId([0x60; ID_LEN]),
            &enrolment,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
            1_000,
            (&admin, &admin_id),
        )
        .unwrap();
        let approval = OrgRecoveryApproval::approve(&request, 1_010, (&admin, &admin_id)).unwrap();

        assert_canonical_cbor_map_order(&ork.public().to_cbor());
        assert_canonical_cbor_map_order(&share.to_cbor());
        assert_canonical_cbor_map_order(&sealed_vault.to_cbor());
        assert_canonical_cbor_map_order(&enrolment.to_cbor());
        assert_canonical_cbor_map_order(&revocation.to_cbor());
        assert_canonical_cbor_map_order(&request.to_cbor());
        assert_canonical_cbor_map_order(&approval.to_cbor());
    }

    #[test]
    fn suite_floors_from_pinned_identities_and_headers_are_enforced() {
        let org = OrgId([0x21; ID_LEN]);
        let (issuer, issuer_id) = raised(1);
        let (admin_a, admin_a_id) = raised(2);
        let (admin_b, admin_b_id) = raised(3);
        let (member, member_id) = raised(4);
        let ork_two = OrgRecoveryKey::generate(org).unwrap();
        let ork_raised =
            OrgRecoveryKey::from_seed_at(org, SymmetricKey::generate().unwrap(), TEST_SUITE)
                .unwrap();

        assert_eq!(
            OrgRecoveryShare::seal(&ork_raised, (&issuer, &issuer_id), &admin_a_id).err(),
            Some(KeyError::Downgrade)
        );
        let share = OrgRecoveryShare::seal_at(
            &ork_raised,
            (&issuer, &issuer_id),
            &admin_a_id,
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        let opened_ork = OrgRecoveryShare::from_cbor(&share.to_cbor())
            .unwrap()
            .open(org, (&admin_a, &admin_a_id), &issuer_id)
            .unwrap();
        assert_eq!(opened_ork.fingerprint(), ork_raised.fingerprint());
        assert_eq!(opened_ork.suite(), TEST_SUITE);

        let lowered_share = OrgRecoveryShare::seal_at(
            &ork_two,
            (&issuer, &issuer_id),
            &admin_a_id,
            (TEST_SUITE, Suite::Two.id()),
        )
        .unwrap();
        assert_eq!(
            lowered_share.verify(org, &issuer_id).err(),
            Some(KeyError::Downgrade)
        );
        assert_eq!(
            lowered_share
                .open(org, (&admin_a, &admin_a_id), &issuer_id)
                .err(),
            Some(KeyError::Downgrade)
        );

        let vault_key = VaultKey::generate(VaultId([0x41; ID_LEN]), 2).unwrap();
        assert_eq!(
            SealedOrgVaultKey::seal(ork_raised.public(), &vault_key, (&issuer, &issuer_id)).err(),
            Some(KeyError::Downgrade)
        );
        let sealed_vault = SealedOrgVaultKey::seal_at(
            ork_raised.public(),
            &vault_key,
            (&issuer, &issuer_id),
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        assert!(sealed_vault.open(&opened_ork, &issuer_id).is_ok());
        assert_eq!(
            sealed_vault
                .open_with_floor(&opened_ork, &issuer_id, TEST_SUITE + 1)
                .err(),
            Some(KeyError::Downgrade)
        );

        let policy = [0xbb; KEY_LEN];
        let uk = SymmetricKey::generate().unwrap();
        assert_eq!(
            OrgRecoveryEnrolment::enrol(
                OrgRecoveryEnrolmentId([0x71; ID_LEN]),
                ork_raised.public(),
                policy,
                1,
                &uk,
                (&member, &member_id),
            )
            .err(),
            Some(KeyError::Downgrade)
        );
        let enrolment = OrgRecoveryEnrolment::enrol_at(
            OrgRecoveryEnrolmentId([0x71; ID_LEN]),
            ork_raised.public(),
            policy,
            1,
            &uk,
            (&member, &member_id),
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        let request = OrgRecoveryRequest::create_at(
            OrgRecoveryRequestId([0x81; ID_LEN]),
            &enrolment,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
            5_000,
            (&admin_a, &admin_a_id),
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        let approval_a = OrgRecoveryApproval::approve_at(
            &request,
            5_010,
            (&admin_a, &admin_a_id),
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        let approval_b = OrgRecoveryApproval::approve_at(
            &request,
            5_020,
            (&admin_b, &admin_b_id),
            (TEST_SUITE, TEST_SUITE),
        )
        .unwrap();
        let roster =
            RecoveryAdminRoster::new(org, [admin_a_id.clone(), admin_b_id.clone()]).unwrap();
        let auth = OrgRecoveryAuthorization::verify(
            &request,
            &[approval_a, approval_b],
            &roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .unwrap();
        let recovered = opened_ork
            .recover_user_key(
                Some(&enrolment),
                &[],
                &member_id,
                &policy,
                &auth,
                5_020 + DEFAULT_ORG_RECOVERY_HOLD_SECS,
            )
            .unwrap();
        assert_eq!(recovered.user_epoch(), 1);

        let lowered_request = OrgRecoveryRequest::create_at(
            OrgRecoveryRequestId([0x82; ID_LEN]),
            &enrolment,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
            5_000,
            (&admin_a, &admin_a_id),
            (Suite::Two.id(), Suite::Two.id()),
        )
        .unwrap();
        assert_eq!(
            OrgRecoveryAuthorization::verify(
                &lowered_request,
                &[],
                &roster,
                DEFAULT_ORG_RECOVERY_HOLD_SECS,
            )
            .err(),
            Some(KeyError::Downgrade)
        );
    }

    #[test]
    fn hpke_aad_independently_rejects_resigned_tampering() {
        let org = OrgId([0x31; ID_LEN]);
        let (issuer, issuer_id) = person(1);
        let (admin, admin_id) = person(2);
        let (member, member_id) = person(3);
        let ork = OrgRecoveryKey::generate(org).unwrap();

        let mut tampered_share = ork
            .seal_admin_share((&issuer, &issuer_id), &admin_id)
            .unwrap();
        tampered_share.set_ork_fp(Fingerprint([0x99; FINGERPRINT_LEN]));
        tampered_share.resign(&issuer);
        assert_eq!(
            tampered_share
                .open(org, (&admin, &admin_id), &issuer_id)
                .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let mut wrong_seed_share = ork
            .seal_admin_share((&issuer, &issuer_id), &admin_id)
            .unwrap();
        let mismatched_seed = SymmetricKey::generate().unwrap();
        *wrong_seed_share.sealed_mut() = seal_key(
            admin_id.keys().uek(),
            ORG_RECOVERY_SHARE_LABEL.as_bytes(),
            &wrong_seed_share.aad(),
            &mismatched_seed,
        )
        .unwrap();
        wrong_seed_share.resign(&issuer);
        assert_eq!(
            wrong_seed_share
                .open(org, (&admin, &admin_id), &issuer_id)
                .err(),
            Some(KeyError::WrongKey)
        );

        let vault_key = VaultKey::generate(VaultId([0x44; ID_LEN]), 2).unwrap();
        let mut tampered_vault = ork
            .public()
            .seal_org_vault(&vault_key, (&issuer, &issuer_id))
            .unwrap();
        tampered_vault.set_vault_and_epoch(VaultId([0x44; ID_LEN]), 3);
        tampered_vault.resign(&issuer);
        assert_eq!(
            tampered_vault.open(&ork, &issuer_id).err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );

        let policy = [0xcc; KEY_LEN];
        let uk = SymmetricKey::generate().unwrap();
        let mut tampered_enrolment = OrgRecoveryEnrolment::enrol(
            OrgRecoveryEnrolmentId([0x55; ID_LEN]),
            ork.public(),
            policy,
            1,
            &uk,
            (&member, &member_id),
        )
        .unwrap();
        tampered_enrolment.set_user_epoch(2);
        tampered_enrolment.resign(&member);
        let request = OrgRecoveryRequest::create(
            OrgRecoveryRequestId([0x66; ID_LEN]),
            &tampered_enrolment,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
            10_000,
            (&admin, &admin_id),
        )
        .unwrap();
        let approval = OrgRecoveryApproval::approve(&request, 10_005, (&admin, &admin_id)).unwrap();
        let roster = RecoveryAdminRoster::new(org, [admin_id]).unwrap();
        let auth = OrgRecoveryAuthorization::verify(
            &request,
            &[approval],
            &roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .unwrap();
        assert_eq!(
            ork.recover_user_key(
                Some(&tampered_enrolment),
                &[],
                &member_id,
                &policy,
                &auth,
                10_005 + DEFAULT_ORG_RECOVERY_HOLD_SECS,
            )
            .err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );
    }

    #[test]
    fn unsigned_and_malformed_wire_forms_are_refused() {
        let org = OrgId([0x41; ID_LEN]);
        let (owner, owner_id) = person(1);
        let (admin, admin_id) = person(2);
        let (member, member_id) = person(3);
        let ork = OrgRecoveryKey::generate(org).unwrap();
        let share = ork
            .seal_admin_share((&owner, &owner_id), &admin_id)
            .unwrap();
        let vault_key = VaultKey::generate(VaultId([0x42; ID_LEN]), 1).unwrap();
        let sealed_vault = ork
            .public()
            .seal_org_vault(&vault_key, (&owner, &owner_id))
            .unwrap();
        let policy = [0xdd; KEY_LEN];
        let uk = SymmetricKey::generate().unwrap();
        let enrolment = OrgRecoveryEnrolment::enrol(
            OrgRecoveryEnrolmentId([0x51; ID_LEN]),
            ork.public(),
            policy,
            1,
            &uk,
            (&member, &member_id),
        )
        .unwrap();
        let revocation = enrolment.revoke((&member, &member_id)).unwrap();
        let request = OrgRecoveryRequest::create(
            OrgRecoveryRequestId([0x61; ID_LEN]),
            &enrolment,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
            2_000,
            (&admin, &admin_id),
        )
        .unwrap();
        let approval = OrgRecoveryApproval::approve(&request, 2_010, (&admin, &admin_id)).unwrap();

        assert_eq!(
            OrgRecoveryShare::from_cbor(&encode(&share.wire(false))).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            SealedOrgVaultKey::from_cbor(&encode(&sealed_vault.wire(false))).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            OrgRecoveryEnrolment::from_cbor(&encode(&enrolment.wire(false))).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            OrgRecoveryRevocation::from_cbor(&encode(&revocation.wire(false))).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            OrgRecoveryRequest::from_cbor(&encode(&request.wire(false))).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            OrgRecoveryApproval::from_cbor(&encode(&approval.wire(false))).err(),
            Some(KeyError::Malformed)
        );

        let mut inverted_share = share.wire(true);
        inverted_share.suite = Suite::Two.id();
        inverted_share.min_suite = TEST_SUITE;
        assert_eq!(
            OrgRecoveryShare::from_cbor(&encode(&inverted_share)).err(),
            Some(KeyError::Downgrade)
        );

        let mut bad_kind = approval.wire(true);
        bad_kind.kind = "org-recovery-request".to_owned();
        assert_eq!(
            OrgRecoveryApproval::from_cbor(&encode(&bad_kind)).err(),
            Some(KeyError::Malformed)
        );
    }
}
