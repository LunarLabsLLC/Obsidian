mod support;

use ciborium::Value;
use obsidian_crypto::{CryptoError, Suite, SymmetricKey};
use obsidian_keys::{
    DEFAULT_ORG_RECOVERY_HOLD_SECS, ItemKey, KeyError, MAX_ORG_RECOVERY_HOLD_SECS,
    MAX_RECOVERY_ADMINS, MIN_ORG_RECOVERY_HOLD_SECS, MembershipChange, MembershipLog, OrgId,
    OrgPolicy, OrgRecoveryApproval, OrgRecoveryAuthorization, OrgRecoveryEnrolment,
    OrgRecoveryEnrolmentId, OrgRecoveryKey, OrgRecoveryPublic, OrgRecoveryRequest,
    OrgRecoveryRequestId, OrgRecoveryRevocation, OrgRecoveryShare, PolicyRules,
    RecoveryAdminRoster, Role, SealedOrgVaultKey, ShareGrant, VaultKey, org_policy_digest,
};
use obsidian_model::VaultId;
use support::{Person, item_id, login, same};

fn org_id(byte: u8) -> OrgId {
    OrgId([byte; 16])
}

fn vault_id(byte: u8) -> VaultId {
    VaultId([byte; 16])
}

fn encode_value(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn decode_value(bytes: &[u8]) -> Value {
    ciborium::from_reader(bytes).unwrap()
}

fn map_entry_mut<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    let entries = value.as_map_mut().unwrap();
    for (entry_key, entry_value) in entries.iter_mut() {
        if entry_key.as_text() == Some(key) {
            return entry_value;
        }
    }
    panic!("missing map key {key}");
}

fn flip_first_byte(value: &mut Value) {
    let bytes = value.as_bytes_mut().unwrap();
    bytes[0] ^= 1;
}

fn signed_policy(org: OrgId, owner: &Person) -> OrgPolicy {
    OrgPolicy::sign(
        org,
        1,
        PolicyRules {
            mfa_required: true,
            external_sharing: false,
        },
        (&owner.keys, &owner.entry),
    )
    .unwrap()
}

#[test]
fn ork_generation_admin_share_sealing_and_wrong_admin_refusal() {
    let org = org_id(0x10);
    let other_org = org_id(0x11);
    let owner = Person::new(1);
    let admin_a = Person::new(2);
    let admin_b = Person::new(3);
    let intruder = Person::new(4);
    let same_admin_other_key = Person::new(2);

    let ork = OrgRecoveryKey::generate(org).unwrap();
    let ork_pub_bytes = ork.public().to_cbor();
    let decoded_pub = OrgRecoveryPublic::from_cbor(&ork_pub_bytes).unwrap();
    assert_eq!(decoded_pub, *ork.public());
    assert_eq!(decoded_pub.org(), org);
    assert_eq!(decoded_pub.suite(), Suite::Two.id());
    assert_eq!(decoded_pub.fingerprint(), ork.fingerprint());

    let share_a = ork
        .seal_admin_share((&owner.keys, &owner.verified()), &admin_a.verified())
        .unwrap();
    let share_b = ork
        .seal_admin_share((&owner.keys, &owner.verified()), &admin_b.verified())
        .unwrap();

    let decoded_a = OrgRecoveryShare::from_cbor(&share_a.to_cbor()).unwrap();
    assert_eq!(decoded_a, share_a);
    assert_eq!(decoded_a.org(), org);
    assert_eq!(decoded_a.ork_fingerprint(), ork.fingerprint());
    assert_eq!(decoded_a.issuer(), owner.account);
    assert_eq!(
        decoded_a.issuer_fingerprint(),
        owner.verified().fingerprint()
    );
    assert_eq!(decoded_a.admin(), admin_a.account);
    assert_eq!(
        decoded_a.admin_fingerprint(),
        admin_a.verified().fingerprint()
    );
    assert_eq!(decoded_a.suite(), Suite::Two.id());
    assert_eq!(decoded_a.min_suite(), Suite::Two.id());

    decoded_a.verify(org, &owner.verified()).unwrap();
    let opened_a = decoded_a
        .open(org, (&admin_a.keys, &admin_a.verified()), &owner.verified())
        .unwrap();
    let opened_b = share_b
        .open(org, (&admin_b.keys, &admin_b.verified()), &owner.verified())
        .unwrap();
    assert_eq!(opened_a.fingerprint(), ork.fingerprint());
    assert_eq!(opened_b.fingerprint(), ork.fingerprint());
    assert_eq!(opened_a.public(), ork.public());

    assert_eq!(
        decoded_a
            .open(org, (&admin_b.keys, &admin_b.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        decoded_a
            .open(
                org,
                (&intruder.keys, &admin_a.verified()),
                &owner.verified()
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        decoded_a
            .open(
                org,
                (&same_admin_other_key.keys, &same_admin_other_key.verified()),
                &owner.verified(),
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        decoded_a
            .open(
                org,
                (&admin_a.keys, &admin_a.verified()),
                &intruder.verified()
            )
            .err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        decoded_a
            .open(
                other_org,
                (&admin_a.keys, &admin_a.verified()),
                &owner.verified()
            )
            .err(),
        Some(KeyError::WrongOrganization)
    );
    assert_eq!(
        ork.seal_admin_share((&intruder.keys, &owner.verified()), &admin_a.verified())
            .err(),
        Some(KeyError::WrongSender)
    );
}

#[test]
fn org_vault_key_sealed_to_ork_recovers_and_regrants_org_vault_access() {
    let org = org_id(0x20);
    let other_org = org_id(0x21);
    let owner = Person::new(1);
    let recovery_admin = Person::new(2);
    let replacement_member = Person::new(3);
    let intruder = Person::new(4);

    let ork = OrgRecoveryKey::generate(org).unwrap();
    let other_ork = OrgRecoveryKey::generate(org).unwrap();
    let other_org_ork = OrgRecoveryKey::generate(other_org).unwrap();
    let admin_share = ork
        .seal_admin_share((&owner.keys, &owner.verified()), &recovery_admin.verified())
        .unwrap();

    let org_vault = vault_id(0x41);
    let vault_key = VaultKey::generate(org_vault, 3).unwrap();
    let item_key = ItemKey::generate().unwrap();
    let secret_item = login("Production DB");
    let wrapped_item_key = vault_key.wrap_item_key(item_id(7), &item_key).unwrap();
    let record = item_key
        .seal_item(org_vault, item_id(7), 1, &secret_item)
        .unwrap();

    let sealed_vault = ork
        .public()
        .seal_org_vault(&vault_key, (&owner.keys, &owner.verified()))
        .unwrap();
    let decoded = SealedOrgVaultKey::from_cbor(&sealed_vault.to_cbor()).unwrap();
    assert_eq!(decoded, sealed_vault);
    assert_eq!(decoded.org(), org);
    assert_eq!(decoded.vault(), org_vault);
    assert_eq!(decoded.epoch(), 3);
    assert_eq!(decoded.ork_fingerprint(), ork.fingerprint());
    assert_eq!(decoded.issuer(), owner.account);
    assert_eq!(decoded.issuer_fingerprint(), owner.verified().fingerprint());

    let admin_ork = admin_share
        .open(
            org,
            (&recovery_admin.keys, &recovery_admin.verified()),
            &owner.verified(),
        )
        .unwrap();
    let recovered_vko = admin_ork
        .open_org_vault(&decoded, &owner.verified())
        .unwrap();
    assert_eq!(recovered_vko.vault(), org_vault);
    assert_eq!(recovered_vko.epoch(), 3);

    let (mut log, _) = MembershipLog::genesis(
        org_vault,
        3,
        (&recovery_admin.keys, &recovery_admin.verified()),
    )
    .unwrap();
    log.issue(
        MembershipChange::Add {
            member: replacement_member.account,
            role: Role::Edit,
        },
        (&recovery_admin.keys, &recovery_admin.verified()),
    )
    .unwrap();
    let regrant = ShareGrant::seal(
        &recovered_vko,
        Role::Edit,
        (&recovery_admin.keys, &recovery_admin.verified()),
        &replacement_member.verified(),
    )
    .unwrap();
    let (granted_vko, granted_role) = regrant
        .open_at(
            (&replacement_member.keys, &replacement_member.verified()),
            &recovery_admin.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    assert_eq!(granted_role, Role::Edit);
    let decrypted = granted_vko
        .open_item_key(&wrapped_item_key, item_id(7))
        .unwrap()
        .open_item(&record, org_vault, item_id(7), 1)
        .unwrap();
    assert!(same(&decrypted, &secret_item));

    assert_eq!(
        decoded.open(&other_ork, &owner.verified()).err(),
        Some(KeyError::WrongKey)
    );
    assert_eq!(
        decoded.open(&other_org_ork, &owner.verified()).err(),
        Some(KeyError::WrongOrganization)
    );
    assert_eq!(
        decoded.open(&admin_ork, &intruder.verified()).err(),
        Some(KeyError::WrongSender)
    );
}

#[test]
fn personal_uk_recovery_requires_matching_non_revoked_member_enrolment() {
    let org = org_id(0x30);
    let other_org = org_id(0x31);
    let owner = Person::new(1);
    let admin_a = Person::new(2);
    let admin_b = Person::new(3);
    let member = Person::new(4);
    let other_member = Person::new(5);

    let ork = OrgRecoveryKey::generate(org).unwrap();
    let other_ork = OrgRecoveryKey::generate(org).unwrap();
    let other_org_ork = OrgRecoveryKey::generate(other_org).unwrap();

    let policy_v1 = signed_policy(org, &owner);
    let policy_v2 = policy_v1
        .advance(
            PolicyRules {
                mfa_required: true,
                external_sharing: true,
            },
            (&owner.keys, &owner.entry),
        )
        .unwrap();
    let policy_v1_digest = org_policy_digest(&policy_v1);
    let policy_v2_digest = org_policy_digest(&policy_v2);
    assert_ne!(policy_v1_digest, policy_v2_digest);

    let user_key = SymmetricKey::generate().unwrap();
    let personal_vault = VaultKey::generate(vault_id(0x70), 1).unwrap();
    let wrapped_personal = personal_vault
        .wrap_for_user(member.account, 4, &user_key)
        .unwrap();

    let enrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId::generate().unwrap(),
        ork.public(),
        policy_v1_digest,
        4,
        &user_key,
        (&member.keys, &member.verified()),
    )
    .unwrap();
    let decoded_enrolment = OrgRecoveryEnrolment::from_cbor(&enrolment.to_cbor()).unwrap();
    assert_eq!(decoded_enrolment, enrolment);
    assert_eq!(decoded_enrolment.org(), org);
    assert_eq!(decoded_enrolment.member(), member.account);
    assert_eq!(
        decoded_enrolment.member_fingerprint(),
        member.verified().fingerprint()
    );
    assert_eq!(decoded_enrolment.ork_fingerprint(), ork.fingerprint());
    assert_eq!(decoded_enrolment.policy_digest(), &policy_v1_digest);
    assert_eq!(decoded_enrolment.user_epoch(), 4);

    let roster = RecoveryAdminRoster::new(org, [admin_a.verified(), admin_b.verified()]).unwrap();
    let request = OrgRecoveryRequest::create(
        OrgRecoveryRequestId::generate().unwrap(),
        &decoded_enrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
        10_000,
        (&admin_a.keys, &admin_a.verified()),
    )
    .unwrap();
    let approval_a =
        OrgRecoveryApproval::approve(&request, 10_100, (&admin_a.keys, &admin_a.verified()))
            .unwrap();
    let approval_b =
        OrgRecoveryApproval::approve(&request, 10_200, (&admin_b.keys, &admin_b.verified()))
            .unwrap();
    let auth = OrgRecoveryAuthorization::verify(
        &request,
        &[approval_a, approval_b],
        &roster,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
    )
    .unwrap();
    assert_eq!(auth.hold_started_at(), 10_200);
    assert_eq!(auth.hold_ends_at(), 10_200 + DEFAULT_ORG_RECOVERY_HOLD_SECS);
    assert!(!auth.single_admin_flagged());

    let ready_at = 10_200 + DEFAULT_ORG_RECOVERY_HOLD_SECS;

    assert_eq!(
        ork.recover_user_key(
            None,
            &[],
            &member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at,
        )
        .err(),
        Some(KeyError::NotEnrolled)
    );

    assert_eq!(
        ork.recover_user_key(
            Some(&decoded_enrolment),
            &[],
            &member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at - 1,
        )
        .err(),
        Some(KeyError::HoldNotElapsed)
    );
    assert_eq!(
        ork.recover_user_key(
            Some(&decoded_enrolment),
            &[],
            &member.verified(),
            &policy_v1_digest,
            &auth,
            10_199,
        )
        .err(),
        Some(KeyError::ClockRollback)
    );

    let recovered = ork
        .recover_user_key(
            Some(&decoded_enrolment),
            &[],
            &member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at,
        )
        .unwrap();
    assert_eq!(recovered.account(), member.account);
    assert_eq!(recovered.user_epoch(), 4);
    let opened_personal = wrapped_personal
        .open(member.account, recovered.key())
        .unwrap();
    assert_eq!(opened_personal.vault(), vault_id(0x70));

    let revocation = decoded_enrolment
        .revoke((&member.keys, &member.verified()))
        .unwrap();
    let decoded_revocation = OrgRecoveryRevocation::from_cbor(&revocation.to_cbor()).unwrap();
    assert_eq!(decoded_revocation, revocation);
    assert!(decoded_revocation.revokes(&decoded_enrolment));
    assert_eq!(
        ork.recover_user_key(
            Some(&decoded_enrolment),
            std::slice::from_ref(&decoded_revocation),
            &member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at,
        )
        .err(),
        Some(KeyError::EnrolmentRevoked)
    );

    assert_eq!(
        decoded_enrolment
            .revoke((&other_member.keys, &other_member.verified()))
            .err(),
        Some(KeyError::WrongSender)
    );

    let reenrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId::generate().unwrap(),
        ork.public(),
        policy_v2_digest,
        5,
        &user_key,
        (&member.keys, &member.verified()),
    )
    .unwrap();
    assert!(!decoded_revocation.revokes(&reenrolment));
    let re_request = OrgRecoveryRequest::create(
        OrgRecoveryRequestId::generate().unwrap(),
        &reenrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
        20_000,
        (&admin_a.keys, &admin_a.verified()),
    )
    .unwrap();
    let re_auth = OrgRecoveryAuthorization::verify(
        &re_request,
        &[
            OrgRecoveryApproval::approve(&re_request, 20_000, (&admin_a.keys, &admin_a.verified()))
                .unwrap(),
            OrgRecoveryApproval::approve(&re_request, 20_010, (&admin_b.keys, &admin_b.verified()))
                .unwrap(),
        ],
        &roster,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
    )
    .unwrap();
    let recovered_after_reenrol = ork
        .recover_user_key(
            Some(&reenrolment),
            &[decoded_revocation],
            &member.verified(),
            &policy_v2_digest,
            &re_auth,
            20_010 + DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .unwrap();
    assert_eq!(recovered_after_reenrol.user_epoch(), 5);

    let other_org_enrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId::generate().unwrap(),
        other_org_ork.public(),
        policy_v1_digest,
        4,
        &user_key,
        (&member.keys, &member.verified()),
    )
    .unwrap();
    assert_eq!(
        ork.recover_user_key(
            Some(&other_org_enrolment),
            &[],
            &member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at,
        )
        .err(),
        Some(KeyError::WrongOrganization)
    );

    let other_ork_enrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId::generate().unwrap(),
        other_ork.public(),
        policy_v1_digest,
        4,
        &user_key,
        (&member.keys, &member.verified()),
    )
    .unwrap();
    assert_eq!(
        ork.recover_user_key(
            Some(&other_ork_enrolment),
            &[],
            &member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at,
        )
        .err(),
        Some(KeyError::WrongKey)
    );

    assert_eq!(
        ork.recover_user_key(
            Some(&decoded_enrolment),
            &[],
            &member.verified(),
            &policy_v2_digest,
            &auth,
            ready_at,
        )
        .err(),
        Some(KeyError::PolicyMismatch)
    );
    assert_eq!(
        ork.recover_user_key(
            Some(&decoded_enrolment),
            &[],
            &other_member.verified(),
            &policy_v1_digest,
            &auth,
            ready_at,
        )
        .err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        other_ork
            .recover_user_key(
                Some(&decoded_enrolment),
                &[],
                &member.verified(),
                &policy_v1_digest,
                &auth,
                ready_at,
            )
            .err(),
        Some(KeyError::WrongKey)
    );
}

#[test]
fn hold_duration_floor_and_policy_raise_are_enforced() {
    let org = org_id(0x40);
    let admin = Person::new(1);
    let member = Person::new(2);
    let ork = OrgRecoveryKey::generate(org).unwrap();
    let uk = SymmetricKey::generate().unwrap();
    let enrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId([0x12; 16]),
        ork.public(),
        [0x55; 32],
        1,
        &uk,
        (&member.keys, &member.verified()),
    )
    .unwrap();
    let roster = RecoveryAdminRoster::new(org, [admin.verified()]).unwrap();

    for rejected in [
        0,
        1,
        3_600,
        MIN_ORG_RECOVERY_HOLD_SECS - 1,
        MAX_ORG_RECOVERY_HOLD_SECS + 1,
        u64::MAX,
    ] {
        assert_eq!(
            OrgRecoveryRequest::create(
                OrgRecoveryRequestId([0x34; 16]),
                &enrolment,
                rejected,
                5_000,
                (&admin.keys, &admin.verified()),
            )
            .err(),
            Some(KeyError::InvalidHoldDuration)
        );
    }

    let request_24h = OrgRecoveryRequest::create(
        OrgRecoveryRequestId([0x34; 16]),
        &enrolment,
        MIN_ORG_RECOVERY_HOLD_SECS,
        5_000,
        (&admin.keys, &admin.verified()),
    )
    .unwrap();
    let approval_24h =
        OrgRecoveryApproval::approve(&request_24h, 5_100, (&admin.keys, &admin.verified()))
            .unwrap();

    for rejected in [
        0,
        MIN_ORG_RECOVERY_HOLD_SECS - 1,
        MAX_ORG_RECOVERY_HOLD_SECS + 1,
    ] {
        let mut tampered = decode_value(&request_24h.to_cbor());
        *map_entry_mut(&mut tampered, "hold_secs") = Value::Integer(rejected.into());
        assert_eq!(
            OrgRecoveryRequest::from_cbor(&encode_value(&tampered)).err(),
            Some(KeyError::InvalidHoldDuration)
        );
        assert_eq!(
            OrgRecoveryAuthorization::verify(
                &request_24h,
                std::slice::from_ref(&approval_24h),
                &roster,
                rejected,
            )
            .err(),
            Some(KeyError::InvalidHoldDuration)
        );
    }

    let policy_48h = 2 * MIN_ORG_RECOVERY_HOLD_SECS;
    assert_eq!(
        OrgRecoveryAuthorization::verify(&request_24h, &[approval_24h], &roster, policy_48h).err(),
        Some(KeyError::InvalidHoldDuration)
    );

    let request_48h = OrgRecoveryRequest::create(
        OrgRecoveryRequestId([0x35; 16]),
        &enrolment,
        policy_48h,
        5_000,
        (&admin.keys, &admin.verified()),
    )
    .unwrap();
    let approval_48h =
        OrgRecoveryApproval::approve(&request_48h, 5_100, (&admin.keys, &admin.verified()))
            .unwrap();
    let auth_48h =
        OrgRecoveryAuthorization::verify(&request_48h, &[approval_48h], &roster, policy_48h)
            .unwrap();
    assert_eq!(auth_48h.hold_secs(), policy_48h);
    assert_eq!(auth_48h.hold_ends_at(), 5_100 + policy_48h);
    assert_eq!(
        auth_48h.require_hold_elapsed(5_100 + MIN_ORG_RECOVERY_HOLD_SECS),
        Err(KeyError::HoldNotElapsed)
    );
    assert!(auth_48h.require_hold_elapsed(5_100 + policy_48h).is_ok());
}

#[test]
fn two_admin_approval_and_single_admin_roster_rules_are_enforced() {
    let org = org_id(0x50);
    let admin_a = Person::new(1);
    let admin_b = Person::new(2);
    let admin_c = Person::new(3);
    let non_admin = Person::new(4);
    let member = Person::new(5);

    let ork = OrgRecoveryKey::generate(org).unwrap();
    let uk = SymmetricKey::generate().unwrap();
    let enrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId([0xaa; 16]),
        ork.public(),
        [0x77; 32],
        2,
        &uk,
        (&member.keys, &member.verified()),
    )
    .unwrap();

    assert_eq!(
        RecoveryAdminRoster::new(org, []).err(),
        Some(KeyError::EmptyRecoveryRoster)
    );
    assert_eq!(
        RecoveryAdminRoster::new(org, [admin_a.verified(), admin_a.verified()]).err(),
        Some(KeyError::DuplicateRecoveryAdmin)
    );
    let too_many_admins: Vec<_> = (0..=MAX_RECOVERY_ADMINS)
        .map(|i| Person::new((i + 10) as u8).verified())
        .collect();
    assert_eq!(
        RecoveryAdminRoster::new(org, too_many_admins).err(),
        Some(KeyError::TooLarge)
    );

    let two_admin_roster =
        RecoveryAdminRoster::new(org, [admin_a.verified(), admin_b.verified()]).unwrap();
    assert_eq!(two_admin_roster.required_approvals(), 2);
    assert!(!two_admin_roster.is_single_admin());

    let request = OrgRecoveryRequest::create(
        OrgRecoveryRequestId([0xbb; 16]),
        &enrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
        50_000,
        (&admin_a.keys, &admin_a.verified()),
    )
    .unwrap();
    let other_request = OrgRecoveryRequest::create(
        OrgRecoveryRequestId([0xbc; 16]),
        &enrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
        50_000,
        (&admin_a.keys, &admin_a.verified()),
    )
    .unwrap();

    let approval_a1 =
        OrgRecoveryApproval::approve(&request, 50_010, (&admin_a.keys, &admin_a.verified()))
            .unwrap();
    let approval_a2 =
        OrgRecoveryApproval::approve(&request, 50_020, (&admin_a.keys, &admin_a.verified()))
            .unwrap();
    let approval_b =
        OrgRecoveryApproval::approve(&request, 50_030, (&admin_b.keys, &admin_b.verified()))
            .unwrap();
    let approval_non_admin =
        OrgRecoveryApproval::approve(&request, 50_040, (&non_admin.keys, &non_admin.verified()))
            .unwrap();
    let approval_other_request =
        OrgRecoveryApproval::approve(&other_request, 50_050, (&admin_b.keys, &admin_b.verified()))
            .unwrap();

    assert_eq!(
        OrgRecoveryApproval::approve(&request, 49_999, (&admin_b.keys, &admin_b.verified())).err(),
        Some(KeyError::ClockRollback)
    );

    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &request,
            &[],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::InsufficientApprovals)
    );
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &request,
            std::slice::from_ref(&approval_a1),
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::InsufficientApprovals)
    );
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &request,
            &[approval_a1.clone(), approval_a2],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::DuplicateApproval)
    );
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &request,
            &[approval_a1.clone(), approval_non_admin],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::NotRecoveryAdmin)
    );
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &request,
            &[approval_a1.clone(), approval_other_request],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::RequestDigestMismatch)
    );

    let non_admin_request = OrgRecoveryRequest::create(
        OrgRecoveryRequestId([0xbd; 16]),
        &enrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
        50_000,
        (&non_admin.keys, &non_admin.verified()),
    )
    .unwrap();
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &non_admin_request,
            &[],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::NotRecoveryAdmin)
    );

    let mut tampered_request_val = decode_value(&request.to_cbor());
    *map_entry_mut(&mut tampered_request_val, "hold_secs") =
        Value::Integer((DEFAULT_ORG_RECOVERY_HOLD_SECS + 60).into());
    let tampered_request =
        OrgRecoveryRequest::from_cbor(&encode_value(&tampered_request_val)).unwrap();
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &tampered_request,
            &[approval_a1.clone(), approval_b.clone()],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let resigned_modified_request = OrgRecoveryRequest::create(
        request.id(),
        &enrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS + 60,
        request.created_at(),
        (&admin_a.keys, &admin_a.verified()),
    )
    .unwrap();
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &resigned_modified_request,
            &[approval_a1.clone(), approval_b.clone()],
            &two_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::RequestDigestMismatch)
    );

    let auth = OrgRecoveryAuthorization::verify(
        &request,
        &[approval_a1.clone(), approval_b.clone()],
        &two_admin_roster,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
    )
    .unwrap();
    assert!(!auth.single_admin_flagged());
    assert_eq!(auth.approvers(), &[admin_a.account, admin_b.account]);

    let three_admin_roster = RecoveryAdminRoster::new(
        org,
        [admin_a.verified(), admin_b.verified(), admin_c.verified()],
    )
    .unwrap();
    let approval_c =
        OrgRecoveryApproval::approve(&request, 50_060, (&admin_c.keys, &admin_c.verified()))
            .unwrap();
    let auth_bc = OrgRecoveryAuthorization::verify(
        &request,
        &[approval_b, approval_c],
        &three_admin_roster,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
    )
    .unwrap();
    assert!(!auth_bc.single_admin_flagged());
    assert_eq!(auth_bc.hold_started_at(), 50_060);

    let single_admin_roster = RecoveryAdminRoster::new(org, [admin_a.verified()]).unwrap();
    assert!(single_admin_roster.is_single_admin());
    assert_eq!(single_admin_roster.required_approvals(), 1);
    assert_eq!(
        OrgRecoveryAuthorization::verify(
            &request,
            &[],
            &single_admin_roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
        )
        .err(),
        Some(KeyError::InsufficientApprovals)
    );
    let single_auth = OrgRecoveryAuthorization::verify(
        &request,
        &[approval_a1],
        &single_admin_roster,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
    )
    .unwrap();
    assert!(single_auth.single_admin_flagged());
}

#[test]
fn non_canonical_cbor_tampering_and_suite_downgrades_are_refused() {
    let org = org_id(0x60);
    let owner = Person::new(1);
    let admin = Person::new(2);
    let member = Person::new(3);
    let ork = OrgRecoveryKey::generate(org).unwrap();
    let share = ork
        .seal_admin_share((&owner.keys, &owner.verified()), &admin.verified())
        .unwrap();
    let vault_key = VaultKey::generate(vault_id(0x61), 1).unwrap();
    let sealed_vault = ork
        .public()
        .seal_org_vault(&vault_key, (&owner.keys, &owner.verified()))
        .unwrap();
    let policy = [0x88; 32];
    let uk = SymmetricKey::generate().unwrap();
    let enrolment = OrgRecoveryEnrolment::enrol(
        OrgRecoveryEnrolmentId([0x62; 16]),
        ork.public(),
        policy,
        1,
        &uk,
        (&member.keys, &member.verified()),
    )
    .unwrap();
    let revocation = enrolment
        .revoke((&member.keys, &member.verified()))
        .unwrap();
    let request = OrgRecoveryRequest::create(
        OrgRecoveryRequestId([0x63; 16]),
        &enrolment,
        DEFAULT_ORG_RECOVERY_HOLD_SECS,
        90_000,
        (&admin.keys, &admin.verified()),
    )
    .unwrap();
    let approval =
        OrgRecoveryApproval::approve(&request, 90_010, (&admin.keys, &admin.verified())).unwrap();

    let check_non_canonical = |bytes: Vec<u8>, decode: fn(&[u8]) -> Result<(), KeyError>| {
        let mut reordered = decode_value(&bytes);
        reordered.as_map_mut().unwrap().swap(0, 1);
        assert_eq!(
            decode(&encode_value(&reordered)).err(),
            Some(KeyError::NonCanonical)
        );

        let mut extra = decode_value(&bytes);
        extra
            .as_map_mut()
            .unwrap()
            .push((Value::Text("extra".to_owned()), Value::Bool(true)));
        assert_eq!(
            decode(&encode_value(&extra)).err(),
            Some(KeyError::NonCanonical)
        );

        let mut trailing = bytes.clone();
        trailing.push(0x00);
        assert_eq!(decode(&trailing).err(), Some(KeyError::NonCanonical));

        let mut non_minimal = bytes.clone();
        let v_pos = non_minimal
            .windows(3)
            .position(|window| window == [0x61, b'v', 0x01])
            .unwrap();
        non_minimal.splice(v_pos + 2..v_pos + 3, [0x18, 0x01]);
        assert_eq!(decode(&non_minimal).err(), Some(KeyError::NonCanonical));

        let mut classical_suite = decode_value(&bytes);
        *map_entry_mut(&mut classical_suite, "suite") = Value::Integer(1.into());
        assert_eq!(
            decode(&encode_value(&classical_suite)).err(),
            Some(KeyError::UnsupportedSuite)
        );

        let mut bad_version = decode_value(&bytes);
        *map_entry_mut(&mut bad_version, "v") = Value::Integer(2.into());
        assert_eq!(
            decode(&encode_value(&bad_version)).err(),
            Some(KeyError::UnsupportedVersion)
        );
    };

    check_non_canonical(ork.public().to_cbor(), |b| {
        OrgRecoveryPublic::from_cbor(b).map(|_| ())
    });
    check_non_canonical(share.to_cbor(), |b| {
        OrgRecoveryShare::from_cbor(b).map(|_| ())
    });
    check_non_canonical(sealed_vault.to_cbor(), |b| {
        SealedOrgVaultKey::from_cbor(b).map(|_| ())
    });
    check_non_canonical(enrolment.to_cbor(), |b| {
        OrgRecoveryEnrolment::from_cbor(b).map(|_| ())
    });
    check_non_canonical(revocation.to_cbor(), |b| {
        OrgRecoveryRevocation::from_cbor(b).map(|_| ())
    });
    check_non_canonical(request.to_cbor(), |b| {
        OrgRecoveryRequest::from_cbor(b).map(|_| ())
    });
    check_non_canonical(approval.to_cbor(), |b| {
        OrgRecoveryApproval::from_cbor(b).map(|_| ())
    });

    assert_eq!(
        OrgRecoveryPublic::from_cbor(&vec![0u8; 2049]).err(),
        Some(KeyError::TooLarge)
    );
    assert_eq!(
        OrgRecoveryShare::from_cbor(&vec![0u8; 2049]).err(),
        Some(KeyError::TooLarge)
    );
    assert_eq!(
        OrgRecoveryEnrolment::from_cbor(&vec![0u8; 2049]).err(),
        Some(KeyError::TooLarge)
    );
    assert_eq!(
        OrgRecoveryRevocation::from_cbor(&vec![0u8; 513]).err(),
        Some(KeyError::TooLarge)
    );
    assert_eq!(
        OrgRecoveryRequest::from_cbor(&vec![0u8; 769]).err(),
        Some(KeyError::TooLarge)
    );
    assert_eq!(
        OrgRecoveryApproval::from_cbor(&vec![0u8; 513]).err(),
        Some(KeyError::TooLarge)
    );

    let mut bad_sig_alg = decode_value(&enrolment.to_cbor());
    *map_entry_mut(&mut bad_sig_alg, "sig_alg") = Value::Integer(2.into());
    assert_eq!(
        OrgRecoveryEnrolment::from_cbor(&encode_value(&bad_sig_alg)).err(),
        Some(KeyError::UnsupportedSuite)
    );

    let mut tampered_enrolment_sig = decode_value(&enrolment.to_cbor());
    flip_first_byte(map_entry_mut(&mut tampered_enrolment_sig, "sig"));
    assert_eq!(
        OrgRecoveryEnrolment::from_cbor(&encode_value(&tampered_enrolment_sig))
            .unwrap()
            .verify(org, ork.public(), &member.verified(), &policy)
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let raised_floor = Suite::Two.id() + 1;
    assert_eq!(
        share
            .verify_with_floor(org, &owner.verified(), raised_floor)
            .err(),
        Some(KeyError::Downgrade)
    );
    assert_eq!(
        share
            .open_with_floor(
                org,
                (&admin.keys, &admin.verified()),
                &owner.verified(),
                raised_floor,
            )
            .err(),
        Some(KeyError::Downgrade)
    );
    assert_eq!(
        sealed_vault
            .open_with_floor(&ork, &owner.verified(), raised_floor)
            .err(),
        Some(KeyError::Downgrade)
    );
    assert_eq!(
        enrolment
            .verify_with_floor(org, ork.public(), &member.verified(), &policy, raised_floor)
            .err(),
        Some(KeyError::Downgrade)
    );
    assert_eq!(
        revocation
            .verify_with_floor(org, &member.verified(), raised_floor)
            .err(),
        Some(KeyError::Downgrade)
    );
    let roster = RecoveryAdminRoster::new(org, [admin.verified()]).unwrap();
    assert_eq!(
        OrgRecoveryAuthorization::verify_with_floor(
            &request,
            std::slice::from_ref(&approval),
            &roster,
            DEFAULT_ORG_RECOVERY_HOLD_SECS,
            raised_floor,
        )
        .err(),
        Some(KeyError::Downgrade)
    );
}
