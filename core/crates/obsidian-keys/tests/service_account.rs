mod support;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
use obsidian_crypto::{CryptoError, KEY_LEN, SymmetricKey};
use obsidian_keys::{
    AccountKind, DirectoryEntry, IdentityKeys, ItemKey, KeyError, MAX_SCOPE_VAULTS,
    MembershipChange, MembershipHead, MembershipLog, Permission, Pin, Role, Rotation,
    ServiceAccount, ServiceAccountGrant, ServiceAccountPin, ServiceAccountSpec, ServiceRole,
    ServiceScope, ServiceTokenId, ShareGrant, VaultKey, VaultScope,
};
use obsidian_model::{ID_LEN, VaultId};
use support::{HEAD, Person, VAULT, item_id, login, same};

const UNSEALED_VAULT: VaultId = VaultId([0x52; ID_LEN]);
const EDIT_VAULT: VaultId = VaultId([0x53; ID_LEN]);
const SERVICE_ID: AccountId = AccountId([0x99; ACCOUNT_ID_LEN]);
const ISSUED_AT: u64 = 1_700_000_000;
const NOW: u64 = 1_700_000_500;
const EXPIRES_AT: u64 = 1_700_003_600;

fn vault_log(
    vault: VaultId,
    owner: &Person,
    epoch: u64,
    members: &[(AccountId, Role)],
) -> MembershipLog {
    let manager = (&owner.keys, &owner.verified());
    let (mut log, _) = MembershipLog::genesis(vault, epoch, manager).unwrap();
    for &(member, role) in members {
        log.issue(MembershipChange::Add { member, role }, manager)
            .unwrap();
    }
    log
}

fn spec(
    entries: &[(VaultId, Role)],
    epoch: u64,
    issued_at: u64,
    expires_at: u64,
) -> ServiceAccountSpec {
    let scope = ServiceScope::from_roles(entries.iter().copied()).unwrap();
    ServiceAccountSpec::new(
        ServiceTokenId([0xaa; 16]),
        epoch,
        issued_at,
        expires_at,
        scope,
    )
    .unwrap()
}

fn make_service(
    owner: &Person,
    entries: &[(VaultId, Role)],
) -> (IdentityKeys, DirectoryEntry, ServiceAccountGrant) {
    let keys = IdentityKeys::generate().unwrap();
    let directory = DirectoryEntry::first(SERVICE_ID, &keys);
    let (_, verified, _) = Pin::trust_on_first_use(&directory).unwrap();
    let grant = ServiceAccountGrant::issue(
        &verified,
        spec(entries, 1, ISSUED_AT, EXPIRES_AT),
        (&owner.keys, &owner.verified()),
    )
    .unwrap();
    (keys, directory, grant)
}

#[test]
fn one_sealed_vault_opens_and_an_unsealed_vault_cannot_be_decrypted() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let sealed_key = VaultKey::generate(VAULT, 1).unwrap();
    let unsealed_key = VaultKey::generate(UNSEALED_VAULT, 1).unwrap();

    let sealed_item_key = ItemKey::generate().unwrap();
    let sealed_item = login("CI Deploy Key");
    let sealed_wrapped = sealed_key
        .wrap_item_key(item_id(1), &sealed_item_key)
        .unwrap();
    let sealed_record = sealed_item_key
        .seal_item(VAULT, item_id(1), 1, &sealed_item)
        .unwrap();

    let unsealed_item_key = ItemKey::generate().unwrap();
    let unsealed_item = login("Personal Bank");
    let unsealed_wrapped = unsealed_key
        .wrap_item_key(item_id(2), &unsealed_item_key)
        .unwrap();
    let unsealed_record = unsealed_item_key
        .seal_item(UNSEALED_VAULT, item_id(2), 1, &unsealed_item)
        .unwrap();

    let (service, directory) = ServiceAccount::create(
        SERVICE_ID,
        spec(&[(VAULT, Role::View)], 1, ISSUED_AT, EXPIRES_AT),
        (&alice.keys, &alice.verified()),
        NOW,
    )
    .unwrap();
    assert_eq!(service.kind(), AccountKind::ServiceAccount);
    assert_eq!(service.grant().kind(), AccountKind::ServiceAccount);
    assert_eq!(service.token_id(), ServiceTokenId([0xaa; 16]));

    let decoded_grant = ServiceAccountGrant::from_cbor(&service.grant().to_cbor()).unwrap();
    let (_, service_verified, _) =
        Pin::trust_on_first_use(&DirectoryEntry::from_cbor(&directory.to_cbor()).unwrap()).unwrap();
    decoded_grant
        .verify(&service_verified, &alice.verified(), NOW)
        .unwrap();

    let sealed_log = vault_log(VAULT, &alice, 1, &[(service.account(), Role::View)]);
    let sealed_share = decoded_grant
        .seal_vault_grant(
            &sealed_key,
            &service_verified,
            (&alice.keys, &alice.verified()),
        )
        .unwrap();

    assert_eq!(
        decoded_grant
            .seal_vault_grant(
                &unsealed_key,
                &service_verified,
                (&alice.keys, &alice.verified()),
            )
            .err(),
        Some(KeyError::VaultOutOfScope)
    );

    let unsealed_log = vault_log(UNSEALED_VAULT, &alice, 1, &[(bob.account, Role::View)]);
    let bob_unsealed_share = ShareGrant::seal(
        &unsealed_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        &bob.verified(),
    )
    .unwrap();

    let opened = service
        .open_vault(
            &sealed_share,
            &alice.verified(),
            &sealed_log,
            &sealed_log.head(),
            NOW,
        )
        .unwrap();
    assert_eq!(
        (opened.vault(), opened.epoch(), opened.role()),
        (VAULT, 1, ServiceRole::View)
    );
    let decrypted = opened
        .open_item(&sealed_wrapped, &sealed_record, item_id(1), 1)
        .unwrap();
    assert!(same(&decrypted, &sealed_item));

    assert_eq!(
        service
            .open_vault(
                &bob_unsealed_share,
                &alice.verified(),
                &unsealed_log,
                &unsealed_log.head(),
                NOW,
            )
            .err(),
        Some(KeyError::VaultOutOfScope)
    );

    let unlisted_log = vault_log(
        UNSEALED_VAULT,
        &alice,
        1,
        &[(service.account(), Role::View)],
    );
    let unlisted_share = ShareGrant::seal(
        &unsealed_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    assert_eq!(
        service
            .open_vault(
                &unlisted_share,
                &alice.verified(),
                &unlisted_log,
                &unlisted_log.head(),
                NOW,
            )
            .err(),
        Some(KeyError::VaultOutOfScope)
    );

    assert_eq!(
        opened
            .open_item(&unsealed_wrapped, &unsealed_record, item_id(2), 1)
            .err(),
        Some(KeyError::WrongKey)
    );
}

#[test]
fn manage_role_and_empty_or_unrestricted_scopes_are_refused() {
    assert_eq!(
        ServiceRole::try_from_role(Role::Manage),
        Err(KeyError::DisallowedRole)
    );
    assert_eq!(
        ServiceRole::try_from(Role::Manage),
        Err(KeyError::DisallowedRole)
    );
    assert_eq!(ServiceRole::from_name("manage"), None);
    assert_eq!(ServiceRole::from_name("view"), Some(ServiceRole::View));
    assert_eq!(ServiceRole::from_name("edit"), Some(ServiceRole::Edit));
    assert_eq!(
        VaultScope::new(VAULT, Role::Manage),
        Err(KeyError::DisallowedRole)
    );
    assert_eq!(
        ServiceScope::from_roles([(VAULT, Role::Manage)]),
        Err(KeyError::DisallowedRole)
    );
    assert_eq!(ServiceScope::new([]), Err(KeyError::EmptyScope));
    assert_eq!(ServiceScope::from_roles([]), Err(KeyError::EmptyScope));
    assert_eq!(
        ServiceScope::from_roles([(VAULT, Role::View), (VAULT, Role::Edit)]),
        Err(KeyError::InvalidScope)
    );

    let too_many = (0..=MAX_SCOPE_VAULTS).map(|index| {
        let mut bytes = [0u8; ID_LEN];
        bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        VaultScope::from_service_role(VaultId(bytes), ServiceRole::View)
    });
    assert_eq!(ServiceScope::new(too_many), Err(KeyError::TooLarge));

    let alice = Person::new(1);
    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let (service, _) = ServiceAccount::create(
        SERVICE_ID,
        spec(&[(VAULT, Role::Edit)], 1, ISSUED_AT, EXPIRES_AT),
        (&alice.keys, &alice.verified()),
        NOW,
    )
    .unwrap();

    let rogue_log = vault_log(VAULT, &alice, 1, &[(service.account(), Role::Manage)]);
    let rogue_manage_grant = ShareGrant::seal(
        &vault_key,
        Role::Manage,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    assert_eq!(
        service
            .open_vault(
                &rogue_manage_grant,
                &alice.verified(),
                &rogue_log,
                &rogue_log.head(),
                NOW,
            )
            .err(),
        Some(KeyError::DisallowedRole)
    );

    let mismatched_view_grant = ShareGrant::seal(
        &vault_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    assert_eq!(
        service
            .open_vault(
                &mismatched_view_grant,
                &alice.verified(),
                &rogue_log,
                &rogue_log.head(),
                NOW,
            )
            .err(),
        Some(KeyError::InvalidMembership)
    );
}

#[test]
fn write_operations_are_refused_on_read_only_view_vaults_and_allowed_on_edit_vaults() {
    let alice = Person::new(1);
    let view_key = VaultKey::generate(VAULT, 1).unwrap();
    let edit_key = VaultKey::generate(EDIT_VAULT, 1).unwrap();

    let (service, _) = ServiceAccount::create(
        SERVICE_ID,
        spec(
            &[(VAULT, Role::View), (EDIT_VAULT, Role::Edit)],
            1,
            ISSUED_AT,
            EXPIRES_AT,
        ),
        (&alice.keys, &alice.verified()),
        NOW,
    )
    .unwrap();

    assert_eq!(service.require_write(VAULT, NOW), Err(KeyError::ReadOnly));
    assert_eq!(service.require_write(EDIT_VAULT, NOW), Ok(()));
    assert_eq!(
        service.require_write(UNSEALED_VAULT, NOW),
        Err(KeyError::VaultOutOfScope)
    );
    assert_eq!(
        service.grant().require_write(VAULT),
        Err(KeyError::ReadOnly)
    );
    assert_eq!(service.grant().require_write(EDIT_VAULT), Ok(()));

    let view_log = vault_log(VAULT, &alice, 1, &[(service.account(), Role::View)]);
    let view_share = ShareGrant::seal(
        &view_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    let scoped_view = service
        .open_vault(
            &view_share,
            &alice.verified(),
            &view_log,
            &view_log.head(),
            NOW,
        )
        .unwrap();
    assert!(scoped_view.allows(Permission::ReadItems));
    assert!(!scoped_view.allows(Permission::WriteItems));
    assert!(!scoped_view.allows(Permission::ManageMembers));
    assert_eq!(scoped_view.require_write(), Err(KeyError::ReadOnly));
    assert_eq!(scoped_view.write_key().err(), Some(KeyError::ReadOnly));
    let item_key = ItemKey::generate().unwrap();
    assert_eq!(
        scoped_view.wrap_item_key(item_id(1), &item_key).err(),
        Some(KeyError::ReadOnly)
    );
    assert_eq!(
        scoped_view
            .seal_item(item_id(1), 1, &login("Blocked"))
            .err(),
        Some(KeyError::ReadOnly)
    );

    let escalated_log = vault_log(VAULT, &alice, 1, &[(service.account(), Role::Edit)]);
    let escalated_share = ShareGrant::seal(
        &view_key,
        Role::Edit,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    assert_eq!(
        service
            .open_vault(
                &escalated_share,
                &alice.verified(),
                &escalated_log,
                &escalated_log.head(),
                NOW,
            )
            .err(),
        Some(KeyError::ScopeExceeded)
    );

    let mut edit_log = vault_log(EDIT_VAULT, &alice, 1, &[(service.account(), Role::Edit)]);
    let edit_share = ShareGrant::seal(
        &edit_key,
        Role::Edit,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    let scoped_edit = service
        .open_vault(
            &edit_share,
            &alice.verified(),
            &edit_log,
            &edit_log.head(),
            NOW,
        )
        .unwrap();
    assert!(scoped_edit.allows(Permission::ReadItems));
    assert!(scoped_edit.allows(Permission::WriteItems));
    assert!(!scoped_edit.allows(Permission::ManageMembers));
    assert!(scoped_edit.require_write().is_ok());
    assert!(scoped_edit.write_key().is_ok());

    let written = login("Rotated Token");
    let (wrapped, record) = scoped_edit.seal_item(item_id(5), 1, &written).unwrap();
    let opened_by_alice = edit_key
        .open_item_key(&wrapped, item_id(5))
        .unwrap()
        .open_item(&record, EDIT_VAULT, item_id(5), 1)
        .unwrap();
    assert!(same(&opened_by_alice, &written));

    edit_log
        .issue(
            MembershipChange::ChangeRole {
                member: service.account(),
                role: Role::View,
            },
            (&alice.keys, &alice.verified()),
        )
        .unwrap();
    let downgraded_share = ShareGrant::seal(
        &edit_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        service.identity(),
    )
    .unwrap();
    let downgraded = service
        .open_vault(
            &downgraded_share,
            &alice.verified(),
            &edit_log,
            &edit_log.head(),
            NOW,
        )
        .unwrap();
    assert_eq!(downgraded.role(), ServiceRole::View);
    assert_eq!(downgraded.require_write(), Err(KeyError::ReadOnly));
}

#[test]
fn expiry_and_clock_or_epoch_rollbacks_are_refused() {
    let alice = Person::new(1);
    let scope = ServiceScope::from_roles([(VAULT, Role::Edit)]).unwrap();
    let token_id = ServiceTokenId([0xab; 16]);

    assert_eq!(
        ServiceAccountSpec::new(token_id, 0, ISSUED_AT, EXPIRES_AT, scope.clone()),
        Err(KeyError::Malformed)
    );
    assert_eq!(
        ServiceAccountSpec::new(token_id, 1, 0, EXPIRES_AT, scope.clone()),
        Err(KeyError::InvalidExpiry)
    );
    assert_eq!(
        ServiceAccountSpec::new(token_id, 1, ISSUED_AT, 0, scope.clone()),
        Err(KeyError::InvalidExpiry)
    );
    assert_eq!(
        ServiceAccountSpec::new(token_id, 1, ISSUED_AT, ISSUED_AT, scope.clone()),
        Err(KeyError::InvalidExpiry)
    );
    assert_eq!(
        ServiceAccountSpec::new(token_id, 1, EXPIRES_AT, ISSUED_AT, scope.clone()),
        Err(KeyError::InvalidExpiry)
    );

    let (keys, directory, grant) = make_service(&alice, &[(VAULT, Role::Edit)]);
    let (_, verified, _) = Pin::trust_on_first_use(&directory).unwrap();

    assert_eq!(
        grant.verify(&verified, &alice.verified(), 0),
        Err(KeyError::ClockRollback)
    );
    assert_eq!(
        grant.verify(&verified, &alice.verified(), ISSUED_AT - 1),
        Err(KeyError::ClockRollback)
    );
    assert!(
        grant
            .verify(&verified, &alice.verified(), ISSUED_AT)
            .is_ok()
    );
    assert!(
        grant
            .verify(&verified, &alice.verified(), EXPIRES_AT - 1)
            .is_ok()
    );
    assert_eq!(
        grant.verify(&verified, &alice.verified(), EXPIRES_AT),
        Err(KeyError::Expired)
    );
    assert_eq!(
        grant.verify(&verified, &alice.verified(), EXPIRES_AT + 100),
        Err(KeyError::Expired)
    );

    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let mut log = vault_log(VAULT, &alice, 1, &[(SERVICE_ID, Role::Edit)]);
    let head_epoch_1 = log.head();
    let share_epoch_1 = ShareGrant::seal(
        &vault_key,
        Role::Edit,
        (&alice.keys, &alice.verified()),
        &verified,
    )
    .unwrap();

    let mut service = ServiceAccount::from_grant(
        keys,
        verified.clone(),
        grant.clone(),
        &alice.verified(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        service
            .open_vault(
                &share_epoch_1,
                &alice.verified(),
                &log,
                &head_epoch_1,
                EXPIRES_AT
            )
            .err(),
        Some(KeyError::Expired)
    );
    assert_eq!(
        service
            .open_vault(
                &share_epoch_1,
                &alice.verified(),
                &log,
                &head_epoch_1,
                EXPIRES_AT + 1
            )
            .err(),
        Some(KeyError::Expired)
    );
    assert_eq!(
        service
            .open_vault(
                &share_epoch_1,
                &alice.verified(),
                &log,
                &head_epoch_1,
                ISSUED_AT - 1
            )
            .err(),
        Some(KeyError::ClockRollback)
    );
    assert_eq!(
        service.require_write(VAULT, EXPIRES_AT),
        Err(KeyError::Expired)
    );

    let mut pin = ServiceAccountPin::new(service.grant(), NOW).unwrap();
    service
        .open_vault_pinned(
            &share_epoch_1,
            &alice.verified(),
            &log,
            &head_epoch_1,
            NOW + 50,
            &mut pin,
        )
        .unwrap();
    assert_eq!(pin.last_seen_at(), NOW + 50);
    assert_eq!(pin.vault_head(VAULT), Some((1, head_epoch_1)));

    let pin_snapshot = pin.clone();
    assert_eq!(
        service
            .open_vault_pinned(
                &share_epoch_1,
                &alice.verified(),
                &log,
                &head_epoch_1,
                NOW + 49,
                &mut pin,
            )
            .err(),
        Some(KeyError::ClockRollback)
    );
    assert_eq!(pin, pin_snapshot);

    let reloaded_pin = ServiceAccountPin::from_cbor(&pin.to_cbor()).unwrap();
    assert_eq!(reloaded_pin, pin);

    let bob = Person::new(2);
    log.issue(
        MembershipChange::Add {
            member: bob.account,
            role: Role::View,
        },
        (&alice.keys, &alice.verified()),
    )
    .unwrap();
    let rotation = Rotation::revoke(
        &mut log,
        &vault_key,
        &[bob.account],
        std::slice::from_ref(&verified),
        (&alice.keys, &alice.verified()),
        HEAD,
        [],
    )
    .unwrap();
    let head_epoch_2 = log.head();
    let share_epoch_2 = &rotation.grants[0];

    service
        .open_vault_pinned(
            share_epoch_2,
            &alice.verified(),
            &log,
            &head_epoch_2,
            NOW + 100,
            &mut pin,
        )
        .unwrap();
    assert_eq!(pin.vault_head(VAULT), Some((2, head_epoch_2)));

    assert_eq!(
        service
            .open_vault_pinned(
                &share_epoch_1,
                &alice.verified(),
                &log,
                &head_epoch_1,
                NOW + 120,
                &mut pin,
            )
            .err(),
        Some(KeyError::StaleMembership)
    );

    let forked_head = MembershipHead {
        hash: [0xff; 32],
        ..head_epoch_2
    };
    assert_eq!(
        service
            .open_vault_pinned(
                share_epoch_2,
                &alice.verified(),
                &log,
                &forked_head,
                NOW + 120,
                &mut pin,
            )
            .err(),
        Some(KeyError::ForkedMembership)
    );

    let grant_epoch_2 = ServiceAccountGrant::issue(
        &verified,
        ServiceAccountSpec::new(
            ServiceTokenId([0xbb; 16]),
            2,
            ISSUED_AT + 100,
            EXPIRES_AT + 100,
            scope,
        )
        .unwrap(),
        (&alice.keys, &alice.verified()),
    )
    .unwrap();
    service
        .refresh_grant(grant_epoch_2, &alice.verified(), NOW + 150, &mut pin)
        .unwrap();
    assert_eq!(pin.min_epoch(), 2);

    assert_eq!(
        service
            .refresh_grant(grant.clone(), &alice.verified(), NOW + 160, &mut pin)
            .err(),
        Some(KeyError::EpochRollback)
    );
    assert_eq!(
        pin.check_grant(&grant, NOW + 160),
        Err(KeyError::EpochRollback)
    );
}

#[test]
fn revocation_via_membership_log_and_epoch_rotation_refuses_access_on_a_fresh_client() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let uek_seed = SymmetricKey::from_bytes([0x31; KEY_LEN]);
    let ask_seed = [0x32; KEY_LEN];
    let sa_keys = IdentityKeys::from_seeds(&uek_seed, SymmetricKey::from_bytes(ask_seed)).unwrap();
    let sa_directory = DirectoryEntry::first(SERVICE_ID, &sa_keys);
    let (_, sa_verified, _) = Pin::trust_on_first_use(&sa_directory).unwrap();
    let sa_grant = ServiceAccountGrant::issue(
        &sa_verified,
        spec(&[(VAULT, Role::Edit)], 1, ISSUED_AT, EXPIRES_AT),
        (&alice.keys, &alice.verified()),
    )
    .unwrap();
    let sa_grant_cbor = sa_grant.to_cbor();
    let sa_dir_cbor = sa_directory.to_cbor();

    let v1_key = VaultKey::generate(VAULT, 1).unwrap();
    let item1_key = ItemKey::generate().unwrap();
    let item1 = login("Production DB");
    let item1_wrapped = v1_key.wrap_item_key(item_id(1), &item1_key).unwrap();
    let item1_record = item1_key.seal_item(VAULT, item_id(1), 1, &item1).unwrap();

    let mut log = vault_log(
        VAULT,
        &alice,
        1,
        &[(bob.account, Role::Edit), (SERVICE_ID, Role::Edit)],
    );
    let sa_v1_share = sa_grant
        .seal_vault_grant(&v1_key, &sa_verified, (&alice.keys, &alice.verified()))
        .unwrap();
    let sa_v1_share_cbor = sa_v1_share.to_cbor();

    let initial_service = ServiceAccount::from_grant(
        sa_keys,
        sa_verified,
        ServiceAccountGrant::from_cbor(&sa_grant_cbor).unwrap(),
        &alice.verified(),
        NOW,
    )
    .unwrap();
    let old_opened = initial_service
        .open_vault(
            &ShareGrant::from_cbor(&sa_v1_share_cbor).unwrap(),
            &alice.verified(),
            &log,
            &log.head(),
            NOW,
        )
        .unwrap();
    assert!(same(
        &old_opened
            .open_item(&item1_wrapped, &item1_record, item_id(1), 1)
            .unwrap(),
        &item1
    ));

    let mut pending_log = log.clone();
    pending_log
        .issue(
            MembershipChange::Remove { member: SERVICE_ID },
            (&alice.keys, &alice.verified()),
        )
        .unwrap();
    assert_eq!(
        initial_service
            .open_vault(
                &ShareGrant::from_cbor(&sa_v1_share_cbor).unwrap(),
                &alice.verified(),
                &pending_log,
                &pending_log.head(),
                NOW + 10,
            )
            .err(),
        Some(KeyError::WrongKey)
    );

    let mut rotation = Rotation::revoke(
        &mut log,
        &v1_key,
        &[SERVICE_ID],
        &[bob.verified()],
        (&alice.keys, &alice.verified()),
        HEAD,
        [item_id(1)],
    )
    .unwrap();
    assert_eq!((log.epoch(), log.role(SERVICE_ID)), (2, None));
    assert_eq!(rotation.grants.len(), 1);

    let rekeyed = rotation
        .job
        .rekey(
            &v1_key,
            &rotation.key,
            item_id(1),
            1,
            &item1_wrapped,
            &item1_record,
        )
        .unwrap();

    let new_item_key = ItemKey::generate().unwrap();
    let new_item = login("Post-Revocation Secret");
    let new_wrapped = rotation
        .key
        .wrap_item_key(item_id(2), &new_item_key)
        .unwrap();
    let new_record = new_item_key
        .seal_item(VAULT, item_id(2), 1, &new_item)
        .unwrap();

    let fresh_sa_keys =
        IdentityKeys::from_seeds(&uek_seed, SymmetricKey::from_bytes(ask_seed)).unwrap();
    let fresh_sa_dir = DirectoryEntry::from_cbor(&sa_dir_cbor).unwrap();
    let (_, fresh_sa_verified, _) = Pin::trust_on_first_use(&fresh_sa_dir).unwrap();
    let fresh_sa_grant = ServiceAccountGrant::from_cbor(&sa_grant_cbor).unwrap();
    let fresh_client = ServiceAccount::from_grant(
        fresh_sa_keys,
        fresh_sa_verified,
        fresh_sa_grant,
        &alice.verified(),
        NOW + 20,
    )
    .unwrap();

    assert_eq!(
        fresh_client
            .open_vault(
                &ShareGrant::from_cbor(&sa_v1_share_cbor).unwrap(),
                &alice.verified(),
                &log,
                &log.head(),
                NOW + 20,
            )
            .err(),
        Some(KeyError::WrongKey)
    );

    let bob_v2_share = ShareGrant::from_cbor(&rotation.grants[0].to_cbor()).unwrap();
    assert_eq!(
        fresh_client
            .open_vault(
                &bob_v2_share,
                &alice.verified(),
                &log,
                &log.head(),
                NOW + 20,
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );

    assert_eq!(
        old_opened
            .open_item(
                &rekeyed.wrapped_key,
                &rekeyed.record,
                item_id(1),
                rekeyed.version
            )
            .err(),
        Some(KeyError::WrongKey)
    );
    assert_eq!(
        old_opened
            .open_item(&new_wrapped, &new_record, item_id(2), 1)
            .err(),
        Some(KeyError::WrongKey)
    );

    let (bob_v2_key, bob_role) = bob_v2_share
        .open_at(
            (&bob.keys, &bob.verified()),
            &alice.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    assert_eq!(bob_role, Role::Edit);
    assert!(same(
        &bob_v2_key
            .open_item_key(&rekeyed.wrapped_key, item_id(1))
            .unwrap()
            .open_item(&rekeyed.record, VAULT, item_id(1), rekeyed.version)
            .unwrap(),
        &item1
    ));
    assert!(same(
        &bob_v2_key
            .open_item_key(&new_wrapped, item_id(2))
            .unwrap()
            .open_item(&new_record, VAULT, item_id(2), 1)
            .unwrap(),
        &new_item
    ));
}

#[test]
fn tampered_or_non_canonical_cbor_and_forged_identities_are_refused() {
    let (alice, mallory) = (Person::new(1), Person::new(4));
    let (keys, directory, grant) = make_service(&alice, &[(VAULT, Role::View)]);
    let (_, verified, _) = Pin::trust_on_first_use(&directory).unwrap();
    let encoded = grant.to_cbor();
    assert_eq!(ServiceAccountGrant::from_cbor(&encoded).unwrap(), grant);

    let sig_pos = encoded
        .windows(4)
        .position(|window| window == [0x63, b's', b'i', b'g'])
        .unwrap();
    let mut bad_sig = encoded.clone();
    bad_sig[sig_pos + 6] ^= 0x01;
    assert_eq!(
        ServiceAccountGrant::from_cbor(&bad_sig)
            .unwrap()
            .verify(&verified, &alice.verified(), NOW),
        Err(KeyError::Crypto(CryptoError::Signature))
    );

    let role_pos = encoded
        .windows(4)
        .position(|window| window == b"view")
        .unwrap();
    let mut escalated = encoded.clone();
    escalated[role_pos..role_pos + 4].copy_from_slice(b"edit");
    let escalated_grant = ServiceAccountGrant::from_cbor(&escalated).unwrap();
    assert_eq!(
        escalated_grant.verify(&verified, &alice.verified(), NOW),
        Err(KeyError::Crypto(CryptoError::Signature))
    );

    let mut manage_cbor = encoded.clone();
    let role_field_pos = encoded
        .windows(5)
        .position(|window| window == [0x64, b'v', b'i', b'e', b'w'])
        .unwrap();
    manage_cbor.splice(
        role_field_pos..role_field_pos + 5,
        [0x66, b'm', b'a', b'n', b'a', b'g', b'e'],
    );
    assert_eq!(
        ServiceAccountGrant::from_cbor(&manage_cbor).err(),
        Some(KeyError::DisallowedRole)
    );

    let kind_pos = encoded
        .windows(16)
        .position(|window| window == b"\x6fservice-account")
        .unwrap();
    let mut user_kind = encoded.clone();
    user_kind.splice(kind_pos..kind_pos + 16, *b"\x64user");
    assert_eq!(
        ServiceAccountGrant::from_cbor(&user_kind).err(),
        Some(KeyError::WrongAccountKind)
    );

    let mut non_canonical_version = encoded.clone();
    let v_pos = encoded
        .windows(3)
        .position(|window| window == [0x61, b'v', 0x01])
        .unwrap();
    non_canonical_version.splice(v_pos + 2..v_pos + 3, [0x18, 0x01]);
    assert_eq!(
        ServiceAccountGrant::from_cbor(&non_canonical_version).err(),
        Some(KeyError::NonCanonical)
    );

    let mut wrong_version = encoded.clone();
    wrong_version[v_pos + 2] = 0x02;
    assert_eq!(
        ServiceAccountGrant::from_cbor(&wrong_version).err(),
        Some(KeyError::UnsupportedVersion)
    );

    let mut indefinite_map = vec![0xbf];
    indefinite_map.extend_from_slice(&encoded[1..]);
    indefinite_map.push(0xff);
    assert_eq!(
        ServiceAccountGrant::from_cbor(&indefinite_map).err(),
        Some(KeyError::NonCanonical)
    );

    assert_eq!(
        ServiceAccountGrant::from_cbor(&directory.to_cbor()).err(),
        Some(KeyError::Malformed)
    );
    assert_eq!(
        ServiceAccountGrant::from_cbor(&vec![0u8; 5000]).err(),
        Some(KeyError::TooLarge)
    );

    assert_eq!(
        ServiceAccountGrant::issue(
            &alice.verified(),
            spec(&[(VAULT, Role::View)], 1, ISSUED_AT, EXPIRES_AT),
            (&alice.keys, &alice.verified()),
        )
        .err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        grant.verify(&verified, &mallory.verified(), NOW),
        Err(KeyError::WrongSender)
    );
    assert_eq!(
        grant.verify(&mallory.verified(), &alice.verified(), NOW),
        Err(KeyError::WrongRecipient)
    );
    assert_eq!(
        ServiceAccount::from_grant(keys, mallory.verified(), grant, &alice.verified(), NOW).err(),
        Some(KeyError::WrongRecipient)
    );
}

#[test]
fn non_canonical_and_tampered_service_account_pins_are_refused() {
    let alice = Person::new(1);
    let (_, _, grant) = make_service(&alice, &[(VAULT, Role::View), (EDIT_VAULT, Role::Edit)]);
    let mut pin = ServiceAccountPin::new(&grant, NOW).unwrap();
    let log1 = vault_log(VAULT, &alice, 1, &[(SERVICE_ID, Role::View)]);
    let log2 = vault_log(EDIT_VAULT, &alice, 1, &[(SERVICE_ID, Role::Edit)]);
    pin.check_vault(VAULT, 1, &log1, &log1.head()).unwrap();
    pin.check_vault(EDIT_VAULT, 1, &log2, &log2.head()).unwrap();

    let encoded = pin.to_cbor();
    assert_eq!(ServiceAccountPin::from_cbor(&encoded).unwrap(), pin);

    let v_pos = encoded
        .windows(3)
        .position(|window| window == [0x61, b'v', 0x01])
        .unwrap();
    let mut non_canonical = encoded.clone();
    non_canonical.splice(v_pos + 2..v_pos + 3, [0x18, 0x01]);
    assert_eq!(
        ServiceAccountPin::from_cbor(&non_canonical).err(),
        Some(KeyError::NonCanonical)
    );

    let mut wrong_version = encoded.clone();
    wrong_version[v_pos + 2] = 0x02;
    assert_eq!(
        ServiceAccountPin::from_cbor(&wrong_version).err(),
        Some(KeyError::UnsupportedVersion)
    );

    let first_vault = encoded
        .windows(ID_LEN)
        .position(|window| window == VAULT.0)
        .unwrap();
    let second_vault = encoded
        .windows(ID_LEN)
        .position(|window| window == EDIT_VAULT.0)
        .unwrap();
    let mut duplicate_vault = encoded.clone();
    duplicate_vault[second_vault..second_vault + ID_LEN].copy_from_slice(&VAULT.0);
    assert_eq!(
        ServiceAccountPin::from_cbor(&duplicate_vault).err(),
        Some(KeyError::InvalidScope)
    );

    let mut reversed_vaults = encoded.clone();
    reversed_vaults[first_vault..first_vault + ID_LEN].copy_from_slice(&EDIT_VAULT.0);
    reversed_vaults[second_vault..second_vault + ID_LEN].copy_from_slice(&VAULT.0);
    assert_eq!(
        ServiceAccountPin::from_cbor(&reversed_vaults).err(),
        Some(KeyError::InvalidScope)
    );

    assert_eq!(
        ServiceAccountPin::from_cbor(&vec![0u8; 9000]).err(),
        Some(KeyError::TooLarge)
    );
}
