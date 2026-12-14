mod support;

use obsidian_crypto::CryptoError;
use obsidian_keys::{ItemKey, KeyError, Permission, Role, ShareGrant, VaultKey};
use support::{Person, VAULT, item_id, login, same, shared_log};

#[test]
fn a_shared_vault_key_opens_for_the_recipient_and_its_items_decrypt() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let item_key = ItemKey::generate().unwrap();
    let item = login("GitHub");
    let wrapped = vault_key.wrap_item_key(item_id(1), &item_key).unwrap();
    let record = item_key.seal_item(VAULT, item_id(1), 1, &item).unwrap();
    let grant = ShareGrant::seal(
        &vault_key,
        Role::Edit,
        (&alice.keys, &alice.verified()),
        &bob.verified(),
    )
    .unwrap();
    let received = ShareGrant::from_cbor(&grant.to_cbor()).unwrap();
    assert_eq!(received, grant);
    assert_eq!((received.vault(), received.epoch()), (VAULT, 1));
    assert_eq!(
        (received.sender(), received.recipient()),
        (alice.account, bob.account)
    );
    let log = shared_log(&alice, 1, &[(&bob, Role::Edit)]);
    let (opened, role) = received
        .open_at(
            (&bob.keys, &bob.verified()),
            &alice.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    assert_eq!(role, Role::Edit);
    let bob_item_key = opened.open_item_key(&wrapped, item_id(1)).unwrap();
    assert!(same(
        &bob_item_key
            .open_item(&record, VAULT, item_id(1), 1)
            .unwrap(),
        &item
    ));
}

#[test]
fn a_grant_does_not_open_for_another_recipient() {
    let (alice, bob, carol) = (Person::new(1), Person::new(2), Person::new(3));
    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let grant = ShareGrant::seal(
        &vault_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        &bob.verified(),
    )
    .unwrap();
    let log = shared_log(&alice, 1, &[(&bob, Role::View), (&carol, Role::View)]);
    assert_eq!(
        grant
            .open_at(
                (&carol.keys, &carol.verified()),
                &alice.verified(),
                &log,
                &log.head()
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        grant
            .open_at(
                (&carol.keys, &bob.verified()),
                &alice.verified(),
                &log,
                &log.head()
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );
}

#[test]
fn a_grant_with_a_tampered_signature_or_body_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let bytes = ShareGrant::seal(
        &vault_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        &bob.verified(),
    )
    .unwrap()
    .to_cbor();
    let sig = bytes
        .windows(4)
        .position(|window| window == [0x63, b's', b'i', b'g'])
        .unwrap();
    let mut signature = bytes.clone();
    signature[sig + 6] ^= 1;
    let viewer_log = shared_log(&alice, 1, &[(&bob, Role::View)]);
    assert_eq!(
        ShareGrant::from_cbor(&signature)
            .unwrap()
            .open_at(
                (&bob.keys, &bob.verified()),
                &alice.verified(),
                &viewer_log,
                &viewer_log.head()
            )
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
    let role = bytes
        .windows(4)
        .position(|window| window == b"view")
        .unwrap();
    let mut upgraded = bytes.clone();
    upgraded[role..role + 4].copy_from_slice(b"edit");
    let upgraded = ShareGrant::from_cbor(&upgraded).unwrap();
    assert_eq!(upgraded.role(), Role::Edit);
    assert_eq!(
        upgraded
            .open_at(
                (&bob.keys, &bob.verified()),
                &alice.verified(),
                &viewer_log,
                &viewer_log.head()
            )
            .err(),
        Some(KeyError::InvalidMembership)
    );
    let editor_log = shared_log(&alice, 1, &[(&bob, Role::Edit)]);
    assert_eq!(
        upgraded
            .open_at(
                (&bob.keys, &bob.verified()),
                &alice.verified(),
                &editor_log,
                &editor_log.head()
            )
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
}

#[test]
fn a_grant_checked_against_another_sender_identity_is_refused() {
    let (alice, bob, mallory) = (Person::new(1), Person::new(2), Person::new(4));
    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let forged = ShareGrant::seal(
        &vault_key,
        Role::Manage,
        (&mallory.keys, &mallory.verified()),
        &bob.verified(),
    )
    .unwrap();
    let log = shared_log(&alice, 1, &[(&bob, Role::Manage)]);
    assert_eq!(
        forged
            .open_at(
                (&bob.keys, &bob.verified()),
                &alice.verified(),
                &log,
                &log.head()
            )
            .err(),
        Some(KeyError::NotManager)
    );
    assert_eq!(
        forged.verify(&alice.verified()).err(),
        Some(KeyError::WrongSender)
    );
    assert!(forged.verify(&mallory.verified()).is_ok());
}

#[test]
fn view_role_reads_but_neither_writes_nor_manages_members() {
    assert!(Role::View.allows(Permission::ReadItems));
    assert!(!Role::View.allows(Permission::WriteItems));
    assert!(!Role::View.allows(Permission::ManageMembers));
    assert!(Role::Edit.allows(Permission::WriteItems));
    assert!(!Role::Edit.allows(Permission::ManageMembers));
    assert!(Role::Manage.allows(Permission::ManageMembers));
    for role in [Role::View, Role::Edit, Role::Manage] {
        assert_eq!(Role::from_name(role.name()), Some(role));
    }
    assert_eq!(Role::from_name("owner"), None);
}

#[test]
fn read_only_cannot_prevent_copying_because_a_view_member_decrypts_every_item() {
    let (alice, viewer) = (Person::new(1), Person::new(2));
    let vault_key = VaultKey::generate(VAULT, 1).unwrap();
    let item_key = ItemKey::generate().unwrap();
    let item = login("Bank");
    let wrapped = vault_key.wrap_item_key(item_id(1), &item_key).unwrap();
    let record = item_key.seal_item(VAULT, item_id(1), 1, &item).unwrap();
    let grant = ShareGrant::seal(
        &vault_key,
        Role::View,
        (&alice.keys, &alice.verified()),
        &viewer.verified(),
    )
    .unwrap();
    let log = shared_log(&alice, 1, &[(&viewer, Role::View)]);
    let (key, role) = grant
        .open_at(
            (&viewer.keys, &viewer.verified()),
            &alice.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    assert!(!role.allows(Permission::WriteItems));
    let copy = key
        .open_item_key(&wrapped, item_id(1))
        .unwrap()
        .open_item(&record, VAULT, item_id(1), 1)
        .unwrap();
    assert_eq!(
        copy.field("password").unwrap().as_text(),
        Some("correct horse battery staple")
    );
    let rewritten = ItemKey::generate()
        .unwrap()
        .seal_item(VAULT, item_id(1), 2, &copy);
    assert!(rewritten.is_ok());
}
