mod support;

use ciborium::Value;
use obsidian_crypto::{CryptoError, Suite};
use obsidian_keys::{
    DEFAULT_WAITING_PERIOD_SECS, EmergencyGrant, EmergencyGrantId, IssuerHead, ItemKey, KeyError,
    MAX_EMERGENCY_VAULTS, MAX_WAITING_PERIOD_SECS, MIN_WAITING_PERIOD_SECS, VaultKey,
};
use obsidian_model::VaultId;
use support::{Person, item_id, login, same};

const ANCHOR: IssuerHead = IssuerHead {
    seq: 7,
    hash: [0x7a; 32],
};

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

#[test]
fn multi_vault_grant_round_trips_and_recovers_only_selected_vault_keys() {
    let (owner, contact) = (Person::new(1), Person::new(2));
    let vault_a = VaultKey::generate(vault_id(0x10), 2).unwrap();
    let vault_b = VaultKey::generate(vault_id(0x30), 5).unwrap();
    let vault_c = VaultKey::generate(vault_id(0x20), 1).unwrap();
    let unselected = VaultKey::generate(vault_id(0x40), 1).unwrap();

    let item_key_a = ItemKey::generate().unwrap();
    let item_key_b = ItemKey::generate().unwrap();
    let item_key_c = ItemKey::generate().unwrap();
    let item_key_u = ItemKey::generate().unwrap();

    let item_a = login("Alpha");
    let item_b = login("Beta");
    let item_c = login("Gamma");

    let wrapped_a = vault_a.wrap_item_key(item_id(1), &item_key_a).unwrap();
    let record_a = item_key_a
        .seal_item(vault_a.vault(), item_id(1), 1, &item_a)
        .unwrap();
    let wrapped_b = vault_b.wrap_item_key(item_id(2), &item_key_b).unwrap();
    let record_b = item_key_b
        .seal_item(vault_b.vault(), item_id(2), 3, &item_b)
        .unwrap();
    let wrapped_c = vault_c.wrap_item_key(item_id(3), &item_key_c).unwrap();
    let record_c = item_key_c
        .seal_item(vault_c.vault(), item_id(3), 2, &item_c)
        .unwrap();
    let wrapped_u = unselected.wrap_item_key(item_id(4), &item_key_u).unwrap();

    let id = EmergencyGrantId::generate().unwrap();
    let grant = EmergencyGrant::seal(
        id,
        [&vault_b, &vault_a, &vault_c],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();

    let encoded = grant.to_cbor();
    let decoded = EmergencyGrant::from_cbor(&encoded).unwrap();
    assert_eq!(decoded, grant);
    assert_eq!(decoded.to_cbor(), encoded);
    assert_eq!(decoded.id(), id);
    assert_eq!(decoded.owner(), owner.account);
    assert_eq!(decoded.owner_fingerprint(), owner.verified().fingerprint());
    assert_eq!(decoded.contact(), contact.account);
    assert_eq!(
        decoded.contact_fingerprint(),
        contact.verified().fingerprint()
    );
    assert_eq!(decoded.waiting_period_secs(), DEFAULT_WAITING_PERIOD_SECS);
    assert_eq!(decoded.registry_anchor(), ANCHOR);
    assert_eq!(decoded.suite(), Suite::Two.id());
    assert_eq!(decoded.min_suite(), Suite::Two.id());
    assert_eq!(decoded.vault_count(), 3);
    assert_eq!(
        decoded.vaults().collect::<Vec<_>>(),
        vec![
            (vault_id(0x10), 2),
            (vault_id(0x20), 1),
            (vault_id(0x30), 5),
        ]
    );

    decoded.verify(&owner.verified()).unwrap();
    let opened = decoded
        .open((&contact.keys, &contact.verified()), &owner.verified())
        .unwrap();
    assert_eq!(opened.len(), 3);
    assert_eq!((opened[0].vault(), opened[0].epoch()), (vault_id(0x10), 2));
    assert_eq!((opened[1].vault(), opened[1].epoch()), (vault_id(0x20), 1));
    assert_eq!((opened[2].vault(), opened[2].epoch()), (vault_id(0x30), 5));

    let decrypted_a = opened[0]
        .open_item_key(&wrapped_a, item_id(1))
        .unwrap()
        .open_item(&record_a, vault_id(0x10), item_id(1), 1)
        .unwrap();
    assert!(same(&decrypted_a, &item_a));

    let decrypted_c = opened[1]
        .open_item_key(&wrapped_c, item_id(3))
        .unwrap()
        .open_item(&record_c, vault_id(0x20), item_id(3), 2)
        .unwrap();
    assert!(same(&decrypted_c, &item_c));

    let decrypted_b = opened[2]
        .open_item_key(&wrapped_b, item_id(2))
        .unwrap()
        .open_item(&record_b, vault_id(0x30), item_id(2), 3)
        .unwrap();
    assert!(same(&decrypted_b, &item_b));

    for key in &opened {
        assert_eq!(
            key.open_item_key(&wrapped_u, item_id(4)).err(),
            Some(KeyError::WrongKey)
        );
    }
}

#[test]
fn waiting_period_boundaries_are_enforced_on_seal_and_decode() {
    let (owner, contact) = (Person::new(1), Person::new(2));
    let key = VaultKey::generate(vault_id(0x11), 1).unwrap();
    let id = EmergencyGrantId([0xaa; 16]);

    for accepted in [
        MIN_WAITING_PERIOD_SECS,
        DEFAULT_WAITING_PERIOD_SECS,
        MAX_WAITING_PERIOD_SECS,
    ] {
        let grant = EmergencyGrant::seal(
            id,
            [&key],
            accepted,
            ANCHOR,
            (&owner.keys, &owner.verified()),
            &contact.verified(),
        )
        .unwrap();
        let decoded = EmergencyGrant::from_cbor(&grant.to_cbor()).unwrap();
        assert_eq!(decoded.waiting_period_secs(), accepted);
    }

    for rejected in [
        0,
        1,
        3600,
        MIN_WAITING_PERIOD_SECS - 1,
        MAX_WAITING_PERIOD_SECS + 1,
        u64::MAX,
    ] {
        assert_eq!(
            EmergencyGrant::seal(
                id,
                [&key],
                rejected,
                ANCHOR,
                (&owner.keys, &owner.verified()),
                &contact.verified(),
            )
            .err(),
            Some(KeyError::InvalidWaitingPeriod)
        );
    }

    let valid = EmergencyGrant::seal(
        id,
        [&key],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();
    for rejected in [0, MIN_WAITING_PERIOD_SECS - 1, MAX_WAITING_PERIOD_SECS + 1] {
        let mut value = decode_value(&valid.to_cbor());
        *map_entry_mut(&mut value, "wait_secs") = Value::Integer(rejected.into());
        assert_eq!(
            EmergencyGrant::from_cbor(&encode_value(&value)).err(),
            Some(KeyError::InvalidWaitingPeriod)
        );
    }
}

#[test]
fn empty_duplicate_and_oversized_vault_lists_are_refused() {
    let (owner, contact) = (Person::new(1), Person::new(2));
    let id = EmergencyGrantId([0xbb; 16]);
    let empty: [&VaultKey; 0] = [];
    assert_eq!(
        EmergencyGrant::seal(
            id,
            empty,
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner.keys, &owner.verified()),
            &contact.verified(),
        )
        .err(),
        Some(KeyError::EmptyVaultSelection)
    );

    let v1 = VaultKey::generate(vault_id(0x01), 1).unwrap();
    let v1_next = VaultKey::generate(vault_id(0x01), 2).unwrap();
    let v2 = VaultKey::generate(vault_id(0x02), 1).unwrap();
    assert_eq!(
        EmergencyGrant::seal(
            id,
            [&v1, &v1],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner.keys, &owner.verified()),
            &contact.verified(),
        )
        .err(),
        Some(KeyError::DuplicateVault)
    );
    assert_eq!(
        EmergencyGrant::seal(
            id,
            [&v1, &v2, &v1_next],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner.keys, &owner.verified()),
            &contact.verified(),
        )
        .err(),
        Some(KeyError::DuplicateVault)
    );

    let too_many: Vec<VaultKey> = (0..=MAX_EMERGENCY_VAULTS)
        .map(|index| VaultKey::generate(vault_id(index as u8), 1).unwrap())
        .collect();
    let max_grant = EmergencyGrant::seal(
        id,
        &too_many[..MAX_EMERGENCY_VAULTS],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();
    assert_eq!(
        EmergencyGrant::from_cbor(&max_grant.to_cbor())
            .unwrap()
            .vault_count(),
        MAX_EMERGENCY_VAULTS
    );
    assert_eq!(
        EmergencyGrant::seal(
            id,
            &too_many,
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&owner.keys, &owner.verified()),
            &contact.verified(),
        )
        .err(),
        Some(KeyError::TooLarge)
    );

    let grant = EmergencyGrant::seal(
        id,
        [&v1, &v2],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();
    let bytes = grant.to_cbor();

    let mut empty_wire = decode_value(&bytes);
    *map_entry_mut(&mut empty_wire, "vaults") = Value::Array(Vec::new());
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&empty_wire)).err(),
        Some(KeyError::EmptyVaultSelection)
    );

    let mut duplicate_wire = decode_value(&bytes);
    let vaults = map_entry_mut(&mut duplicate_wire, "vaults")
        .as_array_mut()
        .unwrap();
    vaults[1] = vaults[0].clone();
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&duplicate_wire)).err(),
        Some(KeyError::DuplicateVault)
    );

    let mut unsorted_wire = decode_value(&bytes);
    let vaults = map_entry_mut(&mut unsorted_wire, "vaults")
        .as_array_mut()
        .unwrap();
    vaults.swap(0, 1);
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&unsorted_wire)).err(),
        Some(KeyError::NonCanonical)
    );
}

#[test]
fn tampered_grant_fields_are_refused() {
    let (owner, contact) = (Person::new(1), Person::new(2));
    let v1 = VaultKey::generate(vault_id(0x10), 1).unwrap();
    let v2 = VaultKey::generate(vault_id(0x20), 2).unwrap();
    let grant = EmergencyGrant::seal(
        EmergencyGrantId([0xcc; 16]),
        [&v1, &v2],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();
    let bytes = grant.to_cbor();

    let mut tampered_id = decode_value(&bytes);
    flip_first_byte(map_entry_mut(&mut tampered_id, "id"));
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_id))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_owner = decode_value(&bytes);
    flip_first_byte(map_entry_mut(&mut tampered_owner, "owner"));
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_owner))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongSender)
    );

    let mut tampered_owner_fp = decode_value(&bytes);
    flip_first_byte(map_entry_mut(&mut tampered_owner_fp, "owner_fp"));
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_owner_fp))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongSender)
    );

    let mut tampered_contact = decode_value(&bytes);
    flip_first_byte(map_entry_mut(&mut tampered_contact, "contact"));
    let tampered_contact = EmergencyGrant::from_cbor(&encode_value(&tampered_contact)).unwrap();
    assert_eq!(
        tampered_contact
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        tampered_contact.verify(&owner.verified()).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_contact_fp = decode_value(&bytes);
    flip_first_byte(map_entry_mut(&mut tampered_contact_fp, "contact_fp"));
    let tampered_contact_fp =
        EmergencyGrant::from_cbor(&encode_value(&tampered_contact_fp)).unwrap();
    assert_eq!(
        tampered_contact_fp
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        tampered_contact_fp.verify(&owner.verified()).err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_wait = decode_value(&bytes);
    *map_entry_mut(&mut tampered_wait, "wait_secs") =
        Value::Integer(MIN_WAITING_PERIOD_SECS.into());
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_wait))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    for (field, tamper) in [
        ("seq", Value::Integer((ANCHOR.seq - 1).into())),
        ("hash", Value::Bytes([0x7b; 32].to_vec())),
    ] {
        let mut tampered_anchor = decode_value(&bytes);
        *map_entry_mut(map_entry_mut(&mut tampered_anchor, "registry"), field) = tamper;
        let tampered_anchor = EmergencyGrant::from_cbor(&encode_value(&tampered_anchor)).unwrap();
        assert_ne!(tampered_anchor.registry_anchor(), ANCHOR);
        assert_eq!(
            tampered_anchor.verify(&owner.verified()).err(),
            Some(KeyError::Crypto(CryptoError::Signature))
        );
        assert_eq!(
            tampered_anchor
                .open((&contact.keys, &contact.verified()), &owner.verified())
                .err(),
            Some(KeyError::Crypto(CryptoError::Signature))
        );
    }

    let mut pre_anchor = decode_value(&bytes);
    pre_anchor
        .as_map_mut()
        .unwrap()
        .retain(|(key, _)| key.as_text() != Some("registry"));
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&pre_anchor)).err(),
        Some(KeyError::Malformed)
    );

    let mut tampered_vault = decode_value(&bytes);
    {
        let first = &mut map_entry_mut(&mut tampered_vault, "vaults")
            .as_array_mut()
            .unwrap()[0];
        let vault_bytes = map_entry_mut(first, "vault").as_bytes_mut().unwrap();
        vault_bytes[0] = 0x11;
    }
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_vault))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_epoch = decode_value(&bytes);
    {
        let first = &mut map_entry_mut(&mut tampered_epoch, "vaults")
            .as_array_mut()
            .unwrap()[0];
        *map_entry_mut(first, "epoch") = Value::Integer(99.into());
    }
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_epoch))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_ct = decode_value(&bytes);
    {
        let second = &mut map_entry_mut(&mut tampered_ct, "vaults")
            .as_array_mut()
            .unwrap()[1];
        flip_first_byte(map_entry_mut(second, "ct"));
    }
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_ct))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_enc = decode_value(&bytes);
    {
        let second = &mut map_entry_mut(&mut tampered_enc, "vaults")
            .as_array_mut()
            .unwrap()[1];
        flip_first_byte(map_entry_mut(second, "enc"));
    }
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_enc))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );

    let mut tampered_sig = decode_value(&bytes);
    flip_first_byte(map_entry_mut(&mut tampered_sig, "sig"));
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&tampered_sig))
            .unwrap()
            .open((&contact.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::Crypto(CryptoError::Signature))
    );
}

#[test]
fn wrong_owner_pin_or_wrong_recipient_is_refused() {
    let (owner, contact, other) = (Person::new(1), Person::new(2), Person::new(3));
    let same_account_other_key = Person::new(1);
    let key = VaultKey::generate(vault_id(0x55), 1).unwrap();
    let id = EmergencyGrantId([0xdd; 16]);

    assert_eq!(
        EmergencyGrant::seal(
            id,
            [&key],
            DEFAULT_WAITING_PERIOD_SECS,
            ANCHOR,
            (&other.keys, &owner.verified()),
            &contact.verified(),
        )
        .err(),
        Some(KeyError::WrongSender)
    );

    let grant = EmergencyGrant::seal(
        id,
        [&key],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();

    assert_eq!(
        grant.verify(&other.verified()).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        grant.verify(&same_account_other_key.verified()).err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        grant
            .open((&contact.keys, &contact.verified()), &other.verified())
            .err(),
        Some(KeyError::WrongSender)
    );
    assert_eq!(
        grant
            .open(
                (&contact.keys, &contact.verified()),
                &same_account_other_key.verified(),
            )
            .err(),
        Some(KeyError::WrongSender)
    );

    assert_eq!(
        grant
            .open((&other.keys, &other.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        grant
            .open((&other.keys, &contact.verified()), &owner.verified())
            .err(),
        Some(KeyError::WrongRecipient)
    );
    let same_contact_other_key = Person::new(2);
    assert_eq!(
        grant
            .open(
                (
                    &same_contact_other_key.keys,
                    &same_contact_other_key.verified()
                ),
                &owner.verified(),
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );
}

#[test]
fn non_canonical_cbor_oversized_and_suite_downgrades_are_refused() {
    let (owner, contact) = (Person::new(1), Person::new(2));
    let key = VaultKey::generate(vault_id(0x66), 3).unwrap();
    let grant = EmergencyGrant::seal(
        EmergencyGrantId([0xee; 16]),
        [&key],
        DEFAULT_WAITING_PERIOD_SECS,
        ANCHOR,
        (&owner.keys, &owner.verified()),
        &contact.verified(),
    )
    .unwrap();
    let bytes = grant.to_cbor();

    let mut reordered = decode_value(&bytes);
    reordered.as_map_mut().unwrap().swap(0, 1);
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&reordered)).err(),
        Some(KeyError::NonCanonical)
    );

    let mut extra_field = decode_value(&bytes);
    extra_field
        .as_map_mut()
        .unwrap()
        .push((Value::Text("extra".to_owned()), Value::Bool(true)));
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&extra_field)).err(),
        Some(KeyError::NonCanonical)
    );

    let mut trailing = bytes.clone();
    trailing.push(0x00);
    assert_eq!(
        EmergencyGrant::from_cbor(&trailing).err(),
        Some(KeyError::NonCanonical)
    );

    let mut non_minimal = bytes.clone();
    let v_pos = non_minimal
        .windows(3)
        .position(|window| window == [0x61, b'v', 0x01])
        .unwrap();
    non_minimal.splice(v_pos + 2..v_pos + 3, [0x18, 0x01]);
    assert_eq!(
        EmergencyGrant::from_cbor(&non_minimal).err(),
        Some(KeyError::NonCanonical)
    );

    assert_eq!(
        EmergencyGrant::from_cbor(&vec![0u8; 96 * 1024 + 1]).err(),
        Some(KeyError::TooLarge)
    );

    let mut classical_suite = decode_value(&bytes);
    *map_entry_mut(&mut classical_suite, "suite") = Value::Integer(1.into());
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&classical_suite)).err(),
        Some(KeyError::UnsupportedSuite)
    );

    let mut classical_min_suite = decode_value(&bytes);
    *map_entry_mut(&mut classical_min_suite, "min_suite") = Value::Integer(1.into());
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&classical_min_suite)).err(),
        Some(KeyError::UnsupportedSuite)
    );

    let mut bad_sig_alg = decode_value(&bytes);
    *map_entry_mut(&mut bad_sig_alg, "sig_alg") = Value::Integer(2.into());
    assert_eq!(
        EmergencyGrant::from_cbor(&encode_value(&bad_sig_alg)).err(),
        Some(KeyError::UnsupportedSuite)
    );

    assert_eq!(
        grant
            .verify_with_floor(&owner.verified(), Suite::Two.id() + 1)
            .err(),
        Some(KeyError::Downgrade)
    );
    assert_eq!(
        grant
            .open_with_floor(
                (&contact.keys, &contact.verified()),
                &owner.verified(),
                Suite::Two.id() + 1,
            )
            .err(),
        Some(KeyError::Downgrade)
    );
}
