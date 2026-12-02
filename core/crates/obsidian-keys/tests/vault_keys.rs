mod support;

use obsidian_account::AccountId;
use obsidian_crypto::{CryptoError, SymmetricKey};
use obsidian_keys::{ItemKey, ItemRecord, KeyError, VaultKey, WrappedItemKey, WrappedVaultKey};
use obsidian_model::{Item, VaultId};
use support::{VAULT, item_id, login, same};

#[test]
fn a_vault_key_wrapped_for_the_user_opens_only_with_that_account_and_user_key() {
    let account = AccountId([1; 16]);
    let user_key = SymmetricKey::generate().unwrap();
    let vault_key = VaultKey::generate(VAULT, 3).unwrap();
    let wrapped = vault_key.wrap_for_user(account, 9, &user_key).unwrap();
    let decoded = WrappedVaultKey::from_cbor(&wrapped.to_cbor()).unwrap();
    assert_eq!(decoded, wrapped);
    assert_eq!(
        (decoded.vault(), decoded.epoch(), decoded.user_epoch()),
        (VAULT, 3, 9)
    );
    let opened = decoded.open(account, &user_key).unwrap();
    let item = ItemKey::generate().unwrap();
    let wrapped_item = vault_key.wrap_item_key(item_id(1), &item).unwrap();
    assert!(opened.open_item_key(&wrapped_item, item_id(1)).is_ok());
    assert_eq!(
        decoded.open(AccountId([2; 16]), &user_key).err(),
        Some(KeyError::Crypto(CryptoError::Decrypt))
    );
    assert_eq!(
        decoded
            .open(account, &SymmetricKey::generate().unwrap())
            .err(),
        Some(KeyError::Crypto(CryptoError::Decrypt))
    );
    let mut tampered = wrapped.to_cbor();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tampered = WrappedVaultKey::from_cbor(&tampered).unwrap();
    assert_eq!(
        tampered.open(account, &user_key).err(),
        Some(KeyError::Crypto(CryptoError::Decrypt))
    );
}

#[test]
fn an_item_record_opens_only_for_its_vault_item_and_version() {
    let key = ItemKey::generate().unwrap();
    let item = login("GitHub");
    let record = key.seal_item(VAULT, item_id(1), 4, &item).unwrap();
    let decoded = ItemRecord::from_cbor(&record.to_cbor()).unwrap();
    assert!(same(
        &key.open_item(&decoded, VAULT, item_id(1), 4).unwrap(),
        &item
    ));
    for (vault, item, version) in [
        (VaultId([0x52; 16]), item_id(1), 4),
        (VAULT, item_id(2), 4),
        (VAULT, item_id(1), 5),
    ] {
        assert_eq!(
            key.open(&decoded, vault, item, version).err(),
            Some(KeyError::Crypto(CryptoError::Decrypt))
        );
    }
    assert!(
        ItemKey::generate()
            .unwrap()
            .open(&decoded, VAULT, item_id(1), 4)
            .is_err()
    );
}

#[test]
fn records_pad_to_256_byte_buckets() {
    let key = ItemKey::generate().unwrap();
    let length = |size: usize| {
        key.seal(VAULT, item_id(1), 1, &vec![7; size])
            .unwrap()
            .to_cbor()
            .len()
    };
    assert_eq!(length(0), length(255));
    assert!(length(256) > length(255));
    assert_eq!(length(256), length(511));
}

#[test]
fn an_item_key_opens_only_under_its_vault_key_epoch_and_item() {
    let current = VaultKey::generate(VAULT, 1).unwrap();
    let item = ItemKey::generate().unwrap();
    let wrapped = current.wrap_item_key(item_id(1), &item).unwrap();
    let decoded = WrappedItemKey::from_cbor(&wrapped.to_cbor()).unwrap();
    assert_eq!(
        (decoded.vault(), decoded.epoch(), decoded.item()),
        (VAULT, 1, item_id(1))
    );
    assert!(current.open_item_key(&decoded, item_id(1)).is_ok());
    assert_eq!(
        current.open_item_key(&decoded, item_id(2)).err(),
        Some(KeyError::WrongKey)
    );
    let next = VaultKey::generate(VAULT, 2).unwrap();
    assert_eq!(
        next.open_item_key(&decoded, item_id(1)).err(),
        Some(KeyError::WrongKey)
    );
    let same_epoch_other_key = VaultKey::generate(VAULT, 1).unwrap();
    assert_eq!(
        same_epoch_other_key
            .open_item_key(&decoded, item_id(1))
            .err(),
        Some(KeyError::Crypto(CryptoError::Decrypt))
    );
}

#[test]
fn unknown_item_fields_survive_encryption() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../../spec/vectors/model/item.json")).unwrap();
    let future = vectors["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "unknown_type_fields_and_keys")
        .unwrap();
    let bytes = hex::decode(future["cbor_hex"].as_str().unwrap()).unwrap();
    let item = Item::from_cbor(&bytes).unwrap();
    let key = ItemKey::generate().unwrap();
    let record = key.seal_item(VAULT, item_id(9), 1, &item).unwrap();
    let opened = key.open(&record, VAULT, item_id(9), 1).unwrap();
    assert_eq!(opened.as_bytes(), bytes.as_slice());
}

#[test]
fn versions_and_suites_other_than_one_are_refused() {
    let key = VaultKey::generate(VAULT, 1).unwrap();
    let wrapped = key
        .wrap_for_user(AccountId([1; 16]), 1, &SymmetricKey::generate().unwrap())
        .unwrap()
        .to_cbor();
    let mut version = wrapped.clone();
    assert_eq!(&version[1..3], &[0x61, b'v']);
    version[3] = 0x02;
    assert_eq!(
        WrappedVaultKey::from_cbor(&version).err(),
        Some(KeyError::UnsupportedVersion)
    );
    let suite = wrapped
        .windows(6)
        .position(|window| window == b"suite\x01")
        .unwrap();
    let mut changed = wrapped.clone();
    changed[suite + 5] = 0x02;
    assert_eq!(
        WrappedVaultKey::from_cbor(&changed).err(),
        Some(KeyError::UnsupportedSuite)
    );
    let mut trailing = wrapped;
    trailing.push(0);
    assert_eq!(
        WrappedVaultKey::from_cbor(&trailing).err(),
        Some(KeyError::NonCanonical)
    );
}
