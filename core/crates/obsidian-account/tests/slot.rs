use ciborium::Value;
use obsidian_account::{
    AccountError, AccountId, EXPORT_KEY_LEN, ExportKey, RootKeySlot, SecretKey, SlotKind,
};
use obsidian_crypto::{Argon2Profile, ENCAPPED_KEY_LEN, RecoveryKey, SymmetricKey};
use proptest::prelude::*;

const ACCOUNT: AccountId = AccountId([0x0a; 16]);
const OTHER_ACCOUNT: AccountId = AccountId([0x0b; 16]);
const EPOCH: u64 = 5;
const PASSWORD: &str = "correct horse battery staple";
const PROFILE: Argon2Profile = Argon2Profile::Constrained;

fn root_key() -> SymmetricKey {
    SymmetricKey::from_bytes([0x55; 32])
}

fn export_key() -> ExportKey {
    ExportKey::from_bytes([0x77; EXPORT_KEY_LEN])
}

fn secret_key() -> SecretKey {
    SecretKey::from_bytes([0x11; 16])
}

fn recovery_key() -> RecoveryKey {
    RecoveryKey::from_key(SymmetricKey::from_bytes([0x5e; 32]))
}

fn server_slot() -> RootKeySlot {
    RootKeySlot::seal_server_password(ACCOUNT, EPOCH, &root_key(), &export_key()).unwrap()
}

fn local_slot() -> RootKeySlot {
    RootKeySlot::seal_local_password(
        ACCOUNT,
        EPOCH,
        &root_key(),
        &secret_key(),
        PASSWORD,
        PROFILE,
    )
    .unwrap()
}

fn recovery_slot() -> RootKeySlot {
    let recovery_key = recovery_key();
    RootKeySlot::seal_recovery(
        ACCOUNT,
        EPOCH,
        &root_key(),
        &recovery_key.sealing_key().unwrap().public_key(),
        &recovery_key.recovery_id(),
    )
    .unwrap()
}

fn is_root(key: Result<SymmetricKey, AccountError>) -> bool {
    key.is_ok_and(|key| key.user_key_id() == root_key().user_key_id())
}

fn open(slot: &RootKeySlot, account: AccountId) -> Result<SymmetricKey, AccountError> {
    match slot.kind() {
        SlotKind::ServerPassword => slot.open_server_password(account, &export_key()),
        SlotKind::LocalPassword => slot.open_local_password(account, &secret_key(), PASSWORD),
        SlotKind::Recovery => slot.open_recovery(account, &recovery_key()),
    }
}

fn edit(slot: &RootKeySlot, change: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let mut value: Value = ciborium::from_reader(slot.to_cbor().as_slice()).unwrap();
    change(value.as_map_mut().unwrap());
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).unwrap();
    bytes
}

fn set(field: &str, replacement: Value) -> impl FnOnce(&mut Vec<(Value, Value)>) {
    move |map| {
        let entry = map
            .iter_mut()
            .find(|(key, _)| key.as_text() == Some(field))
            .unwrap();
        entry.1 = replacement;
    }
}

fn remove(field: &str) -> impl FnOnce(&mut Vec<(Value, Value)>) {
    move |map| map.retain(|(key, _)| key.as_text() != Some(field))
}

#[test]
fn every_slot_opens_only_with_its_own_credentials() {
    assert!(is_root(
        server_slot().open_server_password(ACCOUNT, &export_key())
    ));
    assert_eq!(
        server_slot()
            .open_server_password(ACCOUNT, &ExportKey::from_bytes([0x78; EXPORT_KEY_LEN]))
            .err(),
        Some(AccountError::WrongCredentials)
    );

    let local = local_slot();
    assert!(is_root(local.open_local_password(
        ACCOUNT,
        &secret_key(),
        PASSWORD
    )));
    assert_eq!(
        local
            .open_local_password(ACCOUNT, &secret_key(), "correct horse battery stapler")
            .err(),
        Some(AccountError::WrongCredentials)
    );
    assert_eq!(
        local
            .open_local_password(ACCOUNT, &SecretKey::from_bytes([0x12; 16]), PASSWORD)
            .err(),
        Some(AccountError::WrongCredentials)
    );
    assert_eq!(
        local.open_local_password(ACCOUNT, &secret_key(), "").err(),
        Some(AccountError::InvalidPassword)
    );

    assert!(is_root(
        recovery_slot().open_recovery(ACCOUNT, &recovery_key())
    ));
    let other = RecoveryKey::from_key(SymmetricKey::from_bytes([0x5f; 32]));
    assert_eq!(
        recovery_slot().open_recovery(ACCOUNT, &other).err(),
        Some(AccountError::WrongCredentials)
    );
}

#[test]
fn every_slot_is_bound_to_the_account_the_opener_expects() {
    for slot in [server_slot(), local_slot(), recovery_slot()] {
        assert!(is_root(open(&slot, ACCOUNT)), "{:?}", slot.kind());
        assert_eq!(
            open(&slot, OTHER_ACCOUNT).err(),
            Some(AccountError::WrongCredentials),
            "{:?}",
            slot.kind()
        );
        let moved = RootKeySlot::from_cbor(&edit(
            &slot,
            set("account", Value::Bytes(OTHER_ACCOUNT.0.to_vec())),
        ))
        .unwrap();
        assert_eq!(moved.account(), OTHER_ACCOUNT);
        assert_eq!(
            open(&moved, OTHER_ACCOUNT).err(),
            Some(AccountError::WrongCredentials),
            "{:?}",
            slot.kind()
        );
    }
}

#[test]
fn tampering_with_any_bound_field_fails_to_open() {
    let mutations: [(&str, Value); 2] = [
        ("epoch", Value::Integer((EPOCH + 1).into())),
        ("ct", Value::Bytes([0u8; 48].to_vec())),
    ];
    for slot in [server_slot(), local_slot(), recovery_slot()] {
        for (field, replacement) in mutations.clone() {
            let tampered = RootKeySlot::from_cbor(&edit(&slot, set(field, replacement))).unwrap();
            assert_eq!(
                open(&tampered, ACCOUNT).err(),
                Some(AccountError::WrongCredentials),
                "{:?} {field}",
                slot.kind()
            );
        }
    }
    let local = local_slot();
    for (field, replacement) in [
        ("salt", Value::Bytes([0u8; 16].to_vec())),
        ("argon2", Value::Text("standard".into())),
        ("nonce", Value::Bytes([0u8; 24].to_vec())),
    ] {
        let tampered = RootKeySlot::from_cbor(&edit(&local, set(field, replacement))).unwrap();
        assert_eq!(
            open(&tampered, ACCOUNT).err(),
            Some(AccountError::WrongCredentials),
            "{field}"
        );
    }
    let tampered = RootKeySlot::from_cbor(&edit(
        &recovery_slot(),
        set("enc", Value::Bytes([9u8; ENCAPPED_KEY_LEN].to_vec())),
    ))
    .unwrap();
    assert_eq!(
        open(&tampered, ACCOUNT).err(),
        Some(AccountError::WrongCredentials)
    );
}

#[test]
fn a_slot_opened_with_the_wrong_method_reports_the_kind_mismatch() {
    assert_eq!(
        server_slot()
            .open_local_password(ACCOUNT, &secret_key(), PASSWORD)
            .err(),
        Some(AccountError::SlotKindMismatch)
    );
    assert_eq!(
        local_slot().open_recovery(ACCOUNT, &recovery_key()).err(),
        Some(AccountError::SlotKindMismatch)
    );
    assert_eq!(
        recovery_slot()
            .open_server_password(ACCOUNT, &export_key())
            .err(),
        Some(AccountError::SlotKindMismatch)
    );
}

#[test]
fn malformed_encodings_are_rejected_before_any_decryption() {
    let server = server_slot();
    let local = local_slot();
    let recovery = recovery_slot();
    let cases: Vec<(&str, Vec<u8>, AccountError)> = vec![
        (
            "version 2",
            edit(&server, set("v", Value::Integer(2.into()))),
            AccountError::UnsupportedVersion,
        ),
        (
            "suite 1",
            edit(&server, set("suite", Value::Integer(1.into()))),
            AccountError::UnsupportedSuite,
        ),
        (
            "suite 3",
            edit(&server, set("suite", Value::Integer(3.into()))),
            AccountError::UnsupportedSuite,
        ),
        (
            "unknown kind",
            edit(&server, set("kind", Value::Text("device".into()))),
            AccountError::Malformed,
        ),
        (
            "server kind with salt",
            edit(&local, set("kind", Value::Text("server-password".into()))),
            AccountError::Malformed,
        ),
        (
            "local kind without salt",
            edit(&server, set("kind", Value::Text("local-password".into()))),
            AccountError::Malformed,
        ),
        (
            "recovery kind with nonce",
            edit(&server, set("kind", Value::Text("recovery".into()))),
            AccountError::Malformed,
        ),
        (
            "unknown profile",
            edit(&local, set("argon2", Value::Text("tiny".into()))),
            AccountError::Malformed,
        ),
        (
            "missing nonce",
            edit(&server, remove("nonce")),
            AccountError::Malformed,
        ),
        (
            "missing enc",
            edit(&recovery, remove("enc")),
            AccountError::Malformed,
        ),
        (
            "missing account",
            edit(&server, remove("account")),
            AccountError::Malformed,
        ),
        (
            "short ciphertext",
            edit(&server, set("ct", Value::Bytes(vec![0; 47]))),
            AccountError::Malformed,
        ),
        (
            "text ciphertext",
            edit(&server, set("ct", Value::Text("x".into()))),
            AccountError::Malformed,
        ),
        (
            "extra field",
            edit(&server, |map| {
                map.push((Value::Text("x".into()), Value::Integer(1.into())))
            }),
            AccountError::NonCanonical,
        ),
        (
            "reordered fields",
            edit(&server, |map| map.reverse()),
            AccountError::NonCanonical,
        ),
        (
            "trailing byte",
            [server.to_cbor(), vec![0]].concat(),
            AccountError::NonCanonical,
        ),
        ("oversized", vec![0; 1537], AccountError::TooLarge),
        ("empty", Vec::new(), AccountError::Malformed),
    ];
    for (name, bytes, error) in cases {
        assert_eq!(RootKeySlot::from_cbor(&bytes).err(), Some(error), "{name}");
    }
}

#[test]
fn slot_kinds_round_trip_through_their_names() {
    for kind in SlotKind::ALL {
        assert_eq!(SlotKind::from_name(kind.name()), Some(kind));
    }
    assert_eq!(SlotKind::from_name("device"), None);
}

fn slot_round_trips(slot: RootKeySlot, account: AccountId, epoch: u64, root_key: &SymmetricKey) {
    let decoded = RootKeySlot::from_cbor(&slot.to_cbor()).unwrap();
    assert_eq!(decoded, slot);
    assert_eq!((decoded.account(), decoded.epoch()), (account, epoch));
    let opened = match decoded.kind() {
        SlotKind::ServerPassword => decoded.open_server_password(account, &export_key()),
        SlotKind::LocalPassword => decoded.open_local_password(account, &secret_key(), PASSWORD),
        SlotKind::Recovery => decoded.open_recovery(account, &recovery_key()),
    }
    .unwrap();
    assert_eq!(opened.user_key_id(), root_key.user_key_id());
}

proptest! {
    #[test]
    fn server_and_recovery_slots_round_trip(
        root in any::<[u8; 32]>(),
        account in any::<[u8; 16]>(),
        epoch in any::<u64>(),
    ) {
        let account = AccountId(account);
        let root_key = SymmetricKey::from_bytes(root);
        let recovery_key = recovery_key();
        slot_round_trips(
            RootKeySlot::seal_server_password(account, epoch, &root_key, &export_key()).unwrap(),
            account,
            epoch,
            &root_key,
        );
        slot_round_trips(
            RootKeySlot::seal_recovery(
                account,
                epoch,
                &root_key,
                &recovery_key.sealing_key().unwrap().public_key(),
                &recovery_key.recovery_id(),
            )
            .unwrap(),
            account,
            epoch,
            &root_key,
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn local_slots_round_trip(
        root in any::<[u8; 32]>(),
        account in any::<[u8; 16]>(),
        epoch in any::<u64>(),
    ) {
        let account = AccountId(account);
        let root_key = SymmetricKey::from_bytes(root);
        slot_round_trips(
            RootKeySlot::seal_local_password(account, epoch, &root_key, &secret_key(), PASSWORD, PROFILE).unwrap(),
            account,
            epoch,
            &root_key,
        );
    }
}

#[test]
fn the_local_identity_key_is_the_same_on_seal_and_open_and_tied_to_the_slot() {
    let (slot, sealed_identity) = RootKeySlot::seal_local_password_deriving(
        ACCOUNT,
        EPOCH,
        &root_key(),
        &secret_key(),
        PASSWORD,
        PROFILE,
    )
    .unwrap();
    let (opened_root, opened_identity) = slot
        .open_local_password_deriving(ACCOUNT, &secret_key(), PASSWORD)
        .unwrap();
    assert_eq!(opened_root.user_key_id(), root_key().user_key_id());
    assert_eq!(opened_identity.user_key_id(), sealed_identity.user_key_id());
    assert_ne!(opened_identity.user_key_id(), root_key().user_key_id());
    let (_, other_identity) = local_slot()
        .open_local_password_deriving(ACCOUNT, &secret_key(), PASSWORD)
        .unwrap();
    assert_ne!(other_identity.user_key_id(), sealed_identity.user_key_id());
    assert_eq!(
        slot.open_local_password_deriving(ACCOUNT, &SecretKey::from_bytes([0x12; 16]), PASSWORD)
            .err(),
        Some(AccountError::WrongCredentials)
    );
}
