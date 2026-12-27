use obsidian_model::{MAX_VAULT_UNKNOWN_LEN, ModelError, UnknownFields, VaultMetadata};

const PLAIN: &[u8] = b"\xa2\x64name\x68Personal\x65order\x07";
const EXTENDED: &[u8] =
    b"\xa4\x64icon\xa1\x61k\x82\x01\xf6\x64name\x68Personal\x65order\x07\x67account\x64Luna";

fn error(bytes: &[u8]) -> Option<ModelError> {
    VaultMetadata::from_cbor(bytes).err()
}

fn with_unknown_text(length: usize) -> Vec<u8> {
    let mut bytes = b"\xa3\x64icon\x79".to_vec();
    bytes.extend(u16::try_from(length).unwrap().to_be_bytes());
    bytes.resize(bytes.len() + length, b'x');
    bytes.extend_from_slice(b"\x64name\x68Personal\x65order\x07");
    bytes
}

#[test]
fn vault_metadata_without_unknown_fields_keeps_its_bytes() {
    let meta = VaultMetadata {
        name: "Personal".to_owned(),
        order: 7,
        unknown: UnknownFields::default(),
    };
    assert_eq!(meta.to_cbor().as_slice(), PLAIN);
    assert!(VaultMetadata::from_cbor(PLAIN).unwrap().unknown.is_empty());
}

#[test]
fn unknown_vault_fields_survive_a_round_trip_and_an_edit() {
    let mut meta = VaultMetadata::from_cbor(EXTENDED).unwrap();
    assert_eq!((meta.name.as_str(), meta.order), ("Personal", 7));
    assert_eq!(meta.to_cbor().as_slice(), EXTENDED);
    let unknown = UnknownFields::from_cbor(&meta.unknown.to_cbor()).unwrap();
    assert_eq!(unknown, meta.unknown);
    meta.name = "Renamed!".to_owned();
    let renamed = VaultMetadata::from_cbor(&meta.to_cbor()).unwrap();
    assert_eq!(renamed.name, "Renamed!");
    assert_eq!(renamed.unknown, unknown);
}

#[test]
fn malformed_vault_metadata_is_rejected() {
    for (bytes, expected) in [
        (
            b"\xa3\x64name\x61a\x64name\x61b\x65order\x00".as_slice(),
            ModelError::NonCanonical,
        ),
        (
            b"\xa4\x64icon\x01\x64icon\x02\x64name\x61a\x65order\x00",
            ModelError::NonCanonical,
        ),
        (b"\xa2\x65order\x00\x64name\x61a", ModelError::NonCanonical),
        (
            b"\xa3\x64name\x61a\x65order\x00\x64icon\x01",
            ModelError::NonCanonical,
        ),
        (
            b"\xa3\x64icon\x18\x01\x64name\x61a\x65order\x00",
            ModelError::NonCanonical,
        ),
        (b"\xa2\x64name\x01\x65order\x00", ModelError::Malformed),
        (b"\xa2\x64name\x61a\x65order\x61b", ModelError::Malformed),
        (b"\xa1\x64name\x61a", ModelError::Malformed),
        (b"\xa1\x65order\x00", ModelError::Malformed),
        (
            b"\xa3\x01\x01\x64name\x61a\x65order\x00",
            ModelError::Malformed,
        ),
        (
            b"\xa3\x62a \x01\x64name\x61a\x65order\x00",
            ModelError::Malformed,
        ),
        (b"\xa2\x64name\x61a\x65order\x00\x00", ModelError::Malformed),
    ] {
        assert_eq!(error(bytes), Some(expected), "{}", hex::encode(bytes));
    }
}

#[test]
fn the_total_size_of_unknown_vault_fields_is_bounded() {
    let largest = MAX_VAULT_UNKNOWN_LEN - "icon".len() - 3;
    let bytes = with_unknown_text(largest);
    assert_eq!(
        VaultMetadata::from_cbor(&bytes)
            .unwrap()
            .to_cbor()
            .as_slice(),
        bytes
    );
    assert_eq!(
        error(&with_unknown_text(largest + 1)),
        Some(ModelError::TooLarge)
    );
}

#[test]
fn a_text_field_is_written_in_canonical_order_and_leaves_the_others_alone() {
    let unknown = VaultMetadata::from_cbor(EXTENDED).unwrap().unknown;
    assert_eq!(unknown.text("account"), Some("Luna"));
    assert_eq!(unknown.text("icon"), None);
    assert_eq!(unknown.text("absent"), None);
    let set = unknown.with_text("account_name", Some("Mara")).unwrap();
    let set = set.with_text("color", Some("teal")).unwrap();
    assert_eq!(UnknownFields::from_cbor(&set.to_cbor()).unwrap(), set);
    assert_eq!(set.text("account_name"), Some("Mara"));
    let cleared = set.with_text("account_name", None).unwrap();
    assert_eq!(cleared.with_text("color", None).unwrap(), unknown);
    let long = "x".repeat(MAX_VAULT_UNKNOWN_LEN);
    assert_eq!(
        unknown.with_text("icon", Some(&long)).err(),
        Some(ModelError::TooLarge)
    );
}

#[test]
fn unknown_fields_merge_one_by_one() {
    let fields = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .fold(UnknownFields::default(), |fields, (key, value)| {
                fields.with_text(key, Some(value)).unwrap()
            })
    };
    let base = fields(&[("icon", "home"), ("gone", "x")]);
    let local = fields(&[("icon", "plane"), ("gone", "x")]);
    let remote = fields(&[("icon", "home"), ("name2", "Mara")]);
    let expected = fields(&[("icon", "plane"), ("name2", "Mara")]);
    for newer in [true, false] {
        for (left, right) in [(&local, &remote), (&remote, &local)] {
            let merged = UnknownFields::merged(&base, left, right, newer).unwrap();
            assert_eq!(merged, expected);
        }
    }
    let other = fields(&[("icon", "server"), ("gone", "x")]);
    let icon = |newer| {
        UnknownFields::merged(&base, &local, &other, newer)
            .unwrap()
            .text("icon")
            .map(str::to_owned)
    };
    assert_eq!(icon(true).as_deref(), Some("server"));
    assert_eq!(icon(false).as_deref(), Some("plane"));
    let half = "x".repeat(MAX_VAULT_UNKNOWN_LEN - 100);
    let (left, right) = (fields(&[("a", &half)]), fields(&[("b", &half)]));
    assert_eq!(
        UnknownFields::merged(&base, &left, &right, true).err(),
        Some(ModelError::TooLarge)
    );
}
