use obsidian_model::{
    AttachmentId, Field, FieldKind, Item, ItemKind, MAX_FIELDS, MAX_ITEM_LEN, ModelError, date_of,
    is_valid_display_text, is_valid_text,
};
use proptest::prelude::*;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../../spec/vectors/model/item.json")).unwrap()
}

fn error_name(error: ModelError) -> &'static str {
    match error {
        ModelError::TooLarge => "too_large",
        ModelError::Malformed => "malformed",
        ModelError::NonCanonical => "non_canonical",
        ModelError::UnsupportedVersion => "unsupported_version",
        ModelError::InvalidField => "invalid_field",
        ModelError::TemplateMismatch => "template_mismatch",
    }
}

fn build(description: &Value) -> Item {
    let mut item = Item::new(
        ItemKind::from_name(description["type"].as_str().unwrap()),
        description["title"].as_str().unwrap(),
    )
    .unwrap();
    for field in description["fields"].as_array().unwrap() {
        let name = field["name"].as_str().unwrap();
        let kind = FieldKind::from_name(field["type"].as_str().unwrap());
        let value = &field["value"];
        let mut built = match kind {
            FieldKind::Boolean => Field::boolean(name, value.as_bool().unwrap()),
            FieldKind::Attachment => Field::attachment(
                name,
                AttachmentId(
                    hex::decode(value["bytes_hex"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                ),
            ),
            kind => Field::text(name, kind, value.as_str().unwrap()),
        }
        .unwrap();
        if let Some(section) = field["section"].as_str() {
            built = built.with_section(section).unwrap();
        }
        item.push(built).unwrap();
    }
    item
}

#[test]
fn items_encode_to_the_shared_vectors_and_decode_back() {
    let vectors = vectors();
    for case in vectors["items"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let bytes = hex::decode(case["cbor_hex"].as_str().unwrap()).unwrap();
        let decoded = Item::from_cbor(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(decoded.to_cbor().unwrap().as_slice(), bytes, "{name}");
        if decoded.kind().is_known() {
            assert_eq!(
                build(&case["item"]).to_cbor().unwrap().as_slice(),
                bytes,
                "{name}"
            );
        }
    }
}

#[test]
fn unknown_keys_item_types_and_field_types_survive_a_round_trip() {
    let vectors = vectors();
    let case = vectors["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "unknown_type_fields_and_keys")
        .unwrap();
    let bytes = hex::decode(case["cbor_hex"].as_str().unwrap()).unwrap();
    let mut item = Item::from_cbor(&bytes).unwrap();
    assert_eq!(item.kind(), &ItemKind::Unknown("vehicle".to_owned()));
    assert_eq!(item.fields()[0].as_text(), Some("OBS 1D"));
    assert_eq!(
        item.fields()[1].kind(),
        &FieldKind::Unknown("geo".to_owned())
    );
    assert_eq!(item.fields()[1].as_text(), None);
    item.set_title("Family car").unwrap();
    let edited = Item::from_cbor(&item.to_cbor().unwrap()).unwrap();
    assert_eq!(edited.title(), "Family car");
    let reencoded = edited.to_cbor().unwrap();
    for kept in [&b"z-future"[..], b"pinned", b"colour", b"geo", b"13.40"] {
        assert!(
            reencoded.windows(kept.len()).any(|window| window == kept),
            "{}",
            String::from_utf8_lossy(kept)
        );
    }
}

#[test]
fn invalid_items_are_rejected_with_the_expected_error() {
    let vectors = vectors();
    let failures = vectors["decode_failures"].as_array().unwrap();
    assert!(failures.len() >= 15);
    for case in failures {
        let name = case["name"].as_str().unwrap();
        let error = Item::from_cbor(&hex::decode(case["cbor_hex"].as_str().unwrap()).unwrap())
            .err()
            .unwrap_or_else(|| panic!("accepted {name}"));
        assert_eq!(error_name(error), case["error"], "{name}");
    }
}

#[test]
fn field_values_follow_their_type() {
    let accepted = [
        (FieldKind::Url, "https://example.com/a?b=c"),
        (FieldKind::Email, "a@b"),
        (FieldKind::Phone, "+49 (30) 1234-56 x7"),
        (FieldKind::Date, "2024-02-29"),
        (FieldKind::Number, "8080"),
        (FieldKind::Number, "-0.5"),
        (
            FieldKind::Hidden,
            "-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n",
        ),
        (FieldKind::Multiline, "line one\r\n\tline two"),
    ];
    for (kind, value) in accepted {
        assert!(
            Field::text("f", kind.clone(), value).is_ok(),
            "{kind:?} {value}"
        );
    }
    let refused = [
        (FieldKind::Url, "https://example.com/a b"),
        (FieldKind::Email, "a@b@c"),
        (FieldKind::Phone, "call me"),
        (FieldKind::Date, "2023-02-29"),
        (FieldKind::Date, "2024-13-01"),
        (FieldKind::Number, "1."),
        (FieldKind::Number, ".5"),
        (FieldKind::Text, "two\nlines"),
        (FieldKind::Hidden, "bell\u{7}"),
        (FieldKind::Boolean, "true"),
        (FieldKind::Attachment, "id"),
        (FieldKind::Unknown("geo".to_owned()), "x"),
    ];
    for (kind, value) in refused {
        assert_eq!(
            Field::text("f", kind.clone(), value).err(),
            Some(ModelError::InvalidField),
            "{kind:?} {value}"
        );
    }
    assert!(Field::text("Git\u{200B}Hub", FieldKind::Text, "x").is_err());
    assert!(
        Field::text("f", FieldKind::Text, "x")
            .unwrap()
            .with_section("\u{2066}x\u{2069}")
            .is_err()
    );
}

#[test]
fn an_item_holds_a_bounded_number_of_fields_and_bytes() {
    let mut item = Item::new(ItemKind::Custom, "Many").unwrap();
    for index in 0..MAX_FIELDS {
        item.push(Field::text(&format!("f{index}"), FieldKind::Text, "x").unwrap())
            .unwrap();
    }
    assert_eq!(
        item.push(Field::text("one more", FieldKind::Text, "x").unwrap())
            .err(),
        Some(ModelError::TooLarge)
    );
    let big = "x".repeat(obsidian_model::MAX_MULTILINE_LEN);
    let mut large = Item::new(ItemKind::Note, "Large").unwrap();
    for index in 0..3 {
        large
            .push(Field::text(&format!("n{index}"), FieldKind::Multiline, &big).unwrap())
            .unwrap();
    }
    assert!(3 * big.len() > MAX_ITEM_LEN);
    assert_eq!(large.to_cbor().err(), Some(ModelError::TooLarge));
    assert!(Item::new(ItemKind::Unknown("vehicle".to_owned()), "Car").is_err());
}

#[test]
fn titles_and_field_names_follow_the_shared_display_text_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../spec/vectors/vault/display-text.json"
    ))
    .unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let text = case["text"].as_str().unwrap();
        let display = case["display"].as_bool().unwrap();
        assert_eq!(is_valid_display_text(text), display, "{}", case["case"]);
        assert_eq!(
            is_valid_text(text),
            case["strict"].as_bool().unwrap(),
            "{}",
            case["case"]
        );
        assert_eq!(
            Item::new(ItemKind::Login, text).is_ok(),
            display,
            "{}",
            case["case"]
        );
        assert_eq!(
            Field::text(text, FieldKind::Text, "v").is_ok(),
            display,
            "{}",
            case["case"]
        );
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_the_decoder(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(item) = Item::from_cbor(&bytes) {
            let reencoded = item.to_cbor().unwrap();
            prop_assert_eq!(reencoded.as_slice(), bytes.as_slice());
        }
    }

    #[test]
    fn text_fields_round_trip(values in proptest::collection::vec("[ -~]{1,64}", 1..8)) {
        let mut item = Item::new(ItemKind::Password, "Generated").unwrap();
        for (index, value) in values.iter().enumerate() {
            item.push(Field::text(&format!("f{index}"), FieldKind::Hidden, value).unwrap()).unwrap();
        }
        let encoded = item.to_cbor().unwrap();
        let decoded = Item::from_cbor(&encoded).unwrap();
        let reencoded = decoded.to_cbor().unwrap();
        prop_assert_eq!(reencoded.as_slice(), encoded.as_slice());
        for (field, value) in decoded.fields().iter().zip(&values) {
            prop_assert_eq!(field.as_text(), Some(value.as_str()));
        }
    }
}

#[test]
fn a_text_field_takes_a_new_value_only_when_it_fits_its_type() {
    let mut item = Item::new(ItemKind::Login, "Example").unwrap();
    item.push(Field::text("url", FieldKind::Url, "https://example.com").unwrap())
        .unwrap();
    item.push(
        Field::text("password", FieldKind::Hidden, "old")
            .unwrap()
            .with_section("Sign in")
            .unwrap(),
    )
    .unwrap();
    item.push(Field::boolean("enabled", true).unwrap()).unwrap();

    item.field_mut("password").unwrap().set_text("new").unwrap();
    let password = item.field("password").unwrap();
    assert_eq!(password.as_text(), Some("new"));
    assert_eq!(password.section(), Some("Sign in"));

    let url = item.field_mut("url").unwrap();
    assert!(matches!(
        url.set_text("not a url"),
        Err(ModelError::InvalidField)
    ));
    assert_eq!(
        item.field("url").unwrap().as_text(),
        Some("https://example.com")
    );
    assert!(item.field_mut("enabled").unwrap().set_text("yes").is_err());
    assert_eq!(item.field("enabled").unwrap().as_bool(), Some(true));
    assert!(item.field_mut("missing").is_none());
}

fn with_urls(kind: ItemKind, urls: &[(&str, &str)]) -> Item {
    let mut item = Item::new(kind, "Example").unwrap();
    for (name, value) in urls {
        item.push(Field::text(name, FieldKind::Url, value).unwrap())
            .unwrap();
    }
    item
}

#[test]
fn one_rule_says_which_website_comes_first() {
    for (urls, websites, shown) in [
        (vec![("website", "shop")], vec!["shop"], vec!["url"]),
        (
            vec![("url", "shop"), ("website-2", "pay")],
            vec!["shop", "pay"],
            vec!["url", "website-2"],
        ),
        (
            vec![("website", "shop"), ("url", "pay")],
            vec!["pay", "shop"],
            vec!["website", "url"],
        ),
        (
            vec![("website-2", "pay"), ("website", "shop")],
            vec!["shop", "pay"],
            vec!["website-2", "url"],
        ),
        (
            vec![("url", "shop"), ("url", "pay")],
            vec!["shop", "pay"],
            vec!["url", "url"],
        ),
        (
            vec![
                ("sign-in", "help"),
                ("website-two", "help"),
                ("url", "shop"),
            ],
            vec!["shop"],
            vec!["sign-in", "website-two", "url"],
        ),
    ] {
        let mut item = with_urls(ItemKind::Login, &urls);
        let ordered: Vec<_> = item.websites().filter_map(Field::as_text).collect();
        assert_eq!(ordered, websites);
        assert_eq!(item.urls()[0].as_text(), Some(websites[0]));
        assert_eq!(item.urls().len(), urls.len());
        let names: Vec<_> = item
            .fields()
            .iter()
            .map(|field| item.shown_name(field))
            .collect();
        assert_eq!(names, shown);
        let read = item.field_or_website("url").and_then(Field::as_text);
        assert_eq!(read, Some(websites[0]));
        let first = item.website_mut(0).unwrap();
        assert_eq!(first.as_text(), Some(websites[0]));
        first.set_text("changed").unwrap();
        let read = item.field_or_website("url").and_then(Field::as_text);
        assert_eq!(read, Some("changed"));
    }
}

#[test]
fn only_websites_of_the_website_type_count() {
    let mut item = Item::new(ItemKind::Login, "Example").unwrap();
    item.push(Field::text("website", FieldKind::Text, "not one").unwrap())
        .unwrap();
    assert_eq!(item.websites().count(), 0);
    assert_eq!(item.shown_name(&item.fields()[0]), "website");
    assert!(item.field_or_website("url").is_none());
    let identity = with_urls(ItemKind::Identity, &[("website", "shop")]);
    assert_eq!(identity.shown_name(&identity.fields()[0]), "website");
}

#[test]
fn every_copy_of_a_typed_website_goes_and_its_neighbours_stay() {
    let sites = [
        ("website-3", "one"),
        ("url", "one"),
        ("website-2", "one"),
        ("website-4", "four"),
    ];
    let mut item = with_urls(ItemKind::Login, &sites);
    item.settle_websites(&[(1, false)]).unwrap();
    let left = item.fields().iter().map(|field| field.name());
    assert_eq!(left.collect::<Vec<_>>(), ["url", "website-4"]);
}

#[test]
fn a_new_website_gets_a_free_name_after_the_last_one() {
    for (urls, name) in [
        (vec![], "url"),
        (vec!["url"], "website-2"),
        (vec!["website"], "website-2"),
        (vec!["url", "website-2"], "website-3"),
        (vec!["website-3"], "website-4"),
    ] {
        let urls: Vec<_> = urls.into_iter().map(|name| (name, "shop")).collect();
        let mut item = with_urls(ItemKind::Login, &urls);
        assert_eq!(item.new_website_name(), name);
        item.push(Field::text(name, FieldKind::Text, "taken").unwrap())
            .unwrap();
        if name != "url" {
            assert_ne!(item.new_website_name(), name);
        }
    }
}

#[test]
fn epoch_seconds_become_calendar_dates() {
    assert_eq!(date_of(0), "1970-01-01");
    assert_eq!(date_of(951_782_400), "2000-02-29");
    assert_eq!(date_of(1_893_456_000), "2030-01-01");
    assert_eq!(date_of(-1), "1969-12-31");
}
