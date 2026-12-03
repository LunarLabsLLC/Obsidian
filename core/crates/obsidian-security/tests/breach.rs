use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_security::{
    BreachCheck, Breached, HIBP_RANGE_SOURCE, MAX_RANGE_RESPONSE_LEN, PREFIX_LEN, SecurityError,
    range_url,
};

const PASSWORD_SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

fn item(secret: &str) -> Item {
    let mut item = Item::new(ItemKind::Login, "Site").unwrap();
    item.push(Field::text("password", FieldKind::Hidden, secret).unwrap())
        .unwrap();
    item
}

#[test]
fn only_the_five_character_prefix_is_exposed() {
    let items = [item("password"), item("password"), item("hunter2")];
    let check = BreachCheck::new(items.iter().enumerate());
    assert_eq!(check.passwords(), 3);
    let prefixes: Vec<&str> = check.prefixes().collect();
    assert_eq!(prefixes, ["5BAA6", "F3BBB"]);
    assert!(prefixes.iter().all(|prefix| prefix.len() == PREFIX_LEN));
    assert_eq!(
        range_url(HIBP_RANGE_SOURCE, "5BAA6"),
        "https://api.pwnedpasswords.com/range/5BAA6"
    );
    assert_eq!(
        range_url("https://mirror.example/", "5BAA6"),
        "https://mirror.example/range/5BAA6"
    );
}

#[test]
fn a_matching_suffix_reports_its_count_for_every_item() {
    let items = [item("password"), item("unrelated"), item("password")];
    let check = BreachCheck::new(items.iter().enumerate());
    let body = format!(
        "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{}:10434004\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n",
        PASSWORD_SUFFIX.to_lowercase()
    );
    assert_eq!(
        check.answer("5BAA6", body.as_bytes()).unwrap(),
        [
            Breached {
                key: 0,
                count: 10_434_004
            },
            Breached {
                key: 2,
                count: 10_434_004
            }
        ]
    );
}

#[test]
fn padding_entries_with_a_zero_count_are_not_breaches() {
    let items = [item("password")];
    let check = BreachCheck::new(items.iter().enumerate());
    let body = format!("{PASSWORD_SUFFIX}:0\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n");
    assert!(check.answer("5BAA6", body.as_bytes()).unwrap().is_empty());
}

#[test]
fn malformed_or_unrequested_ranges_are_refused() {
    let items = [item("password")];
    let check = BreachCheck::new(items.iter().enumerate());
    for body in [
        "not a range".as_bytes().to_vec(),
        b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:many".to_vec(),
        b"1E4C9B93F3F0682250B6CF8331B7EE68FD:3".to_vec(),
        b"ZE4C9B93F3F0682250B6CF8331B7EE68FD8:3".to_vec(),
        vec![0xff, 0xfe],
        vec![b'\n'; MAX_RANGE_RESPONSE_LEN + 1],
    ] {
        assert_eq!(
            check.answer("5BAA6", &body),
            Err(SecurityError::MalformedRange)
        );
    }
    assert_eq!(
        check.answer("00000", b""),
        Err(SecurityError::UnknownPrefix)
    );
}
