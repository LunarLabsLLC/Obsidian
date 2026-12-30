use std::io::Write;

use obsidian_import::{
    Format, Import, ImportError, ImportedItem, KnownItems, Lost, SkipReason, Warning,
    needs_password, parse,
};
use obsidian_model::{FieldKind, MAX_FIELDS};
use obsidian_otp::{Algorithm, OtpKind, OtpUri, UriError};

const PASSWORD: &[u8] = b"correct horse battery staple";
const RFC: &[u8] = b"12345678901234567890";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn summary(import: &Import) -> Vec<(&str, &str, &str)> {
    import
        .items
        .iter()
        .map(|imported| {
            (
                imported.item.kind().name(),
                imported.item.title(),
                text(imported, "username")
                    .or_else(|| text(imported, "email"))
                    .unwrap_or(""),
            )
        })
        .collect()
}

fn text<'a>(imported: &'a ImportedItem, name: &str) -> Option<&'a str> {
    imported.item.field(name).and_then(|field| field.as_text())
}

fn kind(imported: &ImportedItem, name: &str) -> Option<FieldKind> {
    imported.item.field(name).map(|field| field.kind().clone())
}

fn otp(imported: &ImportedItem) -> OtpUri {
    OtpUri::parse(text(imported, "totp").unwrap()).unwrap()
}

fn reasons(import: &Import) -> Vec<(Option<&str>, SkipReason)> {
    import
        .skipped
        .iter()
        .map(|skipped| (skipped.source_name.as_deref(), skipped.reason.clone()))
        .collect()
}

fn assert_bitwarden_logins(import: &Import) {
    assert_eq!(
        summary(import),
        [
            ("login", "Example", "alice@example.com"),
            ("login", "Bare Secret", "bob"),
            ("login", "Sha256 Service", "carol"),
            ("login", "Steam", "gamer"),
            ("login", "Counter Service", "dave"),
            ("login", "No Label", "erin"),
            ("login", "Broken", "frank"),
            ("login", "Plain Login", "grace"),
            ("note", "A Note", ""),
            ("login", "Example Again", "alice@example.com"),
        ]
    );
    let items = &import.items;
    assert_eq!(otp(&items[0]).secret().expose(), RFC);
    assert_eq!(text(&items[0], "url"), Some("https://example.com"));
    assert_eq!(kind(&items[0], "password"), Some(FieldKind::Hidden));
    let sha256 = otp(&items[2]);
    assert_eq!(sha256.algorithm(), Algorithm::Sha256);
    assert_eq!(sha256.digits().get(), 8);
    assert!(matches!(sha256.kind(), OtpKind::Totp { period } if period.seconds() == 60));
    assert_eq!(otp(&items[4]).kind(), OtpKind::Hotp { counter: 42 });
    assert_eq!(items[4].warnings, [Warning::HotpCounterMayBeBehind]);
    assert_eq!(otp(&items[5]).account(), "erin");
    assert_eq!(items[3].warnings, [Warning::SteamOtpKeptHidden]);
    assert_eq!(kind(&items[3], "totp"), Some(FieldKind::Hidden));
    assert_eq!(items[7].item.field("totp").map(|_| ()), None);
    assert_eq!(
        items[6].warnings,
        [Warning::InvalidOtpKeptHidden(UriError::InvalidSecret)]
    );
    assert!(import.skipped.is_empty());
}

#[test]
fn bitwarden_json() {
    let import = parse(&fixture("bitwarden.json"), None).unwrap();
    assert_eq!(import.format, Format::BitwardenJson);
    assert_bitwarden_logins(&import);
    let org = parse(&fixture("bitwarden-org.json"), None).unwrap();
    assert_eq!(org.format, Format::BitwardenJson);
    assert_eq!(org.items.len(), 1);
}

#[test]
fn bitwarden_json_carries_every_item_type_and_reports_what_it_drops() {
    let import = parse(&fixture("bitwarden-items.json"), None).unwrap();
    assert_eq!(
        summary(&import),
        [
            ("login", "Intranet", "dana"),
            ("note", "Wifi notes", ""),
            ("card", "Visa", ""),
            ("identity", "Me", "dana"),
            ("ssh-key", "Deploy key", ""),
        ]
    );
    assert_eq!(
        reasons(&import),
        [(
            Some("Future type"),
            SkipReason::UnsupportedType("9".to_owned())
        )]
    );
    let login = &import.items[0];
    assert_eq!(login.folder.as_deref(), Some("Work"));
    assert_eq!(login.vault, None);
    assert_eq!(
        text(login, "url"),
        Some("https://intranet.example.com/login")
    );
    assert_eq!(text(login, "website-2"), Some("https://sso.example.com"));
    assert_eq!(login.item.websites().count(), 2);
    assert_eq!(kind(login, "pin"), Some(FieldKind::Hidden));
    assert_eq!(text(login, "region"), Some("eu"));
    assert_eq!(
        login.item.field("admin").and_then(|field| field.as_bool()),
        Some(true)
    );
    assert_eq!(text(login, "note"), Some("rotate quarterly"));
    assert_eq!(otp(login).account(), "dana");
    assert_eq!(
        login.warnings,
        [
            Warning::NotCarried(Lost::Passkeys),
            Warning::NotCarried(Lost::LinkedFields),
            Warning::NotCarried(Lost::PasswordHistory),
            Warning::NotCarried(Lost::Favourite),
        ]
    );
    let note = &import.items[1];
    assert_eq!(text(note, "note"), Some("guest network\nsecond line"));
    assert_eq!(note.warnings, [Warning::NotCarried(Lost::Attachments)]);
    let card = &import.items[2];
    assert_eq!(text(card, "number"), Some("4111111111111111"));
    assert_eq!(kind(card, "number"), Some(FieldKind::Hidden));
    assert_eq!(text(card, "expiry"), Some("07/2031"));
    assert_eq!(kind(card, "security-code"), Some(FieldKind::Hidden));
    let identity = &import.items[3];
    assert_eq!(text(identity, "full-name"), Some("Dr Dana Example"));
    assert_eq!(kind(identity, "email"), Some(FieldKind::Email));
    assert_eq!(kind(identity, "phone"), Some(FieldKind::Phone));
    assert_eq!(
        text(identity, "address"),
        Some("1 Example Street\n12345 Exampletown\nNL")
    );
    assert_eq!(kind(identity, "ssn"), Some(FieldKind::Hidden));
    let key = &import.items[4];
    assert_eq!(kind(key, "private-key"), Some(FieldKind::Hidden));
    assert_eq!(text(key, "fingerprint"), Some("SHA256:synthetic"));
}

type Uris<'a> = &'a [(&'a str, &'a str)];

fn bitwarden_login(uris: Uris) -> ImportedItem {
    let uris = uris
        .iter()
        .map(|(rule, uri)| format!(r#"{{"match":{rule},"uri":{uri:?}}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let json = format!(
        r#"{{"encrypted":false,"folders":[],"items":[{{"type":1,"name":"Shop","notes":"kept",
        "login":{{"username":"alice","password":"pw","uris":[{uris}]}}}}]}}"#
    );
    parse(json.as_bytes(), None).unwrap().items.remove(0)
}

fn addresses(imported: &ImportedItem) -> Vec<String> {
    let fields = imported.item.fields().iter();
    let shown = fields
        .filter(|field| field.name().starts_with("url") || field.name().starts_with("website"));
    shown
        .map(|field| match field.as_text() {
            Some(text) => format!("{}:{}={text}", field.name(), field.kind().name()),
            None => format!("{}={:?}", field.name(), field.as_bool()),
        })
        .collect()
}

#[test]
fn bitwarden_match_settings_keep_every_address_and_offer_only_websites() {
    const SHOP: &str = "https://shop.example/login";
    const PAY: &str = "https://pay.example";
    let shop = "url:url=https://shop.example/login";
    let pay = "website-2:url=https://pay.example";
    let exact = "url-exact=Some(true)";
    let cases: [(Uris, &[&str]); 20] = [
        (&[("null", SHOP), ("null", PAY)], &[shop, pay]),
        (&[("0", SHOP), ("0", PAY)], &[shop, pay]),
        (&[("0", SHOP), ("null", PAY)], &[shop, pay]),
        (&[("1", SHOP), ("1", PAY)], &[exact, shop, pay]),
        (&[("2", SHOP), ("2", PAY)], &[exact, shop, pay]),
        (&[("0", SHOP), ("1", PAY)], &[exact, shop, pay]),
        (&[("2", SHOP), ("null", PAY)], &[exact, shop, pay]),
        (&[("9", SHOP), ("0", PAY)], &[exact, shop, pay]),
        (&[("null", SHOP), ("\"3\"", PAY)], &[exact, shop, pay]),
        (&[("3", SHOP), ("3", PAY)], &[exact, shop, pay]),
        (&[("0", SHOP), ("3", PAY)], &[exact, shop, pay]),
        (
            &[("5", PAY), ("3", SHOP)],
            &[exact, "url-never:text=https://pay.example", shop],
        ),
        (&[("0", SHOP), ("3", " ")], &[shop]),
        (
            &[("5", SHOP), ("5", PAY)],
            &[
                "url-never:text=https://shop.example/login",
                "url-never-2:text=https://pay.example",
            ],
        ),
        (
            &[("5", "pay.example/a b")],
            &["url-never:text=pay.example/a b"],
        ),
        (&[("4", SHOP), ("4", PAY)], &[exact, shop, pay]),
        (
            &[("4", "pay.example:8443/.*")],
            &[exact, "url:url=pay.example:8443/.*"],
        ),
        (
            &[("4", r"https://pay\.example/.*"), ("4", SHOP)],
            &[exact, r"url-never:text=https://pay\.example/.*", shop],
        ),
        (
            &[("4", r"^https://.*"), ("4", "https?://pay.example")],
            &[
                "url-never:text=^https://.*",
                "url-never-2:text=https?://pay.example",
            ],
        ),
        (
            &[("4", "https://(pay|shop).example"), ("4", "pay.example:")],
            &[
                "url-never:text=https://(pay|shop).example",
                "url-never-2:text=pay.example:",
            ],
        ),
    ];
    for (uris, expected) in cases {
        let login = bitwarden_login(uris);
        assert_eq!(addresses(&login), expected, "{uris:?}");
        assert!(login.warnings.is_empty(), "{uris:?}");
    }
}

#[test]
fn bitwarden_logins_with_match_settings_are_known_when_imported_again() {
    let shapes: [Uris; 7] = [
        &[("1", "https://shop.example"), ("4", "pay.example")],
        &[("3", "https://shop.example")],
        &[("5", "https://shop.example")],
        &[
            ("5", "https://pay.example"),
            ("null", "https://shop.example"),
        ],
        &[
            ("null", "https://shop.example"),
            ("5", "https://pay.example"),
        ],
        &[("5", "pay.example/a b"), ("0", "https://shop.example")],
        &[
            ("4", r"https://pay\.example"),
            ("0", "https://shop.example"),
        ],
    ];
    for uris in shapes {
        let before = uris.iter().map(|(_, uri)| ("null", *uri));
        let before = bitwarden_login(&before.collect::<Vec<_>>());
        let now = bitwarden_login(uris);
        for stored in [&before, &now] {
            let mut known = KnownItems::default();
            known.insert(&stored.item, true);
            assert_eq!(known.find_duplicate(&now.item), Some(true), "{uris:?}");
        }
    }
    let mut known = KnownItems::default();
    known.insert(
        &bitwarden_login(&[("0", "https://shop.example")]).item,
        true,
    );
    let further = bitwarden_login(&[("0", "https://shop.example"), ("5", "https://pay.example")]);
    assert_eq!(known.find_duplicate(&further.item), None);
}

#[test]
fn a_bitwarden_login_that_is_offered_is_not_dropped_for_one_that_is_not() {
    for site in ["https://shop.example", "shop.example/a b"] {
        let never = bitwarden_login(&[("5", site)]);
        let offered = bitwarden_login(&[("0", site)]);
        let known = |stored: &ImportedItem, new: &ImportedItem| {
            let mut known = KnownItems::default();
            known.insert(&stored.item, false);
            known.find_duplicate(&new.item)
        };
        assert_eq!(known(&never, &offered), None, "{site}");
        assert_eq!(known(&offered, &never), Some(false), "{site}");
        assert_eq!(known(&never, &never), Some(false), "{site}");
    }
}

#[test]
fn bitwarden_logins_with_the_most_fields_keep_the_exact_option() {
    let sites: Vec<String> = (0..200).map(|n| format!("https://s{n}.example")).collect();
    let uris: Vec<_> = sites.iter().map(|site| ("3", site.as_str())).collect();
    let login = bitwarden_login(&uris);
    assert_eq!(login.item.fields().len(), MAX_FIELDS);
    let exact = login.item.field("url-exact");
    assert_eq!(exact.and_then(|field| field.as_bool()), Some(true));
}

#[test]
fn strange_bitwarden_match_values_only_mean_an_unknown_setting() {
    let nested = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let wide = format!("[{}0]", "0,".repeat(100_000));
    let values = [
        "1e400", "-5", "5.0", "256", "true", "\"5\"", "{}", &nested, &wide,
    ];
    for value in values {
        let login = bitwarden_login(&[(value, "https://shop.example")]);
        let expected = ["url-exact=Some(true)", "url:url=https://shop.example"];
        assert_eq!(
            addresses(&login),
            expected,
            "{}",
            &value[..value.len().min(9)]
        );
    }
}

#[test]
fn bitwarden_password_protected_pbkdf2_and_argon2() {
    for name in [
        "bitwarden-password-pbkdf2.json",
        "bitwarden-password-argon2.json",
    ] {
        let file = fixture(name);
        assert!(needs_password(&file), "{name}");
        assert_eq!(
            parse(&file, None).err(),
            Some(ImportError::PasswordRequired),
            "{name}"
        );
        assert_eq!(
            parse(&file, Some(b"wrong password")).err(),
            Some(ImportError::WrongPassword),
            "{name}"
        );
        let import = parse(&file, Some(PASSWORD)).unwrap();
        assert_eq!(import.format, Format::BitwardenPasswordProtectedJson);
        assert!(import.format.is_encrypted());
        assert_bitwarden_logins(&import);
    }
    assert!(!needs_password(&fixture("bitwarden.json")));
}

#[test]
fn bitwarden_kdf_settings_outside_the_accepted_range_are_refused() {
    let original = String::from_utf8(fixture("bitwarden-password-argon2.json")).unwrap();
    for (from, to) in [
        ("\"kdfMemory\": 16", "\"kdfMemory\": 4096"),
        ("\"kdfIterations\": 2", "\"kdfIterations\": 1000"),
        ("\"kdfType\": 1", "\"kdfType\": 7"),
    ] {
        assert!(original.contains(from), "{from}");
        let edited = original.replace(from, to);
        assert_eq!(
            parse(edited.as_bytes(), Some(PASSWORD)).err(),
            Some(ImportError::UnsupportedKdf),
            "{to}"
        );
    }
    let pbkdf2 = String::from_utf8(fixture("bitwarden-password-pbkdf2.json")).unwrap();
    let edited = pbkdf2.replace("\"kdfIterations\": 5000", "\"kdfIterations\": 4999");
    assert_eq!(
        parse(edited.as_bytes(), Some(PASSWORD)).err(),
        Some(ImportError::UnsupportedKdf)
    );
}

#[test]
fn bitwarden_argon2_memory_above_the_import_limit_is_refused_before_deriving() {
    let original = String::from_utf8(fixture("bitwarden-password-argon2.json")).unwrap();
    let with_memory = |mib: u32| {
        let edited = original.replace("\"kdfMemory\": 16", &format!("\"kdfMemory\": {mib}"));
        parse(edited.as_bytes(), Some(PASSWORD)).err()
    };
    for mib in [257, 1024] {
        assert_eq!(
            with_memory(mib),
            Some(ImportError::KdfMemoryTooHigh),
            "{mib}"
        );
    }
    assert_eq!(with_memory(256), Some(ImportError::WrongPassword));
}

#[test]
fn bitwarden_tampered_ciphertext_is_rejected() {
    let original = String::from_utf8(fixture("bitwarden-password-pbkdf2.json")).unwrap();
    let start = original.find("\"data\": \"2.").unwrap() + 12;
    let mut bytes = original.into_bytes();
    bytes[start + 30] = if bytes[start + 30] == b'A' {
        b'B'
    } else {
        b'A'
    };
    assert_eq!(
        parse(&bytes, Some(PASSWORD)).err(),
        Some(ImportError::WrongPassword)
    );
}

#[test]
fn bitwarden_account_encrypted_export_is_refused() {
    let file = fixture("bitwarden-account-encrypted.json");
    assert!(!needs_password(&file));
    assert_eq!(
        parse(&file, None).err(),
        Some(ImportError::AccountEncrypted)
    );
    assert_eq!(
        ImportError::AccountEncrypted.to_string(),
        "this export is encrypted with the account key; export it with a password instead"
    );
}

#[test]
fn bitwarden_csv() {
    let import = parse(&fixture("bitwarden.csv"), None).unwrap();
    assert_eq!(import.format, Format::BitwardenCsv);
    assert_eq!(
        summary(&import),
        [
            ("login", "Example", "alice@example.com"),
            ("login", "Bare, Secret", "bob"),
            ("login", "Steam", "gamer"),
            ("note", "A Note", ""),
        ]
    );
    assert_eq!(import.items[0].folder.as_deref(), Some("Work"));
    assert_eq!(text(&import.items[1], "note"), Some("multi\nline note"));
    assert_eq!(
        import.items[1].warnings,
        [Warning::NotCarried(Lost::Favourite)]
    );
    assert_eq!(import.items[2].warnings, [Warning::SteamOtpKeptHidden]);
    assert!(import.ignored_columns.is_empty());
}

#[test]
fn bitwarden_authenticator_json_and_csv() {
    let json = parse(&fixture("bitwarden-authenticator.json"), None).unwrap();
    assert_eq!(json.format, Format::BitwardenAuthenticatorJson);
    assert_eq!(
        summary(&json),
        [
            ("login", "Example", ""),
            ("login", "Steam", ""),
            ("login", "Issuer Only", ""),
        ]
    );
    assert_eq!(otp(&json.items[2]).algorithm(), Algorithm::Sha512);
    assert_eq!(json.items[1].warnings, [Warning::SteamOtpKeptHidden]);

    let csv = parse(&fixture("bitwarden-authenticator.csv"), None).unwrap();
    assert_eq!(csv.format, Format::BitwardenAuthenticatorCsv);
    assert_eq!(
        summary(&csv),
        [("login", "Example", ""), ("login", "Steam", "")]
    );
    assert_eq!(otp(&csv.items[0]).account(), "alice@example.com");
}

#[test]
fn proton_authenticator_json_and_encrypted() {
    let plain = parse(&fixture("proton-authenticator.json"), None).unwrap();
    assert_eq!(plain.format, Format::ProtonAuthenticatorJson);
    let accounts = |import: &Import| -> Vec<String> {
        import
            .items
            .iter()
            .filter_map(|item| OtpUri::parse(text(item, "totp")?).ok())
            .map(|otp| otp.account().to_owned())
            .collect()
    };
    assert_eq!(accounts(&plain), ["alice@example.com", "carol"]);
    assert!(
        plain
            .items
            .iter()
            .any(|item| item.warnings == [Warning::SteamOtpKeptHidden])
    );

    let file = fixture("proton-authenticator-encrypted.json");
    assert!(needs_password(&file));
    assert_eq!(
        parse(&file, None).err(),
        Some(ImportError::PasswordRequired)
    );
    assert_eq!(
        parse(&file, Some(b"wrong password")).err(),
        Some(ImportError::WrongPassword)
    );
    let truncated =
        r#"{"version":1,"salt":"AAAAAAAAAAAAAAAAAAAAAA==","content":"AAAAAAAAAAAAAAAAAAAAAA=="}"#;
    assert_eq!(
        parse(truncated.as_bytes(), Some(PASSWORD)).err(),
        Some(ImportError::Malformed)
    );
    let encrypted = parse(&file, Some(PASSWORD)).unwrap();
    assert_eq!(encrypted.format, Format::ProtonAuthenticatorEncryptedJson);
    assert_eq!(accounts(&encrypted), accounts(&plain));
    assert!(matches!(
        otp(&encrypted.items[2]).kind(),
        OtpKind::Totp { period } if period.seconds() == 15
    ));
}

fn assert_proton_pass_logins(import: &Import) {
    assert_eq!(
        summary(import),
        [
            ("login", "Example", "alice"),
            ("login", "Placeholder", "pat@example.com"),
            ("login", "Bare", "bare-user"),
            ("login", "Custom Fields", ""),
            ("note", "Alias", ""),
            ("login", "Steam", "gamer"),
        ]
    );
    let items = &import.items;
    assert!(
        items
            .iter()
            .all(|item| item.vault.as_deref() == Some("Personal"))
    );
    assert_eq!(otp(&items[0]).account(), "alice@example.com");
    assert_eq!(otp(&items[1]).account(), "pat@example.com");
    assert_eq!(otp(&items[2]).account(), "bare-user");
    let backup = OtpUri::parse(text(&items[3], "Backup").unwrap()).unwrap();
    assert_eq!(backup.account(), "Backup");
    assert_eq!(kind(&items[3], "Bad"), Some(FieldKind::Hidden));
    assert_eq!(
        items[3].warnings,
        [Warning::InvalidOtpKeptHidden(UriError::MissingQuery)]
    );
    assert_eq!(reasons(import), [(Some("Trashed"), SkipReason::InTrash)]);
}

#[test]
fn proton_pass_zip_and_json() {
    let zip = parse(&fixture("proton-pass.zip"), None).unwrap();
    assert_eq!(zip.format, Format::ProtonPassZip);
    assert_proton_pass_logins(&zip);
    let json = parse(&fixture("proton-pass.json"), None).unwrap();
    assert_eq!(json.format, Format::ProtonPassJson);
    assert_proton_pass_logins(&json);
}

#[test]
fn proton_pass_json_carries_vaults_and_every_item_type() {
    let import = parse(&fixture("proton-pass-items.json"), None).unwrap();
    let vaults: Vec<_> = import
        .items
        .iter()
        .map(|item| item.vault.as_deref().unwrap())
        .collect();
    assert_eq!(
        summary(&import),
        [
            ("login", "Shop", "erin@example.com"),
            ("note", "Diary", ""),
            ("card", "Debit", ""),
            ("identity", "Erin", "erin@example.com"),
            ("alias", "Newsletter alias", ""),
            ("wifi", "Home wifi", ""),
            ("ssh-key", "Build server", ""),
        ]
    );
    assert_eq!(
        vaults,
        [
            "Personal", "Personal", "Personal", "Personal", "Personal", "Personal", "Work"
        ]
    );
    assert_eq!(
        reasons(&import),
        [(
            Some("Hologram"),
            SkipReason::UnsupportedType("hologram".to_owned())
        )]
    );
    let login = &import.items[0];
    assert_eq!(kind(login, "Security answer"), Some(FieldKind::Hidden));
    assert_eq!(text(login, "Member"), Some("42"));
    assert_eq!(text(login, "note"), Some("loyalty"));
    assert_eq!(
        login.warnings,
        [
            Warning::NotCarried(Lost::Favourite),
            Warning::NotCarried(Lost::Passkeys),
        ]
    );
    assert_eq!(
        import.items[1].warnings,
        [Warning::NotCarried(Lost::Attachments)]
    );
    let card = &import.items[2];
    assert_eq!(text(card, "expiry"), Some("2030-01"));
    assert_eq!(kind(card, "pin"), Some(FieldKind::Hidden));
    let identity = &import.items[3];
    assert_eq!(
        text(identity, "address"),
        Some("2 Example Road\n99999 Sampleville\nCA\nUS")
    );
    assert_eq!(kind(identity, "birth-date"), Some(FieldKind::Date));
    assert_eq!(
        text(&import.items[4], "alias"),
        Some("news.synthetic@alias.example")
    );
    assert_eq!(text(&import.items[5], "ssid"), Some("Example-Home"));
    assert_eq!(
        kind(&import.items[6], "private-key"),
        Some(FieldKind::Hidden)
    );
}

#[test]
fn proton_pass_pgp_export_is_refused_with_a_clear_error() {
    assert_eq!(
        parse(&fixture("proton-pass-pgp.zip"), Some(PASSWORD)).err(),
        Some(ImportError::EncryptedUnsupported)
    );
}

#[test]
fn proton_pass_csv() {
    let import = parse(&fixture("proton-pass.csv"), None).unwrap();
    assert_eq!(import.format, Format::ProtonPassCsv);
    assert_eq!(
        summary(&import),
        [
            ("login", "Example", "alice"),
            ("login", "Bare", "bare@example.com"),
        ]
    );
    assert!(
        import
            .items
            .iter()
            .all(|item| item.vault.as_deref() == Some("Personal"))
    );
    assert_eq!(otp(&import.items[1]).account(), "bare@example.com");
}

#[test]
fn generic_csv_maps_known_headers_and_reports_the_rest() {
    let import = parse(&fixture("generic.csv"), None).unwrap();
    assert_eq!(import.format, Format::GenericCsv);
    assert_eq!(
        summary(&import),
        [
            ("login", "Router", "admin"),
            ("login", "Example", "alice@example.com"),
            ("login", "frank", "frank"),
            ("note", "Recipe", ""),
        ]
    );
    assert_eq!(import.ignored_columns, ["extra column"]);
    assert_eq!(text(&import.items[1], "note"), Some("two\nlines"));
    assert_eq!(
        parse(b"colour,shape\nred,round\n", None).err(),
        Some(ImportError::UnknownFormat)
    );
}

#[test]
fn lastpass_csv() {
    let import = parse(&fixture("lastpass.csv"), None).unwrap();
    assert_eq!(import.format, Format::LastPassCsv);
    assert_eq!(
        summary(&import),
        [
            ("login", "Example", "alice@example.com"),
            ("login", "Shop", "alice"),
            ("note", "Recovery codes", ""),
        ]
    );
    let items = &import.items;
    assert_eq!(items[0].folder.as_deref(), Some("Work"));
    assert_eq!(otp(&items[0]).secret().expose(), RFC);
    assert_eq!(otp(&items[1]).account(), "alice");
    assert_eq!(text(&items[0], "note"), Some("account note"));
    assert_eq!(items[0].warnings, [Warning::NotCarried(Lost::Favourite)]);
    assert_eq!(items[2].item.field("url").map(|_| ()), None);
    assert_eq!(items[2].folder.as_deref(), Some("Work"));
    assert!(text(&items[2], "note").is_some_and(|note| note.contains("synthetic secure note")));
    assert!(import.ignored_columns.is_empty());
    assert!(import.skipped.is_empty());
}

#[test]
fn dashlane_zip_and_csv() {
    let import = parse(&fixture("dashlane.zip"), None).unwrap();
    assert_eq!(import.format, Format::DashlaneZip);
    assert_eq!(
        summary(&import),
        [
            ("login", "Example", "alice@example.com"),
            ("login", "Shop", "bob"),
            ("identity", "Alice Example", ""),
            ("card", "Debit", ""),
            ("custom", "Savings", ""),
            ("identity", "Alice Example", "alice"),
            ("note", "Recovery codes", ""),
        ]
    );
    let items = &import.items;
    assert_eq!(items[0].folder.as_deref(), Some("Work"));
    assert_eq!(otp(&items[0]).secret().expose(), RFC);
    assert_eq!(otp(&items[0]).account(), "alice@example.com");
    assert_eq!(text(&items[0], "username-2"), Some("alice"));
    assert_eq!(text(&items[0], "note"), Some("account note"));
    assert_eq!(kind(&items[0], "password"), Some(FieldKind::Hidden));
    let passport = &items[2];
    assert_eq!(text(passport, "number"), Some("X1234567"));
    assert_eq!(kind(passport, "number"), Some(FieldKind::Hidden));
    assert_eq!(kind(passport, "issue-date"), Some(FieldKind::Date));
    let card = &items[3];
    assert_eq!(text(card, "expiry"), Some("2030-01"));
    assert_eq!(kind(card, "security-code"), Some(FieldKind::Hidden));
    assert_eq!(text(card, "bank"), Some("Example Bank"));
    let account = &items[4];
    assert_eq!(kind(account, "account-number"), Some(FieldKind::Hidden));
    let identity = &items[5];
    assert_eq!(text(identity, "first-name"), Some("Alice"));
    assert_eq!(kind(identity, "birth-date"), Some(FieldKind::Date));
    assert_eq!(
        text(identity, "address"),
        Some("2 Example Road\n4B\n2\nSampleville\nCA\nUS")
    );
    assert_eq!(
        text(&items[6], "note"),
        Some("synthetic secure note\nsecond line")
    );
    assert!(import.ignored_columns.is_empty());

    let single = parse(&fixture("dashlane-credentials.csv"), None).unwrap();
    assert_eq!(single.format, Format::DashlaneCsv);
    assert_eq!(
        summary(&single),
        [("login", "Example", "alice@example.com")]
    );
}

#[test]
fn a_dashlane_column_the_importer_does_not_carry_is_reported() {
    let file = b"username,username2,username3,title,password,note,url,category,otpSecret,loyalty\nbob,,,Shop,pw,,https://example.com,,,42\n";
    let import = parse(file, None).unwrap();
    assert_eq!(import.format, Format::DashlaneCsv);
    assert_eq!(import.ignored_columns, ["credentials.csv: loyalty"]);
}

#[test]
fn chromium_csv() {
    let import = parse(&fixture("chromium.csv"), None).unwrap();
    assert_eq!(import.format, Format::ChromiumCsv);
    assert_eq!(import.format.name(), "Chrome or Edge CSV");
    assert_eq!(
        summary(&import),
        [
            ("login", "Example", "alice@example.com"),
            ("login", "Shop", "alice"),
            ("login", "frank", "frank"),
        ]
    );
    assert_eq!(
        text(&import.items[0], "url"),
        Some("https://example.com/login")
    );
    assert_eq!(kind(&import.items[0], "password"), Some(FieldKind::Hidden));
    assert_eq!(text(&import.items[1], "note"), Some("two\nlines"));
    assert!(import.ignored_columns.is_empty());
    assert!(import.skipped.is_empty());

    let without_notes = b"name,url,username,password\nSite,https://example.com,pat,pw\n";
    let edge = parse(without_notes, None).unwrap();
    assert_eq!(edge.format, Format::ChromiumCsv);
    assert_eq!(edge.items.len(), 1);
}

#[test]
fn firefox_csv() {
    let import = parse(&fixture("firefox.csv"), None).unwrap();
    assert_eq!(import.format, Format::FirefoxCsv);
    assert_eq!(
        summary(&import),
        [
            ("login", "https://example.com", "alice@example.com"),
            ("login", "https://intranet.example.com", "admin"),
        ]
    );
    assert_eq!(text(&import.items[0], "url"), Some("https://example.com"));
    assert_eq!(kind(&import.items[1], "password"), Some(FieldKind::Hidden));
    assert!(import.ignored_columns.is_empty());
}

#[test]
fn apple_passwords_csv() {
    let import = parse(&fixture("apple-passwords.csv"), None).unwrap();
    assert_eq!(import.format, Format::ApplePasswordsCsv);
    assert_eq!(
        summary(&import),
        [
            ("login", "example.com", "alice@example.com"),
            ("login", "Shop", "alice"),
            ("note", "Recovery codes", ""),
        ]
    );
    let otp = otp(&import.items[0]);
    assert_eq!(otp.secret().expose(), RFC);
    assert_eq!(otp.account(), "alice@example.com");
    assert_eq!(otp.issuer(), Some("example.com"));
    assert_eq!(text(&import.items[1], "note"), Some("a note\nsecond line"));
    assert_eq!(
        text(&import.items[2], "note"),
        Some("synthetic recovery text")
    );
    assert!(import.ignored_columns.is_empty());
    assert!(import.skipped.is_empty());

    let safari = b"Title,Url,Username,Password,Notes,OTPAuth\nSite,https://example.com,pat,pw,,\n";
    let import = parse(safari, None).unwrap();
    assert_eq!(import.format, Format::ApplePasswordsCsv);
    assert_eq!(summary(&import), [("login", "Site", "pat")]);
}

#[test]
fn a_browser_csv_with_unknown_columns_falls_back_to_the_generic_reader() {
    let extra =
        b"name,url,username,password,note,extra column\nSite,https://example.com,pat,pw,,x\n";
    let import = parse(extra, None).unwrap();
    assert_eq!(import.format, Format::GenericCsv);
    assert_eq!(import.ignored_columns, ["extra column"]);
}

#[test]
fn every_fixture_round_trips_through_an_obsidian_export() {
    let mut names = std::fs::read_dir(format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR")))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    let mut checked = 0;
    for name in &names {
        let Ok(import) = parse(&fixture(name), Some(PASSWORD)) else {
            continue;
        };
        let vaults = [obsidian_import::ExportVault {
            name: "Corpus",
            items: import
                .items
                .iter()
                .map(|imported| obsidian_import::ExportItem {
                    item: &imported.item,
                    folder: imported.folder.as_deref(),
                    tags: &imported.tags,
                })
                .collect(),
        }];
        let file = obsidian_import::export(&vaults, "corpus round trip password", 0).unwrap();
        let back = parse(&file, Some(b"corpus round trip password")).unwrap();
        assert_eq!(back.format, Format::ObsidianExport, "{name}");
        assert_eq!(back.items.len(), import.items.len(), "{name}");
        for (before, after) in import.items.iter().zip(&back.items) {
            assert_eq!(
                before.item.to_cbor().unwrap().as_slice(),
                after.item.to_cbor().unwrap().as_slice(),
                "{name}"
            );
            assert_eq!(after.folder, before.folder, "{name}");
            assert_eq!(after.tags, before.tags, "{name}");
            assert_eq!(after.vault.as_deref(), Some("Corpus"), "{name}");
        }
        checked += 1;
    }
    assert_eq!(checked, names.len() - 2);
}

#[test]
fn a_zip_bomb_is_cut_off_at_the_data_limit() {
    let mut buffer = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(&mut buffer);
    writer
        .start_file(
            "Proton Pass/data.json",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )
        .unwrap();
    let chunk = vec![b' '; 1024 * 1024];
    for _ in 0..=obsidian_import::MAX_DATA_LEN / chunk.len() {
        writer.write_all(&chunk).unwrap();
    }
    writer.finish().unwrap();
    let file = buffer.into_inner();
    assert!(file.len() < 1024 * 1024);
    assert_eq!(parse(&file, None).err(), Some(ImportError::TooLarge));
}

#[test]
fn damaged_or_foreign_zips_fail_closed() {
    assert_eq!(
        parse(b"PK\x03\x04garbage", None).err(),
        Some(ImportError::Malformed)
    );
    let mut buffer = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(&mut buffer);
    writer
        .start_file("other.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.finish().unwrap();
    assert_eq!(
        parse(&buffer.into_inner(), None).err(),
        Some(ImportError::UnknownFormat)
    );
}

fn has_control_characters(text: &str) -> bool {
    text.chars().any(char::is_control)
}

fn reason_text(import: &Import) -> Vec<String> {
    import
        .skipped
        .iter()
        .map(|skipped| skipped.reason.to_string())
        .collect()
}

#[test]
fn csv_column_names_and_types_from_the_file_carry_no_control_characters() {
    let generic = parse(
        b"title,password,x\x1b]0;PWNED\x07\x1b[2K\rImported 1 item.\nA,secret,1\n",
        None,
    )
    .unwrap();
    assert_eq!(generic.ignored_columns.len(), 1);
    assert!(
        generic
            .ignored_columns
            .iter()
            .all(|name| !has_control_characters(name))
    );

    let mut bitwarden = fixture("bitwarden.csv");
    bitwarden.extend_from_slice(b",,card\x1b[2J,Visa,,,0,,,,,\n");
    let import = parse(&bitwarden, None).unwrap();
    let texts = reason_text(&import);
    assert!(texts.iter().any(|text| text.contains("card")));
    assert!(texts.iter().all(|text| !has_control_characters(text)));
}

#[test]
fn proton_pass_item_types_from_the_file_carry_no_control_characters() {
    let file = String::from_utf8(fixture("proton-pass-items.json"))
        .unwrap()
        .replacen("\"type\":\"wifi\"", "\"type\":\"wifi\\u001b[2J\"", 1);
    let import = parse(file.as_bytes(), None).unwrap();
    assert!(!reason_text(&import).is_empty());
    assert!(
        reason_text(&import)
            .iter()
            .all(|text| !has_control_characters(text))
    );
}

#[test]
fn a_dropped_field_name_from_the_file_carries_no_control_characters() {
    let file = br#"{"encrypted":false,"folders":[],"items":[{"type":2,"name":"Note","notes":"line one\nline two","fields":[{"name":"\u001b\r\u0007","value":"x","type":0}]}]}"#;
    let import = parse(file, None).unwrap();
    let imported = &import.items[0];
    assert!(
        imported
            .warnings
            .iter()
            .any(|warning| matches!(warning, Warning::FieldDropped(_)))
    );
    assert!(
        imported
            .warnings
            .iter()
            .all(|warning| !has_control_characters(&warning.to_string()))
    );
    assert_eq!(text(imported, "note"), Some("line one\nline two"));
}

#[test]
fn proton_pass_keeps_custom_sections_and_identity_extras() {
    let import = parse(&fixture("proton-pass-sections.json"), None).unwrap();
    assert_eq!(import.items.len(), 3);
    let custom = &import.items[0];
    assert_eq!(text(custom, "Root password"), Some("example-value-1"));
    assert_eq!(kind(custom, "Root password"), Some(FieldKind::Hidden));
    assert_eq!(text(custom, "Console"), Some("example-value-2"));
    assert_eq!(kind(custom, "Rack code"), Some(FieldKind::Totp));
    assert_eq!(text(custom, "IBAN"), Some("example-value-3"));
    assert_eq!(
        custom.item.field("Root password").unwrap().section(),
        Some("Access")
    );
    assert_eq!(
        custom.item.field("IBAN").unwrap().section(),
        Some("Two factor")
    );
    assert!(custom.warnings.is_empty());
    let identity = &import.items[1];
    for (name, value) in [
        ("first-name", "example-value-4"),
        ("middle-name", "example-value-5"),
        ("last-name", "example-value-6"),
        ("gender", "example-value-7"),
        ("second-phone", "example-value-8"),
        ("work-email", "work.synthetic@example.com"),
        ("work-phone", "example-value-9"),
        ("personal-website", "https://example.com/me"),
        ("floor", "example-value-10"),
        ("county", "example-value-11"),
        ("x-handle", "example-value-12"),
        ("linkedin", "example-value-13"),
        ("reddit", "example-value-14"),
        ("facebook", "example-value-15"),
        ("yahoo", "example-value-16"),
        ("instagram", "example-value-17"),
        ("Contact", "example-value-18"),
    ] {
        assert_eq!(text(identity, name), Some(value), "{name}");
    }
    assert_eq!(
        identity.item.field("Contact").unwrap().section(),
        Some("Emergency")
    );
    assert!(identity.warnings.is_empty());
    let ssh = &import.items[2];
    assert_eq!(text(ssh, "Passphrase"), Some("example-value-20"));
    assert_eq!(
        ssh.item.field("Passphrase").unwrap().section(),
        Some("Key details")
    );
    assert!(ssh.warnings.is_empty());
}

#[test]
fn onepassword_1pux() {
    let import = parse(&fixture("1password.1pux"), None).unwrap();
    assert_eq!(import.format, Format::OnePuxZip);
    assert_eq!(
        summary(&import),
        [
            ("login", "Example", "alice@example.com"),
            ("note", "Recovery codes", ""),
            ("card", "Debit", ""),
            ("identity", "Alice Example", "alice@example.com"),
            ("ssh-key", "Build key", ""),
            ("password", "Spare password", ""),
            ("custom", "Mystery", ""),
        ]
    );
    assert_eq!(
        reasons(&import),
        [(Some("Retired login"), SkipReason::InTrash)]
    );
    let items = &import.items;
    let login = &items[0];
    assert_eq!(login.vault.as_deref(), Some("Private"));
    assert_eq!(login.tags, ["Work", "Shared logins"]);
    let code = OtpUri::parse(text(login, "one-time password").unwrap()).unwrap();
    assert_eq!(code.secret().expose(), RFC);
    assert_eq!(code.account(), "Example");
    assert_eq!(kind(login, "one-time password"), Some(FieldKind::Totp));
    assert_eq!(kind(login, "password"), Some(FieldKind::Hidden));
    assert_eq!(kind(login, "form-token"), Some(FieldKind::Hidden));
    assert_eq!(text(login, "note"), Some("account note\nsecond line"));
    let websites: Vec<_> = login.item.websites().map(|field| field.name()).collect();
    assert_eq!(websites, ["url", "website-2"]);
    assert_eq!(
        login.item.field("recovery key").unwrap().section(),
        Some("Extras")
    );
    assert_eq!(kind(login, "support"), Some(FieldKind::Url));
    assert!(login.item.field("empty").is_none());
    assert_eq!(
        login.warnings,
        [
            Warning::NotCarried(Lost::Attachments),
            Warning::NotCarried(Lost::PasswordHistory),
            Warning::NotCarried(Lost::Favourite),
        ]
    );
    let card = &items[2];
    assert_eq!(card.vault.as_deref(), Some("Shared"));
    assert_eq!(kind(card, "number"), Some(FieldKind::Hidden));
    assert_eq!(kind(card, "verification number"), Some(FieldKind::Hidden));
    assert_eq!(text(card, "expiry date"), Some("2030-01"));
    assert_eq!(text(card, "type"), Some("visa"));
    let identity = &items[3];
    assert_eq!(text(identity, "birth date"), Some("2000-02-29"));
    assert_eq!(kind(identity, "birth date"), Some(FieldKind::Date));
    assert_eq!(
        text(identity, "address"),
        Some("2 Example Road\n00001 Sampleville\nCA\nus")
    );
    assert_eq!(kind(identity, "default phone"), Some(FieldKind::Phone));
    assert_eq!(text(identity, "email provider"), Some("Example Mail"));
    assert_eq!(
        identity.item.field("address").unwrap().section(),
        Some("Address")
    );
    let ssh = &items[4];
    assert_eq!(kind(ssh, "private key"), Some(FieldKind::Hidden));
    assert_eq!(text(ssh, "fingerprint"), Some("SHA256:synthetic"));
    assert_eq!(text(&items[5], "password"), Some("spare-pass-phrase"));
    assert_eq!(text(&items[6], "code"), Some("ABC-123"));
    assert!(import.ignored_columns.is_empty());
}

#[test]
fn keepass_kdbx4() {
    assert!(needs_password(&fixture("keepass.kdbx")));
    assert_eq!(
        parse(&fixture("keepass.kdbx"), None).err(),
        Some(ImportError::PasswordRequired)
    );
    assert_eq!(
        parse(&fixture("keepass.kdbx"), Some(b"not the password")).err(),
        Some(ImportError::WrongPassword)
    );
    let import = parse(&fixture("keepass.kdbx"), Some(PASSWORD)).unwrap();
    assert_eq!(import.format, Format::Kdbx);
    assert_eq!(
        summary(&import),
        [
            ("login", "Tray TOTP", "bob"),
            ("login", "With attachment", "carol"),
            ("login", "Example", "alice@example.com"),
            ("note", "Recovery codes", ""),
        ]
    );
    assert_eq!(
        reasons(&import),
        [(Some("Retired login"), SkipReason::InTrash)]
    );
    let items = &import.items;
    for imported in items {
        assert_eq!(imported.vault.as_deref(), Some("Synthetic vault"));
    }
    let tray = &items[0];
    assert_eq!(tray.folder, None);
    assert_eq!(otp(tray).secret().expose(), RFC);
    assert_eq!(otp(tray).account(), "bob");
    assert_eq!(text(tray, "TOTP Settings"), Some("30;6"));
    let attached = &items[1];
    assert_eq!(attached.warnings, [Warning::NotCarried(Lost::Attachments)]);
    let login = &items[2];
    assert_eq!(login.folder.as_deref(), Some("Work"));
    assert_eq!(login.tags, ["work", "shared"]);
    assert_eq!(otp(login).secret().expose(), RFC);
    assert_eq!(text(login, "url"), Some("https://example.com"));
    assert_eq!(text(login, "note"), Some("account note\nsecond line"));
    assert_eq!(kind(login, "password"), Some(FieldKind::Hidden));
    assert_eq!(kind(login, "API token"), Some(FieldKind::Hidden));
    assert_eq!(text(login, "Seat"), Some("12B"));
    assert!(login.warnings.is_empty());
    let note = &items[3];
    assert_eq!(note.folder.as_deref(), Some("Work/Build"));
    assert_eq!(
        text(note, "note"),
        Some("synthetic secure note\nsecond line")
    );
    assert!(import.ignored_columns.is_empty());
}
