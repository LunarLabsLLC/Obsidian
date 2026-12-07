use std::io::Write;

use obsidian_import::{
    Format, Import, ImportError, ImportedItem, Lost, SkipReason, Warning, needs_password, parse,
};
use obsidian_model::FieldKind;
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
    let urls: Vec<_> = login
        .item
        .fields()
        .iter()
        .filter(|field| field.name() == "url")
        .filter_map(|field| field.as_text())
        .collect();
    assert_eq!(
        urls,
        [
            "https://intranet.example.com/login",
            "https://sso.example.com"
        ]
    );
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
