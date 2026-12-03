use std::io::Write;

use obsidian_import::{Format, Import, ImportError, SkipReason, Warning, parse};
use obsidian_otp::{Algorithm, OtpKind, UriError};

const PASSWORD: &[u8] = b"correct horse battery staple";
const RFC: &[u8] = b"12345678901234567890";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn summary(import: &Import) -> Vec<(Option<&str>, &str)> {
    import
        .candidates
        .iter()
        .map(|candidate| (candidate.otp.issuer(), candidate.otp.account()))
        .collect()
}

fn reasons(import: &Import) -> Vec<(Option<&str>, SkipReason)> {
    import
        .skipped
        .iter()
        .map(|skipped| (skipped.source_name.as_deref(), skipped.reason))
        .collect()
}

fn assert_bitwarden_items(import: &Import) {
    assert_eq!(
        summary(import),
        [
            (Some("Example"), "alice@example.com"),
            (Some("Bare Secret"), "bob"),
            (Some("Sha256 Service"), "carol"),
            (Some("Counter Service"), "dave"),
            (Some("No Label"), "erin"),
            (Some("Example"), "alice@example.com"),
        ]
    );
    assert_eq!(import.candidates[0].otp.secret().expose(), RFC);
    let sha256 = &import.candidates[2].otp;
    assert_eq!(sha256.algorithm(), Algorithm::Sha256);
    assert_eq!(sha256.digits().get(), 8);
    assert!(matches!(sha256.kind(), OtpKind::Totp { period } if period.seconds() == 60));
    assert_eq!(
        import.candidates[3].otp.kind(),
        OtpKind::Hotp { counter: 42 }
    );
    assert_eq!(
        import.candidates[3].warnings,
        [Warning::HotpCounterMayBeBehind]
    );
    assert_eq!(
        reasons(import),
        [
            (Some("Steam"), SkipReason::SteamUnsupported),
            (
                Some("Broken"),
                SkipReason::InvalidOtp(UriError::InvalidSecret)
            ),
        ]
    );
}

#[test]
fn bitwarden_json() {
    let import = parse(&fixture("bitwarden.json"), None).unwrap();
    assert_eq!(import.format, Format::BitwardenJson);
    assert_bitwarden_items(&import);
    let org = parse(&fixture("bitwarden-org.json"), None).unwrap();
    assert_eq!(org.format, Format::BitwardenJson);
    assert_eq!(org.candidates.len(), 1);
}

#[test]
fn bitwarden_password_protected_pbkdf2_and_argon2() {
    for name in [
        "bitwarden-password-pbkdf2.json",
        "bitwarden-password-argon2.json",
    ] {
        let file = fixture(name);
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
        assert_bitwarden_items(&import);
    }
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
    assert_eq!(
        parse(&fixture("bitwarden-account-encrypted.json"), None).err(),
        Some(ImportError::AccountEncrypted)
    );
}

#[test]
fn bitwarden_csv() {
    let import = parse(&fixture("bitwarden.csv"), None).unwrap();
    assert_eq!(import.format, Format::BitwardenCsv);
    assert_eq!(
        summary(&import),
        [
            (Some("Example"), "alice@example.com"),
            (Some("Bare, Secret"), "bob"),
        ]
    );
    assert_eq!(
        reasons(&import),
        [(Some("Steam"), SkipReason::SteamUnsupported)]
    );
}

#[test]
fn bitwarden_authenticator_json_and_csv() {
    let json = parse(&fixture("bitwarden-authenticator.json"), None).unwrap();
    assert_eq!(json.format, Format::BitwardenAuthenticatorJson);
    assert_eq!(
        summary(&json),
        [
            (Some("Example"), "alice@example.com"),
            (Some("Issuer Only"), "Issuer Only"),
        ]
    );
    assert_eq!(json.candidates[1].otp.algorithm(), Algorithm::Sha512);
    assert_eq!(
        reasons(&json),
        [(Some("Steam"), SkipReason::SteamUnsupported)]
    );

    let csv = parse(&fixture("bitwarden-authenticator.csv"), None).unwrap();
    assert_eq!(csv.format, Format::BitwardenAuthenticatorCsv);
    assert_eq!(summary(&csv), [(Some("Example"), "alice@example.com")]);
    assert_eq!(
        reasons(&csv),
        [(Some("Steam"), SkipReason::SteamUnsupported)]
    );
}

#[test]
fn proton_authenticator_json_and_encrypted() {
    let plain = parse(&fixture("proton-authenticator.json"), None).unwrap();
    assert_eq!(plain.format, Format::ProtonAuthenticatorJson);
    let expected = [
        (Some("Example"), "alice@example.com"),
        (Some("Sha256 Service"), "carol"),
    ];
    assert_eq!(summary(&plain), expected);
    assert_eq!(
        reasons(&plain),
        [(Some("Steam"), SkipReason::SteamUnsupported)]
    );

    let file = fixture("proton-authenticator-encrypted.json");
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
    assert_eq!(summary(&encrypted), expected);
    assert!(matches!(
        encrypted.candidates[1].otp.kind(),
        OtpKind::Totp { period } if period.seconds() == 15
    ));
}

fn assert_proton_pass_items(import: &Import) {
    assert_eq!(
        summary(import),
        [
            (Some("Example"), "alice@example.com"),
            (Some("Placeholder"), "pat@example.com"),
            (Some("Bare"), "bare-user"),
            (Some("Custom"), "Backup"),
        ]
    );
    assert_eq!(
        reasons(import),
        [
            (
                Some("Custom Fields"),
                SkipReason::InvalidOtp(UriError::MissingQuery)
            ),
            (Some("Trashed"), SkipReason::InTrash),
            (Some("Steam"), SkipReason::SteamUnsupported),
        ]
    );
}

#[test]
fn proton_pass_zip_and_json() {
    let zip = parse(&fixture("proton-pass.zip"), None).unwrap();
    assert_eq!(zip.format, Format::ProtonPassZip);
    assert_proton_pass_items(&zip);
    let json = parse(&fixture("proton-pass.json"), None).unwrap();
    assert_eq!(json.format, Format::ProtonPassJson);
    assert_proton_pass_items(&json);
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
            (Some("Example"), "alice@example.com"),
            (Some("Bare"), "bare@example.com"),
        ]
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
