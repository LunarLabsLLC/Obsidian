use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use proptest::prelude::*;
use serde::Deserialize;

static_assertions::assert_not_impl_any!(Secret: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(OtpUri: std::fmt::Debug, std::fmt::Display);

#[derive(Deserialize)]
struct Vectors {
    valid: Vec<Valid>,
    invalid: Vec<Invalid>,
}

#[derive(Deserialize)]
struct Valid {
    uri: String,
    kind: String,
    period: Option<u32>,
    counter: Option<u64>,
    algorithm: String,
    digits: u8,
    issuer: Option<String>,
    account: String,
    secret_hex: String,
    canonical: String,
}

#[derive(Deserialize)]
struct Invalid {
    uri: String,
    error: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../../../../spec/vectors/otp/otpauth.json")).unwrap()
}

fn snake_case(name: &str) -> String {
    let mut out = String::new();
    for (index, character) in name.chars().enumerate() {
        if character.is_uppercase() && index > 0 {
            out.push('_');
        }
        out.push(character.to_ascii_lowercase());
    }
    out
}

#[test]
fn valid_vectors_parse_to_the_expected_entry() {
    for case in vectors().valid {
        let parsed =
            OtpUri::parse(&case.uri).unwrap_or_else(|error| panic!("{}: {error}", case.uri));
        let expected_kind = match case.kind.as_str() {
            "totp" => OtpKind::Totp {
                period: Period::new(case.period.unwrap()).unwrap(),
            },
            _ => OtpKind::Hotp {
                counter: case.counter.unwrap(),
            },
        };
        assert_eq!(parsed.kind(), expected_kind, "{}", case.uri);
        assert_eq!(
            parsed.algorithm(),
            Algorithm::from_name(&case.algorithm).unwrap()
        );
        assert_eq!(parsed.digits(), Digits::new(case.digits).unwrap());
        assert_eq!(parsed.issuer(), case.issuer.as_deref());
        assert_eq!(parsed.account(), case.account);
        assert!(
            *parsed.secret() == Secret::from_bytes(hex::decode(&case.secret_hex).unwrap()).unwrap()
        );
        assert_eq!(parsed.to_uri().as_str(), case.canonical);
        assert!(OtpUri::parse(&case.canonical).unwrap() == parsed);
    }
}

#[test]
fn invalid_vectors_are_rejected_with_the_expected_error() {
    for case in vectors().invalid {
        let error = OtpUri::parse(&case.uri)
            .err()
            .unwrap_or_else(|| panic!("accepted {}", case.uri));
        assert_eq!(
            snake_case(&format!("{error:?}")),
            case.error,
            "{}",
            case.uri
        );
    }
}

#[test]
fn errors_never_echo_the_input() {
    let uri = "otpauth://totp/a?secret=GEZDGNBVGY3TQOJQ&digits=99";
    let error = OtpUri::parse(uri).err().unwrap();
    for text in [format!("{error}"), format!("{error:?}")] {
        assert!(!text.contains("GEZDGNBVGY3TQOJQ"));
        assert!(!text.contains("99"));
    }
}

fn text() -> impl Strategy<Value = String> {
    "[^:\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]{1,64}".prop_filter("trimmed and within the limit", |text| {
        text.trim() == text
            && text.len() <= obsidian_otp::MAX_TEXT_LEN
            && !text.chars().any(obsidian_otp::is_invisible)
    })
}

proptest! {
    #[test]
    fn serialized_entries_parse_back_identically(
        secret in proptest::collection::vec(any::<u8>(), Secret::MIN_LEN..=Secret::MAX_LEN),
        is_totp in any::<bool>(),
        period in Period::MIN..=Period::MAX,
        counter in any::<u64>(),
        algorithm in 0usize..3,
        digits in Digits::MIN..=Digits::MAX,
        issuer in proptest::option::of(text()),
        account in text(),
    ) {
        let kind = if is_totp {
            OtpKind::Totp { period: Period::new(period).unwrap() }
        } else {
            OtpKind::Hotp { counter }
        };
        let entry = OtpUri::new(
            kind,
            Secret::from_bytes(secret).unwrap(),
            [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512][algorithm],
            Digits::new(digits).unwrap(),
            issuer,
            account,
        ).unwrap();
        let uri = entry.to_uri();
        prop_assert!(uri.len() <= obsidian_otp::MAX_URI_LEN);
        let parsed = OtpUri::parse(&uri);
        prop_assert!(parsed.as_ref().is_ok_and(|parsed| *parsed == entry));
        prop_assert!(parsed.unwrap().to_uri() == uri);
    }

    #[test]
    fn parsing_arbitrary_text_never_panics(input in "\\PC{0,512}") {
        let _ = OtpUri::parse(&input);
    }

    #[test]
    fn parsing_mutated_uris_never_panics(
        tail in "[A-Za-z0-9%:=&?/#._~-]{0,256}",
    ) {
        let _ = OtpUri::parse(&format!("otpauth://totp/{tail}"));
        let _ = OtpUri::parse(&format!("otpauth://hotp/a?secret=GEZDGNBVGY3TQOJQGEZA&{tail}"));
    }
}

#[test]
fn the_largest_accepted_entry_serializes_within_the_uri_limit() {
    let longest = "!".repeat(obsidian_otp::MAX_TEXT_LEN);
    let entry = OtpUri::new(
        OtpKind::Hotp { counter: u64::MAX },
        Secret::from_bytes(vec![0xff; Secret::MAX_LEN]).unwrap(),
        Algorithm::Sha512,
        Digits::new(Digits::MAX).unwrap(),
        Some(longest.clone()),
        longest,
    )
    .unwrap();
    let uri = entry.to_uri();
    assert!(uri.len() <= obsidian_otp::MAX_URI_LEN);
    assert!(OtpUri::parse(&uri).unwrap() == entry);
}

#[test]
fn a_short_import_with_long_text_round_trips() {
    let longest = "!".repeat(obsidian_otp::MAX_TEXT_LEN);
    let uri = format!("otpauth://totp/{longest}:{longest}?secret=GEZDGNBVGY3TQOJQ");
    let parsed = OtpUri::parse(&uri).unwrap();
    assert!(OtpUri::parse(&parsed.to_uri()).unwrap() == parsed);
}
