use obsidian_account::{AccountId, MAX_SERVER_URL_LEN, RecoveryKit, RecoveryKitError, SecretKey};
use obsidian_crypto::{RecoveryKey, RecoveryKeyError};

const ACCOUNT: AccountId = AccountId([0x0a; 16]);

fn kit(server: &str) -> Result<RecoveryKit, RecoveryKitError> {
    RecoveryKit::new(
        ACCOUNT,
        server,
        SecretKey::generate().unwrap(),
        RecoveryKey::generate().unwrap(),
    )
}

#[test]
fn a_generated_kit_round_trips_through_its_qr_payload() {
    let kit = kit("https://[::1]:8443/obsidian").unwrap();
    let payload = kit.qr_payload();
    let parsed = RecoveryKit::parse_qr_payload(&payload).unwrap();
    assert_eq!(parsed.account(), ACCOUNT);
    assert_eq!(parsed.server(), kit.server());
    assert_eq!(parsed.qr_payload(), payload);
    let (secret_key, recovery_key) = parsed.into_keys();
    assert_eq!(*secret_key.to_bytes(), *kit.secret_key().to_bytes());
    assert_eq!(recovery_key.encode(), kit.recovery_key().encode());
}

#[test]
fn only_plain_https_server_addresses_are_accepted() {
    let too_long = format!("https://{}", "a".repeat(MAX_SERVER_URL_LEN));
    for server in [
        "http://vault.example.com",
        "https://",
        "https:///path",
        "vault.example.com",
        "https://vault example.com",
        "https://vault.example.com?x=1",
        "https://vault.example.com#x",
        "https://user@vault.example.com",
        "https://vault.example.com/a&b",
        "https://vault.example.com/%41",
        "https://v\u{e9}ult.example.com",
        too_long.as_str(),
    ] {
        assert_eq!(
            kit(server).err(),
            Some(RecoveryKitError::InvalidServer),
            "{server}"
        );
    }
    for server in [
        "https://vault.example.com",
        "https://vault.example.com:8443/obsidian/",
        "https://10.0.0.2",
        "https://[fd00::2]:443",
    ] {
        assert!(kit(server).is_ok(), "{server}");
    }
}

#[test]
fn only_the_canonical_account_id_form_is_accepted_in_a_payload() {
    let payload = kit("https://vault.example.com").unwrap().qr_payload();
    let canonical = "0a".repeat(16);
    for typed in [
        canonical.to_uppercase(),
        format!("0A{}", &canonical[2..]),
        canonical
            .as_bytes()
            .chunks(4)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join(" "),
        canonical
            .as_bytes()
            .chunks(4)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join("-"),
        format!(" {canonical}"),
        canonical[..30].to_owned(),
    ] {
        let input = payload.replacen(canonical.as_str(), &typed, 1);
        assert_eq!(
            RecoveryKit::parse_qr_payload(&input).err(),
            Some(RecoveryKitError::Malformed),
            "{input}"
        );
    }
    assert!(RecoveryKit::parse_qr_payload(&payload).is_ok());
}

#[test]
fn a_payload_for_another_product_or_version_is_refused() {
    let payload = kit("https://vault.example.com").unwrap().qr_payload();
    for (input, expected) in [
        (
            payload.replacen("obsidian-kit:1?", "obsidian-kit:9?", 1),
            RecoveryKitError::UnsupportedVersion,
        ),
        (
            payload.replacen("obsidian-kit:1?", "", 1),
            RecoveryKitError::Malformed,
        ),
        (
            format!(" {}", payload.as_str()),
            RecoveryKitError::Malformed,
        ),
        (
            format!("{}\n", payload.as_str()),
            RecoveryKitError::RecoveryKey(RecoveryKeyError::InvalidCharacter),
        ),
        (String::new(), RecoveryKitError::Malformed),
    ] {
        assert_eq!(
            RecoveryKit::parse_qr_payload(&input).err(),
            Some(expected),
            "{input}"
        );
    }
}
