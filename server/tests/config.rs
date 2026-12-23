use std::collections::HashMap;
use std::time::Duration;

use obsidian_server::config::{BlobBackend, BreachSource, TwoStepMinimum};
use obsidian_server::state::{ENROLMENT_TTL_SECS, PENDING_CAPACITY};
use obsidian_server::{Config, ConfigError, SignupMode};

fn load(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
    let vars: HashMap<String, String> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    Config::from_lookup(|name| vars.get(name).cloned())
}

#[test]
fn defaults_are_closed_signup_no_trusted_proxies_and_sqlite_in_the_data_dir() {
    let config = load(&[("OBSIDIAN_PUBLIC_URL", "https://vault.example.com/")]).unwrap();
    assert_eq!(config.public_url, "https://vault.example.com");
    assert_eq!(config.listen.to_string(), "0.0.0.0:8080");
    assert_eq!(config.database_url, "sqlite:///data/obsidian.db?mode=rwc");
    assert_eq!(
        config.opaque_setup_file.to_str(),
        Some("/data/keys/opaque-server-setup")
    );
    assert_eq!(config.trusted_proxies, Default::default());
    assert_eq!(config.signup, SignupMode::Closed);
    assert_eq!(config.log_level, "info");
    assert!(
        matches!(&config.blobs, BlobBackend::Fs(path) if path.to_str() == Some("/data/attachments"))
    );
    assert_eq!(config.max_attachment_bytes, 100 * 1024 * 1024);
    assert_eq!(config.default_quota_bytes, 1024 * 1024 * 1024);
    assert_eq!(config.pending_capacity, PENDING_CAPACITY);
    assert_eq!(
        config.enrolment_ttl,
        Duration::from_secs(ENROLMENT_TTL_SECS)
    );
    assert!(config.smtp.is_none());
    assert_eq!(config.pinned_breach_source, None);
    assert_eq!(config.pinned_two_step_minimum, None);
    assert_eq!(config.hosted_keys_file, None);
}

#[test]
fn hosted_identity_needs_a_key_file_and_refuses_open_sign_up() {
    let url = ("OBSIDIAN_PUBLIC_URL", "https://vault.example.com");
    let keys = ("OBSIDIAN_HOSTED_KEYS_FILE", "/run/secrets/hosted-keys");
    let hosted = ("OBSIDIAN_IDENTITY", "hosted");
    for local in [
        vec![url, keys],
        vec![url, keys, ("OBSIDIAN_IDENTITY", "local")],
    ] {
        assert_eq!(load(&local).unwrap().hosted_keys_file, None);
    }
    assert_eq!(
        load(&[url, hosted, keys]).unwrap().hosted_keys_file,
        Some("/run/secrets/hosted-keys".into())
    );
    assert!(matches!(
        load(&[url, hosted]),
        Err(ConfigError::Missing("OBSIDIAN_HOSTED_KEYS_FILE"))
    ));
    assert!(matches!(
        load(&[url, hosted, keys, ("OBSIDIAN_SIGNUP_MODE", "open")]),
        Err(ConfigError::OpenHostedSignup)
    ));
    for value in ["Hosted", "", "moonstead"] {
        assert!(matches!(
            load(&[url, keys, ("OBSIDIAN_IDENTITY", value)]),
            Err(ConfigError::Invalid("OBSIDIAN_IDENTITY"))
        ));
    }
}

#[test]
fn the_environment_pins_the_breach_source_and_the_two_step_minimum() {
    let url = ("OBSIDIAN_PUBLIC_URL", "https://vault.example.com");
    for (value, expected) in [
        ("hibp", BreachSource::HaveIBeenPwned),
        ("off", BreachSource::Off),
        (
            "https://breach.example.com/",
            BreachSource::Mirror("https://breach.example.com".to_owned()),
        ),
    ] {
        let config = load(&[url, ("OBSIDIAN_BREACH_SOURCE", value)]).unwrap();
        assert_eq!(config.pinned_breach_source, Some(expected), "{value}");
    }
    let local = ("OBSIDIAN_PUBLIC_URL", "http://127.0.0.1:8080");
    let config = load(&[local, ("OBSIDIAN_BREACH_SOURCE", "http://127.0.0.1:9100")]).unwrap();
    assert_eq!(
        config.pinned_breach_source,
        Some(BreachSource::Mirror("http://127.0.0.1:9100".to_owned()))
    );
    for (value, expected) in [
        ("none", TwoStepMinimum::NotRequired),
        ("required", TwoStepMinimum::Required),
    ] {
        let config = load(&[url, ("OBSIDIAN_TWO_STEP_MINIMUM", value)]).unwrap();
        assert_eq!(config.pinned_two_step_minimum, Some(expected), "{value}");
    }
}

#[test]
fn smtp_and_s3_secrets_stay_out_of_debug_output() {
    let config = load(&[
        ("OBSIDIAN_PUBLIC_URL", "https://vault.example.com"),
        ("OBSIDIAN_BLOB_BACKEND", "s3"),
        ("OBSIDIAN_S3_ENDPOINT", "http://127.0.0.1:9000"),
        ("OBSIDIAN_S3_REGION", "us-east-1"),
        ("OBSIDIAN_S3_BUCKET", "obsidian"),
        ("OBSIDIAN_S3_ACCESS_KEY_ID", "access-canary"),
        ("OBSIDIAN_S3_SECRET_ACCESS_KEY", "secret-canary"),
        ("OBSIDIAN_SMTP_HOST", "mail.example.com"),
        ("OBSIDIAN_SMTP_FROM", "Obsidian <vault@example.com>"),
        ("OBSIDIAN_SMTP_USERNAME", "user-canary"),
        ("OBSIDIAN_SMTP_PASSWORD", "password-canary"),
    ])
    .unwrap();
    let smtp = config.smtp.as_ref().unwrap();
    assert_eq!(smtp.port, 587);
    assert!(smtp.require_tls);
    let shown = format!("{config:?}");
    for secret in [
        "access-canary",
        "secret-canary",
        "user-canary",
        "password-canary",
    ] {
        assert!(!shown.contains(secret), "{secret}");
    }
}

#[test]
fn invalid_or_unimplemented_settings_stop_the_start() {
    assert!(matches!(
        load(&[]),
        Err(ConfigError::Missing("OBSIDIAN_PUBLIC_URL"))
    ));
    let url = ("OBSIDIAN_PUBLIC_URL", "https://vault.example.com");
    for (pair, expected) in [
        (
            ("OBSIDIAN_PUBLIC_URL", "http://vault.example.com"),
            "OBSIDIAN_PUBLIC_URL",
        ),
        (("OBSIDIAN_LISTEN", "localhost"), "OBSIDIAN_LISTEN"),
        (
            ("OBSIDIAN_TRUSTED_PROXIES", "everyone"),
            "OBSIDIAN_TRUSTED_PROXIES",
        ),
        (("OBSIDIAN_SIGNUP_MODE", "maybe"), "OBSIDIAN_SIGNUP_MODE"),
        (("OBSIDIAN_LOG_LEVEL", "loud"), "OBSIDIAN_LOG_LEVEL"),
        (("OBSIDIAN_BLOB_BACKEND", "tape"), "OBSIDIAN_BLOB_BACKEND"),
        (
            ("OBSIDIAN_MAX_ATTACHMENT_MB", "0"),
            "OBSIDIAN_MAX_ATTACHMENT_MB",
        ),
        (
            ("OBSIDIAN_DEFAULT_QUOTA_MB", "lots"),
            "OBSIDIAN_DEFAULT_QUOTA_MB",
        ),
        (("OBSIDIAN_BREACH_SOURCE", "HIBP"), "OBSIDIAN_BREACH_SOURCE"),
        (
            ("OBSIDIAN_BREACH_SOURCE", "http://breach.example.com"),
            "OBSIDIAN_BREACH_SOURCE",
        ),
        (
            ("OBSIDIAN_BREACH_SOURCE", "https://user@breach.example.com"),
            "OBSIDIAN_BREACH_SOURCE",
        ),
        (
            ("OBSIDIAN_BREACH_SOURCE", "http://127.0.0.1:9100"),
            "OBSIDIAN_BREACH_SOURCE",
        ),
        (
            ("OBSIDIAN_BREACH_SOURCE", "http://localhost:9100"),
            "OBSIDIAN_BREACH_SOURCE",
        ),
        (
            ("OBSIDIAN_TWO_STEP_MINIMUM", "on"),
            "OBSIDIAN_TWO_STEP_MINIMUM",
        ),
    ] {
        assert!(
            matches!(load(&[url, pair]), Err(ConfigError::Invalid(name)) if name == expected),
            "{pair:?}"
        );
    }
    assert!(matches!(
        load(&[url, ("OBSIDIAN_SIGNUP_MODE", "invite")]),
        Err(ConfigError::InviteSignup)
    ));
    assert!(matches!(
        load(&[url, ("OBSIDIAN_BLOB_BACKEND", "s3")]),
        Err(ConfigError::Missing("OBSIDIAN_S3_ENDPOINT"))
    ));
    let smtp = ("OBSIDIAN_SMTP_HOST", "mail.example.com");
    assert!(matches!(
        load(&[url, smtp]),
        Err(ConfigError::Missing("OBSIDIAN_SMTP_FROM"))
    ));
    for (pair, expected) in [
        (
            ("OBSIDIAN_SMTP_FROM", "not an address"),
            "OBSIDIAN_SMTP_FROM",
        ),
        (
            ("OBSIDIAN_SMTP_USERNAME", "only-a-user"),
            "OBSIDIAN_SMTP_USERNAME",
        ),
        (("OBSIDIAN_SMTP_PORT", "smtp"), "OBSIDIAN_SMTP_PORT"),
        (
            ("OBSIDIAN_SMTP_REQUIRE_TLS", "maybe"),
            "OBSIDIAN_SMTP_REQUIRE_TLS",
        ),
    ] {
        let from = ("OBSIDIAN_SMTP_FROM", "vault@example.com");
        let pairs = if pair.0 == from.0 {
            vec![url, smtp, pair]
        } else {
            vec![url, smtp, from, pair]
        };
        assert!(
            matches!(load(&pairs), Err(ConfigError::Invalid(name)) if name == expected),
            "{pair:?}"
        );
    }
}
