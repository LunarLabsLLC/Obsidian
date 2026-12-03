use std::collections::HashMap;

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
}
