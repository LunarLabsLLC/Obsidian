use std::time::{Duration, Instant};

use obsidian_generator::{
    MASTER_PASSWORD_POLICY, MAX_ESTIMATED_CHARS, PassphraseOptions, PasswordOptions,
    PasswordPolicy, PolicyViolation, passphrase, password, score,
};

#[test]
fn common_and_patterned_passwords_score_low() {
    for weak in [
        "password",
        "Password1",
        "qwertyuiop",
        "aaaaaaaaaaaa",
        "123456789012",
    ] {
        assert!(score(weak, &[]) <= 1, "{weak} scored {}", score(weak, &[]));
    }
}

#[test]
fn generated_secrets_score_four() {
    assert_eq!(
        score(&password(&PasswordOptions::default()).unwrap(), &[]),
        4
    );
    assert_eq!(
        score(&passphrase(&PassphraseOptions::default()).unwrap(), &[]),
        4
    );
}

#[test]
fn user_inputs_lower_the_score() {
    let candidate = "quillfeatherzanzibar";
    assert_eq!(score(candidate, &[]), 4);
    assert!(score(candidate, &["quillfeather", "zanzibar"]) <= 1);
}

#[test]
fn the_master_password_policy_matches_adr_0008() {
    assert_eq!(MASTER_PASSWORD_POLICY.min_length(), 12);
    assert_eq!(MASTER_PASSWORD_POLICY.min_score(), 3);
    assert_eq!(
        MASTER_PASSWORD_POLICY.check("short words", &[]),
        Err(PolicyViolation::TooShort { min_length: 12 })
    );
    assert!(matches!(
        MASTER_PASSWORD_POLICY.check("passwordpassword", &[]),
        Err(PolicyViolation::TooWeak { min_score: 3, .. })
    ));
    assert_eq!(
        MASTER_PASSWORD_POLICY.check("plush-ivory-cactus-mumble", &[]),
        Ok(())
    );
}

#[test]
fn there_are_no_composition_rules() {
    assert_eq!(
        MASTER_PASSWORD_POLICY.check("correct horse battery staple bonfire", &[]),
        Ok(())
    );
}

#[test]
fn length_counts_characters_not_bytes() {
    let policy = PasswordPolicy::new(12, 0).unwrap();
    assert!(policy.check("ééééééééééé", &[]).is_err());
    assert_eq!(policy.check("éééééééééééé", &[]), Ok(()));
}

#[test]
fn org_policies_validate_and_combine() {
    assert_eq!(PasswordPolicy::new(8, 5), None);
    let org = PasswordPolicy::new(16, 2).unwrap();
    let effective = org.strictest(MASTER_PASSWORD_POLICY);
    assert_eq!((effective.min_length(), effective.min_score()), (16, 3));
}

#[test]
fn very_long_input_is_estimated_on_a_bounded_prefix() {
    let long = "x7Q!".repeat(10_000);
    let started = Instant::now();
    let long_score = score(&long, &[]);
    assert!(started.elapsed() < Duration::from_secs(5));
    let prefix: String = long.chars().take(MAX_ESTIMATED_CHARS).collect();
    assert_eq!(long_score, score(&prefix, &[]));
}
