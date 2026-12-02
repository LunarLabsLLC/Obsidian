#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_generator::{MASTER_PASSWORD_POLICY, MAX_SCORE, PolicyViolation, score};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (password, inputs) = text.split_once('\n').unwrap_or((text, ""));
    let inputs: Vec<&str> = inputs.split('\n').collect();
    let estimated = score(password, &inputs);
    assert!(estimated <= MAX_SCORE);
    match MASTER_PASSWORD_POLICY.check(password, &inputs) {
        Ok(()) => assert!(estimated >= MASTER_PASSWORD_POLICY.min_score()),
        Err(PolicyViolation::TooWeak { score, .. }) => assert_eq!(score, estimated),
        Err(PolicyViolation::TooShort { .. }) => {
            assert!(password.chars().count() < MASTER_PASSWORD_POLICY.min_length());
        }
    }
});
