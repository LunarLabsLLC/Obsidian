#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_account::{AccountId, SecretKey};

const ACCOUNT: AccountId = AccountId([0x0a; 16]);

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(key) = SecretKey::parse(text, ACCOUNT) else {
        return;
    };
    let encoded = key.encode(ACCOUNT);
    let reparsed = SecretKey::parse(&encoded, ACCOUNT).expect("canonical output parses");
    assert!(*reparsed.to_bytes() == *key.to_bytes());
    assert!(*reparsed.encode(ACCOUNT) == *encoded);
});
