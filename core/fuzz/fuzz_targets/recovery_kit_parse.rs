#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_account::RecoveryKit;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(kit) = RecoveryKit::parse_qr_payload(text) {
        assert!(kit.qr_payload().as_str() == text);
    }
});
