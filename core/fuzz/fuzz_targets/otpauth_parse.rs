#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_otp::OtpUri;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(parsed) = OtpUri::parse(text) else {
        return;
    };
    let canonical = parsed.to_uri();
    let reparsed = OtpUri::parse(&canonical).expect("canonical output parses");
    assert!(reparsed == parsed);
    assert!(reparsed.to_uri() == canonical);
});
