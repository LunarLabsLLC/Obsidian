#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_import::parse;

fuzz_target!(|data: &[u8]| {
    if let Ok(import) = parse(data, None) {
        assert!(import.candidates.len() + import.skipped.len() <= obsidian_import::MAX_ITEMS);
        assert!(!import.format.is_encrypted());
    }
});
