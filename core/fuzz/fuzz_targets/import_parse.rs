#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_import::parse;

fuzz_target!(|data: &[u8]| {
    if let Ok(import) = parse(data, None) {
        assert!(import.items.len() + import.skipped.len() <= obsidian_import::MAX_ITEMS);
        assert!(!import.format.is_encrypted());
        for imported in &import.items {
            assert!(imported.item.to_cbor().is_ok());
        }
    }
});
