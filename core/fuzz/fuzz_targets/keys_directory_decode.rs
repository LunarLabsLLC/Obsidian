#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_keys::{DirectoryEntry, Pin};

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        if let Ok(entry) = DirectoryEntry::from_cbor(bytes) {
            assert_eq!(entry.to_cbor(), bytes);
        }
    } else if let Ok(pin) = Pin::from_cbor(bytes) {
        assert_eq!(pin.to_cbor(), bytes);
    }
});
