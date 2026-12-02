#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_account::RootKeySlot;

fuzz_target!(|data: &[u8]| {
    if let Ok(slot) = RootKeySlot::from_cbor(data) {
        assert_eq!(slot.to_cbor(), data);
    }
});
