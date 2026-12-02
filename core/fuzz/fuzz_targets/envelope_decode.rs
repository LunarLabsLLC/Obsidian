#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::Envelope;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = Envelope::from_cbor(data) {
        assert_eq!(envelope.to_cbor(), data);
    }
});
