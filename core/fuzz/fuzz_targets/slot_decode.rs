#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::decode_slot;

fuzz_target!(|data: &[u8]| {
    decode_slot(data);
});
