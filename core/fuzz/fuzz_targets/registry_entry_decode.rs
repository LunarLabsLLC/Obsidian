#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::decode_registry_entry;

fuzz_target!(|data: &[u8]| {
    decode_registry_entry(data);
});
