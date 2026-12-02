#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::unlock_mutated_store;

fuzz_target!(|data: &[u8]| {
    unlock_mutated_store(data);
});
