#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::password_rules;

fuzz_target!(|data: &[u8]| {
    password_rules(data);
});
