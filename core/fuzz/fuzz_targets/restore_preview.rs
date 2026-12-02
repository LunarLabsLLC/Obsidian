#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::preview_restore;

fuzz_target!(|data: &[u8]| {
    preview_restore(data);
});
