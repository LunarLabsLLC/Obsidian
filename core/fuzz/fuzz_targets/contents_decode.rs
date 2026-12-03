#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::{decode_backup_contents, folder_round_trips};

fuzz_target!(|data: &[u8]| {
    decode_backup_contents(data);
    assert!(folder_round_trips(data));
});
