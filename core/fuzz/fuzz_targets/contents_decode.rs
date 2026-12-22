#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::{
    decode_backup_contents, decode_share_content, folder_round_trips, vault_meta_round_trips,
};

fuzz_target!(|data: &[u8]| {
    decode_backup_contents(data);
    decode_share_content(data);
    assert!(folder_round_trips(data));
    assert!(vault_meta_round_trips(data));
});
