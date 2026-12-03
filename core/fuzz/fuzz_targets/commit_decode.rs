#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::fuzzing::decode_commit;

fuzz_target!(|data: &[u8]| {
    decode_commit(data);
});
