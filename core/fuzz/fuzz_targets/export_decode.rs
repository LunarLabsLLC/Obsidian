#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_import::fuzzing::{open_export_envelope, read_export_payload};

fuzz_target!(|data: &[u8]| {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        open_export_envelope(rest);
    } else {
        read_export_payload(rest);
    }
});
