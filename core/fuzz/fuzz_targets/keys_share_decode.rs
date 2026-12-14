#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_keys::{MembershipEntry, RekeyJob, ShareGrant};

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => {
            if let Ok(grant) = ShareGrant::from_cbor(bytes) {
                assert_eq!(grant.to_cbor(), bytes);
            }
        }
        1 => {
            if let Ok(job) = RekeyJob::from_cbor(bytes) {
                assert_eq!(job.to_cbor(), bytes);
            }
        }
        _ => {
            if let Ok(entry) = MembershipEntry::from_cbor(bytes) {
                assert_eq!(entry.to_cbor(), bytes);
            }
        }
    }
});
