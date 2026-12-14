#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_keys::{
    MembershipEntry, RekeyJob, ServiceAccountGrant, ServiceAccountPin, ShareGrant,
};

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 5 {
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
        2 => {
            if let Ok(entry) = MembershipEntry::from_cbor(bytes) {
                assert_eq!(entry.to_cbor(), bytes);
            }
        }
        3 => {
            if let Ok(grant) = ServiceAccountGrant::from_cbor(bytes) {
                assert_eq!(grant.to_cbor(), bytes);
            }
        }
        _ => {
            if let Ok(pin) = ServiceAccountPin::from_cbor(bytes) {
                assert_eq!(pin.to_cbor(), bytes);
            }
        }
    }
});
