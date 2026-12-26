#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_keys::{
    EmergencyGrant, MembershipEntry, RekeyJob, ServiceAccountGrant, ServiceAccountPin,
    ServiceWrite, ShareGrant,
};

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 7 {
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
        4 => {
            if let Ok(pin) = ServiceAccountPin::from_cbor(bytes) {
                assert_eq!(pin.to_cbor(), bytes);
            }
        }
        5 => {
            if let Ok(write) = ServiceWrite::from_cbor(bytes) {
                assert_eq!(write.to_cbor(), bytes);
            }
        }
        _ => {
            if let Ok(grant) = EmergencyGrant::from_cbor(bytes) {
                assert_eq!(grant.to_cbor(), bytes);
            }
        }
    }
});
