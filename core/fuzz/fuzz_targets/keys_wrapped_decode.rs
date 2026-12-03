#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_keys::{ItemRecord, WrappedItemKey, WrappedVaultKey};

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => {
            if let Ok(wrapped) = WrappedVaultKey::from_cbor(bytes) {
                assert_eq!(wrapped.to_cbor(), bytes);
            }
        }
        1 => {
            if let Ok(wrapped) = WrappedItemKey::from_cbor(bytes) {
                assert_eq!(wrapped.to_cbor(), bytes);
            }
        }
        _ => {
            if let Ok(record) = ItemRecord::from_cbor(bytes) {
                assert_eq!(record.to_cbor(), bytes);
            }
        }
    }
});
