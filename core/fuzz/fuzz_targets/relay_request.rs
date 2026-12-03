#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use obsidian_sync::api::{AccountCreateRequest, CommitWriteRequest, RegistryAppendRequest};
use obsidian_vault::relay::{CommitWrite, RelayRegistry};

const NOW_MS: u64 = 1 << 62;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Some((len, rest)) = rest.split_first_chunk::<4>() else {
        return;
    };
    let len = u32::from_be_bytes(*len) as usize;
    if len > rest.len() {
        return;
    }
    let (account, request) = rest.split_at(len);
    let Ok(account) = AccountCreateRequest::from_cbor(account) else {
        return;
    };
    let Ok((mut registry, signer)) = RelayRegistry::register(&account.entries) else {
        return;
    };
    assert!(
        registry
            .devices()
            .any(|device| device.id == signer && device.active)
    );
    if selector % 2 == 0 {
        let Ok(append) = RegistryAppendRequest::from_cbor(request) else {
            return;
        };
        let (seq, _) = registry.head();
        if registry.append(&append.entries, &[]).is_ok() {
            assert_eq!(registry.head().0, seq + append.entries.len() as u64);
        }
    } else {
        let Ok(write) = CommitWriteRequest::from_cbor(request) else {
            return;
        };
        let stored = BTreeMap::new();
        let vaults: Vec<_> = registry.vaults().collect();
        for vault in vaults {
            let checked = CommitWrite {
                vault,
                head: None,
                stored: &stored,
                history: &write.history,
                commit: &write.commit,
                records: &write.records,
                now_ms: NOW_MS,
            }
            .check(&registry);
            if let Ok(accepted) = checked {
                assert_eq!(accepted.commits.len(), write.history.len() + 1);
                assert_eq!(accepted.records.len(), write.records.len());
            }
        }
    }
});
