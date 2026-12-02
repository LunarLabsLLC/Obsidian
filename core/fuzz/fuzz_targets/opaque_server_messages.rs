#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use obsidian_account::{AccountId, OpaqueServer};

const ACCOUNT: AccountId = AccountId([0x0a; 16]);
const RECORD_LEN: usize = 192;

fn server() -> &'static OpaqueServer {
    static SERVER: OnceLock<OpaqueServer> = OnceLock::new();
    SERVER.get_or_init(OpaqueServer::generate)
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 => {
            let _ = server().registration_response(ACCOUNT, rest);
        }
        1 => {
            let _ = OpaqueServer::registration_record(rest);
        }
        2 => {
            if let Ok((login, _)) = server().start_login(ACCOUNT, None, rest) {
                assert!(login.finish(rest).is_err());
            }
        }
        3 => {
            let (record, request) = rest.split_at(rest.len().min(RECORD_LEN));
            let _ = server().start_login(ACCOUNT, Some(record), request);
        }
        _ => {
            if let Ok(parsed) = OpaqueServer::from_bytes(rest) {
                assert_eq!(parsed.to_bytes().as_slice(), rest);
            }
        }
    }
});
