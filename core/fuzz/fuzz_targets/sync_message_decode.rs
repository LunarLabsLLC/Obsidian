#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_sync::api::{
    AccountCreateRequest, AccountCreateResponse, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, HeadsResponse, MailboxCreateRequest, MailboxCreateResponse,
    MailboxReadResponse, RegistryAppendRequest, RegistryAppendResponse, RegistryResponse,
    ServerInfo, SignupMode, SnapshotPageResponse, SyncErrorBody, SyncErrorCode,
    SyncedDevicesResponse, UploadChunkRequest,
};
use obsidian_sync::link::{LinkCreateRequest, LinkList, LinkStatus, LinkViewRequest};
use obsidian_sync::pairing::{PairingPayload, PairingQr, SealedPairingPayload};
use obsidian_sync::proof::HttpMethod;
use obsidian_sync::{validate_htu, validate_server_url};
use obsidian_vault::Receipt;

macro_rules! round_trip {
    ($message:ty, $bytes:expr) => {
        if let Ok(message) = <$message>::from_cbor($bytes) {
            let encoded = message.to_cbor().expect("a decoded message encodes");
            assert_eq!(&encoded[..], $bytes);
        }
    };
    ($message:ty, $bytes:expr, receipt) => {
        if let Ok(message) = <$message>::from_cbor($bytes) {
            let _ = message.parsed_receipt();
            let encoded = message.to_cbor().expect("a decoded message encodes");
            assert_eq!(&encoded[..], $bytes);
        }
    };
    ($message:ty, $bytes:expr, infallible) => {
        if let Ok(message) = <$message>::from_cbor($bytes) {
            assert_eq!(&message.to_cbor()[..], $bytes);
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 26 {
        0 => round_trip!(ServerInfo, bytes),
        1 => round_trip!(AccountCreateRequest, bytes),
        2 => round_trip!(AccountCreateResponse, bytes, receipt),
        3 => round_trip!(RegistryResponse, bytes),
        4 => round_trip!(RegistryAppendRequest, bytes),
        5 => round_trip!(RegistryAppendResponse, bytes, receipt),
        6 => round_trip!(HeadsResponse, bytes, receipt),
        7 => round_trip!(CommitsReadResponse, bytes),
        8 => round_trip!(CommitWriteRequest, bytes),
        9 => round_trip!(UploadChunkRequest, bytes),
        10 => round_trip!(CommitWriteResponse, bytes, receipt),
        11 => round_trip!(SnapshotPageResponse, bytes, receipt),
        12 => round_trip!(MailboxCreateRequest, bytes),
        13 => round_trip!(MailboxCreateResponse, bytes, infallible),
        14 => round_trip!(MailboxReadResponse, bytes),
        15 => round_trip!(SyncErrorBody, bytes),
        16 => round_trip!(PairingQr, bytes),
        17 => round_trip!(PairingPayload, bytes),
        18 => round_trip!(SealedPairingPayload, bytes, infallible),
        19 => round_trip!(Receipt, bytes, infallible),
        21 => round_trip!(LinkCreateRequest, bytes),
        22 => round_trip!(LinkList, bytes),
        23 => round_trip!(LinkStatus, bytes, infallible),
        24 => round_trip!(LinkViewRequest, bytes, infallible),
        25 => round_trip!(SyncedDevicesResponse, bytes, infallible),
        _ => {
            let Ok(text) = std::str::from_utf8(bytes) else {
                return;
            };
            let _ = SignupMode::parse(text);
            let _ = SyncErrorCode::parse(text);
            let _ = HttpMethod::parse(text);
            let _ = validate_server_url(text);
            let _ = validate_htu(text);
        }
    }
});
