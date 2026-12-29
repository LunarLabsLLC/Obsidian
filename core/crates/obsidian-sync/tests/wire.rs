use obsidian_crypto::{RecoveryId, RecoveryKey, SealingKey, SigningKey, SymmetricKey, sha256};
use obsidian_sync::{
    AccountCreateRequest, AccountCreateResponse, BreachSource, CommitWriteRequest,
    CommitWriteResponse, CommitsReadResponse, CounterDrift, HeadRef, HeadsResponse, HttpMethod,
    JTI_LEN, MAX_ENVELOPE_WIRE_LEN, MAX_INVITE_LEN, MAX_MAILBOX_BLOB_LEN,
    MAX_REGISTRY_BATCH_ENTRIES, MAX_URL_LEN, MailboxCreateRequest, MailboxCreateResponse,
    MailboxKind, MailboxReadResponse, PAIRING_OFFLINE_SERVER, PROOF_CLOCK_WINDOW_SECS,
    PairingPayload, PairingQr, ReceiptVault, RecoveryProof, RegistryAppendRequest,
    RegistryAppendResponse, RegistryResponse, RequestProof, SealedPairingPayload, ServerInfo,
    ServerLimits, ServerReceipt, SignupMode, SnapshotPageResponse, SyncError, SyncErrorBody,
    SyncErrorCode, VaultHead, VaultPin, WireRecord, WireRecordState, cbor, check_proof_window,
    counter_drift, pairing_verification_code, validate_htu, validate_server_url,
};
use obsidian_vault::{
    AccountId, DeviceId, ID_LEN, ItemId, MAX_ENTRY_LEN, MAX_REGISTRY_ENTRIES, MAX_SIGN_UP_BYTES,
    SIGN_UP_RESERVED_ENTRIES, VaultId,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

static_assertions::assert_not_impl_any!(PairingQr: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(PairingPayload: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RecoveryProof: std::fmt::Debug, std::fmt::Display);

const SERVER: &str = "https://sync.example.com/obsidian";
const ACCOUNT: AccountId = AccountId([0x0a; ID_LEN]);
const DEVICE: DeviceId = DeviceId([0x44; ID_LEN]);
const VAULT_A: VaultId = VaultId([0xa0; ID_LEN]);
const VAULT_B: VaultId = VaultId([0xa3; ID_LEN]);
const ITEM_A: ItemId = ItemId([0x11; ID_LEN]);
const ITEM_B: ItemId = ItemId([0x22; ID_LEN]);

fn signing_key(byte: u8) -> SigningKey {
    SigningKey::from_seed(SymmetricKey::from_bytes([byte; 32]))
}

fn sealing_key(byte: u8) -> SealingKey {
    SealingKey::from_seed(&SymmetricKey::from_bytes([byte; 32])).unwrap()
}

fn sample_receipt(key: &SigningKey) -> ServerReceipt {
    ServerReceipt::sign(
        key,
        SERVER,
        ACCOUNT,
        DEVICE,
        [0x7c; JTI_LEN],
        1_700_000_000_000,
        (13, [0x93; 32]),
        vec![
            ReceiptVault {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
                counter: 2,
            },
            ReceiptVault {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
                counter: 7,
            },
        ],
    )
    .unwrap()
}

#[test]
fn maintenance_status_rejects_invalid_wire() {
    use obsidian_sync::MaintenanceStatus;

    for bytes in [
        b"\xa1genabled\xf4".as_slice(),
        b"\xa2fbanner\x40genabled\xf4",
        b"\xa2fbanner`genabled\x00",
        b"\xa3ax\xf4fbanner`genabled\xf4",
        b"\xa2fbanner`genabled",
    ] {
        assert_eq!(
            MaintenanceStatus::from_cbor(bytes),
            Err(SyncError::Malformed)
        );
    }
    for bytes in [
        b"\xa2genabled\xf4fbanner`".as_slice(),
        b"\xa3fbanner`fbanner`genabled\xf4",
        b"\xa2fbanner`genabled\xf4\xf4",
    ] {
        assert_eq!(
            MaintenanceStatus::from_cbor(bytes),
            Err(SyncError::NonCanonical)
        );
    }
    let mut status = MaintenanceStatus {
        banner: "a".repeat(4096 - 20),
        enabled: true,
    };
    let bytes = cbor::encode(&status);
    assert_eq!(bytes.len(), 4096);
    assert_eq!(MaintenanceStatus::from_cbor(&bytes), Ok(status.clone()));
    status.banner.push('a');
    assert_eq!(
        MaintenanceStatus::from_cbor(&cbor::encode(&status)),
        Err(SyncError::TooLarge)
    );
}

#[test]
fn server_url_and_htu_validation_rules() {
    for valid in [
        "https://sync.example.com",
        "https://sync.example.com/obsidian",
        "https://sync.example.com:8443/obsidian",
        "https://[::1]/obsidian",
        "https://[2001:db8::1]/obsidian",
        "https://[2001:db8::1]:8443/obsidian",
        "http://127.0.0.1:8080",
        "http://localhost:41234/obsidian",
        "http://[::1]:9000",
    ] {
        validate_server_url(valid).unwrap();
        validate_htu(valid).unwrap();
    }

    for htu_only in [
        "https://sync.example.com/obsidian/v1/registry?after=5",
        "https://sync.example.com/obsidian/v1/vaults/aa/snapshot?page=abc&limit=100",
        "https://sync.example.com?after=0",
    ] {
        assert_eq!(
            validate_server_url(htu_only).err(),
            Some(SyncError::InvalidField)
        );
        validate_htu(htu_only).unwrap();
    }

    let oversized = format!("https://sync.example.com/{}", "a".repeat(MAX_URL_LEN));
    for bad in [
        "local",
        "offline",
        "http://sync.example.com/obsidian",
        "http://127.0.0.2:8080",
        "http://localhost.example.com",
        "http://[::2]:8080",
        "http://10.0.0.1",
        "ftp://127.0.0.1",
        "https://",
        "https:///path",
        "https://?after=1",
        "https://user@sync.example.com/obsidian",
        "https://user:pass@sync.example.com/obsidian?after=1",
        "https://sync.example.com/obsidian#frag",
        "https://sync.example.com/obsidian?x=1#frag",
        "https://sync.example.com/a b",
        "https://sync.example.com/a\tb",
        "https://sync.example.com/a\nb",
        "https://sync.example.com/a\x00b",
        "https://sync.example.com:/obsidian",
        "https://sync.example.com:0/obsidian",
        "https://sync.example.com:080/obsidian",
        "https://sync.example.com:00443/obsidian",
        "https://sync.example.com:70000/obsidian",
        "https://sync.example.com:abc/obsidian",
        "https://:443/obsidian",
        "https://[2001:db8::1/obsidian",
        "https://[]/obsidian",
        "https://[not-ipv6!]/obsidian",
        "https://[2001:db8::1%eth0]/obsidian",
        "https://[2001:db8::1]bad/obsidian",
        "https://host]/obsidian",
        "https://evil.com\\sync.example.com/obsidian",
        "https://sync.example.com\\foo/bar@baz",
        "https://sync.example.com/obsidian\\path",
        "https://sync.example.com/obsidian\u{202e}x",
        "https://sync.example.com/obsidian\u{00a0}x",
        "https://../obsidian",
        oversized.as_str(),
    ] {
        assert_eq!(
            validate_server_url(bad).err(),
            Some(SyncError::InvalidField),
            "{bad}"
        );
        assert_eq!(
            validate_htu(bad).err(),
            Some(SyncError::InvalidField),
            "{bad}"
        );
    }
}

#[test]
fn request_and_recovery_proofs_enforce_binding_window_and_base64url() {
    let key = signing_key(0x21);
    let other = signing_key(0x22);
    let url = "https://sync.example.com/obsidian/v1/registry?after=5";
    let body = b"";
    let iat = 1_700_000_000;
    let proof = RequestProof::sign(
        &key,
        HttpMethod::Get,
        url,
        iat,
        [0x55; JTI_LEN],
        body,
        ACCOUNT,
        DEVICE,
    )
    .unwrap();
    let header = proof.to_header();
    let parsed = RequestProof::from_header(&header).unwrap();
    assert_eq!(parsed, proof);
    parsed
        .verify(
            &key.verifying_key(),
            HttpMethod::Get,
            url,
            body,
            ACCOUNT,
            DEVICE,
            iat,
        )
        .unwrap();
    parsed
        .verify(
            &key.verifying_key(),
            HttpMethod::Get,
            url,
            body,
            ACCOUNT,
            DEVICE,
            iat + PROOF_CLOCK_WINDOW_SECS,
        )
        .unwrap();
    parsed
        .verify(
            &key.verifying_key(),
            HttpMethod::Get,
            url,
            body,
            ACCOUNT,
            DEVICE,
            iat - PROOF_CLOCK_WINDOW_SECS,
        )
        .unwrap();
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat + PROOF_CLOCK_WINDOW_SECS + 1,
            )
            .err(),
        Some(SyncError::Expired)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat - PROOF_CLOCK_WINDOW_SECS - 1,
            )
            .err(),
        Some(SyncError::Expired)
    );
    assert_eq!(
        parsed
            .verify(
                &other.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat
            )
            .err(),
        Some(SyncError::Tampered)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Post,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                "https://sync.example.com/obsidian/v1/registry?after=6",
                body,
                ACCOUNT,
                DEVICE,
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                b"x",
                ACCOUNT,
                DEVICE,
                iat
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                AccountId([0x0b; ID_LEN]),
                DEVICE,
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DeviceId([0x45; ID_LEN]),
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );

    let (body_b64, sig_b64) = header.split_once('.').unwrap();
    let padded = format!("{body_b64}.{sig_b64}==");
    assert_eq!(
        RequestProof::from_header(&padded).err(),
        Some(SyncError::Malformed)
    );
    let mut non_canonical_sig = sig_b64.as_bytes().to_vec();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = non_canonical_sig.last_mut().unwrap();
    let index = alphabet.iter().position(|ch| ch == last).unwrap();
    *last = alphabet[index ^ 1];
    let bad_trailing = format!(
        "{body_b64}.{}",
        std::str::from_utf8(&non_canonical_sig).unwrap()
    );
    assert_eq!(
        RequestProof::from_header(&bad_trailing).err(),
        Some(SyncError::Malformed)
    );
    assert_eq!(
        RequestProof::from_header(&format!("{header}.extra")).err(),
        Some(SyncError::Malformed)
    );
    assert_eq!(check_proof_window(100, 160), Ok(()));
    assert_eq!(check_proof_window(100, 161), Err(SyncError::Expired));

    let rk = RecoveryKey::from_key(SymmetricKey::from_bytes([0x61; 32]));
    let recovery_id = rk.recovery_id();
    let recovery_sign = rk.signing_key();
    let claim_url = "https://sync.example.com/obsidian/v1/recovery/claim";
    let rec = RecoveryProof::sign(
        &recovery_sign,
        HttpMethod::Post,
        claim_url,
        iat,
        [0x66; JTI_LEN],
        b"claim",
        recovery_id,
    )
    .unwrap();
    let rec_parsed = RecoveryProof::from_header(&rec.to_header()).unwrap();
    assert!(rec_parsed.recovery_id() == recovery_id);
    rec_parsed
        .verify(
            &recovery_sign.verifying_key(),
            HttpMethod::Post,
            claim_url,
            b"claim",
            recovery_id,
            iat,
        )
        .unwrap();
    assert_eq!(
        rec_parsed
            .verify(
                &recovery_sign.verifying_key(),
                HttpMethod::Post,
                claim_url,
                b"claim",
                RecoveryId::from_bytes([0x99; 32]),
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );
}

#[test]
fn server_receipt_is_reexported_and_verified() {
    let key = signing_key(0x71);
    let receipt = sample_receipt(&key);
    let decoded = ServerReceipt::from_cbor(&receipt.to_cbor()).unwrap();
    decoded
        .verify_for_pin(SERVER, &key.verifying_key(), ACCOUNT)
        .unwrap();
    assert_eq!(counter_drift(2, 2), None);
    assert_eq!(counter_drift(1, 2), Some(CounterDrift::RolledBack));
    assert_eq!(counter_drift(3, 2), Some(CounterDrift::Disputed));
}

#[test]
fn api_messages_round_trip_and_enforce_caps() {
    let receipt_key = signing_key(0x71);
    let receipt_bytes = sample_receipt(&receipt_key).to_cbor();

    let info = ServerInfo {
        identity: obsidian_sync::AccountIdentity::Local,
        versions: vec![1],
        pairing_commit_reveal: true,
        signup_mode: SignupMode::Invite,
        receipt_key: receipt_key.verifying_key(),
        limits: ServerLimits::default(),
        breach_source: None,
    };
    assert_eq!(
        ServerInfo::from_cbor(&info.to_cbor().unwrap()).unwrap(),
        info
    );
    for pinned in [
        BreachSource::Off,
        BreachSource::HaveIBeenPwned,
        BreachSource::Mirror("https://breach.example.com".to_owned()),
    ] {
        let mut pinned_info = info.clone();
        pinned_info.breach_source = Some(pinned.clone());
        let bytes = pinned_info.to_cbor().unwrap();
        assert_eq!(ServerInfo::from_cbor(&bytes).unwrap(), pinned_info);
        assert_eq!(
            BreachSource::parse(pinned.as_str()).unwrap(),
            pinned,
            "{}",
            pinned.as_str()
        );
    }
    let mut hosted = info.clone();
    hosted.identity = obsidian_sync::AccountIdentity::Hosted;
    let bytes = hosted.to_cbor().unwrap();
    assert_eq!(ServerInfo::from_cbor(&bytes).unwrap(), hosted);
    assert!(bytes.windows(8).any(|window| window == b"identity"));
    let local = info.to_cbor().unwrap();
    assert!(!local.windows(8).any(|window| window == b"identity"));
    let at = bytes
        .windows(6)
        .position(|window| window == b"hosted")
        .unwrap();
    let mut other = bytes.clone();
    other[at..at + 6].copy_from_slice(b"shared");
    assert_eq!(
        ServerInfo::from_cbor(&other).err(),
        Some(SyncError::InvalidField)
    );
    let mut unusable = info.clone();
    unusable.breach_source = Some(BreachSource::Mirror("breach.example.com".to_owned()));
    assert_eq!(unusable.to_cbor().err(), Some(SyncError::InvalidField));
    assert_eq!(
        BreachSource::parse("http://breach.example.com").err(),
        Some(SyncError::InvalidField)
    );

    let create = AccountCreateRequest {
        entries: vec![vec![0xa1, 0x61, 0x61, 0x01]],
        invite: Some(vec![0xab; MAX_INVITE_LEN]),
        restored_vault_keyring: false,
    };
    assert_eq!(
        AccountCreateRequest::from_cbor(&create.to_cbor().unwrap()).unwrap(),
        create
    );
    let create_modern = AccountCreateRequest {
        entries: vec![vec![0xa1, 0x61, 0x61, 0x01]],
        invite: None,
        restored_vault_keyring: true,
    };
    assert_eq!(
        AccountCreateRequest::from_cbor(&create_modern.to_cbor().unwrap()).unwrap(),
        create_modern
    );
    assert_eq!(
        AccountCreateRequest {
            entries: vec![vec![1]],
            invite: Some(vec![]),
            restored_vault_keyring: false,
        }
        .to_cbor()
        .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        AccountCreateRequest {
            entries: vec![vec![1]],
            invite: Some(vec![0xab; MAX_INVITE_LEN + 1]),
            restored_vault_keyring: false,
        }
        .to_cbor()
        .err(),
        Some(SyncError::TooLarge)
    );

    let create_with = |entries| AccountCreateRequest {
        entries: vec![vec![1]; entries],
        ..create_modern.clone()
    };
    let longest = create_with(MAX_REGISTRY_ENTRIES);
    assert_eq!(
        AccountCreateRequest::from_cbor(&longest.to_cbor().unwrap()).unwrap(),
        longest
    );
    assert_eq!(
        create_with(MAX_REGISTRY_ENTRIES + 1).to_cbor().err(),
        Some(SyncError::TooLarge)
    );

    let mut fullest =
        vec![
            vec![1; MAX_SIGN_UP_BYTES / (MAX_REGISTRY_ENTRIES - SIGN_UP_RESERVED_ENTRIES) + 1];
            MAX_REGISTRY_ENTRIES - SIGN_UP_RESERVED_ENTRIES
        ];
    fullest.extend([vec![1; MAX_ENTRY_LEN], vec![1; MAX_ENTRY_LEN]]);
    let fullest = AccountCreateRequest {
        entries: fullest,
        invite: Some(vec![1; MAX_INVITE_LEN]),
        ..create_modern.clone()
    };
    assert!(fullest.to_cbor().is_ok());

    let create_resp = AccountCreateResponse {
        receipt: receipt_bytes.clone(),
    };
    let decoded_resp = AccountCreateResponse::from_cbor(&create_resp.to_cbor().unwrap()).unwrap();
    assert_eq!(decoded_resp, create_resp);
    decoded_resp
        .parsed_receipt()
        .unwrap()
        .verify_for_pin(SERVER, &receipt_key.verifying_key(), ACCOUNT)
        .unwrap();

    let reg_resp = RegistryResponse {
        entries: vec![vec![1, 2, 3]],
        receipt: Some(receipt_bytes.clone()),
    };
    assert_eq!(
        RegistryResponse::from_cbor(&reg_resp.to_cbor().unwrap()).unwrap(),
        reg_resp
    );

    let reg_append = RegistryAppendRequest {
        entries: vec![vec![1, 2, 3]],
        deleted: Vec::new(),
    };
    assert_eq!(
        RegistryAppendRequest::from_cbor(&reg_append.to_cbor().unwrap()).unwrap(),
        reg_append
    );
    let append_with = |entries| RegistryAppendRequest {
        entries: vec![vec![1]; entries],
        deleted: Vec::new(),
    };
    assert!(append_with(MAX_REGISTRY_BATCH_ENTRIES).to_cbor().is_ok());
    assert_eq!(
        append_with(MAX_REGISTRY_BATCH_ENTRIES + 1).to_cbor().err(),
        Some(SyncError::TooLarge)
    );
    let reg_append_resp = RegistryAppendResponse {
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        RegistryAppendResponse::from_cbor(&reg_append_resp.to_cbor().unwrap()).unwrap(),
        reg_append_resp
    );

    let heads = HeadsResponse {
        registry: HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vaults: vec![
            VaultHead {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
                counter: 2,
            },
            VaultHead {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
                counter: 7,
            },
        ],
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        HeadsResponse::from_cbor(&heads.to_cbor().unwrap()).unwrap(),
        heads
    );

    let records = vec![
        WireRecord {
            item: ITEM_A,
            version: 2,
            state: WireRecordState::Live {
                envelope: vec![0xee; 256],
                wrapped_key: vec![0xdd; 64],
            },
        },
        WireRecord {
            item: ITEM_B,
            version: 3,
            state: WireRecordState::Deleted,
        },
    ];
    let commits_read = CommitsReadResponse {
        commits: vec![vec![0xaa, 0xbb]],
        records: records.clone(),
        receipt: Some(receipt_bytes.clone()),
    };
    assert_eq!(
        CommitsReadResponse::from_cbor(&commits_read.to_cbor().unwrap()).unwrap(),
        commits_read
    );

    let commit_write = CommitWriteRequest {
        history: Vec::new(),
        commit: vec![0xcc, 0xdd],
        records: records.clone(),
        upload: None,
        registry: Vec::new(),
    };
    assert_eq!(
        CommitWriteRequest::from_cbor(&commit_write.to_cbor().unwrap()).unwrap(),
        commit_write
    );
    let commit_write_staged = CommitWriteRequest {
        history: Vec::new(),
        commit: vec![0xcc, 0xdd],
        records: vec![],
        upload: Some([0x77; ID_LEN]),
        registry: Vec::new(),
    };
    assert_eq!(
        CommitWriteRequest::from_cbor(&commit_write_staged.to_cbor().unwrap()).unwrap(),
        commit_write_staged
    );
    assert_eq!(
        CommitWriteRequest {
            history: Vec::new(),
            commit: vec![0xcc],
            records: records.clone(),
            upload: Some([0x77; ID_LEN]),
            registry: Vec::new(),
        }
        .to_cbor()
        .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        CommitWriteRequest {
            history: Vec::new(),
            commit: vec![0xcc],
            records: vec![WireRecord {
                item: ITEM_A,
                version: 1,
                state: WireRecordState::Live {
                    envelope: vec![0xee; MAX_ENVELOPE_WIRE_LEN + 1],
                    wrapped_key: vec![0xdd; 64],
                },
            }],
            upload: None,
            registry: Vec::new(),
        }
        .to_cbor()
        .err(),
        Some(SyncError::TooLarge)
    );

    let commit_write_resp = CommitWriteResponse {
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        CommitWriteResponse::from_cbor(&commit_write_resp.to_cbor().unwrap()).unwrap(),
        commit_write_resp
    );

    let err_moved = SyncErrorBody::head_moved(HeadRef {
        seq: 9,
        hash: [0x55; 32],
    });
    assert_eq!(
        SyncErrorBody::from_cbor(&err_moved.to_cbor().unwrap()).unwrap(),
        err_moved
    );

    let snap = SnapshotPageResponse {
        commit: vec![0x01, 0x02],
        records,
        next_page: Some("cursor-001".to_owned()),
        receipt: receipt_bytes,
    };
    assert_eq!(
        SnapshotPageResponse::from_cbor(&snap.to_cbor().unwrap()).unwrap(),
        snap
    );

    let mb_pair = MailboxCreateRequest {
        kind: MailboxKind::Pairing {
            id: [0x12; ID_LEN],
            read_secret_hash: sha256(b"secret"),
        },
        blob: vec![0xaa; 128],
    };
    assert_eq!(
        MailboxCreateRequest::from_cbor(&mb_pair.to_cbor().unwrap()).unwrap(),
        mb_pair
    );
    let mb_rot = MailboxCreateRequest {
        kind: MailboxKind::Rotation { device: DEVICE },
        blob: vec![0xbb; MAX_MAILBOX_BLOB_LEN],
    };
    assert_eq!(
        MailboxCreateRequest::from_cbor(&mb_rot.to_cbor().unwrap()).unwrap(),
        mb_rot
    );
    assert_eq!(
        MailboxCreateRequest {
            kind: MailboxKind::Rotation { device: DEVICE },
            blob: vec![0xbb; MAX_MAILBOX_BLOB_LEN + 1],
        }
        .to_cbor()
        .err(),
        Some(SyncError::TooLarge)
    );
    let mb_resp = MailboxCreateResponse {
        id: [0x12; ID_LEN],
        expires_at: Some(1_700_000_600_000),
    };
    assert_eq!(
        MailboxCreateResponse::from_cbor(&mb_resp.to_cbor()).unwrap(),
        mb_resp
    );
    let mb_read = MailboxReadResponse {
        blob: vec![0xfe; 48],
    };
    assert_eq!(
        MailboxReadResponse::from_cbor(&mb_read.to_cbor().unwrap()).unwrap(),
        mb_read
    );

    let err_body = SyncErrorBody {
        error: SyncErrorCode::AccountGone,
        head: None,
        retry_after: None,
    };
    assert_eq!(
        SyncErrorBody::from_cbor(&err_body.to_cbor().unwrap()).unwrap(),
        err_body
    );
    let err_blocked = SyncErrorBody {
        error: SyncErrorCode::AccountBlocked,
        head: None,
        retry_after: None,
    };
    assert_eq!(
        SyncErrorBody::from_cbor(&err_blocked.to_cbor().unwrap()).unwrap(),
        err_blocked
    );
    for error in [
        SyncErrorCode::PlanLimitAliases,
        SyncErrorCode::PlanLimitAttachmentTotal,
        SyncErrorCode::PlanLimitAttachmentFile,
        SyncErrorCode::PlanLimitTeamHosting,
    ] {
        let body = SyncErrorBody {
            error,
            head: None,
            retry_after: None,
        };
        assert_eq!(
            SyncErrorBody::from_cbor(&body.to_cbor().unwrap()).unwrap(),
            body
        );
    }
    let err_rate = SyncErrorBody {
        error: SyncErrorCode::RateLimited,
        head: None,
        retry_after: Some(30),
    };
    assert_eq!(
        SyncErrorBody::from_cbor(&err_rate.to_cbor().unwrap()).unwrap(),
        err_rate
    );
}

#[test]
fn pairing_qr_code_and_hpke_seal_round_trip_and_bind_transcript() {
    let dek = sealing_key(0x41);
    let other_dek = sealing_key(0x42);
    let dsk = signing_key(0x43);
    let receipt_key = signing_key(0x71);
    let qr = PairingQr::new(
        [0x88; ID_LEN],
        Zeroizing::new([0x99; 32]),
        dek.public_key(),
        dsk.verifying_key(),
        SERVER.to_owned(),
        1_700_000_600_000,
        obsidian_sync::pairing_commitment(&[0x91; 32]),
    )
    .unwrap();
    let encoded_qr = qr.to_cbor().unwrap();
    let decoded_qr = PairingQr::from_cbor(encoded_qr.as_slice()).unwrap();
    assert_eq!(decoded_qr.pairing_id(), qr.pairing_id());
    assert_eq!(decoded_qr.read_secret_hash(), sha256(&[0x99; 32]));
    assert_eq!(decoded_qr.dek_pub(), qr.dek_pub());
    assert_eq!(decoded_qr.dsk_pub(), qr.dsk_pub());
    assert_eq!(decoded_qr.server(), qr.server());
    assert_eq!(decoded_qr.expiry(), qr.expiry());
    assert_eq!(
        decoded_qr.to_cbor().unwrap().as_slice(),
        encoded_qr.as_slice()
    );

    assert_eq!(decoded_qr.commit(), qr.commit());
    assert_eq!(qr.commit(), obsidian_sync::pairing_commitment(&[0x91; 32]));
    assert_eq!(
        pairing_verification_code(&qr, &[0x90; 32], &[0x92; 32]).err(),
        Some(SyncError::Tampered)
    );
    assert_eq!(
        pairing_verification_code(&qr, &[0x91; 32], &[]).err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        pairing_verification_code(&qr, &[0x91; 32], &[0x92; 257]).err(),
        Some(SyncError::TooLarge)
    );
    assert_ne!(
        pairing_verification_code(&qr, &[0x91; 32], &[0x92; 32]).unwrap(),
        pairing_verification_code(&qr, &[0x91; 32], &[0x93; 32]).unwrap()
    );
    let code = pairing_verification_code(&qr, &[0x91; 32], &[0x92; 32]).unwrap();
    assert!(code.as_u32() < 1_000_000);
    assert_eq!(code.formatted().len(), 7);
    assert_eq!(code.to_string(), code.formatted());

    let offline = PairingQr::new(
        [0x88; ID_LEN],
        Zeroizing::new([0x99; 32]),
        dek.public_key(),
        dsk.verifying_key(),
        PAIRING_OFFLINE_SERVER.to_owned(),
        1_700_000_600_000,
        obsidian_sync::pairing_commitment(&[0x91; 32]),
    )
    .unwrap();
    assert_ne!(
        pairing_verification_code(&offline, &[0x91; 32], &[0x92; 32]).unwrap(),
        pairing_verification_code(&qr, &[0x91; 32], &[0x92; 32]).unwrap()
    );

    let payload = PairingPayload::new(
        Zeroizing::new([0x55; 32]),
        2,
        ACCOUNT,
        HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vec![VaultPin {
            vault: VAULT_A,
            seq: 4,
            hash: [0x91; 32],
        }],
        vec![sample_receipt(&receipt_key).to_cbor()],
    )
    .unwrap();
    let sealed = SealedPairingPayload::seal(&qr, &payload).unwrap();
    let raw_sealed = sealed.to_cbor();
    let parsed_sealed = SealedPairingPayload::from_cbor(&raw_sealed).unwrap();
    let opened = parsed_sealed.open(&dek, &qr).unwrap();
    assert_eq!(
        opened.user_key().user_key_id(),
        SymmetricKey::from_bytes([0x55; 32]).user_key_id()
    );
    assert_eq!(opened.epoch(), 2);
    assert_eq!(opened.account(), ACCOUNT);
    assert_eq!(opened.vaults().len(), 1);
    assert_eq!(opened.receipts().len(), 1);

    assert_eq!(
        parsed_sealed.open(&other_dek, &qr).err(),
        Some(SyncError::Tampered)
    );
    assert_eq!(
        parsed_sealed.open(&dek, &offline).err(),
        Some(SyncError::Tampered)
    );
    let mut tampered = parsed_sealed.clone();
    tampered.ciphertext[0] ^= 1;
    assert_eq!(tampered.open(&dek, &qr).err(), Some(SyncError::Tampered));

    let different_id_qr = PairingQr::new(
        [0x89; ID_LEN],
        Zeroizing::new([0x99; 32]),
        dek.public_key(),
        dsk.verifying_key(),
        SERVER.to_owned(),
        1_700_000_600_000,
        obsidian_sync::pairing_commitment(&[0x91; 32]),
    )
    .unwrap();
    assert_eq!(
        parsed_sealed.open(&dek, &different_id_qr).err(),
        Some(SyncError::InvalidField)
    );

    assert_eq!(
        cbor::validate_canonical(&[0xa1, 0x61, 0x61, 0x01], 64),
        Ok(())
    );
}

#[derive(Serialize)]
struct ProbeHeadRef {
    seq: u64,
    hash: ByteArray<32>,
}

#[derive(Serialize)]
struct ProbeVaultHead {
    seq: u64,
    hash: ByteArray<32>,
    vault: ByteArray<ID_LEN>,
    counter: u64,
}

#[derive(Serialize)]
struct ProbeHeadsResponse {
    v: u64,
    vaults: Vec<ProbeVaultHead>,
    receipt: ByteBuf,
    registry: ProbeHeadRef,
}

#[derive(Serialize)]
struct ProbeVaultPin {
    seq: u64,
    hash: ByteArray<32>,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize)]
struct ProbePairingPayload {
    v: u64,
    epoch: u64,
    vaults: Vec<ProbeVaultPin>,
    account: ByteArray<ID_LEN>,
    receipts: Vec<ByteBuf>,
    registry: ProbeHeadRef,
    user_key: ByteArray<32>,
}

#[test]
fn heads_response_rejects_receipt_mismatch() {
    let receipt_key = signing_key(0x71);
    let receipt_bytes = sample_receipt(&receipt_key).to_cbor();

    let mismatched_registry = HeadsResponse {
        registry: HeadRef {
            seq: 1,
            hash: [0x00; 32],
        },
        vaults: vec![VaultHead {
            vault: VAULT_A,
            seq: 4,
            hash: [0x91; 32],
            counter: 2,
        }],
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        mismatched_registry.to_cbor().err(),
        Some(SyncError::InvalidField)
    );

    let raw_split_view = cbor::encode(&ProbeHeadsResponse {
        v: 1,
        vaults: vec![ProbeVaultHead {
            seq: 4,
            hash: ByteArray::new([0x91; 32]),
            vault: ByteArray::new(VAULT_A.0),
            counter: 2,
        }],
        receipt: ByteBuf::from(receipt_bytes.clone()),
        registry: ProbeHeadRef {
            seq: 1,
            hash: ByteArray::new([0x00; 32]),
        },
    });
    assert_eq!(
        HeadsResponse::from_cbor(&raw_split_view).err(),
        Some(SyncError::InvalidField)
    );

    let raw_missing_vault = cbor::encode(&ProbeHeadsResponse {
        v: 1,
        vaults: vec![ProbeVaultHead {
            seq: 4,
            hash: ByteArray::new([0x91; 32]),
            vault: ByteArray::new(VAULT_A.0),
            counter: 2,
        }],
        receipt: ByteBuf::from(receipt_bytes.clone()),
        registry: ProbeHeadRef {
            seq: 13,
            hash: ByteArray::new([0x93; 32]),
        },
    });
    assert_eq!(
        HeadsResponse::from_cbor(&raw_missing_vault).err(),
        Some(SyncError::InvalidField)
    );

    let raw_wrong_counter = cbor::encode(&ProbeHeadsResponse {
        v: 1,
        vaults: vec![
            ProbeVaultHead {
                seq: 4,
                hash: ByteArray::new([0x91; 32]),
                vault: ByteArray::new(VAULT_A.0),
                counter: 99,
            },
            ProbeVaultHead {
                seq: 1,
                hash: ByteArray::new([0x92; 32]),
                vault: ByteArray::new(VAULT_B.0),
                counter: 7,
            },
        ],
        receipt: ByteBuf::from(receipt_bytes),
        registry: ProbeHeadRef {
            seq: 13,
            hash: ByteArray::new([0x93; 32]),
        },
    });
    assert_eq!(
        HeadsResponse::from_cbor(&raw_wrong_counter).err(),
        Some(SyncError::InvalidField)
    );
}

#[test]
fn pairing_payload_rejects_cross_account_receipt() {
    let receipt_key = signing_key(0x71);
    let other_account = AccountId([0x0b; ID_LEN]);
    let other_receipt = ServerReceipt::sign(
        &receipt_key,
        SERVER,
        other_account,
        DEVICE,
        [0x7c; JTI_LEN],
        1_700_000_000_000,
        (13, [0x93; 32]),
        vec![],
    )
    .unwrap()
    .to_cbor();

    let created = PairingPayload::new(
        Zeroizing::new([0x55; 32]),
        2,
        ACCOUNT,
        HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vec![VaultPin {
            vault: VAULT_A,
            seq: 4,
            hash: [0x91; 32],
        }],
        vec![other_receipt.clone()],
    );
    assert_eq!(created.err(), Some(SyncError::InvalidField));

    let raw = cbor::encode(&ProbePairingPayload {
        v: obsidian_sync::PAIRING_VERSION,
        epoch: 2,
        vaults: vec![ProbeVaultPin {
            seq: 4,
            hash: ByteArray::new([0x91; 32]),
            vault: ByteArray::new(VAULT_A.0),
        }],
        account: ByteArray::new(ACCOUNT.0),
        receipts: vec![ByteBuf::from(other_receipt)],
        registry: ProbeHeadRef {
            seq: 13,
            hash: ByteArray::new([0x93; 32]),
        },
        user_key: ByteArray::new([0x55; 32]),
    });
    assert_eq!(
        PairingPayload::from_cbor(&raw).err(),
        Some(SyncError::InvalidField)
    );
}

#[derive(Serialize)]
struct WireErrorWithExtra {
    v: u64,
    error: String,
    extra: u64,
}

#[derive(Serialize)]
struct MinimalWithExtra {
    v: u64,
    extra: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PermissiveMinimal {
    v: u64,
}

#[test]
fn canonical_cbor_rejects_unknown_fields_in_canonical_order() {
    let smuggled_error = cbor::encode(&WireErrorWithExtra {
        v: 1,
        error: "proof".to_owned(),
        extra: 1,
    });
    cbor::validate_canonical(&smuggled_error, 256).unwrap();
    assert_eq!(
        SyncErrorBody::from_cbor(&smuggled_error).err(),
        Some(SyncError::Malformed)
    );

    let smuggled_minimal = cbor::encode(&MinimalWithExtra { v: 1, extra: 2 });
    cbor::validate_canonical(&smuggled_minimal, 256).unwrap();
    assert_eq!(
        cbor::decode_canonical::<PermissiveMinimal>(&smuggled_minimal, 256).err(),
        Some(SyncError::NonCanonical)
    );
}

#[test]
fn inline_commit_request_accepts_its_byte_limit_and_rejects_the_next_byte() {
    use obsidian_sync::MAX_COMMIT_REQUEST_LEN;

    let mut request = CommitWriteRequest {
        commit: vec![0xab; 16_384],
        history: vec![vec![0xbc; 128]],
        records: (0..32)
            .map(|index| WireRecord {
                item: ItemId([index; ID_LEN]),
                version: 1,
                state: WireRecordState::Live {
                    envelope: vec![0xcd; 64_000],
                    wrapped_key: vec![0xde; 64],
                },
            })
            .collect(),
        upload: None,
        registry: Vec::new(),
    };
    let base_len = request.to_cbor().unwrap().len();
    request.commit.resize(
        request.commit.len() + MAX_COMMIT_REQUEST_LEN - base_len - 1,
        0xab,
    );
    let below = request.to_cbor().unwrap();
    assert_eq!(below.len(), MAX_COMMIT_REQUEST_LEN - 1);
    assert_eq!(CommitWriteRequest::from_cbor(&below).unwrap(), request);
    request.history[0].push(0xbc);
    let bytes = request.to_cbor().unwrap();
    assert_eq!(bytes.len(), MAX_COMMIT_REQUEST_LEN);
    assert_eq!(CommitWriteRequest::from_cbor(&bytes).unwrap(), request);
    request.history[0].push(0xbc);
    assert_eq!(request.to_cbor(), Err(SyncError::TooLarge));
    let mut oversized = bytes;
    oversized.push(0);
    assert_eq!(
        CommitWriteRequest::from_cbor(&oversized),
        Err(SyncError::TooLarge)
    );
}

#[test]
fn normalize_email_keeps_a_plain_address_and_refuses_a_display_name() {
    use obsidian_sync::auth::normalize_email;

    assert_eq!(
        normalize_email("  Owner@Example.COM "),
        Some("owner@example.com".to_owned())
    );
    assert_eq!(
        normalize_email("o'neil+tag@example.com").as_deref(),
        Some("o'neil+tag@example.com")
    );
    for refused in [
        "x <victim@example.com>",
        "\"victim@example.com\"@attacker.example",
        "victim@example.com, other@example.com",
        "victim@example.com;other@example.com",
        "a(b)@example.com",
        "a[b]@example.com",
        "a\\b@example.com",
        "victim@example.com:25",
        "nobody",
        "@example.com",
        "nobody@",
    ] {
        assert_eq!(normalize_email(refused), None, "accepted {refused}");
    }
}

#[test]
fn a_pinned_breach_source_decides_which_source_the_client_may_query() {
    let default = "https://default.example.com";
    assert_eq!(
        BreachSource::resolve(None, None, default).unwrap(),
        Some(default.to_owned())
    );
    assert_eq!(
        BreachSource::resolve(None, Some("https://asked.example.com"), default).unwrap(),
        Some("https://asked.example.com".to_owned())
    );
    assert_eq!(
        BreachSource::resolve(Some(&BreachSource::HaveIBeenPwned), None, default).unwrap(),
        Some(default.to_owned())
    );
    let mirror = BreachSource::Mirror("https://mirror.example.com".to_owned());
    assert_eq!(
        BreachSource::resolve(Some(&mirror), None, default).unwrap(),
        Some("https://mirror.example.com".to_owned())
    );
    assert_eq!(
        BreachSource::resolve(Some(&mirror), Some("https://mirror.example.com/"), default).unwrap(),
        Some("https://mirror.example.com".to_owned())
    );
    assert_eq!(
        BreachSource::resolve(Some(&mirror), Some("https://elsewhere.example"), default).err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        BreachSource::resolve(Some(&BreachSource::Off), None, default).unwrap(),
        None
    );
    assert_eq!(
        BreachSource::resolve(
            Some(&BreachSource::Off),
            Some("https://elsewhere.example"),
            default
        )
        .unwrap(),
        None
    );
}

#[test]
fn a_breach_source_on_this_machine_is_only_for_a_server_on_this_machine() {
    use obsidian_sync::breach_source_matches_server;

    for server in [
        Some("https://vault.example.org"),
        Some("https://127.0.0.1.example.org"),
    ] {
        assert!(!breach_source_matches_server(
            "http://127.0.0.1:9001",
            server
        ));
        assert!(!breach_source_matches_server(
            "http://localhost:9001",
            server
        ));
        assert!(!breach_source_matches_server("http://[::1]:9001", server));
        assert!(breach_source_matches_server(
            "https://breach.example.com",
            server
        ));
    }
    for server in [
        Some("http://127.0.0.1:8080"),
        Some("http://localhost:8080"),
        Some("https://localhost"),
        None,
    ] {
        assert!(breach_source_matches_server(
            "http://127.0.0.1:9001",
            server
        ));
    }
}
