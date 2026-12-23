use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, SigningKey, SymmetricKey};
use obsidian_server::audit::{
    AUDIT_CHECKPOINT_VERSION, AuditCheckpoint, CheckpointError, Event, GENESIS_HASH,
    MAX_CHECKPOINT_LEN, create_checkpoint, create_checkpoint_at, entry_hash, export_json_lines,
};
use obsidian_server::store::{connect, connect_for_read};
use obsidian_sync::cbor::encode;
use serde::Serialize;
use serde_bytes::ByteArray;
use sqlx::AnyPool;

use crate::common::{postgres_url, sqlite_server, sqlite_url, temp_dir};

fn test_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_seed(SymmetricKey::from_bytes([seed_byte; KEY_LEN]))
}

async fn append_event(
    server: &crate::common::TestServer,
    event: Event,
    account: Option<AccountId>,
    device: Option<[u8; 16]>,
) {
    let mut ledger = server.state.ledger().await.unwrap();
    ledger.append(event, account, device).await.unwrap();
    ledger.commit().await.unwrap();
}

#[tokio::test]
async fn checkpoint_creation_and_export_verification_on_sqlite() {
    let server = sqlite_server().await;
    let key = test_key(0x11);
    let vk = key.verifying_key();

    let empty_cp = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_000)
        .await
        .unwrap();
    assert_eq!(empty_cp.version, AUDIT_CHECKPOINT_VERSION);
    assert_eq!(empty_cp.signer, vk.to_bytes());
    assert_eq!(empty_cp.seq, 0);
    assert_eq!(empty_cp.hash, GENESIS_HASH);
    assert_eq!(empty_cp.row_count, 0);
    assert_eq!(empty_cp.issued_at, 1_700_000_000);
    empty_cp.verify(&vk).unwrap();
    let empty_export = export_json_lines(&server.state.db, None).await.unwrap();
    assert!(empty_export.is_empty());
    empty_cp
        .verify_against_export(&vk, &empty_export, None)
        .unwrap();
    assert_eq!(
        AuditCheckpoint::from_cbor(&empty_cp.to_cbor()).unwrap(),
        empty_cp
    );
    assert_eq!(
        AuditCheckpoint::from_json(&empty_cp.to_json()).unwrap(),
        empty_cp
    );

    let account = AccountId([0x22; 16]);
    append_event(&server, Event::AccountRegistered, Some(account), None).await;
    append_event(
        &server,
        Event::LoginSucceeded,
        Some(account),
        Some([0x33; 16]),
    )
    .await;
    append_event(
        &server,
        Event::DeviceRegistered,
        Some(account),
        Some([0x33; 16]),
    )
    .await;

    let mut rolled_back = server.state.ledger().await.unwrap();
    rolled_back
        .append(Event::LoginFailed, Some(account), None)
        .await
        .unwrap();
    drop(rolled_back);

    let checkpoint = create_checkpoint(&server.state.db, &key, None)
        .await
        .unwrap();
    assert_eq!(checkpoint.version, AUDIT_CHECKPOINT_VERSION);
    assert_eq!(checkpoint.signer, vk.to_bytes());
    assert_eq!(checkpoint.seq, 3);
    assert_eq!(checkpoint.row_count, 3);
    assert_ne!(checkpoint.hash, GENESIS_HASH);

    let export = export_json_lines(&server.state.db, None).await.unwrap();
    checkpoint.verify(&vk).unwrap();
    checkpoint
        .verify_against_export(&vk, &export, None)
        .unwrap();

    let from_cbor = AuditCheckpoint::from_cbor(&checkpoint.to_cbor()).unwrap();
    assert_eq!(from_cbor, checkpoint);
    from_cbor.verify_against_export(&vk, &export, None).unwrap();

    let from_json = AuditCheckpoint::from_json(&checkpoint.to_json()).unwrap();
    assert_eq!(from_json, checkpoint);
    from_json.verify_against_export(&vk, &export, None).unwrap();
}

#[tokio::test]
async fn checkpoint_creation_refuses_tampered_or_broken_ledger() {
    let server = sqlite_server().await;
    let key = test_key(0x21);
    let account = AccountId([0x44; 16]);
    append_event(&server, Event::AccountRegistered, Some(account), None).await;
    append_event(
        &server,
        Event::LoginSucceeded,
        Some(account),
        Some([0x55; 16]),
    )
    .await;
    append_event(&server, Event::LoginFailed, Some(account), None).await;

    assert!(
        create_checkpoint(&server.state.db, &key, None)
            .await
            .is_ok()
    );

    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET event = 'login.failed' WHERE seq = 2")
        .execute(&server.state.db)
        .await
        .unwrap();

    assert_eq!(
        create_checkpoint(&server.state.db, &key, None).await,
        Err(CheckpointError::BrokenChain(2))
    );

    let second_server = sqlite_server().await;
    append_event(&second_server, Event::LoginFailed, None, None).await;
    let tip = create_checkpoint(&second_server.state.db, &key, None)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, prev_hash, hash) VALUES (2, 10, 'login.failed', $1, $2)",
    )
    .bind(tip.hash.to_vec())
    .bind([0xee; KEY_LEN].to_vec())
    .execute(&second_server.state.db)
    .await
    .unwrap();

    assert_eq!(
        create_checkpoint(&second_server.state.db, &key, None).await,
        Err(CheckpointError::BrokenChain(2))
    );
}

#[tokio::test]
async fn checkpoint_verification_refuses_wrong_key_and_tampered_fields() {
    let server = sqlite_server().await;
    let key = test_key(0x31);
    let other_key = test_key(0x32);
    let vk = key.verifying_key();
    let other_vk = other_key.verifying_key();

    append_event(
        &server,
        Event::LoginSucceeded,
        Some(AccountId([1; 16])),
        None,
    )
    .await;
    append_event(
        &server,
        Event::DeviceRegistered,
        Some(AccountId([1; 16])),
        Some([2; 16]),
    )
    .await;
    let cp = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_123)
        .await
        .unwrap();
    let export = export_json_lines(&server.state.db, None).await.unwrap();

    assert_eq!(cp.verify(&other_vk), Err(CheckpointError::SignerMismatch));
    assert_eq!(
        cp.verify_against_export(&other_vk, &export, None),
        Err(CheckpointError::SignerMismatch)
    );

    let mut swapped_signer = cp.clone();
    swapped_signer.signer = other_vk.to_bytes();
    assert_eq!(
        swapped_signer.verify(&other_vk),
        Err(CheckpointError::InvalidSignature)
    );

    let mut bad_version = cp.clone();
    bad_version.version = 2;
    assert_eq!(
        bad_version.verify(&vk),
        Err(CheckpointError::UnsupportedVersion(2))
    );

    let mut bad_seq = cp.clone();
    bad_seq.seq = 3;
    assert_eq!(bad_seq.verify(&vk), Err(CheckpointError::InvalidSignature));

    let mut zero_seq = cp.clone();
    zero_seq.seq = 0;
    assert_eq!(zero_seq.verify(&vk), Err(CheckpointError::InvalidSignature));

    let mut bad_hash = cp.clone();
    bad_hash.hash[0] ^= 0x01;
    assert_eq!(bad_hash.verify(&vk), Err(CheckpointError::InvalidSignature));

    let mut bad_count = cp.clone();
    bad_count.row_count = 1;
    assert_eq!(
        bad_count.verify(&vk),
        Err(CheckpointError::InvalidSignature)
    );

    let mut bad_timestamp = cp.clone();
    bad_timestamp.issued_at += 1;
    assert_eq!(
        bad_timestamp.verify(&vk),
        Err(CheckpointError::InvalidSignature)
    );

    let mut bad_signature = cp.clone();
    bad_signature.signature[0] ^= 0x80;
    assert_eq!(
        bad_signature.verify(&vk),
        Err(CheckpointError::InvalidSignature)
    );
}

#[tokio::test]
async fn checkpoint_verification_refuses_truncated_or_altered_export() {
    let server = sqlite_server().await;
    let key = test_key(0x41);
    let vk = key.verifying_key();
    let account = AccountId([0xaa; 16]);
    let device = [0xbb; 16];

    append_event(&server, Event::AccountRegistered, Some(account), None).await;
    append_event(&server, Event::LoginSucceeded, Some(account), Some(device)).await;
    append_event(
        &server,
        Event::DeviceRegistered,
        Some(account),
        Some(device),
    )
    .await;

    let cp = create_checkpoint(&server.state.db, &key, None)
        .await
        .unwrap();
    let export = export_json_lines(&server.state.db, None).await.unwrap();
    cp.verify_against_export(&vk, &export, None).unwrap();

    assert_eq!(
        cp.verify_against_export(&vk, b"", None),
        Err(CheckpointError::ExportMismatch)
    );

    let lines: Vec<&[u8]> = export
        .strip_suffix(b"\n")
        .unwrap()
        .split(|&b| b == b'\n')
        .collect();
    assert_eq!(lines.len(), 3);

    let mut truncated_two = Vec::new();
    truncated_two.extend_from_slice(lines[0]);
    truncated_two.push(b'\n');
    truncated_two.extend_from_slice(lines[1]);
    truncated_two.push(b'\n');
    assert_eq!(
        cp.verify_against_export(&vk, &truncated_two, None),
        Err(CheckpointError::ExportMismatch)
    );

    let missing_newline = export.strip_suffix(b"\n").unwrap();
    assert_eq!(
        cp.verify_against_export(&vk, missing_newline, None),
        Err(CheckpointError::MalformedExport(3))
    );

    let mut with_blank_line = export.clone();
    with_blank_line.push(b'\n');
    assert_eq!(
        cp.verify_against_export(&vk, &with_blank_line, None),
        Err(CheckpointError::MalformedExport(4))
    );

    let altered_event =
        String::from_utf8(export.clone())
            .unwrap()
            .replacen("login.succeeded", "login.failed", 1);
    assert_eq!(
        cp.verify_against_export(&vk, altered_event.as_bytes(), None),
        Err(CheckpointError::BrokenExportChain(2))
    );

    let extra_field = String::from_utf8(export.clone()).unwrap().replacen(
        r#""seq":1,"#,
        r#""seq":1,"extra":true,"#,
        1,
    );
    assert_eq!(
        cp.verify_against_export(&vk, extra_field.as_bytes(), None),
        Err(CheckpointError::MalformedExport(1))
    );

    let uppercase_hex =
        String::from_utf8(export.clone())
            .unwrap()
            .replacen(&"aa".repeat(16), &"AA".repeat(16), 1);
    assert_eq!(
        cp.verify_against_export(&vk, uppercase_hex.as_bytes(), None),
        Err(CheckpointError::MalformedExport(1))
    );

    append_event(&server, Event::LoginFailed, None, None).await;
    let longer_export = export_json_lines(&server.state.db, None).await.unwrap();
    assert_eq!(
        cp.verify_against_export(&vk, &longer_export, None),
        Err(CheckpointError::ExportMismatch)
    );

    let forged_first = entry_hash(1, 10, "login.failed", None, None, &GENESIS_HASH);
    let forged_second = entry_hash(2, 10, "login.failed", None, None, &forged_first);
    let forged_third = entry_hash(3, 10, "login.failed", None, None, &forged_second);
    let forged_export = format!(
        concat!(
            r#"{{"seq":1,"at":10,"event":"login.failed","account_id":null,"device_id":null,"prev_hash":"{}","hash":"{}"}}"#,
            "\n",
            r#"{{"seq":2,"at":10,"event":"login.failed","account_id":null,"device_id":null,"prev_hash":"{}","hash":"{}"}}"#,
            "\n",
            r#"{{"seq":3,"at":10,"event":"login.failed","account_id":null,"device_id":null,"prev_hash":"{}","hash":"{}"}}"#,
            "\n",
        ),
        HEXLOWER.encode(&GENESIS_HASH),
        HEXLOWER.encode(&forged_first),
        HEXLOWER.encode(&forged_first),
        HEXLOWER.encode(&forged_second),
        HEXLOWER.encode(&forged_second),
        HEXLOWER.encode(&forged_third),
    );
    assert_eq!(
        cp.verify_against_export(&vk, forged_export.as_bytes(), None),
        Err(CheckpointError::ExportMismatch)
    );
}

#[tokio::test]
async fn checkpoint_continuity_advances_and_refuses_rollback_fork_and_tampering() {
    let server = sqlite_server().await;
    let key = test_key(0x51);
    let other_key = test_key(0x52);
    let vk = key.verifying_key();
    let other_vk = other_key.verifying_key();

    let cp0 = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_000)
        .await
        .unwrap();

    append_event(
        &server,
        Event::AccountRegistered,
        Some(AccountId([1; 16])),
        None,
    )
    .await;
    append_event(
        &server,
        Event::LoginSucceeded,
        Some(AccountId([1; 16])),
        Some([2; 16]),
    )
    .await;
    let cp1 = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_010)
        .await
        .unwrap();
    let export1 = export_json_lines(&server.state.db, None).await.unwrap();

    cp1.verify_continuity(&cp0, &vk).unwrap();
    cp1.verify_export_continuity(&cp0, &vk, &export1, None)
        .unwrap();

    append_event(
        &server,
        Event::DeviceRegistered,
        Some(AccountId([1; 16])),
        Some([2; 16]),
    )
    .await;
    append_event(&server, Event::LoginFailed, Some(AccountId([1; 16])), None).await;
    let cp2 = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_020)
        .await
        .unwrap();
    let export2 = export_json_lines(&server.state.db, None).await.unwrap();

    cp2.verify_continuity(&cp1, &vk).unwrap();
    cp2.verify_export_continuity(&cp1, &vk, &export2, None)
        .unwrap();

    let cp2_repeat = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_030)
        .await
        .unwrap();
    cp2_repeat.verify_continuity(&cp2, &vk).unwrap();
    cp2_repeat
        .verify_export_continuity(&cp2, &vk, &export2, None)
        .unwrap();

    assert_eq!(
        cp1.verify_continuity(&cp2, &vk),
        Err(CheckpointError::Rollback {
            previous_seq: 4,
            current_seq: 2,
        })
    );
    assert_eq!(
        cp0.verify_continuity(&cp1, &vk),
        Err(CheckpointError::Rollback {
            previous_seq: 2,
            current_seq: 0,
        })
    );

    let forked_server = sqlite_server().await;
    append_event(&forked_server, Event::LoginFailed, None, None).await;
    append_event(&forked_server, Event::LoginAbandoned, None, None).await;
    let cp1_fork = create_checkpoint_at(&forked_server.state.db, &key, None, 1_700_000_015)
        .await
        .unwrap();
    assert_eq!(cp1_fork.seq, cp1.seq);
    assert_ne!(cp1_fork.hash, cp1.hash);
    assert_eq!(
        cp1_fork.verify_continuity(&cp1, &vk),
        Err(CheckpointError::Fork { seq: 2 })
    );

    append_event(&forked_server, Event::LoginFailed, None, None).await;
    append_event(&forked_server, Event::LoginFailed, None, None).await;
    let cp2_rewritten = create_checkpoint_at(&forked_server.state.db, &key, None, 1_700_000_025)
        .await
        .unwrap();
    let export2_rewritten = export_json_lines(&forked_server.state.db, None)
        .await
        .unwrap();
    assert_eq!(
        cp2_rewritten.verify_export_continuity(&cp1, &vk, &export2_rewritten, None),
        Err(CheckpointError::Fork { seq: 2 })
    );

    let mut tampered_prev = cp1.clone();
    tampered_prev.issued_at += 1;
    assert_eq!(
        cp2.verify_continuity(&tampered_prev, &vk),
        Err(CheckpointError::InvalidSignature)
    );

    let mut tampered_curr = cp2.clone();
    tampered_curr.hash[0] ^= 0xff;
    assert_eq!(
        tampered_curr.verify_continuity(&cp1, &vk),
        Err(CheckpointError::InvalidSignature)
    );

    assert_eq!(
        cp2.verify_continuity(&cp1, &other_vk),
        Err(CheckpointError::SignerMismatch)
    );
}

#[derive(Serialize)]
struct OutOfOrderWire {
    row_count: u64,
    v: u64,
    seq: u64,
    sig: ByteArray<64>,
    hash: ByteArray<32>,
    signer: ByteArray<32>,
    sig_alg: u64,
    issued_at: u64,
}

#[derive(Serialize)]
struct VersionedWire {
    v: u64,
    seq: u64,
    sig: Option<ByteArray<64>>,
    hash: ByteArray<32>,
    signer: ByteArray<32>,
    sig_alg: u64,
    issued_at: u64,
    row_count: u64,
}

#[tokio::test]
async fn checkpoint_wire_formats_reject_malformed_and_non_canonical_inputs() {
    let server = sqlite_server().await;
    let key = test_key(0x61);
    append_event(&server, Event::LoginFailed, None, None).await;
    let cp = create_checkpoint_at(&server.state.db, &key, None, 1_700_000_500)
        .await
        .unwrap();

    let cbor = cp.to_cbor();
    assert!(cbor.len() < MAX_CHECKPOINT_LEN);
    let mut with_trailing = cbor.clone();
    with_trailing.push(0x00);
    assert_eq!(
        AuditCheckpoint::from_cbor(&with_trailing),
        Err(CheckpointError::Malformed)
    );

    let non_canonical = encode(&OutOfOrderWire {
        row_count: cp.row_count,
        v: cp.version,
        seq: cp.seq,
        sig: ByteArray::new(cp.signature),
        hash: ByteArray::new(cp.hash),
        signer: ByteArray::new(cp.signer),
        sig_alg: 1,
        issued_at: cp.issued_at,
    });
    assert_eq!(
        AuditCheckpoint::from_cbor(&non_canonical),
        Err(CheckpointError::Malformed)
    );

    let missing_sig = encode(&VersionedWire {
        v: 1,
        seq: cp.seq,
        sig: None,
        hash: ByteArray::new(cp.hash),
        signer: ByteArray::new(cp.signer),
        sig_alg: 1,
        issued_at: cp.issued_at,
        row_count: cp.row_count,
    });
    assert_eq!(
        AuditCheckpoint::from_cbor(&missing_sig),
        Err(CheckpointError::Malformed)
    );

    let bad_version = encode(&VersionedWire {
        v: 9,
        seq: cp.seq,
        sig: Some(ByteArray::new(cp.signature)),
        hash: ByteArray::new(cp.hash),
        signer: ByteArray::new(cp.signer),
        sig_alg: 1,
        issued_at: cp.issued_at,
        row_count: cp.row_count,
    });
    assert_eq!(
        AuditCheckpoint::from_cbor(&bad_version),
        Err(CheckpointError::UnsupportedVersion(9))
    );

    let bad_alg = encode(&VersionedWire {
        v: 1,
        seq: cp.seq,
        sig: Some(ByteArray::new(cp.signature)),
        hash: ByteArray::new(cp.hash),
        signer: ByteArray::new(cp.signer),
        sig_alg: 2,
        issued_at: cp.issued_at,
        row_count: cp.row_count,
    });
    assert_eq!(
        AuditCheckpoint::from_cbor(&bad_alg),
        Err(CheckpointError::UnsupportedAlgorithm)
    );

    assert_eq!(
        AuditCheckpoint::from_cbor(&vec![0u8; MAX_CHECKPOINT_LEN + 1]),
        Err(CheckpointError::Malformed)
    );

    let json = String::from_utf8(cp.to_json()).unwrap();
    let unknown_field = json.replacen(r#""version":1,"#, r#""version":1,"extra":1,"#, 1);
    assert_eq!(
        AuditCheckpoint::from_json(unknown_field.as_bytes()),
        Err(CheckpointError::Malformed)
    );

    let wrong_json_version = json.replacen(r#""version":1,"#, r#""version":2,"#, 1);
    assert_eq!(
        AuditCheckpoint::from_json(wrong_json_version.as_bytes()),
        Err(CheckpointError::UnsupportedVersion(2))
    );

    let wrong_json_alg = json.replacen(r#""sig_alg":1,"#, r#""sig_alg":2,"#, 1);
    assert_eq!(
        AuditCheckpoint::from_json(wrong_json_alg.as_bytes()),
        Err(CheckpointError::UnsupportedAlgorithm)
    );

    let uppercase_sig = json.replace(
        &HEXLOWER.encode(&cp.signature),
        &HEXLOWER.encode(&cp.signature).to_uppercase(),
    );
    assert_eq!(
        AuditCheckpoint::from_json(uppercase_sig.as_bytes()),
        Err(CheckpointError::Malformed)
    );

    assert_eq!(
        AuditCheckpoint::from_json(&vec![b' '; MAX_CHECKPOINT_LEN + 1]),
        Err(CheckpointError::Malformed)
    );
}

#[tokio::test]
async fn checkpoint_and_errors_omit_secrets_and_database_urls() {
    let server = sqlite_server().await;
    let seed = [0x5a; KEY_LEN];
    let key = SigningKey::from_seed(SymmetricKey::from_bytes(seed));
    append_event(&server, Event::LoginFailed, None, None).await;

    let cp = create_checkpoint(&server.state.db, &key, None)
        .await
        .unwrap();
    let seed_hex = HEXLOWER.encode(&seed);
    let cbor = cp.to_cbor();
    let json = String::from_utf8(cp.to_json()).unwrap();
    let debug = format!("{cp:?}");

    assert!(!cbor.windows(seed.len()).any(|window| window == seed));
    assert!(!json.contains(&seed_hex));
    assert!(!debug.contains(&seed_hex));
    assert!(!json.contains(&server.config.database_url));
    assert!(!debug.contains(&server.config.database_url));

    let dir = temp_dir();
    let path = dir.join("obsidian.db");
    std::fs::File::create(&path).unwrap();
    let url = sqlite_url(&dir);
    let empty_db = connect_for_read(&url).await.unwrap();
    let error = create_checkpoint(&empty_db, &key, None).await.unwrap_err();
    assert_eq!(error, CheckpointError::Database);
    let display = error.to_string();
    let err_debug = format!("{error:?}");
    assert!(!display.contains(&url));
    assert!(!err_debug.contains(&url));
    assert!(!display.contains(&dir.display().to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

async fn assert_checkpoint_flow(db: &AnyPool) {
    let key = test_key(0x71);
    let vk = key.verifying_key();

    let cp0 = create_checkpoint_at(db, &key, None, 100).await.unwrap();
    let export0 = export_json_lines(db, None).await.unwrap();
    cp0.verify_against_export(&vk, &export0, None).unwrap();

    let account = [0xab; 16];
    let first = entry_hash(
        1,
        10,
        "login.succeeded",
        Some(&account),
        None,
        &GENESIS_HASH,
    );
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, account_id, device_id, prev_hash, hash) \
         VALUES (1, 10, 'login.succeeded', $1, NULL, $2, $3)",
    )
    .bind(account.to_vec())
    .bind(GENESIS_HASH.to_vec())
    .bind(first.to_vec())
    .execute(db)
    .await
    .unwrap();

    let cp1 = create_checkpoint_at(db, &key, None, 101).await.unwrap();
    let export1 = export_json_lines(db, None).await.unwrap();
    cp1.verify_against_export(&vk, &export1, None).unwrap();
    cp1.verify_export_continuity(&cp0, &vk, &export1, None)
        .unwrap();

    let second = entry_hash(2, 11, "login.failed", None, None, &first);
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, account_id, device_id, prev_hash, hash) \
         VALUES (2, 11, 'login.failed', NULL, NULL, $1, $2)",
    )
    .bind(first.to_vec())
    .bind(second.to_vec())
    .execute(db)
    .await
    .unwrap();

    let cp2 = create_checkpoint_at(db, &key, None, 102).await.unwrap();
    let export2 = export_json_lines(db, None).await.unwrap();
    cp2.verify_against_export(&vk, &export2, None).unwrap();
    cp2.verify_export_continuity(&cp1, &vk, &export2, None)
        .unwrap();
}

#[tokio::test]
async fn checkpoint_creation_and_continuity_on_postgres() {
    let Some(url) = postgres_url().await else {
        eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    assert_checkpoint_flow(&connect(&url).await.unwrap()).await;
}

fn write_key_file(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn run_cli_audit_export(url: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_DATABASE_URL", url)
        .arg("audit-export")
        .output()
        .unwrap()
}

fn run_cli_audit_checkpoint(url: Option<&str>, key_file: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsidian-server"));
    command.env_clear().arg("audit-checkpoint").args(args);
    if let Some(url) = url {
        command.env("OBSIDIAN_DATABASE_URL", url);
    }
    if let Some(key_file) = key_file {
        command.env("OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE", key_file);
    }
    command.output().unwrap()
}

fn run_cli_audit_verify(args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsidian-server"));
    command
        .env_clear()
        .arg("audit-verify")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = stdin_bytes {
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(input);
    }
    child.wait_with_output().unwrap()
}

#[test]
fn cli_audit_checkpoint_requires_explicit_env_and_valid_private_key_file() {
    let invalid_args: [&[&str]; 6] = [
        &["--json"],
        &["--cbor", "--cbor"],
        &["--out"],
        &["--out", ""],
        &["--out", "a.json", "--out", "b.json"],
        &["extra"],
    ];
    for args in invalid_args {
        let result = run_cli_audit_checkpoint(None, None, args);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(
            result.stderr,
            b"obsidian-server: usage: obsidian-server audit-checkpoint [--record] [--cbor] [--out <file>]\n"
        );
    }

    let missing_db = run_cli_audit_checkpoint(None, None, &[]);
    assert!(!missing_db.status.success());
    assert!(missing_db.stdout.is_empty());
    assert_eq!(
        missing_db.stderr,
        b"obsidian-server: audit checkpoint requires OBSIDIAN_DATABASE_URL\n"
    );

    let dir = temp_dir();
    let db_url = sqlite_url(&dir);
    let missing_key_env = run_cli_audit_checkpoint(Some(&db_url), None, &[]);
    assert!(!missing_key_env.status.success());
    assert!(missing_key_env.stdout.is_empty());
    assert_eq!(
        missing_key_env.stderr,
        b"obsidian-server: audit checkpoint requires OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE\n"
    );

    let missing_key_path = dir.join("missing-canary-key-file");
    let missing_key = run_cli_audit_checkpoint(Some(&db_url), Some(&missing_key_path), &[]);
    assert!(!missing_key.status.success());
    assert!(missing_key.stdout.is_empty());
    assert_eq!(
        missing_key.stderr,
        b"obsidian-server: audit checkpoint could not open the signing key file\n"
    );
    assert!(!missing_key_path.exists());

    let dir_key = run_cli_audit_checkpoint(Some(&db_url), Some(&dir), &[]);
    assert!(!dir_key.status.success());
    assert!(dir_key.stdout.is_empty());
    assert_eq!(
        dir_key.stderr,
        b"obsidian-server: audit checkpoint signing key must be a regular file\n"
    );

    let seed = [0x9c; KEY_LEN];
    let seed_hex = HEXLOWER.encode(&seed);
    let key_path = dir.join("checkpoint-signing-key-canary");
    for mode in [0o644, 0o640, 0o604] {
        write_key_file(&key_path, &seed, mode);
        let bad_mode = run_cli_audit_checkpoint(Some(&db_url), Some(&key_path), &[]);
        assert!(!bad_mode.status.success());
        assert!(bad_mode.stdout.is_empty());
        assert_eq!(
            bad_mode.stderr,
            b"obsidian-server: audit checkpoint signing key must not be accessible by group or others (chmod 600)\n"
        );
    }

    for malformed in [&seed[..31], &[0x9c; 33][..], seed_hex.as_bytes()] {
        write_key_file(&key_path, malformed, 0o600);
        let bad_len = run_cli_audit_checkpoint(Some(&db_url), Some(&key_path), &[]);
        assert!(!bad_len.status.success());
        assert!(bad_len.stdout.is_empty());
        assert_eq!(
            bad_len.stderr,
            b"obsidian-server: audit checkpoint signing key must be a 32-byte raw Ed25519 seed\n"
        );
        let stderr = String::from_utf8_lossy(&bad_len.stderr);
        assert!(!stderr.contains(&seed_hex));
        assert!(!stderr.contains("checkpoint-signing-key-canary"));
    }

    write_key_file(&key_path, &seed, 0o400);
    let missing_sqlite = run_cli_audit_checkpoint(Some(&db_url), Some(&key_path), &[]);
    assert!(!missing_sqlite.status.success());
    assert!(missing_sqlite.stdout.is_empty());
    assert_eq!(
        missing_sqlite.stderr,
        b"obsidian-server: audit checkpoint could not open the database\n"
    );
    assert!(!dir.join("obsidian.db").exists());

    let empty_db = dir.join("obsidian.db");
    std::fs::File::create(&empty_db).unwrap();
    let unmigrated = run_cli_audit_checkpoint(Some(&db_url), Some(&key_path), &[]);
    assert!(!unmigrated.status.success());
    assert!(unmigrated.stdout.is_empty());
    assert_eq!(
        unmigrated.stderr,
        b"obsidian-server: audit ledger database query failed\n"
    );
    assert_eq!(empty_db.metadata().unwrap().len(), 0);

    let secret_pg_url = "postgres://audituser:supersecretpassword@127.0.0.1:1/auditdb";
    let bad_pg = run_cli_audit_checkpoint(Some(secret_pg_url), Some(&key_path), &[]);
    assert!(!bad_pg.status.success());
    assert!(bad_pg.stdout.is_empty());
    assert_eq!(
        bad_pg.stderr,
        b"obsidian-server: audit checkpoint could not open the database\n"
    );
    let pg_stderr = String::from_utf8_lossy(&bad_pg.stderr);
    assert!(!pg_stderr.contains("supersecretpassword"));
    assert!(!pg_stderr.contains("audituser"));
    assert!(!pg_stderr.contains("auditdb"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_audit_checkpoint_and_verify_end_to_end_on_sqlite() {
    let server = sqlite_server().await;
    let work = temp_dir();
    let seed = [0x81; KEY_LEN];
    let seed_hex = HEXLOWER.encode(&seed);
    let key = SigningKey::from_seed(SymmetricKey::from_bytes(seed));
    let pubkey_hex = HEXLOWER.encode(&key.verifying_key().to_bytes());
    let key_path = work.join("audit-checkpoint.key");
    write_key_file(&key_path, &seed, 0o600);

    let cp0_json_out =
        run_cli_audit_checkpoint(Some(&server.config.database_url), Some(&key_path), &[]);
    assert!(cp0_json_out.status.success());
    assert!(cp0_json_out.stderr.is_empty());
    assert!(cp0_json_out.stdout.ends_with(b"\n"));
    let cp0 = AuditCheckpoint::from_json(&cp0_json_out.stdout).unwrap();
    assert_eq!(cp0.seq, 0);
    assert_eq!(cp0.row_count, 0);
    assert_eq!(cp0.hash, GENESIS_HASH);
    let cp0_json_path = work.join("cp0.json");
    std::fs::write(&cp0_json_path, &cp0_json_out.stdout).unwrap();

    let cp0_cbor_out = run_cli_audit_checkpoint(
        Some(&server.config.database_url),
        Some(&key_path),
        &["--cbor"],
    );
    assert!(cp0_cbor_out.status.success());
    assert!(cp0_cbor_out.stderr.is_empty());
    let cp0_cbor = AuditCheckpoint::from_cbor(&cp0_cbor_out.stdout).unwrap();
    assert_eq!(cp0_cbor.seq, 0);
    assert_eq!(cp0_cbor.hash, GENESIS_HASH);
    let cp0_cbor_path = work.join("cp0.cbor");
    std::fs::write(&cp0_cbor_path, &cp0_cbor_out.stdout).unwrap();

    let export0_out = run_cli_audit_export(&server.config.database_url);
    assert!(export0_out.status.success());
    assert!(export0_out.stdout.is_empty());
    let export0_path = work.join("export0.jsonl");
    std::fs::write(&export0_path, &export0_out.stdout).unwrap();

    let verify0 = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp0_json_path.to_str().unwrap(),
            "--export",
            export0_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(verify0.status.success());
    assert!(verify0.stderr.is_empty());
    assert_eq!(
        String::from_utf8(verify0.stdout).unwrap(),
        format!(
            "verified checkpoint seq=0 rows=0 hash={} export=ok\n",
            HEXLOWER.encode(&GENESIS_HASH)
        )
    );

    let verify0_stdin = run_cli_audit_verify(
        &[
            "--cbor",
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp0_cbor_path.to_str().unwrap(),
            "--export",
            "-",
        ],
        Some(&[]),
    );
    assert!(verify0_stdin.status.success());
    assert!(verify0_stdin.stderr.is_empty());

    let account = AccountId([0x12; 16]);
    let device = [0x34; 16];
    append_event(&server, Event::AccountRegistered, Some(account), None).await;
    append_event(&server, Event::LoginSucceeded, Some(account), Some(device)).await;

    let cp1_json_out =
        run_cli_audit_checkpoint(Some(&server.config.database_url), Some(&key_path), &[]);
    assert!(cp1_json_out.status.success());
    assert!(cp1_json_out.stderr.is_empty());
    let cp1 = AuditCheckpoint::from_json(&cp1_json_out.stdout).unwrap();
    assert_eq!(cp1.seq, 2);
    assert_eq!(cp1.row_count, 2);
    let cp1_json_path = work.join("cp1.json");
    std::fs::write(&cp1_json_path, &cp1_json_out.stdout).unwrap();

    let cp1_cbor_out = run_cli_audit_checkpoint(
        Some(&server.config.database_url),
        Some(&key_path),
        &["--cbor"],
    );
    assert!(cp1_cbor_out.status.success());
    assert!(cp1_cbor_out.stderr.is_empty());
    let cp1_cbor_path = work.join("cp1.cbor");
    std::fs::write(&cp1_cbor_path, &cp1_cbor_out.stdout).unwrap();

    let export1_out = run_cli_audit_export(&server.config.database_url);
    assert!(export1_out.status.success());
    let export1_path = work.join("export1.jsonl");
    std::fs::write(&export1_path, &export1_out.stdout).unwrap();

    let verify1_alone = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp1_json_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(verify1_alone.status.success());
    assert_eq!(
        String::from_utf8(verify1_alone.stdout).unwrap(),
        format!(
            "verified checkpoint seq=2 rows=2 hash={}\n",
            HEXLOWER.encode(&cp1.hash)
        )
    );

    let verify1_cbor_auto = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp1_cbor_path.to_str().unwrap(),
            "--previous",
            cp0_json_path.to_str().unwrap(),
            "--export",
            export1_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(verify1_cbor_auto.status.success());
    assert_eq!(
        String::from_utf8(verify1_cbor_auto.stdout).unwrap(),
        format!(
            "verified checkpoint seq=2 rows=2 hash={} previous_seq=0 export=ok\n",
            HEXLOWER.encode(&cp1.hash)
        )
    );

    let json_with_cbor_flag = run_cli_audit_verify(
        &[
            "--cbor",
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp1_json_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!json_with_cbor_flag.status.success());
    assert!(json_with_cbor_flag.stdout.is_empty());
    assert_eq!(
        json_with_cbor_flag.stderr,
        b"obsidian-server: malformed audit checkpoint\n"
    );

    append_event(
        &server,
        Event::DeviceRegistered,
        Some(account),
        Some(device),
    )
    .await;
    append_event(&server, Event::LoginFailed, Some(account), None).await;

    let cp2_json_out =
        run_cli_audit_checkpoint(Some(&server.config.database_url), Some(&key_path), &[]);
    assert!(cp2_json_out.status.success());
    let cp2 = AuditCheckpoint::from_json(&cp2_json_out.stdout).unwrap();
    assert_eq!(cp2.seq, 4);
    assert_eq!(cp2.row_count, 4);
    let cp2_json_path = work.join("cp2.json");
    std::fs::write(&cp2_json_path, &cp2_json_out.stdout).unwrap();

    let cp2_cbor_out = run_cli_audit_checkpoint(
        Some(&server.config.database_url),
        Some(&key_path),
        &["--cbor"],
    );
    assert!(cp2_cbor_out.status.success());
    let cp2_cbor_path = work.join("cp2.cbor");
    std::fs::write(&cp2_cbor_path, &cp2_cbor_out.stdout).unwrap();

    let export2_out = run_cli_audit_export(&server.config.database_url);
    assert!(export2_out.status.success());
    let export2_path = work.join("export2.jsonl");
    std::fs::write(&export2_path, &export2_out.stdout).unwrap();

    let verify2_cont = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp1_json_path.to_str().unwrap(),
            "--checkpoint",
            cp2_json_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(verify2_cont.status.success());
    assert_eq!(
        String::from_utf8(verify2_cont.stdout).unwrap(),
        format!(
            "verified checkpoint seq=4 rows=4 hash={} previous_seq=2\n",
            HEXLOWER.encode(&cp2.hash)
        )
    );

    let verify2_stdin = run_cli_audit_verify(
        &[
            "--cbor",
            "--key",
            &pubkey_hex,
            "--previous",
            cp1_cbor_path.to_str().unwrap(),
            "--checkpoint",
            cp2_cbor_path.to_str().unwrap(),
            "--export",
            "-",
        ],
        Some(&export2_out.stdout),
    );
    assert!(verify2_stdin.status.success());
    assert_eq!(
        String::from_utf8(verify2_stdin.stdout).unwrap(),
        format!(
            "verified checkpoint seq=4 rows=4 hash={} previous_seq=2 export=ok\n",
            HEXLOWER.encode(&cp2.hash)
        )
    );

    let cp2_repeat_out =
        run_cli_audit_checkpoint(Some(&server.config.database_url), Some(&key_path), &[]);
    assert!(cp2_repeat_out.status.success());
    let cp2_repeat_path = work.join("cp2-repeat.json");
    std::fs::write(&cp2_repeat_path, &cp2_repeat_out.stdout).unwrap();
    let verify_repeat = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp2_json_path.to_str().unwrap(),
            "--checkpoint",
            cp2_repeat_path.to_str().unwrap(),
            "--export",
            export2_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(verify_repeat.status.success());

    let cp2_json_text = String::from_utf8(cp2_json_out.stdout).unwrap();
    assert!(!cp2_json_text.contains(&seed_hex));
    assert!(!cp2_json_text.contains(&seed_hex.to_uppercase()));
    assert!(!cp2_json_text.contains(&server.config.database_url));
    assert!(!cp2_json_text.contains(&key_path.display().to_string()));
    assert!(!cp2_cbor_out.stdout.windows(seed.len()).any(|w| w == seed));

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn cli_audit_checkpoint_and_verify_refuse_tampering_rollback_fork_and_bad_inputs() {
    let server = sqlite_server().await;
    let work = temp_dir();
    let seed = [0x82; KEY_LEN];
    let other_seed = [0x83; KEY_LEN];
    let key = SigningKey::from_seed(SymmetricKey::from_bytes(seed));
    let other_key = SigningKey::from_seed(SymmetricKey::from_bytes(other_seed));
    let pubkey_hex = HEXLOWER.encode(&key.verifying_key().to_bytes());
    let other_pubkey_hex = HEXLOWER.encode(&other_key.verifying_key().to_bytes());
    let key_path = work.join("canary-signing-key");
    write_key_file(&key_path, &seed, 0o600);

    let account = AccountId([0xaa; 16]);
    append_event(&server, Event::AccountRegistered, Some(account), None).await;
    append_event(&server, Event::LoginSucceeded, Some(account), None).await;
    let cp1_path = work.join("cp1.json");
    let cp1_file_out = run_cli_audit_checkpoint(
        Some(&server.config.database_url),
        Some(&key_path),
        &["--out", cp1_path.to_str().unwrap()],
    );
    assert!(cp1_file_out.status.success());
    assert!(cp1_file_out.stdout.is_empty());
    assert!(cp1_file_out.stderr.is_empty());
    let overwrite = run_cli_audit_checkpoint(
        Some(&server.config.database_url),
        Some(&key_path),
        &["--out", cp1_path.to_str().unwrap()],
    );
    assert!(!overwrite.status.success());
    assert!(overwrite.stdout.is_empty());
    assert_eq!(
        overwrite.stderr,
        b"obsidian-server: audit checkpoint output file already exists\n"
    );
    let export1_out = run_cli_audit_export(&server.config.database_url);
    assert!(export1_out.status.success());
    let export1_path = work.join("export1.jsonl");
    std::fs::write(&export1_path, &export1_out.stdout).unwrap();

    append_event(&server, Event::DeviceRegistered, Some(account), None).await;
    append_event(&server, Event::LoginFailed, Some(account), None).await;
    let cp2_out = run_cli_audit_checkpoint(Some(&server.config.database_url), Some(&key_path), &[]);
    assert!(cp2_out.status.success());
    let cp2_path = work.join("cp2.json");
    std::fs::write(&cp2_path, &cp2_out.stdout).unwrap();
    let cp2_cbor_out = run_cli_audit_checkpoint(
        Some(&server.config.database_url),
        Some(&key_path),
        &["--cbor"],
    );
    assert!(cp2_cbor_out.status.success());
    let export2_out = run_cli_audit_export(&server.config.database_url);
    assert!(export2_out.status.success());
    let export2_path = work.join("export2.jsonl");
    std::fs::write(&export2_path, &export2_out.stdout).unwrap();

    let forked = sqlite_server().await;
    append_event(&forked, Event::LoginFailed, None, None).await;
    append_event(&forked, Event::LoginAbandoned, None, None).await;
    let cp1_fork_out =
        run_cli_audit_checkpoint(Some(&forked.config.database_url), Some(&key_path), &[]);
    assert!(cp1_fork_out.status.success());
    let cp1_fork_path = work.join("cp1-fork.json");
    std::fs::write(&cp1_fork_path, &cp1_fork_out.stdout).unwrap();

    append_event(&forked, Event::LoginFailed, None, None).await;
    append_event(&forked, Event::LoginFailed, None, None).await;
    let cp2_rewritten_out =
        run_cli_audit_checkpoint(Some(&forked.config.database_url), Some(&key_path), &[]);
    assert!(cp2_rewritten_out.status.success());
    let cp2_rewritten_path = work.join("cp2-rewritten.json");
    std::fs::write(&cp2_rewritten_path, &cp2_rewritten_out.stdout).unwrap();
    let export2_rewritten_out = run_cli_audit_export(&forked.config.database_url);
    assert!(export2_rewritten_out.status.success());
    let export2_rewritten_path = work.join("export2-rewritten.jsonl");
    std::fs::write(&export2_rewritten_path, &export2_rewritten_out.stdout).unwrap();

    let wrong_key = run_cli_audit_verify(
        &[
            "--key",
            &other_pubkey_hex,
            "--checkpoint",
            cp2_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!wrong_key.status.success());
    assert!(wrong_key.stdout.is_empty());
    assert_eq!(
        wrong_key.stderr,
        b"obsidian-server: audit checkpoint signer does not match expected key\n"
    );

    let rollback = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp2_path.to_str().unwrap(),
            "--checkpoint",
            cp1_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!rollback.status.success());
    assert!(rollback.stdout.is_empty());
    assert_eq!(
        rollback.stderr,
        b"obsidian-server: audit checkpoint rolled back from sequence 4 to 2\n"
    );

    let fork_same_seq = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp1_path.to_str().unwrap(),
            "--checkpoint",
            cp1_fork_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!fork_same_seq.status.success());
    assert!(fork_same_seq.stdout.is_empty());
    assert_eq!(
        fork_same_seq.stderr,
        b"obsidian-server: audit checkpoint forked at sequence 2\n"
    );

    let fork_rewritten = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp1_path.to_str().unwrap(),
            "--checkpoint",
            cp2_rewritten_path.to_str().unwrap(),
            "--export",
            export2_rewritten_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!fork_rewritten.status.success());
    assert!(fork_rewritten.stdout.is_empty());
    assert_eq!(
        fork_rewritten.stderr,
        b"obsidian-server: audit checkpoint forked at sequence 2\n"
    );

    let truncated_export = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_path.to_str().unwrap(),
            "--export",
            export1_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!truncated_export.status.success());
    assert!(truncated_export.stdout.is_empty());
    assert_eq!(
        truncated_export.stderr,
        b"obsidian-server: audit checkpoint does not match export\n"
    );

    let tampered_export = String::from_utf8(export2_out.stdout.clone())
        .unwrap()
        .replacen("login.succeeded", "login.failed", 1);
    let tampered_export_path = work.join("tampered-export.jsonl");
    std::fs::write(&tampered_export_path, tampered_export.as_bytes()).unwrap();
    for args in [
        vec![
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_path.to_str().unwrap(),
            "--export",
            tampered_export_path.to_str().unwrap(),
        ],
        vec![
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_path.to_str().unwrap(),
            "--export",
            "-",
        ],
    ] {
        let stdin = (args.last() == Some(&"-")).then_some(tampered_export.as_bytes());
        let result = run_cli_audit_verify(&args, stdin);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(
            result.stderr,
            b"obsidian-server: audit export entry 2 does not continue the chain\n"
        );
    }

    let mut cp2_tampered = AuditCheckpoint::from_json(&cp2_out.stdout).unwrap();
    cp2_tampered.issued_at += 1;
    let cp2_tampered_path = work.join("cp2-tampered.json");
    std::fs::write(&cp2_tampered_path, cp2_tampered.to_json()).unwrap();
    let tampered_cp = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_tampered_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!tampered_cp.status.success());
    assert!(tampered_cp.stdout.is_empty());
    assert_eq!(
        tampered_cp.stderr,
        b"obsidian-server: invalid audit checkpoint signature\n"
    );

    let mut trailing_cbor = cp2_cbor_out.stdout.clone();
    trailing_cbor.push(0x00);
    let trailing_cbor_path = work.join("trailing.cbor");
    std::fs::write(&trailing_cbor_path, &trailing_cbor).unwrap();
    let bad_cbor = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            trailing_cbor_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!bad_cbor.status.success());
    assert!(bad_cbor.stdout.is_empty());
    assert_eq!(
        bad_cbor.stderr,
        b"obsidian-server: malformed audit checkpoint\n"
    );

    let oversized_path = work.join("oversized.json");
    std::fs::write(&oversized_path, vec![b' '; MAX_CHECKPOINT_LEN + 64]).unwrap();
    let oversized = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            oversized_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!oversized.status.success());
    assert!(oversized.stdout.is_empty());
    assert_eq!(
        oversized.stderr,
        b"obsidian-server: malformed audit checkpoint\n"
    );

    let bad_prev = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            oversized_path.to_str().unwrap(),
            "--checkpoint",
            cp2_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!bad_prev.status.success());
    assert!(bad_prev.stdout.is_empty());
    assert_eq!(
        bad_prev.stderr,
        b"obsidian-server: previous checkpoint: malformed audit checkpoint\n"
    );

    let secret_key_canary = "deadbeef_secret_key_canary_value_must_not_appear_in_stderr_00000";
    for bad_key in [
        secret_key_canary,
        &pubkey_hex.to_uppercase(),
        &pubkey_hex[..62],
    ] {
        let result = run_cli_audit_verify(
            &["--key", bad_key, "--checkpoint", cp2_path.to_str().unwrap()],
            None,
        );
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(
            result.stderr,
            b"obsidian-server: audit verify --key must be a 64-character lowercase hex Ed25519 public key\n"
        );
        assert!(!String::from_utf8_lossy(&result.stderr).contains(secret_key_canary));
    }

    let missing_file = work.join("canary-missing-secret-path.json");
    let missing_cp = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            missing_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(!missing_cp.status.success());
    assert!(missing_cp.stdout.is_empty());
    assert_eq!(
        missing_cp.stderr,
        b"obsidian-server: audit verify could not read the checkpoint file\n"
    );
    assert!(!String::from_utf8_lossy(&missing_cp.stderr).contains("canary-missing-secret-path"));

    let missing_prev = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_path.to_str().unwrap(),
            "--previous",
            missing_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(!missing_prev.status.success());
    assert!(missing_prev.stdout.is_empty());
    assert_eq!(
        missing_prev.stderr,
        b"obsidian-server: audit verify could not read the previous checkpoint file\n"
    );

    let missing_export = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_path.to_str().unwrap(),
            "--export",
            missing_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(!missing_export.status.success());
    assert!(missing_export.stdout.is_empty());
    assert_eq!(
        missing_export.stderr,
        b"obsidian-server: audit verify could not read the audit export file\n"
    );

    let cp2_str = cp2_path.to_str().unwrap();
    let invalid_verify_args: [&[&str]; 10] = [
        &[],
        &["--key", &pubkey_hex],
        &["--checkpoint", cp2_str],
        &[
            "--key",
            &pubkey_hex,
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_str,
        ],
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_str,
            "--checkpoint",
            cp2_str,
        ],
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_str,
            "--cbor",
            "--cbor",
        ],
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_str,
            "--json",
            "--json",
        ],
        &["--key", &pubkey_hex, "--checkpoint", cp2_str, "--unknown"],
        &["--key", &pubkey_hex, "--checkpoint", cp2_str, "extra"],
        &["--key", &pubkey_hex, "--checkpoint", ""],
    ];
    for args in invalid_verify_args {
        let result = run_cli_audit_verify(args, None);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(
            result.stderr,
            b"obsidian-server: usage: obsidian-server audit-verify --key <pubkey hex> --checkpoint <file> [--previous <file>] [--export <file> [--start <file> --retention-days <days>]] [--cbor] [--json]\n"
        );
    }

    let verified_json_out = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp2_str,
            "--previous",
            cp1_path.to_str().unwrap(),
            "--export",
            export2_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(verified_json_out.status.success());
    assert!(verified_json_out.stderr.is_empty());
    let verified_json: serde_json::Value =
        serde_json::from_slice(&verified_json_out.stdout).unwrap();
    assert_eq!(verified_json["verified"], true);
    assert_eq!(verified_json["seq"], 4);
    assert_eq!(verified_json["row_count"], 4);
    assert_eq!(verified_json["hash"].as_str().unwrap().len(), 64);
    assert_eq!(verified_json["previous_seq"], 2);
    assert_eq!(verified_json["export_verified"], true);

    let single_json_out = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--checkpoint",
            cp1_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(single_json_out.status.success());
    let single_json: serde_json::Value = serde_json::from_slice(&single_json_out.stdout).unwrap();
    assert_eq!(single_json["verified"], true);
    assert_eq!(single_json["seq"], 2);
    assert_eq!(single_json["row_count"], 2);
    assert!(single_json.get("previous_seq").is_none());
    assert_eq!(single_json["export_verified"], false);

    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET event = 'login.failed' WHERE seq = 2")
        .execute(&server.state.db)
        .await
        .unwrap();
    let broken_cp =
        run_cli_audit_checkpoint(Some(&server.config.database_url), Some(&key_path), &[]);
    assert!(!broken_cp.status.success());
    assert!(broken_cp.stdout.is_empty());
    assert_eq!(
        broken_cp.stderr,
        b"obsidian-server: audit log entry 2 does not continue the chain\n"
    );
    let broken_stderr = String::from_utf8_lossy(&broken_cp.stderr);
    assert!(!broken_stderr.contains(&server.config.database_url));
    assert!(!broken_stderr.contains("canary-signing-key"));
    assert!(!broken_stderr.contains(&HEXLOWER.encode(&seed)));

    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test]
async fn cli_audit_checkpoint_and_verify_on_postgres() {
    let Some(url) = postgres_url().await else {
        eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let db = connect(&url).await.unwrap();
    let work = temp_dir();
    let seed = [0x84; KEY_LEN];
    let key = SigningKey::from_seed(SymmetricKey::from_bytes(seed));
    let pubkey_hex = HEXLOWER.encode(&key.verifying_key().to_bytes());
    let key_path = work.join("pg-checkpoint.key");
    write_key_file(&key_path, &seed, 0o600);

    let cp0_out = run_cli_audit_checkpoint(Some(&url), Some(&key_path), &[]);
    assert!(cp0_out.status.success());
    let cp0_path = work.join("pg-cp0.json");
    std::fs::write(&cp0_path, &cp0_out.stdout).unwrap();

    let account = [0xab; 16];
    let first = entry_hash(
        1,
        10,
        "login.succeeded",
        Some(&account),
        None,
        &GENESIS_HASH,
    );
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, account_id, device_id, prev_hash, hash) \
         VALUES (1, 10, 'login.succeeded', $1, NULL, $2, $3)",
    )
    .bind(account.to_vec())
    .bind(GENESIS_HASH.to_vec())
    .bind(first.to_vec())
    .execute(&db)
    .await
    .unwrap();

    let cp1_out = run_cli_audit_checkpoint(Some(&url), Some(&key_path), &[]);
    assert!(cp1_out.status.success());
    let cp1_path = work.join("pg-cp1.json");
    std::fs::write(&cp1_path, &cp1_out.stdout).unwrap();
    let export1_out = run_cli_audit_export(&url);
    assert!(export1_out.status.success());

    let verify1 = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp0_path.to_str().unwrap(),
            "--checkpoint",
            cp1_path.to_str().unwrap(),
            "--export",
            "-",
        ],
        Some(&export1_out.stdout),
    );
    assert!(verify1.status.success());
    assert_eq!(
        String::from_utf8(verify1.stdout).unwrap(),
        format!(
            "verified checkpoint seq=1 rows=1 hash={} previous_seq=0 export=ok\n",
            HEXLOWER.encode(&first)
        )
    );

    let second = entry_hash(2, 11, "login.failed", None, None, &first);
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, account_id, device_id, prev_hash, hash) \
         VALUES (2, 11, 'login.failed', NULL, NULL, $1, $2)",
    )
    .bind(first.to_vec())
    .bind(second.to_vec())
    .execute(&db)
    .await
    .unwrap();

    let cp2_cbor_out = run_cli_audit_checkpoint(Some(&url), Some(&key_path), &["--cbor"]);
    assert!(cp2_cbor_out.status.success());
    let cp2_cbor_path = work.join("pg-cp2.cbor");
    std::fs::write(&cp2_cbor_path, &cp2_cbor_out.stdout).unwrap();
    let export2_out = run_cli_audit_export(&url);
    assert!(export2_out.status.success());
    let export2_path = work.join("pg-export2.jsonl");
    std::fs::write(&export2_path, &export2_out.stdout).unwrap();

    let verify2 = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp1_path.to_str().unwrap(),
            "--checkpoint",
            cp2_cbor_path.to_str().unwrap(),
            "--export",
            export2_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(verify2.status.success());
    assert_eq!(
        String::from_utf8(verify2.stdout).unwrap(),
        format!(
            "verified checkpoint seq=2 rows=2 hash={} previous_seq=1 export=ok\n",
            HEXLOWER.encode(&second)
        )
    );

    let rollback = run_cli_audit_verify(
        &[
            "--key",
            &pubkey_hex,
            "--previous",
            cp2_cbor_path.to_str().unwrap(),
            "--checkpoint",
            cp1_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!rollback.status.success());
    assert!(rollback.stdout.is_empty());
    assert_eq!(
        rollback.stderr,
        b"obsidian-server: audit checkpoint rolled back from sequence 2 to 1\n"
    );

    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, prev_hash, hash) VALUES (3, 12, 'login.failed', $1, $2)",
    )
    .bind(second.to_vec())
    .bind(GENESIS_HASH.to_vec())
    .execute(&db)
    .await
    .unwrap();
    let broken = run_cli_audit_checkpoint(Some(&url), Some(&key_path), &[]);
    assert!(!broken.status.success());
    assert!(broken.stdout.is_empty());
    assert_eq!(
        broken.stderr,
        b"obsidian-server: audit log entry 3 does not continue the chain\n"
    );

    let _ = std::fs::remove_dir_all(&work);
}
