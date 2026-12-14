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

    let empty_cp = create_checkpoint_at(&server.state.db, &key, 1_700_000_000)
        .await
        .unwrap();
    assert_eq!(empty_cp.version, AUDIT_CHECKPOINT_VERSION);
    assert_eq!(empty_cp.signer, vk.to_bytes());
    assert_eq!(empty_cp.seq, 0);
    assert_eq!(empty_cp.hash, GENESIS_HASH);
    assert_eq!(empty_cp.row_count, 0);
    assert_eq!(empty_cp.issued_at, 1_700_000_000);
    empty_cp.verify(&vk).unwrap();
    let empty_export = export_json_lines(&server.state.db).await.unwrap();
    assert!(empty_export.is_empty());
    empty_cp.verify_against_export(&vk, &empty_export).unwrap();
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

    let checkpoint = create_checkpoint(&server.state.db, &key).await.unwrap();
    assert_eq!(checkpoint.version, AUDIT_CHECKPOINT_VERSION);
    assert_eq!(checkpoint.signer, vk.to_bytes());
    assert_eq!(checkpoint.seq, 3);
    assert_eq!(checkpoint.row_count, 3);
    assert_ne!(checkpoint.hash, GENESIS_HASH);

    let export = export_json_lines(&server.state.db).await.unwrap();
    checkpoint.verify(&vk).unwrap();
    checkpoint.verify_against_export(&vk, &export).unwrap();

    let from_cbor = AuditCheckpoint::from_cbor(&checkpoint.to_cbor()).unwrap();
    assert_eq!(from_cbor, checkpoint);
    from_cbor.verify_against_export(&vk, &export).unwrap();

    let from_json = AuditCheckpoint::from_json(&checkpoint.to_json()).unwrap();
    assert_eq!(from_json, checkpoint);
    from_json.verify_against_export(&vk, &export).unwrap();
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

    assert!(create_checkpoint(&server.state.db, &key).await.is_ok());

    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET event = 'login.failed' WHERE seq = 2")
        .execute(&server.state.db)
        .await
        .unwrap();

    assert_eq!(
        create_checkpoint(&server.state.db, &key).await,
        Err(CheckpointError::BrokenChain(2))
    );

    let second_server = sqlite_server().await;
    append_event(&second_server, Event::LoginFailed, None, None).await;
    let tip = create_checkpoint(&second_server.state.db, &key)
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
        create_checkpoint(&second_server.state.db, &key).await,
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
    let cp = create_checkpoint_at(&server.state.db, &key, 1_700_000_123)
        .await
        .unwrap();
    let export = export_json_lines(&server.state.db).await.unwrap();

    assert_eq!(cp.verify(&other_vk), Err(CheckpointError::SignerMismatch));
    assert_eq!(
        cp.verify_against_export(&other_vk, &export),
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

    let cp = create_checkpoint(&server.state.db, &key).await.unwrap();
    let export = export_json_lines(&server.state.db).await.unwrap();
    cp.verify_against_export(&vk, &export).unwrap();

    assert_eq!(
        cp.verify_against_export(&vk, b""),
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
        cp.verify_against_export(&vk, &truncated_two),
        Err(CheckpointError::ExportMismatch)
    );

    let missing_newline = export.strip_suffix(b"\n").unwrap();
    assert_eq!(
        cp.verify_against_export(&vk, missing_newline),
        Err(CheckpointError::MalformedExport(3))
    );

    let mut with_blank_line = export.clone();
    with_blank_line.push(b'\n');
    assert_eq!(
        cp.verify_against_export(&vk, &with_blank_line),
        Err(CheckpointError::MalformedExport(4))
    );

    let altered_event =
        String::from_utf8(export.clone())
            .unwrap()
            .replacen("login.succeeded", "login.failed", 1);
    assert_eq!(
        cp.verify_against_export(&vk, altered_event.as_bytes()),
        Err(CheckpointError::BrokenExportChain(2))
    );

    let extra_field = String::from_utf8(export.clone()).unwrap().replacen(
        r#""seq":1,"#,
        r#""seq":1,"extra":true,"#,
        1,
    );
    assert_eq!(
        cp.verify_against_export(&vk, extra_field.as_bytes()),
        Err(CheckpointError::MalformedExport(1))
    );

    let uppercase_hex =
        String::from_utf8(export.clone())
            .unwrap()
            .replacen(&"aa".repeat(16), &"AA".repeat(16), 1);
    assert_eq!(
        cp.verify_against_export(&vk, uppercase_hex.as_bytes()),
        Err(CheckpointError::MalformedExport(1))
    );

    append_event(&server, Event::LoginFailed, None, None).await;
    let longer_export = export_json_lines(&server.state.db).await.unwrap();
    assert_eq!(
        cp.verify_against_export(&vk, &longer_export),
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
        cp.verify_against_export(&vk, forged_export.as_bytes()),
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

    let cp0 = create_checkpoint_at(&server.state.db, &key, 1_700_000_000)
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
    let cp1 = create_checkpoint_at(&server.state.db, &key, 1_700_000_010)
        .await
        .unwrap();
    let export1 = export_json_lines(&server.state.db).await.unwrap();

    cp1.verify_continuity(&cp0, &vk).unwrap();
    cp1.verify_export_continuity(&cp0, &vk, &export1).unwrap();

    append_event(
        &server,
        Event::DeviceRegistered,
        Some(AccountId([1; 16])),
        Some([2; 16]),
    )
    .await;
    append_event(&server, Event::LoginFailed, Some(AccountId([1; 16])), None).await;
    let cp2 = create_checkpoint_at(&server.state.db, &key, 1_700_000_020)
        .await
        .unwrap();
    let export2 = export_json_lines(&server.state.db).await.unwrap();

    cp2.verify_continuity(&cp1, &vk).unwrap();
    cp2.verify_export_continuity(&cp1, &vk, &export2).unwrap();

    let cp2_repeat = create_checkpoint_at(&server.state.db, &key, 1_700_000_030)
        .await
        .unwrap();
    cp2_repeat.verify_continuity(&cp2, &vk).unwrap();
    cp2_repeat
        .verify_export_continuity(&cp2, &vk, &export2)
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
    let cp1_fork = create_checkpoint_at(&forked_server.state.db, &key, 1_700_000_015)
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
    let cp2_rewritten = create_checkpoint_at(&forked_server.state.db, &key, 1_700_000_025)
        .await
        .unwrap();
    let export2_rewritten = export_json_lines(&forked_server.state.db).await.unwrap();
    assert_eq!(
        cp2_rewritten.verify_export_continuity(&cp1, &vk, &export2_rewritten),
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
    let cp = create_checkpoint_at(&server.state.db, &key, 1_700_000_500)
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

    let cp = create_checkpoint(&server.state.db, &key).await.unwrap();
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
    let error = create_checkpoint(&empty_db, &key).await.unwrap_err();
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

    let cp0 = create_checkpoint_at(db, &key, 100).await.unwrap();
    let export0 = export_json_lines(db).await.unwrap();
    cp0.verify_against_export(&vk, &export0).unwrap();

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

    let cp1 = create_checkpoint_at(db, &key, 101).await.unwrap();
    let export1 = export_json_lines(db).await.unwrap();
    cp1.verify_against_export(&vk, &export1).unwrap();
    cp1.verify_export_continuity(&cp0, &vk, &export1).unwrap();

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

    let cp2 = create_checkpoint_at(db, &key, 102).await.unwrap();
    let export2 = export_json_lines(db).await.unwrap();
    cp2.verify_against_export(&vk, &export2).unwrap();
    cp2.verify_export_continuity(&cp1, &vk, &export2).unwrap();
}

#[tokio::test]
async fn checkpoint_creation_and_continuity_on_postgres() {
    let Some(url) = postgres_url().await else {
        eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    assert_checkpoint_flow(&connect(&url).await.unwrap()).await;
}
