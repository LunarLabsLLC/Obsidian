mod checkpoint;
#[path = "../common/mod.rs"]
mod common;
mod retention;

use std::process::{Command, Output};

use common::{TestServer, postgres_url, sqlite_server};
use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, SigningKey, SymmetricKey};
use obsidian_keys::OrgId;
use obsidian_server::SignupMode;
use obsidian_server::audit::{
    ChainEntry, ChainError, CheckpointError, Event, ExportError, GENESIS_HASH, HashFormat,
    create_checkpoint_at, entry_hash, export_json_lines, export_org_json_lines, verify_chain,
};
use obsidian_server::store::{Dialect, connect};
use sqlx::AnyPool;

#[tokio::test]
async fn the_audit_log_is_hash_chained_and_append_only() {
    let server = sqlite_server().await;
    let account = AccountId([7; 16]);
    for event in [
        Event::LoginFailed,
        Event::LoginSucceeded,
        Event::DeviceRegistered,
    ] {
        let mut ledger = server.state.ledger().await.unwrap();
        ledger
            .append(event, Some(account), Some([9; 16]))
            .await
            .unwrap();
        ledger.commit().await.unwrap();
    }
    let mut ledger = server.state.ledger().await.unwrap();
    ledger.append(Event::LoginFailed, None, None).await.unwrap();
    drop(ledger);
    assert_eq!(verify_chain(&server.state.db).await.unwrap(), 3);

    for statement in [
        "UPDATE audit_log SET event = 'login.succeeded' WHERE seq = 1",
        "DELETE FROM audit_log WHERE seq = 3",
    ] {
        assert!(
            sqlx::query(statement)
                .execute(&server.state.db)
                .await
                .is_err()
        );
    }

    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET event = 'login.succeeded' WHERE seq = 1")
        .execute(&server.state.db)
        .await
        .unwrap();
    assert!(matches!(
        verify_chain(&server.state.db).await,
        Err(ChainError::Broken(1))
    ));
}

#[tokio::test]
async fn audit_json_lines_on_sqlite() {
    let server = sqlite_server().await;
    assert_audit_json_lines(&server.state.db, &server.config.database_url).await;
}

#[tokio::test]
async fn audit_json_lines_on_postgres() {
    let Some(url) = postgres_url().await else {
        eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    assert_audit_json_lines(&connect(&url).await.unwrap(), &url).await;
}

fn run_audit_export(url: Option<&str>) -> Output {
    run_audit_export_with(url, &[])
}

fn run_audit_export_with(url: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsidian-server"));
    command.env_clear().arg("audit-export").args(args);
    if let Some(url) = url {
        command.env("OBSIDIAN_DATABASE_URL", url);
    }
    command.output().unwrap()
}

#[test]
fn audit_export_requires_an_existing_explicit_database() {
    let result = run_audit_export(None);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(
        result.stderr,
        b"obsidian-server: audit export requires OBSIDIAN_DATABASE_URL\n"
    );

    let dir = common::temp_dir();
    let url = common::sqlite_url(&dir);
    let result = run_audit_export(Some(&url));
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(
        result.stderr,
        b"obsidian-server: audit export could not open the database\n"
    );
    assert!(!dir.join("obsidian.db").exists());

    let path = dir.join("obsidian.db");
    std::fs::File::create(&path).unwrap();
    let result = run_audit_export(Some(&url));
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(
        result.stderr,
        b"obsidian-server: audit export could not verify and encode the ledger\n"
    );
    assert_eq!(path.metadata().unwrap().len(), 0);
}

async fn assert_audit_json_lines(db: &AnyPool, url: &str) {
    assert!(export_json_lines(db, None).await.unwrap().is_empty());
    let result = run_audit_export(Some(url));
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    assert!(result.stderr.is_empty());

    let account = [0xab; 16];
    let device = [0xcd; 16];
    let first = entry_hash(
        1,
        10,
        "login.succeeded",
        Some(&account),
        Some(&device),
        &GENESIS_HASH,
    );
    let second = entry_hash(2, 10, "login.failed", None, None, &first);
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, account_id, device_id, prev_hash, hash) \
         VALUES (2, 10, 'login.failed', NULL, NULL, $1, $2), \
                (1, 10, 'login.succeeded', $3, $4, $5, $1)",
    )
    .bind(first.to_vec())
    .bind(second.to_vec())
    .bind(account.to_vec())
    .bind(device.to_vec())
    .bind(GENESIS_HASH.to_vec())
    .execute(db)
    .await
    .unwrap();

    let expected = format!(
        concat!(
            r#"{{"seq":1,"at":10,"event":"login.succeeded","account_id":"{}","device_id":"{}","prev_hash":"{}","hash":"{}"}}"#,
            "\n",
            r#"{{"seq":2,"at":10,"event":"login.failed","account_id":null,"device_id":null,"prev_hash":"{}","hash":"{}"}}"#,
            "\n",
        ),
        "ab".repeat(16),
        "cd".repeat(16),
        "00".repeat(32),
        common::hex(&first),
        common::hex(&first),
        common::hex(&second),
    );
    assert_eq!(
        export_json_lines(db, None).await.unwrap(),
        expected.as_bytes()
    );
    let result = run_audit_export(Some(url));
    assert!(result.status.success());
    assert_eq!(result.stdout, expected.as_bytes());
    assert!(result.stderr.is_empty());

    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, prev_hash, hash) VALUES (3, 10, 'login.failed', $1, $2)",
    )
    .bind(second.to_vec())
    .bind(GENESIS_HASH.to_vec())
    .execute(db)
    .await
    .unwrap();
    assert!(matches!(
        export_json_lines(db, None).await,
        Err(ExportError::Chain(ChainError::Broken(3)))
    ));
    let result = run_audit_export(Some(url));
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(
        result.stderr,
        b"obsidian-server: audit export could not verify and encode the ledger\n"
    );
}

#[tokio::test]
async fn bound_audit_chain_on_sqlite() {
    assert_bound_chain(&sqlite_server().await).await;
}

#[tokio::test]
async fn bound_audit_chain_on_postgres() {
    let Some(url) = postgres_url().await else {
        eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let dir = common::temp_dir();
    assert_bound_chain(&common::start(common::config(&dir, url, SignupMode::Open)).await).await;
}

async fn assert_bound_chain(server: &TestServer) {
    let db = &server.state.db;
    let owner = AccountId([0x11; 16]);
    let subject = AccountId([0x22; 16]);
    let org = OrgId([0x33; 16]);
    let legacy = entry_hash(1, 10, "org.created", Some(&owner.0), None, &GENESIS_HASH);
    sqlx::query(
        "INSERT INTO audit_log (seq, at, event, account_id, device_id, prev_hash, hash) \
         VALUES (1, 10, 'org.created', $1, NULL, $2, $3)",
    )
    .bind(owner.0.to_vec())
    .bind(GENESIS_HASH.to_vec())
    .bind(legacy.to_vec())
    .execute(db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_audit_entries (seq, org_id) VALUES (1, $1)")
        .bind(org.0.to_vec())
        .execute(db)
        .await
        .unwrap();

    let mut ledger = server.state.ledger().await.unwrap();
    ledger
        .append_for_org(
            Event::OrgAdminGranted,
            org,
            Some(owner),
            None,
            Some(subject),
        )
        .await
        .unwrap();
    ledger.append(Event::LoginFailed, None, None).await.unwrap();
    ledger.commit().await.unwrap();
    assert_eq!(verify_chain(db).await.unwrap(), 3);

    let formats: Vec<i64> = sqlx::query_scalar("SELECT hash_format FROM audit_log ORDER BY seq")
        .fetch_all(db)
        .await
        .unwrap();
    assert_eq!(
        formats,
        [1, HashFormat::CURRENT.id(), HashFormat::CURRENT.id()]
    );
    let (at, hash): (i64, Vec<u8>) = sqlx::query_as("SELECT at, hash FROM audit_log WHERE seq = 2")
        .fetch_one(db)
        .await
        .unwrap();
    let granted = ChainEntry {
        seq: 2,
        at,
        event: "org.admin.granted",
        account: Some(&owner.0),
        device: None,
        org: Some(&org.0),
        subject: Some(&subject.0),
        prev_hash: &legacy,
    };
    assert_eq!(hash, granted.hash(HashFormat::Bound));
    for unbound in [
        ChainEntry {
            org: None,
            ..granted
        },
        ChainEntry {
            subject: None,
            ..granted
        },
    ] {
        assert_ne!(hash, unbound.hash(HashFormat::Bound));
    }

    let export = export_json_lines(db, None).await.unwrap();
    let text = String::from_utf8(export.clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines[0].contains("format") && !lines[0].contains("org_id"));
    assert!(lines[1].ends_with(&format!(
        r#","format":2,"org_id":"{}","subject_account_id":"{}"}}"#,
        "33".repeat(16),
        "22".repeat(16)
    )));
    assert!(lines[2].ends_with(r#","format":2}"#));
    let result = run_audit_export(Some(&server.config.database_url));
    assert!(result.status.success());
    assert_eq!(result.stdout, export);

    let key = SigningKey::from_seed(SymmetricKey::from_bytes([0x41; KEY_LEN]));
    let checkpoint = create_checkpoint_at(db, &key, None, 100).await.unwrap();
    assert_eq!(checkpoint.seq, 3);
    checkpoint
        .verify_against_export(&key.verifying_key(), &export, None)
        .unwrap();
    for (from, to) in [
        ("33".repeat(16), "44".repeat(16)),
        ("22".repeat(16), "55".repeat(16)),
    ] {
        let forged = text.replacen(&from, &to, 1);
        assert_eq!(
            checkpoint.verify_against_export(&key.verifying_key(), forged.as_bytes(), None),
            Err(CheckpointError::BrokenExportChain(2))
        );
    }
    let downgraded = text.replacen(r#","format":2,"#, ",", 1);
    assert_eq!(
        checkpoint.verify_against_export(&key.verifying_key(), downgraded.as_bytes(), None),
        Err(CheckpointError::MalformedExport(2))
    );

    let drop_trigger = match Dialect::of(db) {
        Some(Dialect::Postgres) => "DROP TRIGGER org_audit_entries_no_change ON org_audit_entries",
        _ => "DROP TRIGGER org_audit_entries_no_update",
    };
    sqlx::query(drop_trigger).execute(db).await.unwrap();
    for (column, forged, original) in [
        ("subject_account_id", [0x55; 16], subject.0),
        ("org_id", [0x44; 16], org.0),
    ] {
        let set = |value: [u8; 16]| {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE org_audit_entries SET {column} = $1 WHERE seq = 2"
            )))
            .bind(value.to_vec())
            .execute(db)
        };
        set(forged).await.unwrap();
        assert!(matches!(verify_chain(db).await, Err(ChainError::Broken(2))));
        assert!(matches!(
            export_org_json_lines(db, org, None).await,
            Err(ExportError::Chain(ChainError::Broken(2)))
        ));
        assert!(matches!(
            create_checkpoint_at(db, &key, None, 101).await,
            Err(CheckpointError::BrokenChain(2))
        ));
        set(original).await.unwrap();
        assert_eq!(verify_chain(db).await.unwrap(), 3);
    }

    let mut ledger = server.state.ledger().await.unwrap();
    ledger
        .append_for_org(
            Event::OrgPolicyUpdated,
            OrgId([0x66; 16]),
            Some(owner),
            None,
            None,
        )
        .await
        .unwrap();
    ledger.commit().await.unwrap();
    let full_text = String::from_utf8(export_json_lines(db, None).await.unwrap()).unwrap();
    let org_hex = "33".repeat(16);
    let org_report = export_org_json_lines(db, org, None).await.unwrap();
    assert_eq!(org_report, format!("{}\n", lines[1]).as_bytes());
    let result = run_audit_export_with(Some(&server.config.database_url), &["--org", &org_hex]);
    assert!(result.status.success());
    assert_eq!(result.stdout, org_report);
    let other_report = export_org_json_lines(db, OrgId([0x66; 16]), None)
        .await
        .unwrap();
    assert_eq!(
        other_report,
        format!("{}\n", full_text.lines().nth(3).unwrap()).as_bytes()
    );
    assert!(
        export_org_json_lines(db, OrgId([0x77; 16]), None)
            .await
            .unwrap()
            .is_empty()
    );
    let full_lines: Vec<&str> = full_text.lines().collect();
    let tail = run_audit_export_with(Some(&server.config.database_url), &["--after", "2"]);
    assert!(tail.status.success());
    assert_eq!(
        tail.stdout,
        format!("{}\n{}\n", full_lines[2], full_lines[3]).as_bytes()
    );
    let paged = run_audit_export_with(
        Some(&server.config.database_url),
        &["--after", "1", "--limit", "2"],
    );
    assert!(paged.status.success());
    assert_eq!(
        paged.stdout,
        format!("{}\n{}\n", full_lines[1], full_lines[2]).as_bytes()
    );
    let org_after = run_audit_export_with(
        Some(&server.config.database_url),
        &["--org", &org_hex, "--after", "1", "--limit", "1"],
    );
    assert!(org_after.status.success());
    assert_eq!(org_after.stdout, org_report);
    let org_empty = run_audit_export_with(
        Some(&server.config.database_url),
        &["--org", &org_hex, "--after", "2"],
    );
    assert!(org_empty.status.success());
    assert!(org_empty.stdout.is_empty());

    let out_dir = common::temp_dir();
    let out_path = out_dir.join("export.jsonl");
    let to_file = run_audit_export_with(
        Some(&server.config.database_url),
        &["--org", &org_hex, "--out", out_path.to_str().unwrap()],
    );
    assert!(to_file.status.success());
    assert!(to_file.stdout.is_empty());
    assert!(to_file.stderr.is_empty());
    assert_eq!(std::fs::read(&out_path).unwrap(), org_report);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
    let overwrite = run_audit_export_with(
        Some(&server.config.database_url),
        &["--org", &org_hex, "--out", out_path.to_str().unwrap()],
    );
    assert!(!overwrite.status.success());
    assert!(overwrite.stdout.is_empty());
    assert_eq!(
        overwrite.stderr,
        b"obsidian-server: audit export output file already exists\n"
    );
    assert_eq!(std::fs::read(&out_path).unwrap(), org_report);
    assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&out_dir);

    let short = "33".repeat(15);
    let upper = "AB".repeat(16);
    let invalid: [&[&str]; 16] = [
        &["--org"],
        &["--org", &short],
        &["--org", &upper],
        &["--org", &org_hex, "--org", &org_hex],
        &["--org", &org_hex, "extra"],
        &["--account", &org_hex],
        &["--start", "--org", &org_hex],
        &[&org_hex],
        &["--after"],
        &["--after", "-1"],
        &["--after", "abc"],
        &["--limit"],
        &["--limit", "0"],
        &["--out"],
        &["--out", ""],
        &["--out", "a.jsonl", "--out", "b.jsonl"],
    ];
    for args in invalid {
        let result = run_audit_export_with(Some(&server.config.database_url), args);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert_eq!(
            result.stderr,
            b"obsidian-server: usage: obsidian-server audit-export [--org <org id hex>] [--after <seq>] [--limit <count>] [--out <file>] | --start [--out <file>]\n"
        );
    }
}
