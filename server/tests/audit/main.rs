mod checkpoint;
#[path = "../common/mod.rs"]
mod common;

use std::process::{Command, Output};

use common::{postgres_url, sqlite_server};
use obsidian_account::AccountId;
use obsidian_server::audit::{
    ChainError, Event, ExportError, GENESIS_HASH, entry_hash, export_json_lines, verify_chain,
};
use obsidian_server::store::connect;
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
    let mut command = Command::new(env!("CARGO_BIN_EXE_obsidian-server"));
    command.env_clear().arg("audit-export");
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
    assert!(export_json_lines(db).await.unwrap().is_empty());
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
    assert_eq!(export_json_lines(db).await.unwrap(), expected.as_bytes());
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
        export_json_lines(db).await,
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
