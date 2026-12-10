use std::path::{Path, PathBuf};

use obsidian_crypto::sha256;
use obsidian_server::store::sync::{self as db, NewMailbox};
use obsidian_server::store::{Dialect, begin_read};
use obsidian_vault::DeviceId;

use super::{databases, put_record, seed_vault};

#[tokio::test]
async fn a_read_transaction_sees_one_snapshot_on_both_dialects() {
    for db in databases().await {
        let vault = seed_vault(&db.pool).await;
        let mut tx = begin_read(&db.pool).await.unwrap();
        let first = db::registry_head(&mut *tx, vault.account).await.unwrap();
        sqlx::query("UPDATE sync_accounts SET registry_seq = registry_seq + 1 WHERE id = $1")
            .bind(vault.account.to_vec())
            .execute(&db.pool)
            .await
            .unwrap();
        let second = db::registry_head(&mut *tx, vault.account).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(first, second, "{}", db.dialect.name());
        let after = db::registry_head(&db.pool, vault.account).await.unwrap();
        assert_eq!(after.0, first.0 + 1, "{}", db.dialect.name());
    }
}

#[tokio::test]
async fn vault_heads_answers_from_stored_counters_without_the_commit_body() {
    for db in databases().await {
        let vault = seed_vault(&db.pool).await;
        let device = DeviceId([7; 16]);
        let mut counters = device.0.to_vec();
        counters.extend_from_slice(&42u64.to_be_bytes());
        let next = (1, sha256(b"next"));
        assert!(
            db::move_head(
                &db.pool,
                vault.account,
                vault.vault,
                vault.genesis,
                next,
                Some(counters),
            )
            .await
            .unwrap()
        );
        sqlx::query("DELETE FROM sync_commits WHERE account_id = $1")
            .bind(vault.account.to_vec())
            .execute(&db.pool)
            .await
            .unwrap();
        let mut connection = db.pool.acquire().await.unwrap();
        let heads = db::vault_heads(&mut connection, vault.account)
            .await
            .unwrap();
        assert_eq!(heads.len(), 1, "{}", db.dialect.name());
        assert_eq!(heads[0].seq, 1, "{}", db.dialect.name());
        assert_eq!(
            db::counter_of(&heads[0].counters, device),
            42,
            "{}",
            db.dialect.name()
        );
        assert_eq!(
            db::counter_of(&heads[0].counters, DeviceId([8; 16])),
            0,
            "{}",
            db.dialect.name()
        );
    }
}

#[tokio::test]
async fn ids_sort_bytewise_on_both_dialects() {
    for db in databases().await {
        let vault = seed_vault(&db.pool).await;
        for first in [0xff, 0x00, 0x80, 0x7f] {
            let mut item = [0x11; 16];
            item[0] = first;
            put_record(&db.pool, &vault, item, 1).await.unwrap();
        }
        let page = db::record_page(&db.pool, vault.account, vault.vault, None, 10)
            .await
            .unwrap();
        let order: Vec<u8> = page.iter().map(|(record, _)| record.item.0[0]).collect();
        assert_eq!(order, [0x00, 0x7f, 0x80, 0xff], "{}", db.dialect.name());
        let mut cursor = [0x11; 16];
        cursor[0] = 0x7f;
        let after = db::record_page(
            &db.pool,
            vault.account,
            vault.vault,
            Some(obsidian_vault::ItemId(cursor)),
            10,
        )
        .await
        .unwrap();
        let order: Vec<u8> = after.iter().map(|(record, _)| record.item.0[0]).collect();
        assert_eq!(order, [0x80, 0xff], "{}", db.dialect.name());
    }
}

#[tokio::test]
async fn integers_round_trip_at_the_i64_edges() {
    for db in databases().await {
        for value in [i64::MIN, -1, 0, i64::MAX] {
            let back: i64 = sqlx::query_scalar("SELECT CAST($1 AS BIGINT)")
                .bind(value)
                .fetch_one(&db.pool)
                .await
                .unwrap();
            assert_eq!(back, value, "{}", db.dialect.name());
        }
        assert_eq!(db::int(u64::MAX), i64::MAX);
        assert_eq!(db::uint(-1), 0);
    }
}

#[tokio::test]
async fn literal_and_count_integers_widen_to_i64_but_sum_needs_a_cast() {
    for db in databases().await {
        let one: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(one, 1);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_records")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        let uncast = sqlx::query_scalar::<_, i64>("SELECT SUM(size) FROM sync_records")
            .fetch_one(&db.pool)
            .await;
        match db.dialect {
            Dialect::Sqlite => assert!(matches!(uncast, Err(sqlx::Error::ColumnDecode { .. }))),
            Dialect::Postgres => {
                let error = uncast.unwrap_err().to_string();
                assert!(error.contains("Numeric"), "{error}");
            }
        }
        let cast: i64 =
            sqlx::query_scalar("SELECT CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM sync_records")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(cast, 0);
    }
}

#[tokio::test]
async fn time_types_do_not_cross_the_any_driver() {
    for db in databases().await {
        let now = sqlx::query_scalar::<_, String>("SELECT CURRENT_TIMESTAMP")
            .fetch_one(&db.pool)
            .await;
        match db.dialect {
            Dialect::Sqlite => assert!(now.is_ok()),
            Dialect::Postgres => {
                let error = now.unwrap_err().to_string();
                assert!(error.contains("Timestamptz"), "{error}");
            }
        }
    }
}

#[tokio::test]
async fn booleans_only_cross_as_integers() {
    for db in databases().await {
        let vault = seed_vault(&db.pool).await;
        let insert = sqlx::query(
            "INSERT INTO sync_devices (account_id, device_id, signing_key, active) VALUES ($1, $2, $3, $4)",
        )
        .bind(vault.account.to_vec())
        .bind(vec![4u8; 16])
        .bind(vec![5u8; 32])
        .bind(true)
        .execute(&db.pool)
        .await;
        match db.dialect {
            Dialect::Sqlite => assert!(insert.is_ok()),
            Dialect::Postgres => {
                let error = insert.unwrap_err().to_string();
                assert!(error.contains("boolean"), "{error}");
            }
        }
        let comparison = sqlx::query_scalar::<_, bool>("SELECT 1 = 1")
            .fetch_one(&db.pool)
            .await;
        match db.dialect {
            Dialect::Sqlite => assert!(comparison.is_err()),
            Dialect::Postgres => assert!(comparison.unwrap()),
        }
    }
}

#[tokio::test]
async fn returning_and_upserts_behave_the_same() {
    for db in databases().await {
        let vault = seed_vault(&db.pool).await;
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO sync_registry_entries (account_id, seq, entry) VALUES ($1, $2, $3) RETURNING seq",
        )
        .bind(vault.account.to_vec())
        .bind(7i64)
        .bind(vec![1u8])
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(seq, 7, "{}", db.dialect.name());

        let mailbox = NewMailbox {
            id: [9; 16],
            account: vault.account,
            device: [8; 16],
            read_secret_hash: [7; 32],
            blob: vec![1, 2, 3],
            expires_at: 10,
            kind: "pairing",
        };
        assert!(db::insert_mailbox(&db.pool, &mailbox).await.unwrap());
        assert!(!db::insert_mailbox(&db.pool, &mailbox).await.unwrap());

        put_record(&db.pool, &vault, [3; 16], 1).await.unwrap();
        put_record(&db.pool, &vault, [3; 16], 2).await.unwrap();
        let changed = db::changed_records(&db.pool, vault.account, vault.vault, Some(1))
            .await
            .unwrap();
        assert_eq!(changed.len(), 1, "{}", db.dialect.name());

        assert!(db::charge(&db.pool, vault.account, 10).await.unwrap());
        assert!(!db::charge(&db.pool, vault.account, -11).await.unwrap());
        assert!(!db::charge(&db.pool, vault.account, 1 << 41).await.unwrap());
    }
}

#[tokio::test]
async fn connection_settings_differ_between_dialects() {
    for db in databases().await {
        match db.dialect {
            Dialect::Sqlite => {
                let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                    .fetch_one(&db.pool)
                    .await
                    .unwrap();
                assert_eq!(mode, "wal");
                let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
                    .fetch_one(&db.pool)
                    .await
                    .unwrap();
                assert_eq!(foreign_keys, 1);
                let busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
                    .fetch_one(&db.pool)
                    .await
                    .unwrap();
                assert_eq!(busy, 5000);
            }
            Dialect::Postgres => {
                let isolation: String =
                    sqlx::query_scalar("SELECT current_setting('transaction_isolation')")
                        .fetch_one(&db.pool)
                        .await
                        .unwrap();
                assert_eq!(isolation, "read committed");
            }
        }
    }
}

const NON_PORTABLE_TYPES: [&str; 14] = [
    "TIMESTAMP",
    "TIMESTAMPTZ",
    "DATE",
    "TIME",
    "INTERVAL",
    "CURRENT_TIMESTAMP",
    "CURRENT_DATE",
    "NOW",
    "BOOLEAN",
    "BOOL",
    "TRUE",
    "FALSE",
    "NUMERIC",
    "DECIMAL",
];

fn files(dir: &Path, extension: &str, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, extension, found);
        } else if path.extension().is_some_and(|found| found == extension) {
            found.push(path);
        }
    }
}

#[test]
fn queries_and_migrations_keep_the_any_conventions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut migrations = Vec::new();
    files(&root.join("migrations"), "sql", &mut migrations);
    assert!(migrations.len() >= 8);
    for path in &migrations {
        let sql = std::fs::read_to_string(path).unwrap().to_uppercase();
        let found: Vec<&str> = sql
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|word| NON_PORTABLE_TYPES.contains(word))
            .collect();
        assert!(found.is_empty(), "{}: {found:?}", path.display());
    }
    let mut sources = Vec::new();
    files(&root.join("src"), "rs", &mut sources);
    assert!(!sources.is_empty());
    for path in &sources {
        let code = std::fs::read_to_string(path).unwrap().to_uppercase();
        for (at, _) in code.match_indices("SUM(") {
            let word_start = code[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '.');
            assert!(
                !word_start || code[..at].ends_with("CAST(COALESCE("),
                "{}: SUM needs CAST(COALESCE(SUM(...), 0) AS BIGINT)",
                path.display()
            );
        }
        for banned in [
            "CURRENT_TIMESTAMP",
            "CURRENT_DATE",
            ".BIND(TRUE",
            ".BIND(FALSE",
        ] {
            assert!(!code.contains(banned), "{}: {banned}", path.display());
        }
    }
}
