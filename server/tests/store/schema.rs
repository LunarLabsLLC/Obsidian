use std::collections::BTreeSet;

use obsidian_server::StartError;
use obsidian_server::store::{Dialect, connect, sync};
use obsidian_vault::DeviceId;
use sqlx::AnyPool;
use sqlx::migrate::MigrateError;

use super::{Db, databases};

fn normal_type(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "blob" | "bytea" => "bytes".to_owned(),
        "integer" | "bigint" => "int".to_owned(),
        "text" => "text".to_owned(),
        other => format!("raw:{other}"),
    }
}

async fn strings(pool: &AnyPool, sql: &'static str, table: &str) -> Vec<Vec<String>> {
    use sqlx::Row;
    sqlx::query(sql)
        .bind(table.to_owned())
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| {
            (0..row.len())
                .map(|index| {
                    row.try_get::<String, _>(index)
                        .or_else(|_| row.try_get::<i64, _>(index).map(|v| v.to_string()))
                        .unwrap()
                })
                .collect()
        })
        .collect()
}

async fn sqlite_schema(pool: &AnyPool) -> BTreeSet<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut facts = BTreeSet::new();
    for table in tables {
        let mut pk = Vec::new();
        for column in strings(
            pool,
            "SELECT name, type, \"notnull\", pk FROM pragma_table_info($1) ORDER BY cid",
            &table,
        )
        .await
        {
            let required = column[2] == "1" || column[3] != "0";
            facts.insert(format!(
                "column {table}.{} {} {}",
                column[0],
                normal_type(&column[1]),
                if required { "not-null" } else { "null" }
            ));
            if column[3] != "0" {
                pk.push((column[3].clone(), column[0].clone()));
            }
        }
        pk.sort();
        let pk: Vec<String> = pk.into_iter().map(|(_, name)| name).collect();
        facts.insert(format!("pk {table} ({})", pk.join(",")));
        for index in strings(
            pool,
            "SELECT name, \"unique\", origin FROM pragma_index_list($1)",
            &table,
        )
        .await
        {
            if index[2] == "pk" {
                continue;
            }
            let columns: Vec<String> =
                sqlx::query_scalar("SELECT name FROM pragma_index_info($1) ORDER BY seqno")
                    .bind(index[0].clone())
                    .fetch_all(pool)
                    .await
                    .unwrap();
            let kind = if index[1] == "1" { "unique" } else { "index" };
            facts.insert(format!("{kind} {table} ({})", columns.join(",")));
        }
        let mut keys: Vec<(String, String, String, String)> = Vec::new();
        for key in strings(
            pool,
            "SELECT id, \"table\", \"from\", \"to\" FROM pragma_foreign_key_list($1) ORDER BY id, seq",
            &table,
        )
        .await
        {
            match keys.last_mut() {
                Some(last) if last.0 == key[0] => {
                    last.2.push(',');
                    last.2.push_str(&key[2]);
                    last.3.push(',');
                    last.3.push_str(&key[3]);
                }
                _ => keys.push((key[0].clone(), key[1].clone(), key[2].clone(), key[3].clone())),
            }
        }
        for (_, target, from, to) in keys {
            facts.insert(format!("fk {table} ({from}) -> {target} ({to})"));
        }
        let sql: String = sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name = $1")
            .bind(table.clone())
            .fetch_one(pool)
            .await
            .unwrap();
        let checks = sql.to_ascii_uppercase().matches("CHECK (").count();
        facts.insert(format!("checks {table} {checks}"));
    }
    facts
}

const PG_COLUMNS: &str = "SELECT CAST(column_name AS TEXT), CAST(data_type AS TEXT), CAST(is_nullable AS TEXT) \
     FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1";

const PG_INDEXES: &str = "SELECT CASE WHEN ix.indisunique THEN 1 ELSE 0 END, CASE WHEN ix.indisprimary THEN 1 ELSE 0 END, \
     CAST((SELECT string_agg(a.attname, ',' ORDER BY k.ord) FROM unnest(CAST(ix.indkey AS int2[])) WITH ORDINALITY k(attnum, ord) \
     JOIN pg_attribute a ON a.attrelid = ix.indrelid AND a.attnum = k.attnum) AS TEXT) \
     FROM pg_index ix JOIN pg_class t ON t.oid = ix.indrelid JOIN pg_namespace n ON n.oid = t.relnamespace \
     WHERE n.nspname = current_schema() AND t.relname = $1";

const PG_FOREIGN_KEYS: &str = "SELECT CAST(rt.relname AS TEXT), \
     CAST((SELECT string_agg(a.attname, ',' ORDER BY k.ord) FROM unnest(c.conkey) WITH ORDINALITY k(attnum, ord) \
     JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) AS TEXT), \
     CAST((SELECT string_agg(a.attname, ',' ORDER BY k.ord) FROM unnest(c.confkey) WITH ORDINALITY k(attnum, ord) \
     JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) AS TEXT) \
     FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_class rt ON rt.oid = c.confrelid \
     JOIN pg_namespace n ON n.oid = t.relnamespace \
     WHERE c.contype = 'f' AND n.nspname = current_schema() AND t.relname = $1";

const PG_CHECKS: &str = "SELECT CAST(COUNT(*) AS TEXT) FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid \
     JOIN pg_namespace n ON n.oid = t.relnamespace \
     WHERE c.contype = 'c' AND n.nspname = current_schema() AND t.relname = $1";

async fn postgres_schema(pool: &AnyPool) -> BTreeSet<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT CAST(table_name AS TEXT) FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut facts = BTreeSet::new();
    for table in tables {
        for column in strings(pool, PG_COLUMNS, &table).await {
            facts.insert(format!(
                "column {table}.{} {} {}",
                column[0],
                normal_type(&column[1]),
                if column[2] == "NO" {
                    "not-null"
                } else {
                    "null"
                }
            ));
        }
        for index in strings(pool, PG_INDEXES, &table).await {
            let fact = match (index[0].as_str(), index[1].as_str()) {
                (_, "1") => format!("pk {table} ({})", index[2]),
                ("1", _) => format!("unique {table} ({})", index[2]),
                _ => format!("index {table} ({})", index[2]),
            };
            facts.insert(fact);
        }
        for key in strings(pool, PG_FOREIGN_KEYS, &table).await {
            facts.insert(format!(
                "fk {table} ({}) -> {} ({})",
                key[1], key[0], key[2]
            ));
        }
        let checks = strings(pool, PG_CHECKS, &table).await;
        facts.insert(format!("checks {table} {}", checks[0][0]));
    }
    facts
}

async fn schema(db: &Db) -> BTreeSet<String> {
    let mut facts = match db.dialect {
        Dialect::Sqlite => sqlite_schema(&db.pool).await,
        Dialect::Postgres => postgres_schema(&db.pool).await,
    };
    let migrations: Vec<(i64, String)> =
        sqlx::query_as("SELECT version, description FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    for (version, description) in migrations {
        facts.insert(format!("migration {version} {description}"));
    }
    facts
}

#[tokio::test]
async fn fresh_databases_reach_the_same_schema() {
    let databases = databases().await;
    let [sqlite, postgres] = databases.as_slice() else {
        eprintln!("skipped: needs both dialects");
        return;
    };
    let left = schema(sqlite).await;
    let right = schema(postgres).await;
    assert!(left.iter().any(|fact| fact.starts_with("fk sync_records")));
    assert!(left.iter().any(|fact| fact.starts_with("migration 2")));
    let only_sqlite: Vec<_> = left.difference(&right).collect();
    let only_postgres: Vec<_> = right.difference(&left).collect();
    assert!(
        only_sqlite.is_empty() && only_postgres.is_empty(),
        "only sqlite: {only_sqlite:#?}\nonly postgres: {only_postgres:#?}"
    );
    eprintln!("{} schema facts match", left.len());
}

#[tokio::test]
async fn the_audit_log_is_append_only_on_both_dialects() {
    for db in databases().await {
        sqlx::query(
            "INSERT INTO audit_log (seq, at, event, prev_hash, hash) VALUES (1, 0, 'test', $1, $2)",
        )
        .bind(vec![0u8; 32])
        .bind(vec![1u8; 32])
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO org_audit_entries (seq, org_id) VALUES (1, $1)")
            .bind(vec![0u8; 16])
            .execute(&db.pool)
            .await
            .unwrap();
        for statement in [
            "UPDATE audit_log SET event = 'changed'",
            "DELETE FROM audit_log WHERE seq = 1",
            "DELETE FROM audit_log",
            "UPDATE org_audit_entries SET seq = 2",
            "DELETE FROM org_audit_entries",
        ] {
            let refused = sqlx::query(statement).execute(&db.pool).await.unwrap_err();
            assert!(
                refused.to_string().contains("append-only"),
                "{}: {refused}",
                db.dialect.name()
            );
        }
        if db.dialect == Dialect::Postgres {
            for table in ["TRUNCATE audit_log", "TRUNCATE org_audit_entries"] {
                let refused = sqlx::query(table).execute(&db.pool).await.unwrap_err();
                assert!(refused.to_string().contains("append-only"), "{refused}");
            }
        }
    }
}

#[tokio::test]
async fn an_older_binary_refuses_a_newer_or_edited_schema() {
    for db in databases().await {
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
             VALUES (9999, 'from a newer release', TRUE, $1, 0)",
        )
        .bind(vec![0u8; 48])
        .execute(&db.pool)
        .await
        .unwrap();
        let newer = connect(&db.url).await.unwrap_err();
        assert!(
            matches!(
                newer,
                StartError::Migrate(MigrateError::VersionMissing(9999))
            ),
            "{}: {newer}",
            db.dialect.name()
        );
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 9999")
            .execute(&db.pool)
            .await
            .unwrap();
        connect(&db.url).await.unwrap();

        sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 2")
            .bind(vec![0u8; 48])
            .execute(&db.pool)
            .await
            .unwrap();
        let edited = connect(&db.url).await.unwrap_err();
        assert!(
            matches!(
                edited,
                StartError::Migrate(MigrateError::VersionMismatch(2))
            ),
            "{}: {edited}",
            db.dialect.name()
        );
    }
}

const KEPT_EMAILS: [&str; 2] = ["owner@example.com", "o'neil+tag@example.com"];

const CLEARED_EMAILS: [&str; 8] = [
    "x <victim@example.com>",
    "\"victim@example.com\"@attacker.example",
    "a(b)@example.com",
    "a[b]@example.com",
    "owner@example.com,victim@example.com",
    "owner@example.com;victim@example.com",
    "owner@example.com:25",
    "a\\b@example.com",
];

static SQLITE_0008: sqlx::migrate::Migrator = sqlx::migrate!("migrations/sqlite");
static POSTGRES_0008: sqlx::migrate::Migrator = sqlx::migrate!("migrations/postgres");

async fn seed_email(pool: &AnyPool, email: &str) -> [u8; 16] {
    let id: [u8; 16] = obsidian_crypto::random_bytes().unwrap();
    sqlx::query(
        "INSERT INTO accounts (id, opaque_record, stretching_profile, server_slot, recovery_slot, created_at, email) \
         VALUES ($1, $2, 'standard', $3, $4, 0, $5)",
    )
    .bind(id.to_vec())
    .bind(vec![1u8; 8])
    .bind(vec![2u8; 8])
    .bind(vec![3u8; 8])
    .bind(email.to_owned())
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn stored_email(pool: &AnyPool, id: [u8; 16]) -> Option<String> {
    sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(id.to_vec())
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn migration_0008_clears_stored_emails_the_new_rules_refuse() {
    let mut urls = vec![super::sqlite_url()];
    match super::common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    for url in urls {
        let dialect = Dialect::from_url(&url).unwrap();
        sqlx::any::install_default_drivers();
        let pool = AnyPool::connect(&url).await.unwrap();
        let migrations = match dialect {
            Dialect::Sqlite => &SQLITE_0008,
            Dialect::Postgres => &POSTGRES_0008,
        };
        migrations.run_to(7, &pool).await.unwrap();

        let mut kept = Vec::new();
        for email in KEPT_EMAILS {
            kept.push((email, seed_email(&pool, email).await));
        }
        let mut cleared = Vec::new();
        for email in CLEARED_EMAILS {
            cleared.push((email, seed_email(&pool, email).await));
        }

        migrations.run(&pool).await.unwrap();

        for (email, id) in kept {
            assert_eq!(
                stored_email(&pool, id).await.as_deref(),
                Some(email),
                "{}: dropped {email}",
                dialect.name()
            );
        }
        for (email, id) in cleared {
            assert_eq!(
                stored_email(&pool, id).await,
                None,
                "{}: kept {email}",
                dialect.name()
            );
        }
        pool.close().await;
    }
}

static SQLITE_0009: sqlx::migrate::Migrator = sqlx::migrate!("migrations/sqlite");
static POSTGRES_0009: sqlx::migrate::Migrator = sqlx::migrate!("migrations/postgres");

async fn seed_sync_account(pool: &AnyPool) -> [u8; 16] {
    let owner = seed_email(pool, "owner@example.com").await;
    let account: [u8; 16] = obsidian_crypto::random_bytes().unwrap();
    sqlx::query(
        "INSERT INTO sync_accounts (id, owner_id, registry_seq, registry_hash, used_bytes, quota_bytes, created_at) \
         VALUES ($1, $2, 3, $3, 0, 1024, 0)",
    )
    .bind(account.to_vec())
    .bind(owner.to_vec())
    .bind(vec![4u8; 32])
    .execute(pool)
    .await
    .unwrap();
    account
}

#[tokio::test]
async fn migration_0009_adds_recovery_columns_an_existing_account_has_not_cached_yet() {
    let mut urls = vec![super::sqlite_url()];
    match super::common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    for url in urls {
        let dialect = Dialect::from_url(&url).unwrap();
        sqlx::any::install_default_drivers();
        let pool = AnyPool::connect(&url).await.unwrap();
        let migrations = match dialect {
            Dialect::Sqlite => &SQLITE_0009,
            Dialect::Postgres => &POSTGRES_0009,
        };
        migrations.run_to(8, &pool).await.unwrap();
        let missing: Result<i64, _> = sqlx::query_scalar("SELECT recovery_seq FROM sync_accounts")
            .fetch_optional(&pool)
            .await
            .map(Option::unwrap_or_default);
        assert!(missing.is_err(), "{}", dialect.name());
        let account = seed_sync_account(&pool).await;

        migrations.run(&pool).await.unwrap();

        type Row = (Option<Vec<u8>>, Option<Vec<u8>>, i64, i64);
        let row: Row = sqlx::query_as(
            "SELECT recovery_id, recovery_key, recovery_seq, registry_seq FROM sync_accounts WHERE id = $1",
        )
        .bind(account.to_vec())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (None, None, -1, 3), "{}", dialect.name());

        let refused = sqlx::query("UPDATE sync_accounts SET recovery_id = $1 WHERE id = $2")
            .bind(vec![5u8; 31])
            .bind(account.to_vec())
            .execute(&pool)
            .await;
        assert!(refused.is_err(), "{}", dialect.name());

        let backfilled = obsidian_server::store::sync::accounts_without_cached_recovery(&pool)
            .await
            .unwrap();
        assert_eq!(backfilled, vec![account], "{}", dialect.name());
        pool.close().await;
    }
}

#[tokio::test]
async fn migration_0048_leaves_the_first_sync_of_older_devices_open() {
    let mut urls = vec![super::sqlite_url()];
    match super::common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    for url in urls {
        let dialect = Dialect::from_url(&url).unwrap();
        sqlx::any::install_default_drivers();
        let pool = AnyPool::connect(&url).await.unwrap();
        let migrations = match dialect {
            Dialect::Sqlite => &SQLITE_0009,
            Dialect::Postgres => &POSTGRES_0009,
        };
        migrations.run_to(46, &pool).await.unwrap();
        let account = seed_sync_account(&pool).await;
        let [older, synced] = [DeviceId([1; 16]), DeviceId([2; 16])];
        for device in [older, synced] {
            sqlx::query(
                "INSERT INTO sync_devices (account_id, device_id, signing_key, active) \
                 VALUES ($1, $2, $3, 1)",
            )
            .bind(account.to_vec())
            .bind(device.0.to_vec())
            .bind(vec![3u8; 32])
            .execute(&pool)
            .await
            .unwrap();
        }
        migrations.run_to(47, &pool).await.unwrap();
        sync::record_first_sync(&pool, account, synced.0, 5)
            .await
            .unwrap();

        migrations.run(&pool).await.unwrap();

        let told = sync::synced_devices(&pool, account).await.unwrap();
        assert_eq!(told.synced, [synced], "{}", dialect.name());
        assert_eq!(told.unsynced, [], "{}", dialect.name());
        sync::record_first_sync(&pool, account, older.0, 6)
            .await
            .unwrap();
        let told = sync::synced_devices(&pool, account).await.unwrap();
        assert_eq!(told.synced, [older, synced], "{}", dialect.name());
        pool.close().await;
    }
}
