use std::collections::BTreeSet;

use obsidian_server::StartError;
use obsidian_server::store::{Dialect, connect};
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
        for statement in [
            "UPDATE audit_log SET event = 'changed'",
            "DELETE FROM audit_log WHERE seq = 1",
            "DELETE FROM audit_log",
        ] {
            let refused = sqlx::query(statement).execute(&db.pool).await.unwrap_err();
            assert!(
                refused.to_string().contains("append-only"),
                "{}: {refused}",
                db.dialect.name()
            );
        }
        if db.dialect == Dialect::Postgres {
            let refused = sqlx::query("TRUNCATE audit_log")
                .execute(&db.pool)
                .await
                .unwrap_err();
            assert!(refused.to_string().contains("append-only"), "{refused}");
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
