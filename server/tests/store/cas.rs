use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::http::StatusCode;
use obsidian_crypto::sha256;
use obsidian_server::SignupMode;
use obsidian_server::api::error::ApiError;
use obsidian_server::audit::{Event, verify_chain};
use obsidian_server::store::sync::{self as db, VaultState};
use obsidian_server::store::{Dialect, begin_write, busy, connect};
use obsidian_server::sync::error::SyncFailure;
use sqlx::AnyPool;

use super::common::{config, start, temp_dir};
use super::{Db, Vault, databases, put_record, seed_vault};

const WRITERS: usize = 16;
const POSITIONS: u64 = 40;
const MAX_ATTEMPTS: u64 = 20_000;
const RETRYABLE: [&str; 5] = ["5", "517", "40001", "40P01", "23505"];

enum Outcome {
    Won(u64, [u8; 32]),
    Lost,
    Done,
}

#[derive(Default)]
struct Tally {
    wins: Vec<(u64, [u8; 32])>,
    lost: usize,
    refused_busy: usize,
    failures: BTreeMap<String, usize>,
}

fn code(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(error) => error
            .code()
            .map(|code| code.into_owned())
            .unwrap_or_default(),
        other => other.to_string(),
    }
}

async fn attempt(
    pool: &AnyPool,
    immediate: bool,
    vault: &Vault,
    writer: usize,
    attempt: u64,
) -> Result<Outcome, sqlx::Error> {
    let mut tx = if immediate {
        begin_write(pool).await?
    } else {
        pool.begin().await?
    };
    let VaultState::Live(head) = db::vault_head(&mut *tx, vault.account, vault.vault).await? else {
        panic!("vault vanished");
    };
    if head.seq >= POSITIONS {
        return Ok(Outcome::Done);
    }
    db::leaves(&mut *tx, vault.account, vault.vault).await?;
    tokio::task::yield_now().await;
    let hash = sha256(&[writer.to_le_bytes(), attempt.to_le_bytes()].concat());
    let next = (head.seq + 1, hash);
    if !db::move_head(
        &mut *tx,
        vault.account,
        vault.vault,
        (head.seq, head.hash),
        next,
        None,
    )
    .await?
    {
        return Ok(Outcome::Lost);
    }
    db::insert_commit(&mut *tx, vault.account, vault.vault, next, &hash).await?;
    let mut item = [0; 16];
    item.copy_from_slice(&hash[..16]);
    put_record(&mut *tx, vault, item, next.0).await?;
    tx.commit().await?;
    Ok(Outcome::Won(next.0, hash))
}

async fn race(db: &Db, immediate: bool) -> (Vault, Tally) {
    let pools = [
        connect(&db.url).await.unwrap(),
        connect(&db.url).await.unwrap(),
    ];
    let vault = Arc::new(seed_vault(&db.pool).await);
    let mut tasks = Vec::new();
    for writer in 0..WRITERS {
        let pool = pools[writer % 2].clone();
        let vault = Arc::clone(&vault);
        tasks.push(tokio::spawn(async move {
            let mut tally = Tally::default();
            for n in 0..MAX_ATTEMPTS {
                match attempt(&pool, immediate, &vault, writer, n).await {
                    Ok(Outcome::Won(seq, hash)) => tally.wins.push((seq, hash)),
                    Ok(Outcome::Lost) => tally.lost += 1,
                    Ok(Outcome::Done) => return tally,
                    Err(error) => {
                        *tally.failures.entry(code(&error)).or_default() += 1;
                        if ApiError::from(error) == ApiError::Busy {
                            tally.refused_busy += 1;
                        }
                    }
                }
            }
            panic!("writer {writer} never finished");
        }));
    }
    let mut total = Tally::default();
    for task in tasks {
        let tally = task.await.unwrap();
        total.wins.extend(tally.wins);
        total.lost += tally.lost;
        total.refused_busy += tally.refused_busy;
        for (code, count) in tally.failures {
            *total.failures.entry(code).or_default() += count;
        }
    }
    let vault = Arc::try_unwrap(vault).ok().unwrap();
    (vault, total)
}

async fn assert_one_chain(db: &Db, vault: &Vault, tally: &Tally) {
    let name = db.dialect.name();
    let mut wins = tally.wins.clone();
    wins.sort_unstable();
    let positions: Vec<u64> = wins.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(positions, (1..=POSITIONS).collect::<Vec<_>>(), "{name}");

    let stored: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, hash FROM sync_commits WHERE account_id = $1 AND vault_id = $2 ORDER BY seq",
    )
    .bind(vault.account.to_vec())
    .bind(vault.vault.0.to_vec())
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let expected: Vec<(i64, Vec<u8>)> = std::iter::once(vault.genesis)
        .chain(wins.iter().copied())
        .map(|(seq, hash)| (db::int(seq), hash.to_vec()))
        .collect();
    assert_eq!(stored, expected, "{name}");

    let items: BTreeSet<Vec<u8>> = sqlx::query_scalar(
        "SELECT item_id FROM sync_records WHERE account_id = $1 AND vault_id = $2",
    )
    .bind(vault.account.to_vec())
    .bind(vault.vault.0.to_vec())
    .fetch_all(&db.pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    let won: BTreeSet<Vec<u8>> = wins.iter().map(|(_, hash)| hash[..16].to_vec()).collect();
    assert_eq!(items, won, "{name}");

    let VaultState::Live(head) = db::vault_head(&db.pool, vault.account, vault.vault)
        .await
        .unwrap()
    else {
        panic!("{name}: vault vanished");
    };
    assert_eq!((head.seq, head.hash), *wins.last().unwrap(), "{name}");
    assert!(
        tally
            .failures
            .keys()
            .all(|code| RETRYABLE.contains(&code.as_str())),
        "{name}: {:?}",
        tally.failures
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_writers_never_fork_the_vault_head() {
    for db in databases().await {
        let (vault, tally) = race(&db, false).await;
        eprintln!(
            "{} deferred: {} wins, {} lost, failures {:?}",
            db.dialect.name(),
            tally.wins.len(),
            tally.lost,
            tally.failures
        );
        assert_one_chain(&db, &vault, &tally).await;
        assert!(tally.lost + tally.failures.values().sum::<usize>() > 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn sqlite_writers_that_begin_immediate_only_lose_cleanly() {
    let db = databases().await.remove(0);
    assert_eq!(db.dialect, Dialect::Sqlite);
    let (vault, tally) = race(&db, true).await;
    eprintln!(
        "sqlite immediate: {} wins, {} lost, failures {:?}",
        tally.wins.len(),
        tally.lost,
        tally.failures
    );
    assert_one_chain(&db, &vault, &tally).await;
    assert!(
        tally.failures.keys().all(|code| code == "5"),
        "{:?}",
        tally.failures
    );
    assert_eq!(
        tally.refused_busy,
        tally.failures.values().sum::<usize>(),
        "{:?}",
        tally.failures
    );
}

#[tokio::test]
async fn an_expired_sqlite_busy_timeout_is_refused_as_busy() {
    let db = databases().await.remove(0);
    assert_eq!(db.dialect, Dialect::Sqlite);
    let holder = begin_write(&db.pool).await.unwrap();
    let other = connect(&db.url).await.unwrap();
    let error = begin_write(&other).await.unwrap_err();
    drop(holder);
    assert!(busy(&error), "{error}");
    let refusal = SyncFailure::from(error);
    assert_eq!(refusal, SyncFailure::busy());
    assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
    begin_write(&other).await.unwrap().commit().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_server_processes_keep_one_audit_chain() {
    for db in databases().await {
        let servers = [
            start(config(&temp_dir(), db.url.clone(), SignupMode::Open)).await,
            start(config(&temp_dir(), db.url.clone(), SignupMode::Open)).await,
        ];
        let mut tasks = Vec::new();
        for n in 0..16 {
            let state = servers[n % 2].state.clone();
            tasks.push(tokio::spawn(async move {
                let mut ledger = state.ledger().await?;
                ledger.append(Event::LoginFailed, None, None).await?;
                ledger.commit().await
            }));
        }
        let mut appended = 0u64;
        let mut failures: BTreeMap<String, usize> = BTreeMap::new();
        for task in tasks {
            match task.await.unwrap() {
                Ok(()) => appended += 1,
                Err(error) => {
                    assert!(busy(&error), "{}: {error}", db.dialect.name());
                    *failures.entry(code(&error)).or_default() += 1;
                }
            }
        }
        eprintln!(
            "{} audit: {appended} appended, failures {failures:?}",
            db.dialect.name()
        );
        assert_eq!(verify_chain(&db.pool).await.unwrap(), appended);
        if db.dialect == Dialect::Postgres {
            assert_eq!(appended, 16, "{failures:?}");
        }
    }
}
