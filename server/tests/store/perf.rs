use std::time::{Duration, Instant};

use obsidian_crypto::sha256;
use obsidian_server::store::sync::{self as db, VaultState};
use obsidian_sync::MAX_COMMIT_BATCH;

use super::{databases, put_record, seed_vault};

const COMMITS: u64 = 1000;
const RECORDS_PER_COMMIT: u64 = 100;
const RUNS: usize = 5;

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn summary(samples: &[Duration]) -> String {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let p95 = sorted[(sorted.len() * 95).div_ceil(100) - 1];
    format!(
        "median {:.2} ms, p95 {:.2} ms",
        ms(sorted[sorted.len() / 2]),
        ms(p95)
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "timing run: cargo test --release -p obsidian-server --test store -- --ignored --nocapture"]
async fn append_and_sync_since_cursor_at_100k_records() {
    for db in databases().await {
        let name = db.dialect.name();
        let vault = seed_vault(&db.pool).await;
        let mut appends = Vec::new();
        let mut leaf_loads = Vec::new();
        let filled = Instant::now();
        for seq in 1..=COMMITS {
            let started = Instant::now();
            let mut tx = db.pool.begin().await.unwrap();
            let VaultState::Live(head) = db::vault_head(&mut *tx, vault.account, vault.vault)
                .await
                .unwrap()
            else {
                panic!("vault vanished");
            };
            let loading = Instant::now();
            db::leaves(&mut *tx, vault.account, vault.vault)
                .await
                .unwrap();
            leaf_loads.push(loading.elapsed());
            let next = (seq, sha256(&seq.to_le_bytes()));
            assert!(
                db::move_head(
                    &mut *tx,
                    vault.account,
                    vault.vault,
                    (head.seq, head.hash),
                    next,
                    None,
                )
                .await
                .unwrap()
            );
            db::insert_commit(&mut *tx, vault.account, vault.vault, next, &[0x42; 512])
                .await
                .unwrap();
            for n in 0..RECORDS_PER_COMMIT {
                let id = sha256(&[seq.to_le_bytes(), n.to_le_bytes()].concat());
                let mut item = [0; 16];
                item.copy_from_slice(&id[..16]);
                put_record(&mut *tx, &vault, item, seq).await.unwrap();
            }
            tx.commit().await.unwrap();
            appends.push(started.elapsed());
        }
        eprintln!(
            "{name}: filled {} records in {:.1} s",
            COMMITS * RECORDS_PER_COMMIT,
            filled.elapsed().as_secs_f64()
        );
        for (label, range) in [
            ("commits 1-10 (0-1k records)", 0..10),
            ("commits 91-100 (9k-10k records)", 90..100),
            ("commits 991-1000 (99k-100k records)", 990..1000),
        ] {
            eprintln!(
                "{name}: append 100 records, {label}: {}; of which leaves(): {}",
                summary(&appends[range.clone()]),
                summary(&leaf_loads[range])
            );
        }

        for (label, after) in [
            ("changes since the last commit", Some(COMMITS - 1)),
            ("changes since 100 commits ago", Some(COMMITS - 100)),
            ("changes since the start", None),
        ] {
            let mut samples = Vec::new();
            let mut count = 0;
            for _ in 0..RUNS {
                let started = Instant::now();
                count = db::changed_records(&db.pool, vault.account, vault.vault, after)
                    .await
                    .unwrap()
                    .len();
                samples.push(started.elapsed());
            }
            eprintln!("{name}: {label}: {count} records, {}", summary(&samples));
        }

        let mut samples = Vec::new();
        let mut count = 0;
        for _ in 0..RUNS {
            let started = Instant::now();
            count = db::commits(
                &db.pool,
                vault.account,
                vault.vault,
                Some(COMMITS - 100),
                MAX_COMMIT_BATCH,
            )
            .await
            .unwrap()
            .len();
            samples.push(started.elapsed());
        }
        eprintln!(
            "{name}: commits since 100 ago: {count}, {}",
            summary(&samples)
        );

        let mut samples = Vec::new();
        for _ in 0..RUNS {
            let started = Instant::now();
            count = db::record_page(&db.pool, vault.account, vault.vault, None, 10_001)
                .await
                .unwrap()
                .len();
            samples.push(started.elapsed());
        }
        eprintln!(
            "{name}: first snapshot page: {count} records, {}",
            summary(&samples)
        );
    }
}

#[tokio::test]
async fn snapshot_page_reads_only_the_rows_it_returns() {
    const RECORD_OVERHEAD: u64 = 96;
    const RECORD_BYTES: u64 = 256 + 72;
    for db in databases().await {
        let name = db.dialect.name();
        let vault = seed_vault(&db.pool).await;
        for index in 0..5u8 {
            let mut item = [0x11; 16];
            item[0] = index;
            put_record(&db.pool, &vault, item, 1).await.unwrap();
        }
        let budget = 2 * (RECORD_BYTES + RECORD_OVERHEAD) + 1;
        let mut connection = db.pool.acquire().await.unwrap();
        let first = db::record_page_within_budget(
            &mut connection,
            vault.account,
            vault.vault,
            None,
            10_001,
            budget,
            RECORD_OVERHEAD,
        )
        .await
        .unwrap();
        let first_items: Vec<u8> = first
            .records
            .iter()
            .map(|(record, _)| record.item.0[0])
            .collect();
        assert_eq!(first_items, [0, 1], "{name}");
        assert!(first.has_more, "{name}");
        let last = first.records.last().unwrap().0.item;
        let second = db::record_page_within_budget(
            &mut connection,
            vault.account,
            vault.vault,
            Some(last),
            10_001,
            budget,
            RECORD_OVERHEAD,
        )
        .await
        .unwrap();
        assert_eq!(second.records.len(), 2, "{name}");
        assert!(second.has_more, "{name}");
        let rest = db::record_page_within_budget(
            &mut connection,
            vault.account,
            vault.vault,
            Some(second.records.last().unwrap().0.item),
            10_001,
            budget,
            RECORD_OVERHEAD,
        )
        .await
        .unwrap();
        assert_eq!(rest.records.len(), 1, "{name}");
        assert!(!rest.has_more, "{name}");
        let too_small = db::record_page_within_budget(
            &mut connection,
            vault.account,
            vault.vault,
            None,
            10_001,
            RECORD_BYTES,
            RECORD_OVERHEAD,
        )
        .await
        .unwrap();
        assert!(too_small.records.is_empty() && too_small.has_more, "{name}");
    }
}

#[tokio::test]
async fn history_page_reads_only_the_commits_it_returns() {
    const COMMIT_OVERHEAD: u64 = 16;
    const COMMIT_BYTES: usize = 1000;
    for db in databases().await {
        let name = db.dialect.name();
        let vault = seed_vault(&db.pool).await;
        for seq in 1..=5u8 {
            db::insert_commit(
                &db.pool,
                vault.account,
                vault.vault,
                (u64::from(seq), sha256(&[seq])),
                &[seq; COMMIT_BYTES],
            )
            .await
            .unwrap();
        }
        let budget = 2 * (COMMIT_BYTES as u64 + COMMIT_OVERHEAD) + 1;
        let mut connection = db.pool.acquire().await.unwrap();
        let mut page = async |after: u64, budget: u64| -> Vec<u8> {
            db::commit_page_within_budget(
                &mut connection,
                vault.account,
                vault.vault,
                Some(after),
                MAX_COMMIT_BATCH,
                budget,
                COMMIT_OVERHEAD,
            )
            .await
            .unwrap()
            .iter()
            .map(|body| {
                assert_eq!(body.len(), COMMIT_BYTES, "{name}");
                body[0]
            })
            .collect()
        };
        assert_eq!(page(0, budget).await, [1, 2], "{name}");
        assert_eq!(page(2, budget).await, [3, 4], "{name}");
        assert_eq!(page(4, budget).await, [5], "{name}");
        assert!(page(5, budget).await.is_empty(), "{name}");
        assert!(page(0, COMMIT_BYTES as u64).await.is_empty(), "{name}");
    }
}
