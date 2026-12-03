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
                    next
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
