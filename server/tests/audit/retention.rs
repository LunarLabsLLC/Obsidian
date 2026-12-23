use std::path::Path;
use std::process::{Command, Output};

use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, SigningKey, SymmetricKey};
use obsidian_keys::OrgId;
use obsidian_server::audit::retention::{RetentionError, remove_expired};
use obsidian_server::audit::{
    AuditCheckpoint, AuditRetention, ChainEntry, ChainError, CheckpointError, Event, ExportError,
    ExportStart, GENESIS_HASH, HashFormat, StartCheck, create_checkpoint_at, export_json_lines,
    export_org_json_lines, export_start, org_entries, record_checkpoint_at, verify_chain,
};
use obsidian_server::state::now_secs;
use obsidian_server::store::Dialect;
use obsidian_server::{Config, SignupMode};
use sqlx::AnyPool;

use crate::common::{self, TestServer, config, postgres_url, sqlite_url, start, temp_dir};

const DAY: u64 = 24 * 3600;
const KEEP_DAYS: u64 = 390;
const ORG: OrgId = OrgId([0x33; 16]);
const SEED: [u8; KEY_LEN] = [0x5a; KEY_LEN];

fn key() -> SigningKey {
    SigningKey::from_seed(SymmetricKey::from_bytes(SEED))
}

fn check() -> StartCheck {
    StartCheck {
        signer: key().verifying_key(),
        min_age_secs: KEEP_DAYS * DAY,
    }
}

fn retention() -> Option<AuditRetention> {
    Some(AuditRetention {
        check: check(),
        keep_secs: Some(KEEP_DAYS * DAY),
    })
}

fn ago(days: u64) -> u64 {
    now_secs() - days * DAY
}

async fn configs(retention: Option<AuditRetention>) -> Vec<Config> {
    let dir = temp_dir();
    let mut urls = vec![sqlite_url(&dir)];
    match postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    urls.into_iter()
        .map(|url| Config {
            audit_retention: retention,
            ..config(&temp_dir(), url, SignupMode::Open)
        })
        .collect()
}

async fn exec(db: &AnyPool, sql: &'static str) {
    sqlx::query(sql).execute(db).await.unwrap();
}

async fn count(db: &AnyPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(db).await.unwrap()
}

async fn sequences(db: &AnyPool) -> Vec<i64> {
    sqlx::query_scalar("SELECT seq FROM audit_log ORDER BY seq")
        .fetch_all(db)
        .await
        .unwrap()
}

async fn add_old_entries(db: &AnyPool, days: u64, entries: i64) {
    for _ in 0..entries {
        let last: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(db)
                .await
                .unwrap();
        let (seq, prev_hash) =
            last.map_or((1, GENESIS_HASH.to_vec()), |(seq, hash)| (seq + 1, hash));
        let at = i64::try_from(ago(days)).unwrap();
        let entry = ChainEntry {
            seq,
            at,
            event: Event::OrgCreated.name(),
            account: Some(&[7; 16]),
            device: None,
            org: Some(&ORG.0),
            subject: None,
            prev_hash: &prev_hash,
        };
        sqlx::query(
            "INSERT INTO audit_log (seq, at, event, account_id, prev_hash, hash, hash_format) \
             VALUES ($1, $2, $3, $4, $5, $6, 2)",
        )
        .bind(seq)
        .bind(at)
        .bind(Event::OrgCreated.name())
        .bind(vec![7u8; 16])
        .bind(prev_hash.clone())
        .bind(entry.hash(HashFormat::Bound).to_vec())
        .execute(db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO org_audit_entries (seq, org_id) VALUES ($1, $2)")
            .bind(seq)
            .bind(ORG.0.to_vec())
            .execute(db)
            .await
            .unwrap();
    }
}

async fn record(db: &AnyPool, days: u64) -> AuditCheckpoint {
    record_checkpoint_at(db, &key(), Some(&check()), ago(days))
        .await
        .unwrap()
}

async fn aged(server: &TestServer) -> [AuditCheckpoint; 2] {
    let db = &server.state.db;
    add_old_entries(db, 400, 3).await;
    let first = record(db, 400).await;
    add_old_entries(db, 380, 2).await;
    let second = record(db, 380).await;
    [first, second]
}

async fn drop_triggers(db: &AnyPool) {
    let statements: &[&'static str] = match Dialect::of(db) {
        Some(Dialect::Postgres) => &[
            "DROP TRIGGER audit_log_no_change ON audit_log",
            "DROP TRIGGER org_audit_entries_no_change ON org_audit_entries",
        ],
        _ => &[
            "DROP TRIGGER audit_log_no_update",
            "DROP TRIGGER audit_log_no_delete",
            "DROP TRIGGER org_audit_entries_no_delete",
        ],
    };
    for statement in statements {
        exec(db, statement).await;
    }
}

#[tokio::test]
async fn nothing_is_removed_by_default() {
    for config in configs(None).await {
        let server = start(config).await;
        let db = &server.state.db;
        aged(&server).await;
        assert_eq!(
            remove_expired(&server.state, now_secs() + 4000 * DAY)
                .await
                .unwrap(),
            0
        );
        assert_eq!(sequences(db).await, [1, 2, 3, 4, 5]);
        assert_eq!(verify_chain(db).await.unwrap(), 5);
        assert_eq!(count(db, "SELECT COUNT(*) FROM audit_removals").await, 0);
    }
}

#[tokio::test]
async fn expired_entries_go_and_the_rest_stays_verifiable() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        let checkpoints = aged(&server).await;
        let now = now_secs();
        assert_eq!(remove_expired(&server.state, now).await.unwrap(), 3);
        assert_eq!(remove_expired(&server.state, now).await.unwrap(), 0);
        assert_eq!(sequences(db).await, [4, 5, 6]);
        assert_eq!(count(db, "SELECT COUNT(*) FROM org_audit_entries").await, 2);
        let removed: String = sqlx::query_scalar("SELECT event FROM audit_log WHERE seq = 6")
            .fetch_one(db)
            .await
            .unwrap();
        assert_eq!(removed, "audit.entries.removed");

        let mut ledger = server.state.ledger().await.unwrap();
        ledger
            .append(Event::LoginFailed, Some(AccountId([9; 16])), None)
            .await
            .unwrap();
        ledger.commit().await.unwrap();

        let start = export_start(db, Some(&check())).await.unwrap().unwrap();
        assert_eq!(start, checkpoints[0]);
        let export = export_json_lines(db, Some(&check())).await.unwrap();
        let tip = record(db, 0).await;
        assert_eq!((tip.seq, tip.row_count), (7, 7));
        let vk = key().verifying_key();
        let start = ExportStart {
            checkpoint: start,
            min_age_secs: KEEP_DAYS * DAY,
        };
        tip.verify_against_export(&vk, &export, Some(&start))
            .unwrap();
        for previous in &checkpoints {
            tip.verify_export_continuity(previous, &vk, &export, Some(&start))
                .unwrap();
        }
        assert_eq!(
            tip.verify_against_export(&vk, &export, None),
            Err(CheckpointError::BrokenExportChain(4))
        );
        let short = ExportStart {
            checkpoint: checkpoints[0].clone(),
            min_age_secs: 401 * DAY,
        };
        assert_eq!(
            tip.verify_against_export(&vk, &export, Some(&short)),
            Err(CheckpointError::StartTooRecent(3))
        );
        let gap: Vec<u8> = export
            .split_inclusive(|byte| *byte == b'\n')
            .skip(1)
            .flatten()
            .copied()
            .collect();
        assert_eq!(
            tip.verify_against_export(&vk, &gap, Some(&start)),
            Err(CheckpointError::BrokenExportChain(5))
        );

        let report = export_org_json_lines(db, ORG, Some(&check()))
            .await
            .unwrap();
        assert_eq!(report.iter().filter(|byte| **byte == b'\n').count(), 2);
        let page = org_entries(db, ORG, 0).await.unwrap();
        let listed: Vec<i64> = page.entries.iter().map(|entry| entry.seq).collect();
        assert_eq!(listed, [4, 5]);

        assert_eq!(
            remove_expired(&server.state, now + 10 * DAY).await.unwrap(),
            2
        );
        assert_eq!(sequences(db).await, [6, 7, 8]);
        assert!(matches!(
            export_json_lines(db, Some(&check())).await,
            Err(ExportError::Chain(ChainError::StartTooRecent(5)))
        ));
    }
}

#[tokio::test]
async fn a_shortened_log_needs_the_key_the_days_and_an_old_checkpoint() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        aged(&server).await;
        assert_eq!(remove_expired(&server.state, now_secs()).await.unwrap(), 3);
        assert!(matches!(
            verify_chain(db).await,
            Err(ChainError::StartUnchecked)
        ));
        let other = StartCheck {
            signer: SigningKey::generate().unwrap().verifying_key(),
            ..check()
        };
        assert!(matches!(
            export_json_lines(db, Some(&other)).await,
            Err(ExportError::Chain(ChainError::StartUnproven(3)))
        ));

        for statement in [
            "DELETE FROM audit_log WHERE seq = 4",
            "DELETE FROM audit_log",
            "DELETE FROM org_audit_entries",
            "UPDATE audit_log SET at = 0",
            "DELETE FROM audit_removals",
            "UPDATE audit_removals SET removed_at = 0",
            "DELETE FROM audit_checkpoints",
            "UPDATE audit_checkpoints SET seq = 9 WHERE seq = 5",
        ] {
            let refused = sqlx::query(statement).execute(db).await.unwrap_err();
            assert!(refused.to_string().contains("append-only"), "{statement}");
        }
        assert!(
            sqlx::query("INSERT INTO audit_removals (through_seq, removed_at) VALUES (4, 0)")
                .execute(db)
                .await
                .is_err()
        );

        exec(
            db,
            "INSERT INTO audit_removals (through_seq, removed_at) VALUES (5, 0)",
        )
        .await;
        exec(db, "DELETE FROM org_audit_entries WHERE seq <= 5").await;
        exec(db, "DELETE FROM audit_log WHERE seq <= 5").await;
        assert!(matches!(
            export_json_lines(db, Some(&check())).await,
            Err(ExportError::Chain(ChainError::StartTooRecent(5)))
        ));
        assert_eq!(
            create_checkpoint_at(db, &key(), Some(&check()), now_secs()).await,
            Err(CheckpointError::StartTooRecent(5))
        );
        assert!(remove_expired(&server.state, now_secs()).await.is_err());
    }
}

#[tokio::test]
async fn a_checkpoint_from_another_key_never_explains_a_missing_prefix() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        add_old_entries(db, 1, 3).await;
        let forger = SigningKey::generate().unwrap();
        record_checkpoint_at(db, &forger, None, ago(4000))
            .await
            .unwrap();
        assert!(matches!(
            remove_expired(&server.state, now_secs()).await,
            Err(RetentionError::Checkpoint(3))
        ));
        assert_eq!(sequences(db).await, [1, 2, 3]);
        add_old_entries(db, 0, 1).await;
        exec(
            db,
            "INSERT INTO audit_removals (through_seq, removed_at) VALUES (3, 0)",
        )
        .await;
        exec(db, "DELETE FROM org_audit_entries WHERE seq <= 3").await;
        exec(db, "DELETE FROM audit_log WHERE seq <= 3").await;
        assert!(matches!(
            export_json_lines(db, Some(&check())).await,
            Err(ExportError::Chain(ChainError::StartUnproven(3)))
        ));
    }
}

#[tokio::test]
async fn missing_entries_without_a_removal_are_a_broken_chain() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        aged(&server).await;
        drop_triggers(db).await;
        exec(db, "DELETE FROM audit_log WHERE seq <= 3").await;
        assert!(matches!(
            export_json_lines(db, Some(&check())).await,
            Err(ExportError::Chain(ChainError::Broken(4)))
        ));
        assert!(remove_expired(&server.state, now_secs()).await.is_err());
    }
}

#[tokio::test]
async fn gaps_and_emptied_logs_after_a_removal_are_noticed() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        aged(&server).await;
        assert_eq!(remove_expired(&server.state, now_secs()).await.unwrap(), 3);
        drop_triggers(db).await;
        for (statement, broken) in [
            ("DELETE FROM audit_log WHERE seq = 4", 5),
            ("DELETE FROM audit_log", 4),
        ] {
            exec(db, statement).await;
            assert!(matches!(
                export_json_lines(db, Some(&check())).await,
                Err(ExportError::Chain(ChainError::Broken(seq))) if seq == broken
            ));
        }
    }
}

#[tokio::test]
async fn a_changed_log_is_kept_instead_of_removed() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        aged(&server).await;
        drop_triggers(db).await;
        exec(
            db,
            "UPDATE audit_log SET event = 'login.failed' WHERE seq = 2",
        )
        .await;
        assert!(matches!(
            remove_expired(&server.state, now_secs()).await,
            Err(RetentionError::Chain(ChainError::Broken(2)))
        ));

        exec(db, "DELETE FROM org_audit_entries").await;
        exec(db, "DELETE FROM audit_log").await;
        add_old_entries(db, 401, 5).await;
        assert_eq!(verify_chain(db).await.unwrap(), 5);
        assert!(matches!(
            remove_expired(&server.state, now_secs()).await,
            Err(RetentionError::Mismatch(3))
        ));
        assert_eq!(sequences(db).await, [1, 2, 3, 4, 5]);
        assert_eq!(
            record_checkpoint_at(db, &key(), Some(&check()), now_secs()).await,
            Err(CheckpointError::Fork { seq: 5 })
        );
        add_old_entries(db, 0, 1).await;
        assert_eq!(
            record_checkpoint_at(db, &key(), Some(&check()), now_secs()).await,
            Err(CheckpointError::Fork { seq: 5 })
        );
    }
}

#[tokio::test]
async fn a_signer_with_a_wrong_clock_does_not_remove_new_entries() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        add_old_entries(db, 1, 2).await;
        record(db, 4000).await;
        assert!(matches!(
            remove_expired(&server.state, now_secs()).await,
            Err(RetentionError::TooNew(1))
        ));
        assert_eq!(sequences(db).await, [1, 2]);
    }
}

#[tokio::test]
async fn a_removal_that_stops_halfway_leaves_the_log_whole_after_a_restart() {
    for config in configs(retention()).await {
        let server = start(config.clone()).await;
        let db = &server.state.db;
        aged(&server).await;
        let later = now_secs() + 20 * DAY;
        match Dialect::of(db) {
            Some(Dialect::Postgres) => {
                exec(
                    db,
                    "CREATE FUNCTION stop_here() RETURNS trigger LANGUAGE plpgsql AS \
                     'BEGIN IF OLD.seq = 5 THEN RAISE EXCEPTION ''stopped''; END IF; RETURN OLD; END'",
                )
                .await;
                exec(
                    db,
                    "CREATE TRIGGER stop_removal BEFORE DELETE ON audit_log \
                     FOR EACH ROW EXECUTE FUNCTION stop_here()",
                )
                .await;
            }
            _ => {
                exec(
                    db,
                    "CREATE TRIGGER stop_removal BEFORE DELETE ON audit_log WHEN OLD.seq = 5 \
                     BEGIN SELECT RAISE(ABORT, 'stopped'); END",
                )
                .await;
            }
        }
        assert!(remove_expired(&server.state, later).await.is_err());
        server.state.db.close().await;

        let restarted = start(config).await;
        let db = &restarted.state.db;
        assert_eq!(sequences(db).await, [4, 5, 6]);
        assert_eq!(count(db, "SELECT COUNT(*) FROM audit_removals").await, 1);
        assert_eq!(count(db, "SELECT COUNT(*) FROM org_audit_entries").await, 2);
        export_json_lines(db, Some(&check())).await.unwrap();
        exec(
            db,
            match Dialect::of(db) {
                Some(Dialect::Postgres) => "DROP TRIGGER stop_removal ON audit_log",
                _ => "DROP TRIGGER stop_removal",
            },
        )
        .await;
        assert_eq!(remove_expired(&restarted.state, later).await.unwrap(), 2);
        assert_eq!(sequences(db).await, [6, 7]);
        create_checkpoint_at(db, &key(), Some(&check()), later)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn two_sweeps_at_once_remove_each_entry_once() {
    for config in configs(retention()).await {
        let server = start(config).await;
        aged(&server).await;
        let now = now_secs();
        let (first, second) = tokio::join!(
            remove_expired(&server.state, now),
            remove_expired(&server.state, now)
        );
        assert_eq!(first.unwrap() + second.unwrap(), 3);
        assert_eq!(sequences(&server.state.db).await, [4, 5, 6]);
    }
}

#[tokio::test]
async fn maintenance_holds_the_removal() {
    for config in configs(retention()).await {
        let server = start(config).await;
        let db = &server.state.db;
        aged(&server).await;
        obsidian_server::instance::set_maintenance(db, true, "")
            .await
            .unwrap();
        assert_eq!(remove_expired(&server.state, now_secs()).await.unwrap(), 0);
        obsidian_server::instance::set_maintenance(db, false, "")
            .await
            .unwrap();
        assert_eq!(remove_expired(&server.state, now_secs()).await.unwrap(), 3);
    }
}

fn run(args: &[&str], url: &str, key_file: &Path, env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_DATABASE_URL", url)
        .env("OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE", key_file)
        .envs(env.iter().copied())
        .args(args)
        .output()
        .unwrap()
}

fn succeeded(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[tokio::test]
async fn the_commands_record_export_and_verify_a_shortened_log() {
    use std::os::unix::fs::PermissionsExt;
    for config in configs(retention()).await {
        let url = config.database_url.clone();
        let server = start(config).await;
        aged(&server).await;
        assert_eq!(remove_expired(&server.state, now_secs()).await.unwrap(), 3);
        let work = temp_dir();
        let key_file = work.join("audit-checkpoint.key");
        std::fs::write(&key_file, SEED).unwrap();
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let public = HEXLOWER.encode(&key().verifying_key().to_bytes());
        let env = [
            ("OBSIDIAN_AUDIT_RETENTION_DAYS", "390"),
            ("OBSIDIAN_AUDIT_CHECKPOINT_PUBLIC_KEY", public.as_str()),
        ];

        let unset = run(&["audit-export"], &url, &key_file, &[]);
        assert!(!unset.status.success() && unset.stdout.is_empty());
        assert!(String::from_utf8_lossy(&unset.stderr).contains("OBSIDIAN_AUDIT_RETENTION_DAYS"));
        let unset = run(&["audit-checkpoint", "--record"], &url, &key_file, &[]);
        assert!(!unset.status.success() && unset.stdout.is_empty());
        let wrong = "11".repeat(32);
        let mismatch = run(
            &["audit-checkpoint", "--record"],
            &url,
            &key_file,
            &[env[0], ("OBSIDIAN_AUDIT_CHECKPOINT_PUBLIC_KEY", &wrong)],
        );
        assert!(!mismatch.status.success() && mismatch.stdout.is_empty());

        let files = ["tip.json", "start.json", "log.jsonl"].map(|name| work.join(name));
        for (path, args) in files.iter().zip([
            &["audit-checkpoint", "--record"][..],
            &["audit-export", "--start"],
            &["audit-export"],
        ]) {
            std::fs::write(path, succeeded(run(args, &url, &key_file, &env))).unwrap();
        }
        assert_eq!(
            count(
                &server.state.db,
                "SELECT COUNT(*) FROM audit_checkpoints WHERE seq = 6"
            )
            .await,
            1
        );
        let [tip, start_file, log] = files.each_ref().map(|path| path.to_str().unwrap());
        let base = [
            "audit-verify",
            "--key",
            &public,
            "--checkpoint",
            tip,
            "--export",
            log,
        ];
        let whole = [
            &base[..],
            &["--start", start_file, "--retention-days", "390"],
        ]
        .concat();
        let verified = String::from_utf8(succeeded(run(&whole, &url, &key_file, &[]))).unwrap();
        assert!(verified.contains("seq=6 rows=6"), "{verified}");
        assert!(verified.ends_with(" start_seq=3 export=ok\n"), "{verified}");
        let early = [
            &base[..],
            &["--start", start_file, "--retention-days", "401"],
        ]
        .concat();
        for refused in [
            &base[..],
            &early,
            &[&base[..], &["--start", start_file]].concat(),
        ] {
            let output = run(refused, &url, &key_file, &[]);
            assert!(!output.status.success() && output.stdout.is_empty());
        }
        let _ = std::fs::remove_dir_all(&work);
    }
}

#[tokio::test]
async fn a_whole_log_has_no_start_checkpoint() {
    let server = common::sqlite_server().await;
    assert!(
        export_start(&server.state.db, None)
            .await
            .unwrap()
            .is_none()
    );
}
