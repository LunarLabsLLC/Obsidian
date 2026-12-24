use std::process::Output;

use obsidian_account::AccountId;
use obsidian_crypto::random_bytes;
use obsidian_server::SignupMode;
use obsidian_server::account::deletion::delete_due;
use obsidian_server::store::accounts::{NewAccount, insert};
use obsidian_server::store::deletion::{DELETION_GRACE_SECS, due_at, retire_records};
use obsidian_server::store::sync::{NewSyncAccount, SyncAccountId, insert_account};
use sqlx::AnyPool;

use super::refused;
use crate::common::{
    CLIENT_IP, PUBLIC_URL, TestServer, config, hex, now_secs, postgres_url, sign_up,
    sign_up_with_email, sqlite_url, start, temp_dir,
};

async fn servers() -> Vec<TestServer> {
    let dir = temp_dir();
    let mut servers = vec![start(config(&dir, sqlite_url(&dir), SignupMode::Open)).await];
    match postgres_url().await {
        Some(url) => servers.push(start(config(&temp_dir(), url, SignupMode::Open)).await),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    servers
}

fn run_account(server: &TestServer, args: &[&str], env: &[(&str, &str)]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_PUBLIC_URL", PUBLIC_URL)
        .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
        .envs(env.iter().copied())
        .arg("account")
        .args(args)
        .output()
        .unwrap()
}

fn printed(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

type Attributed = (String, Option<Vec<u8>>);

async fn events(db: &AnyPool, account: AccountId) -> Vec<Attributed> {
    sqlx::query_as(
        "SELECT event, device_id FROM audit_log \
         WHERE account_id = $1 AND event LIKE 'account.delet%' ORDER BY seq",
    )
    .bind(account.0.to_vec())
    .fetch_all(db)
    .await
    .unwrap()
}

async fn due(db: &AnyPool, account: AccountId) -> Option<u64> {
    due_at(db, account).await.unwrap()
}

async fn count(db: &AnyPool, sql: &'static str, id: &[u8]) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id.to_vec())
        .fetch_one(db)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_host_schedules_and_cancels_a_deletion_with_the_full_wait() {
    for server in servers().await {
        let db = &server.state.db;
        let account = sign_up(&server, CLIENT_IP).await;
        let id = hex(&account.id.0);
        let before = now_secs();
        let text = printed(&run_account(&server, &["delete", &id], &[]));
        assert!(text.contains("no notice was sent: mail is off"), "{text}");
        let first = due(db, account.id).await.unwrap();
        assert!(first >= before + DELETION_GRACE_SECS);
        assert_eq!(delete_due(&server.state, first - 1).await.unwrap(), 0);

        let again = printed(&run_account(&server, &["delete", &id], &[]));
        assert!(again.contains("already scheduled"), "{again}");
        assert_eq!(due(db, account.id).await, Some(first));

        assert_eq!(
            printed(&run_account(&server, &["cancel", &id], &[])),
            "deletion cancelled\n"
        );
        assert_eq!(due(db, account.id).await, None);
        assert_eq!(delete_due(&server.state, first).await.unwrap(), 0);
        refused(
            &run_account(&server, &["cancel", &id], &[]),
            "account: no deletion is scheduled",
        );
        assert_eq!(
            events(db, account.id).await,
            [
                ("account.deletion.scheduled".to_owned(), None),
                ("account.deletion.cancelled".to_owned(), None)
            ]
        );

        printed(&run_account(&server, &["delete", &id], &[]));
        let second = due(db, account.id).await.unwrap();
        assert_eq!(delete_due(&server.state, second).await.unwrap(), 1);
        for command in ["delete", "cancel"] {
            assert!(
                !run_account(&server, &[command, &id], &[]).status.success(),
                "{command}"
            );
        }
        obsidian_server::audit::verify_chain(db).await.unwrap();
    }
}

#[tokio::test]
async fn the_command_has_no_way_around_the_wait() {
    let server = servers().await.remove(0);
    let account = sign_up(&server, CLIENT_IP).await;
    let id = hex(&account.id.0);
    const USAGE: &str = "usage: obsidian-server account delete|cancel <account id hex> | block <account id hex> --reason <code> | unblock <account id hex>";
    for args in [
        &[][..],
        &["delete"],
        &["delete", "abc"],
        &["delete", &id, "--now"],
        &["delete", "--force", &id],
        &["erase", &id],
        &["block", &id],
        &["block", &id, "--reason"],
        &["block", "abc", "--reason", "abuse"],
        &["unblock"],
        &["unblock", &id, "--reason", "abuse"],
    ] {
        refused(&run_account(&server, args, &[]), USAGE);
    }
    refused(
        &run_account(&server, &["delete", &"ab".repeat(16)], &[]),
        "account: no account has that id",
    );
    assert_eq!(due(&server.state.db, account.id).await, None);
}

#[tokio::test]
async fn the_host_cannot_delete_the_owner_of_an_organization_with_members() {
    for server in servers().await {
        let db = &server.state.db;
        let owner = sign_up(&server, CLIENT_IP).await;
        let member = sign_up(&server, CLIENT_IP).await;
        let sync: SyncAccountId = random_bytes().unwrap();
        insert_account(
            db,
            &NewSyncAccount {
                id: sync,
                owner: owner.id,
                head: (0, [0; 32]),
                recovery: None,
                quota: 1 << 20,
                created_at: 0,
            },
        )
        .await
        .unwrap();
        let org: [u8; 16] = random_bytes().unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
             policy_seq, created_at) VALUES ($1, $2, $3, $4, $4, 1, 0)",
        )
        .bind(org.to_vec())
        .bind(sync.to_vec())
        .bind(random_bytes::<32>().unwrap().to_vec())
        .bind(vec![1u8; 4])
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_admin_permissions (org_id, account_id, permission, granted_at) \
             VALUES ($1, $2, 'audit.read', 0)",
        )
        .bind(org.to_vec())
        .bind(member.id.0.to_vec())
        .execute(db)
        .await
        .unwrap();
        refused(
            &run_account(&server, &["delete", &hex(&owner.id.0)], &[]),
            &format!(
                "account: remove the other members of these organizations first: {}",
                hex(&org)
            ),
        );
        assert_eq!(due(db, owner.id).await, None);
        assert!(events(db, owner.id).await.is_empty());
    }
}

#[tokio::test]
async fn maintenance_refuses_the_host_too() {
    let server = servers().await.remove(0);
    let account = sign_up(&server, CLIENT_IP).await;
    obsidian_server::instance::set_maintenance(&server.state.db, true, "")
        .await
        .unwrap();
    assert!(
        !run_account(&server, &["delete", &hex(&account.id.0)], &[])
            .status
            .success()
    );
    assert!(
        !run_account(
            &server,
            &["block", &hex(&account.id.0), "--reason", "abuse"],
            &[]
        )
        .status
        .success()
    );
    assert_eq!(due(&server.state.db, account.id).await, None);
    assert!(
        !obsidian_server::store::blocks::is_blocked(&server.state.db, account.id)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_failed_notice_is_reported_and_the_deletion_stays_scheduled() {
    let server = servers().await.remove(0);
    let account = sign_up_with_email(&server, CLIENT_IP, "owner@example.test").await;
    let port = crate::common::free_port().to_string();
    let smtp = [
        ("OBSIDIAN_SMTP_HOST", "127.0.0.1"),
        ("OBSIDIAN_SMTP_PORT", port.as_str()),
        ("OBSIDIAN_SMTP_FROM", "obsidian@example.test"),
        ("OBSIDIAN_SMTP_REQUIRE_TLS", "false"),
    ];
    let text = printed(&run_account(
        &server,
        &["delete", &hex(&account.id.0)],
        &smtp,
    ));
    assert!(text.contains("the mail failed"), "{text}");
    assert!(due(&server.state.db, account.id).await.is_some());
    assert_eq!(
        events(&server.state.db, account.id).await,
        [("account.deletion.scheduled".to_owned(), None)]
    );
}

#[tokio::test]
async fn an_old_deletion_record_shrinks_to_the_id_that_blocks_registration() {
    for server in servers().await {
        let db = &server.state.db;
        let deleted = sign_up(&server, CLIENT_IP).await;
        let waiting = sign_up(&server, CLIENT_IP).await;
        let sync: SyncAccountId = random_bytes().unwrap();
        let device: [u8; 16] = random_bytes().unwrap();
        let key: [u8; 32] = random_bytes().unwrap();
        insert_account(
            db,
            &NewSyncAccount {
                id: sync,
                owner: deleted.id,
                head: (0, [0; 32]),
                recovery: None,
                quota: 1 << 20,
                created_at: 0,
            },
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sync_devices (account_id, device_id, signing_key, active) \
             VALUES ($1, $2, $3, 1)",
        )
        .bind(sync.to_vec())
        .bind(device.to_vec())
        .bind(key.to_vec())
        .execute(db)
        .await
        .unwrap();
        printed(&run_account(&server, &["delete", &hex(&deleted.id.0)], &[]));
        let when = due(db, deleted.id).await.unwrap();
        assert_eq!(delete_due(&server.state, when).await.unwrap(), 1);
        printed(&run_account(&server, &["delete", &hex(&waiting.id.0)], &[]));

        let devices = "SELECT COUNT(*) FROM account_deletion_devices WHERE account_id = $1";
        assert_eq!(count(db, devices, &sync).await, 1);

        assert_eq!(retire_records(db, when - 1).await.unwrap(), 0);
        assert_eq!(count(db, devices, &sync).await, 1);
        assert_eq!(retire_records(db, when).await.unwrap(), 1);
        assert_eq!(retire_records(db, when).await.unwrap(), 0);
        let records = "SELECT COUNT(*) FROM account_deletions WHERE account_id = $1";
        assert_eq!(count(db, records, &deleted.id.0).await, 0);
        assert_eq!(count(db, records, &waiting.id.0).await, 1);
        assert_eq!(count(db, devices, &sync).await, 0);
        let retired = "SELECT COUNT(*) FROM retired_account_ids WHERE account_id = $1";
        assert_eq!(count(db, retired, &deleted.id.0).await, 1);
        assert_eq!(count(db, retired, &waiting.id.0).await, 0);

        let again = insert(
            db,
            &NewAccount {
                id: deleted.id,
                opaque_record: b"record",
                stretching_profile: "standard",
                server_slot: b"slot",
                recovery_slot: b"slot",
                email: None,
                created_at: 0,
            },
        )
        .await
        .unwrap();
        assert!(!again);
    }
}

async fn block_events(db: &AnyPool, account: AccountId) -> Vec<Attributed> {
    sqlx::query_as(
        "SELECT event, device_id FROM audit_log \
         WHERE account_id = $1 AND (event LIKE 'account.blocked.%' OR event = 'account.unblocked') \
         ORDER BY seq",
    )
    .bind(account.0.to_vec())
    .fetch_all(db)
    .await
    .unwrap()
}

#[tokio::test]
async fn the_host_blocks_and_unblocks_an_account_with_audited_reason_codes() {
    for server in servers().await {
        let db = &server.state.db;
        let account = sign_up(&server, CLIENT_IP).await;
        let id = hex(&account.id.0);

        refused(
            &run_account(
                &server,
                &["block", &"cd".repeat(16), "--reason", "abuse"],
                &[],
            ),
            "account: no account has that id",
        );
        refused(
            &run_account(&server, &["unblock", &id], &[]),
            "account: the account is not blocked",
        );
        for bad in [
            "",
            "ABUSE",
            "has space",
            "-leading",
            "trailing-",
            "dot.inside",
            "bad\nline",
            &"a".repeat(33),
        ] {
            refused(
                &run_account(&server, &["block", &id, "--reason", bad], &[]),
                "account: reason code must be 1 to 32 lowercase letters, digits or hyphens",
            );
        }

        let db_only = std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
            .env_clear()
            .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
            .args(["account", "block", &id, "--reason", "abuse"])
            .output()
            .unwrap();
        assert_eq!(printed(&db_only), "account blocked (reason=abuse)\n");
        assert!(
            obsidian_server::store::blocks::is_blocked(db, account.id)
                .await
                .unwrap()
        );
        assert_eq!(
            obsidian_server::store::blocks::reason(db, account.id)
                .await
                .unwrap()
                .as_deref(),
            Some("abuse")
        );

        let repeated = printed(&run_account(
            &server,
            &["block", &id, "--reason", "abuse"],
            &[],
        ));
        assert!(repeated.contains("already blocked"), "{repeated}");

        let updated = printed(&run_account(
            &server,
            &["block", &id, "--reason", "spam-2"],
            &[],
        ));
        assert_eq!(updated, "account blocked (reason=spam-2)\n");
        assert_eq!(
            obsidian_server::store::blocks::reason(db, account.id)
                .await
                .unwrap()
                .as_deref(),
            Some("spam-2")
        );

        let unblocked = std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
            .env_clear()
            .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
            .args(["account", "unblock", &id])
            .output()
            .unwrap();
        assert_eq!(printed(&unblocked), "account unblocked\n");
        assert!(
            !obsidian_server::store::blocks::is_blocked(db, account.id)
                .await
                .unwrap()
        );
        refused(
            &run_account(&server, &["unblock", &id], &[]),
            "account: the account is not blocked",
        );

        assert_eq!(
            block_events(db, account.id).await,
            [
                ("account.blocked.abuse".to_owned(), None),
                ("account.blocked.spam-2".to_owned(), None),
                ("account.unblocked".to_owned(), None),
            ]
        );
        obsidian_server::audit::verify_chain(db).await.unwrap();
        let exported = obsidian_server::audit::export_json_lines(db, None)
            .await
            .unwrap();
        let exported = String::from_utf8(exported).unwrap();
        assert!(exported.contains("\"event\":\"account.blocked.abuse\""));
        assert!(exported.contains("\"event\":\"account.blocked.spam-2\""));
        assert!(exported.contains("\"event\":\"account.unblocked\""));
    }
}
