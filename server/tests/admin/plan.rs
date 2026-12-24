use std::process::Output;

use obsidian_server::SignupMode;
use obsidian_server::audit::verify_chain;

use super::refused;
use crate::common::{
    CLIENT_IP, PUBLIC_URL, TestServer, config, hex, postgres_url, sign_up, sqlite_url, start,
    temp_dir,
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

fn run_plan(server: &TestServer, args: &[&str], env: &[(&str, &str)]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_PUBLIC_URL", PUBLIC_URL)
        .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
        .envs(env.iter().copied())
        .arg("plan")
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

#[tokio::test]
async fn a_fresh_instance_lists_the_ungated_default_plan() {
    for server in servers().await {
        let listed = printed(&run_plan(&server, &["list"], &[]));
        assert!(listed.starts_with("default instance\n"), "{listed}");
        assert!(
            listed.contains("instance aliases=none attachment=none file=none team-hosting=yes")
        );
        let account = sign_up(&server, CLIENT_IP).await;
        let shown = printed(&run_plan(&server, &["show", &hex(&account.id.0)], &[]));
        assert!(shown.contains("default=instance"), "{shown}");
        assert!(shown.contains("aliases=none"), "{shown}");
        assert!(shown.contains("attachment=none"), "{shown}");
    }
}

#[tokio::test]
async fn the_host_defines_grants_and_revokes_a_plan() {
    for server in servers().await {
        let account = sign_up(&server, CLIENT_IP).await;
        let id = hex(&account.id.0);
        printed(&run_plan(
            &server,
            &["define", "free", "--aliases", "2", "--attachment-mb", "5"],
            &[("OBSIDIAN_DEFAULT_QUOTA_MB", "16")],
        ));
        printed(&run_plan(
            &server,
            &[
                "define",
                "plus",
                "--aliases",
                "20",
                "--attachment-mb",
                "5",
                "--file-mb",
                "1",
                "--team-hosting",
            ],
            &[("OBSIDIAN_DEFAULT_QUOTA_MB", "16")],
        ));
        printed(&run_plan(&server, &["default", "free"], &[]));
        let before = printed(&run_plan(&server, &["show", &id], &[]));
        assert!(before.contains("aliases=2"), "{before}");
        let granted = printed(&run_plan(&server, &["grant", &id, "plus"], &[]));
        assert!(granted.starts_with("plan grant "), "{granted}");
        let grant = granted.trim().rsplit(' ').next().unwrap();
        let shown = printed(&run_plan(&server, &["show", &id], &[]));
        assert!(shown.contains("plus"), "{shown}");
        assert!(shown.contains("aliases=20"), "{shown}");
        printed(&run_plan(&server, &["revoke", grant], &[]));
        let after = printed(&run_plan(&server, &["show", &id], &[]));
        assert!(after.contains("aliases=2"), "{after}");
        let events: Vec<String> = sqlx::query_scalar(
            "SELECT event FROM audit_log WHERE event LIKE 'plan.%' ORDER BY seq",
        )
        .fetch_all(&server.state.db)
        .await
        .unwrap();
        assert_eq!(
            events,
            [
                "plan.defined".to_owned(),
                "plan.defined".to_owned(),
                "plan.default.changed".to_owned(),
                "plan.grant.created".to_owned(),
                "plan.grant.revoked".to_owned()
            ]
        );
        verify_chain(&server.state.db).await.unwrap();
    }
}

#[tokio::test]
async fn plan_commands_refuse_bad_input_and_a_cap_at_the_quota() {
    let server = servers().await.remove(0);
    let account = sign_up(&server, CLIENT_IP).await;
    let id = hex(&account.id.0);
    const USAGE: &str = "usage: obsidian-server plan define <id> [--aliases N] [--attachment-mb N] [--file-mb N] [--team-hosting] | retire <id> | default <id> | grant <account hex> <id> [--until <RFC 3339>] | revoke <grant hex> | list | show <account hex>";
    for args in [
        &[][..],
        &["define"],
        &["grant", &id],
        &["show"],
        &["revoke", "abc"],
    ] {
        refused(&run_plan(&server, args, &[]), USAGE);
    }
    refused(
        &run_plan(
            &server,
            &["define", "plus", "--attachment-mb", "16"],
            &[("OBSIDIAN_DEFAULT_QUOTA_MB", "16")],
        ),
        "plan: attachment cap must be below the instance storage quota",
    );
    refused(
        &run_plan(&server, &["retire", "instance"], &[]),
        "plan: the default plan cannot be retired",
    );
    refused(
        &run_plan(&server, &["grant", &"ab".repeat(16), "instance"], &[]),
        "plan: no account has that id",
    );
}
