#[path = "../common/mod.rs"]
mod common;

use std::io::Write;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use common::{
    CLIENT_IP, TestServer, config, enrol, log_in, now_secs, proof, sign_up, sqlite_server,
    sqlite_url, start,
};
use obsidian_crypto::SigningKey;
use obsidian_server::api::client_ip::TrustedProxies;
use obsidian_server::config::{BreachSource, TwoStepMinimum};
use obsidian_server::instance::InstanceSettings;
use obsidian_server::{Config, SignupMode};
use obsidian_sync::{HttpMethod, MaintenanceStatus, ServerInfo};

fn forwarded(values: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

#[test]
fn forwarded_addresses_count_only_from_trusted_proxies() {
    let proxies = TrustedProxies::parse("10.0.0.0/8, 127.0.0.1, fd00::/8").unwrap();
    assert_eq!(
        proxies.client_ip(
            ip("10.0.0.2"),
            &forwarded(&["198.51.100.1, 203.0.113.9, 10.1.1.1"])
        ),
        ip("203.0.113.9")
    );
    assert_eq!(
        proxies.client_ip(ip("10.0.0.2"), &forwarded(&["203.0.113.9", "10.1.1.1"])),
        ip("203.0.113.9")
    );
    assert_eq!(
        proxies.client_ip(ip("192.0.2.4"), &forwarded(&["203.0.113.9"])),
        ip("192.0.2.4")
    );
    assert_eq!(
        proxies.client_ip(ip("::ffff:10.0.0.2"), &forwarded(&["203.0.113.9"])),
        ip("203.0.113.9")
    );
    assert_eq!(
        proxies.client_ip(ip("fd00::1"), &forwarded(&["not-an-address, 10.2.2.2"])),
        ip("10.2.2.2")
    );
    assert_eq!(
        proxies.client_ip(ip("10.0.0.2"), &HeaderMap::new()),
        ip("10.0.0.2")
    );
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_private_proxy_that_is_not_listed_is_reported_once() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let lines = || {
        String::from_utf8(log.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let caddy = TrustedProxies::parse("172.30.90.10").unwrap();
    tracing::subscriber::with_default(subscriber, || {
        caddy.client_ip(ip("172.30.90.10"), &forwarded(&["203.0.113.9"]));
        caddy.client_ip(ip("198.51.100.1"), &forwarded(&["203.0.113.9"]));
        caddy.client_ip(ip("172.30.90.1"), &HeaderMap::new());
        assert_eq!(lines(), Vec::<String>::new());

        let none = TrustedProxies::parse("none").unwrap();
        for proxies in [&caddy, &none] {
            assert_eq!(
                proxies.client_ip(ip("172.30.90.1"), &forwarded(&["203.0.113.9"])),
                ip("172.30.90.1")
            );
        }
    });
    let lines = lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("peer=172.30.90.1"), "{lines:?}");
    assert!(!lines[0].contains("203.0.113.9"), "{lines:?}");
}

#[test]
fn malformed_proxy_lists_are_refused() {
    for value in [
        "",
        "10.0.0.0/33",
        "::/129",
        "proxy",
        "10.0.0.0/8,",
        "10.0.0.0/x",
    ] {
        assert_eq!(TrustedProxies::parse(value), None, "{value:?}");
    }
}

#[tokio::test]
async fn probes_and_errors_have_fixed_shapes() {
    let server = sqlite_server().await;
    for path in ["/healthz", "/readyz"] {
        let reply = server
            .send(Method::GET, path, CLIENT_IP, &[], Vec::new())
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body, b"ok");
    }
    let missing = server
        .send(Method::GET, "/v1/nothing", CLIENT_IP, &[], Vec::new())
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error(), "not-found");

    let json = server
        .send(
            Method::POST,
            "/v1/auth/opaque/login/start",
            CLIENT_IP,
            &[("content-type", "application/json".to_owned())],
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let not_canonical = server
        .send(
            Method::POST,
            "/v1/auth/opaque/login/start",
            CLIENT_IP,
            &[("content-type", "application/cbor".to_owned())],
            vec![
                0xa2, 0x67, b'r', b'e', b'q', b'u', b'e', b's', b't', 0x40, 0x67, b'a', b'c', b'c',
                b'o', b'u', b'n', b't', 0x40,
            ],
        )
        .await;
    assert_eq!(not_canonical.status, StatusCode::BAD_REQUEST);
    assert_eq!(not_canonical.error(), "malformed");
}

async fn maintenance_status_is_read_only_and_shared(server: &TestServer) {
    let path = "/v1/instance/maintenance";
    let info = server
        .send(Method::GET, "/v1/info", CLIENT_IP, &[], Vec::new())
        .await;
    assert_eq!(info.status, StatusCode::OK);
    ServerInfo::from_cbor(&info.body).unwrap();

    let reply = server
        .send(Method::GET, path, CLIENT_IP, &[], Vec::new())
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let status = MaintenanceStatus::from_cbor(&reply.body).unwrap();
    assert!(!status.enabled);
    assert_eq!(status.banner, "");

    let banner = "Scheduled maintenance\n<em>Sync resumes soon</em>";
    let reply = server
        .post(
            path,
            CLIENT_IP,
            &MaintenanceStatus {
                banner: banner.to_owned(),
                enabled: true,
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);

    let replica = start(config(
        &common::temp_dir(),
        server.config.database_url.clone(),
        SignupMode::Open,
    ))
    .await;
    let updated = sqlx::query("UPDATE instance_maintenance SET enabled = 1, banner = $1")
        .bind(banner)
        .execute(&server.state.db)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);

    for instance in [server, &replica] {
        let reply = instance
            .send(Method::GET, path, CLIENT_IP, &[], Vec::new())
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        let status = MaintenanceStatus::from_cbor(&reply.body).unwrap();
        assert!(status.enabled);
        assert_eq!(status.banner, banner);
    }
    let after = server
        .send(Method::GET, "/v1/info", CLIENT_IP, &[], Vec::new())
        .await;
    assert_eq!(after.status, StatusCode::OK);
    assert_eq!(after.body, info.body);
}

#[tokio::test]
async fn maintenance_status_on_sqlite() {
    maintenance_status_is_read_only_and_shared(&sqlite_server().await).await;
}

#[tokio::test]
async fn maintenance_status_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let server = start(config(&common::temp_dir(), url, SignupMode::Open)).await;
    maintenance_status_is_read_only_and_shared(&server).await;
}

fn run_maintenance(url: Option<&str>, args: &[&str]) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"));
    command.env_clear().arg("maintenance").args(args);
    if let Some(url) = url {
        command.env("OBSIDIAN_DATABASE_URL", url);
    }
    command.output().unwrap()
}

async fn operator_sets_maintenance_with_an_audited_banner(server: &TestServer) {
    let url = Some(server.config.database_url.as_str());
    let status = || async {
        let reply = server
            .send(
                Method::GET,
                "/v1/instance/maintenance",
                CLIENT_IP,
                &[],
                Vec::new(),
            )
            .await;
        MaintenanceStatus::from_cbor(&reply.body).unwrap()
    };
    let banner = "Upgrading storage\nBack by 14:00 UTC";
    let result = run_maintenance(url, &["on", "--message", banner]);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    assert!(result.stderr.is_empty());
    let enabled = MaintenanceStatus {
        banner: banner.to_owned(),
        enabled: true,
    };
    assert_eq!(status().await, enabled);

    let status_text = run_maintenance(url, &["status"]);
    assert!(status_text.status.success());
    assert!(status_text.stderr.is_empty());
    assert_eq!(
        String::from_utf8(status_text.stdout).unwrap(),
        format!("status=maintenance\nbanner={banner}\n")
    );
    let status_json = run_maintenance(url, &["status", "--json"]);
    assert!(status_json.status.success());
    assert!(status_json.stderr.is_empty());
    let parsed: serde_json::Value = serde_json::from_slice(&status_json.stdout).unwrap();
    assert_eq!(parsed["enabled"], true);
    assert_eq!(parsed["banner"], banner);

    let usage = b"obsidian-server: usage: obsidian-server maintenance \
on [--message <text>] | off | status [--json]\n";
    let invalid = b"obsidian-server: maintenance message must be at most 1024 bytes without \
control characters\n";
    let long = "x".repeat(1025);
    for (args, error) in [
        (&["on", "--message", "a\u{7}b"][..], &invalid[..]),
        (&["on", "--message", &long], invalid),
        (&["off", "--message", "x"], usage),
        (&["on", "--message"], usage),
        (&["status", "--extra"], usage),
        (&["toggle"], usage),
        (&[], usage),
    ] {
        let result = run_maintenance(url, args);
        assert!(!result.status.success());
        assert_eq!(result.stderr, error);
    }
    let result = run_maintenance(None, &["off"]);
    assert_eq!(
        result.stderr,
        b"obsidian-server: maintenance requires OBSIDIAN_DATABASE_URL\n"
    );
    assert_eq!(status().await, enabled);

    assert!(run_maintenance(url, &["on"]).status.success());
    assert_eq!(status().await.banner, "");
    assert!(run_maintenance(url, &["off"]).status.success());
    assert_eq!(
        status().await,
        MaintenanceStatus {
            banner: String::new(),
            enabled: false,
        }
    );
    let open_text = run_maintenance(url, &["status"]);
    assert!(open_text.status.success());
    assert_eq!(
        String::from_utf8(open_text.stdout).unwrap(),
        "status=open\n"
    );
    let open_json = run_maintenance(url, &["status", "--json"]);
    assert!(open_json.status.success());
    let parsed_open: serde_json::Value = serde_json::from_slice(&open_json.stdout).unwrap();
    assert_eq!(parsed_open["enabled"], false);
    assert_eq!(parsed_open["banner"], "");

    let events: Vec<String> = sqlx::query_scalar("SELECT event FROM audit_log ORDER BY seq")
        .fetch_all(&server.state.db)
        .await
        .unwrap();
    assert_eq!(
        events,
        [
            "instance.maintenance.enabled",
            "instance.maintenance.enabled",
            "instance.maintenance.disabled",
        ]
    );
    let unattributed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE account_id IS NULL AND device_id IS NULL",
    )
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(unattributed, 3);
    assert_eq!(
        obsidian_server::audit::verify_chain(&server.state.db)
            .await
            .unwrap(),
        3
    );
}

#[tokio::test]
async fn operator_maintenance_on_sqlite() {
    operator_sets_maintenance_with_an_audited_banner(&sqlite_server().await).await;

    let dir = common::temp_dir();
    let result = run_maintenance(Some(&sqlite_url(&dir)), &["on"]);
    assert!(!result.status.success());
    assert_eq!(
        result.stderr,
        b"obsidian-server: maintenance could not open the database\n"
    );
    assert!(!dir.join("obsidian.db").exists());
}

#[tokio::test]
async fn operator_maintenance_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let server = start(config(&common::temp_dir(), url, SignupMode::Open)).await;
    operator_sets_maintenance_with_an_audited_banner(&server).await;
}

async fn maintenance_preserves_login_and_refuses_account_writes(server: &TestServer) {
    use obsidian_account::{CredentialSetup, DeviceKind};
    use obsidian_server::api::wire::RegisterStartRequest;
    use serde_bytes::ByteBuf;

    let account = sign_up(server, CLIENT_IP).await;
    sqlx::query("UPDATE instance_maintenance SET enabled = 1")
        .execute(&server.state.db)
        .await
        .unwrap();
    for path in ["/healthz", "/readyz"] {
        assert_eq!(
            server
                .send(Method::GET, path, CLIENT_IP, &[], Vec::new())
                .await
                .status,
            StatusCode::OK,
        );
    }
    let login = log_in(server, &account, CLIENT_IP).await;
    let key = SigningKey::generate().unwrap();
    let request = common::enrolment_request(&account, &login, &key, DeviceKind::Native);
    let reply = server.post("/v1/auth/devices", CLIENT_IP, &request).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error(), "maintenance");

    let (_, registration) = CredentialSetup::with_new_secret_key("another password").unwrap();
    let reply = server
        .post(
            "/v1/auth/opaque/register/start",
            CLIENT_IP,
            &RegisterStartRequest {
                account: None,
                email: None,
                request: ByteBuf::from(registration),
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error(), "maintenance");

    sqlx::query("UPDATE instance_maintenance SET enabled = 0")
        .execute(&server.state.db)
        .await
        .unwrap();
    let reply = server.post("/v1/auth/devices", CLIENT_IP, &request).await;
    assert_eq!(reply.status, StatusCode::CREATED);
}

#[tokio::test]
async fn maintenance_account_writes_on_sqlite() {
    maintenance_preserves_login_and_refuses_account_writes(&sqlite_server().await).await;
}

#[tokio::test]
async fn maintenance_account_writes_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let server = start(config(&common::temp_dir(), url, SignupMode::Open)).await;
    maintenance_preserves_login_and_refuses_account_writes(&server).await;
}

async fn read_settings(server: &TestServer, header: Option<String>) -> common::Reply {
    let headers: Vec<(&str, String)> = header
        .into_iter()
        .map(|header| ("obsidian-proof", header))
        .collect();
    server
        .send(
            Method::GET,
            "/v1/instance/settings",
            CLIENT_IP,
            &headers,
            Vec::new(),
        )
        .await
}

async fn signed_device(server: &TestServer) -> (common::Account, SigningKey, [u8; 16]) {
    let account = sign_up(server, CLIENT_IP).await;
    let session = log_in(server, &account, CLIENT_IP).await;
    let key = SigningKey::generate().unwrap();
    let device = enrol(server, &account, &session, &key).await;
    (account, key, device)
}

async fn settings_name_the_variable_and_say_whether_it_is_pinned(server: &TestServer) {
    let (account, key, device) = signed_device(server).await;
    let header = proof(
        &key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/instance/settings",
        b"",
        now_secs(),
    );
    let reply = read_settings(server, Some(header)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let settings: InstanceSettings = reply.decode();
    assert_eq!(settings.breach_source.variable, "OBSIDIAN_BREACH_SOURCE");
    assert_eq!(
        settings.two_step_minimum.variable,
        "OBSIDIAN_TWO_STEP_MINIMUM"
    );
    assert!(!settings.breach_source.pinned);
    assert!(!settings.two_step_minimum.pinned);
    assert_eq!(settings.breach_source.value, None);
    assert_eq!(settings.two_step_minimum.value, None);

    assert_eq!(
        read_settings(server, None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn unpinned_settings_name_their_variable_on_sqlite() {
    settings_name_the_variable_and_say_whether_it_is_pinned(&sqlite_server().await).await;
}

#[tokio::test]
async fn unpinned_settings_name_their_variable_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    settings_name_the_variable_and_say_whether_it_is_pinned(
        &start(config(&common::temp_dir(), url, SignupMode::Open)).await,
    )
    .await;
}

async fn pinned_settings(server: &TestServer, source: &str, minimum: &str) {
    let (account, key, device) = signed_device(server).await;
    let header = proof(
        &key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/instance/settings",
        b"",
        now_secs(),
    );
    let settings: InstanceSettings = read_settings(server, Some(header)).await.decode();
    assert!(settings.breach_source.pinned);
    assert!(settings.two_step_minimum.pinned);
    assert_eq!(settings.breach_source.value.as_deref(), Some(source));
    assert_eq!(settings.two_step_minimum.value.as_deref(), Some(minimum));
    assert_eq!(settings.breach_source.variable, "OBSIDIAN_BREACH_SOURCE");
    assert_eq!(
        settings.two_step_minimum.variable,
        "OBSIDIAN_TWO_STEP_MINIMUM"
    );
}

fn pinned_config(
    dir: &std::path::Path,
    url: String,
    source: &BreachSource,
    minimum: TwoStepMinimum,
) -> Config {
    let mut config = config(dir, url, SignupMode::Open);
    config.pinned_breach_source = Some(source.clone());
    config.pinned_two_step_minimum = Some(minimum);
    config
}

#[tokio::test]
async fn pinned_settings_are_reported_read_only_on_sqlite() {
    for (source, value, minimum, wanted) in [
        (
            BreachSource::HaveIBeenPwned,
            "hibp",
            TwoStepMinimum::Required,
            "required",
        ),
        (
            BreachSource::Off,
            "off",
            TwoStepMinimum::NotRequired,
            "none",
        ),
        (
            BreachSource::Mirror("https://breach.example.com".to_owned()),
            "https://breach.example.com",
            TwoStepMinimum::Required,
            "required",
        ),
    ] {
        let dir = common::temp_dir();
        let server = start(pinned_config(&dir, sqlite_url(&dir), &source, minimum)).await;
        pinned_settings(&server, value, wanted).await;
    }
}

#[tokio::test]
async fn pinned_settings_are_reported_read_only_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let server = start(pinned_config(
        &common::temp_dir(),
        url,
        &BreachSource::Mirror("https://breach.example.com".to_owned()),
        TwoStepMinimum::Required,
    ))
    .await;
    pinned_settings(&server, "https://breach.example.com", "required").await;
}
