#[path = "../common/mod.rs"]
mod common;

mod account;
mod plan;

use std::process::Output;
use std::sync::atomic::{AtomicU8, Ordering};

use axum::http::{Method, StatusCode};
use common::{
    Account, CLIENT_IP, PUBLIC_URL, Reply, TestServer, config, enrol, hex, log_in, now_secs, proof,
    sign_up, sqlite_server, start,
};
use obsidian_crypto::SigningKey;
use obsidian_otp::{Algorithm, Digits, OtpUri, Period, totp};
use obsidian_server::SignupMode;
use obsidian_server::admin::console::InstanceHealth;
use obsidian_server::admin::session::{ABSOLUTE_SECS, ConsoleSession, ConsoleSignIn, IDLE_SECS};
use obsidian_server::api::cbor::CBOR_MEDIA_TYPE;
use obsidian_sync::cbor::encode;
use obsidian_sync::{HttpMethod, MaintenanceStatus};
use serde_bytes::ByteArray;

const SESSION: &str = "/v1/admin/session";

type Attributed = (String, Option<Vec<u8>>, Option<Vec<u8>>);

struct Device {
    key: SigningKey,
    id: [u8; 16],
}

struct Issued {
    uri: OtpUri,
    codes: Vec<String>,
}

impl Issued {
    fn code(&self) -> String {
        totp(
            self.uri.secret(),
            now_secs(),
            Period::DEFAULT,
            Algorithm::Sha1,
            Digits::DEFAULT,
        )
    }
}

fn next_ip() -> String {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    format!("203.0.113.{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn run_admin(server: &TestServer, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_PUBLIC_URL", PUBLIC_URL)
        .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
        .env(
            "OBSIDIAN_OPAQUE_SETUP_FILE",
            &server.config.opaque_setup_file,
        )
        .arg("admin")
        .args(args)
        .output()
        .unwrap()
}

fn issued(output: &Output) -> Issued {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    let uri = OtpUri::parse(
        text.lines()
            .find(|line| line.starts_with("otpauth://totp/Obsidian:"))
            .unwrap(),
    )
    .unwrap();
    let codes: Vec<String> = text
        .lines()
        .filter(|line| line.len() == 19 && line.split('-').count() == 4)
        .map(str::to_owned)
        .collect();
    assert_eq!(codes.len(), 10);
    Issued { uri, codes }
}

fn refused(output: &Output, message: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("obsidian-server: {message}\n")
    );
}

async fn device(server: &TestServer, account: &Account) -> Device {
    let session = log_in(server, account, &next_ip()).await;
    let key = SigningKey::generate().unwrap();
    let id = enrol(server, account, &session, &key).await;
    Device { key, id }
}

async fn signed(
    server: &TestServer,
    account: &Account,
    device: &Device,
    method: Method,
    body: Vec<u8>,
) -> Reply {
    signed_at(server, account, device, method, SESSION, body).await
}

async fn signed_at(
    server: &TestServer,
    account: &Account,
    device: &Device,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> Reply {
    let http = HttpMethod::parse(method.as_str()).unwrap();
    let mut headers = vec![(
        "obsidian-proof",
        proof(
            &device.key,
            account.id,
            device.id,
            http,
            path,
            &body,
            now_secs(),
        ),
    )];
    if !body.is_empty() {
        headers.push(("content-type", CBOR_MEDIA_TYPE.to_owned()));
    }
    server.send(method, path, CLIENT_IP, &headers, body).await
}

async fn sign_in_as(
    server: &TestServer,
    signer: &Account,
    device: &Device,
    password_holder: &Account,
    code: &str,
) -> Reply {
    let session = log_in(server, password_holder, &next_ip()).await;
    let body = encode(&ConsoleSignIn {
        code: code.to_owned(),
        login: ByteArray::new(session.login),
    });
    signed(server, signer, device, Method::POST, body).await
}

async fn sign_in(server: &TestServer, account: &Account, device: &Device, code: &str) -> Reply {
    sign_in_as(server, account, device, account, code).await
}

async fn status(server: &TestServer, account: &Account, device: &Device) -> StatusCode {
    signed(server, account, device, Method::GET, Vec::new())
        .await
        .status
}

async fn events(server: &TestServer) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT event FROM audit_log WHERE event LIKE 'instance.admin.%' ORDER BY seq",
    )
    .fetch_all(&server.state.db)
    .await
    .unwrap()
}

async fn age_session(server: &TestServer, device: &Device, column: &str, secs: u64) {
    let at = i64::try_from(now_secs() - secs).unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE instance_admin_sessions SET {column} = $1 WHERE device_id = $2"
    )))
    .bind(at)
    .bind(device.id.to_vec())
    .execute(&server.state.db)
    .await
    .unwrap();
}

async fn console_entry(server: &TestServer) {
    let admin = sign_up(server, CLIENT_IP).await;
    let other = sign_up(server, CLIENT_IP).await;
    let laptop = device(server, &admin).await;
    let phone = device(server, &admin).await;
    let stranger = device(server, &other).await;
    let id = hex(&admin.id.0);

    assert_eq!(
        status(server, &admin, &laptop).await,
        StatusCode::UNAUTHORIZED
    );

    let usage =
        "usage: obsidian-server admin grant|recover|revoke <account id hex> | list [--json]";
    refused(&run_admin(server, &[]), usage);
    refused(&run_admin(server, &["grant"]), usage);
    refused(&run_admin(server, &["list", "--extra"]), usage);
    refused(&run_admin(server, &["promote", &id]), usage);

    let empty_list = std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
        .args(["admin", "list"])
        .output()
        .unwrap();
    assert!(empty_list.status.success());
    assert!(empty_list.stdout.is_empty());
    let empty_json = run_admin(server, &["list", "--json"]);
    assert!(empty_json.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&empty_json.stdout).unwrap(),
        serde_json::json!([])
    );
    refused(&run_admin(server, &["grant", "not-hex"]), usage);
    refused(
        &run_admin(server, &["grant", &hex(&[9; 16])]),
        "admin found no account with that id",
    );
    refused(
        &run_admin(server, &["recover", &id]),
        "admin: the account is not an instance admin",
    );
    refused(
        &run_admin(server, &["revoke", &id]),
        "admin: the account is not an instance admin",
    );

    let first = issued(&run_admin(server, &["grant", &id]));
    let listed = std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_DATABASE_URL", &server.config.database_url)
        .args(["admin", "list"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    let listed_text = String::from_utf8(listed.stdout).unwrap();
    assert!(listed_text.starts_with(&format!("{id} granted_at=")));
    assert!(!listed_text.contains("otpauth://"));
    let listed_json = run_admin(server, &["list", "--json"]);
    assert!(listed_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&listed_json.stdout).unwrap();
    let rows = parsed.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["account_id"], id);
    assert!(rows[0]["granted_at"].as_i64().unwrap() > 0);
    refused(
        &run_admin(server, &["grant", &id]),
        "admin: the account is already an instance admin",
    );
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT totp_secret FROM instance_admins WHERE account_id = $1")
            .bind(admin.id.0.to_vec())
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert!(
        !stored
            .windows(first.uri.secret().expose().len())
            .any(|window| window == first.uri.secret().expose())
    );

    assert_eq!(
        sign_in(server, &admin, &laptop, "").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(server, &other, &stranger, &first.code())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in_as(server, &admin, &laptop, &other, &first.code())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    sqlx::query("UPDATE instance_maintenance SET enabled = 1 WHERE id = 1")
        .execute(&server.state.db)
        .await
        .unwrap();
    let used = first.code();
    let started = sign_in(server, &admin, &laptop, &used).await;
    assert_eq!(started.status, StatusCode::OK);
    let session: ConsoleSession = started.decode();
    let now = now_secs();
    assert!(session.expires_at.abs_diff(now + ABSOLUTE_SECS) <= 5);
    assert!(session.idle_expires_at.abs_diff(now + IDLE_SECS) <= 5);
    let reported = signed(server, &admin, &laptop, Method::GET, Vec::new()).await;
    assert_eq!(reported.status, StatusCode::OK);
    assert_eq!(
        reported.decode::<ConsoleSession>().expires_at,
        session.expires_at
    );
    sqlx::query("UPDATE instance_maintenance SET enabled = 0 WHERE id = 1")
        .execute(&server.state.db)
        .await
        .unwrap();

    assert_eq!(
        status(server, &admin, &phone).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(server, &admin, &phone, &used).await.status,
        StatusCode::UNAUTHORIZED
    );

    let spoken = first.codes[0].to_lowercase().replace('-', " ");
    assert_eq!(
        sign_in(server, &admin, &phone, &spoken).await.status,
        StatusCode::OK
    );
    assert_eq!(status(server, &admin, &phone).await, StatusCode::OK);
    assert_eq!(
        sign_in(server, &admin, &phone, &first.codes[0])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    age_session(server, &laptop, "seen_at", IDLE_SECS + 1).await;
    assert_eq!(
        status(server, &admin, &laptop).await,
        StatusCode::UNAUTHORIZED
    );
    age_session(server, &phone, "started_at", ABSOLUTE_SECS + 1).await;
    assert_eq!(
        status(server, &admin, &phone).await,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        sign_in(server, &admin, &laptop, &first.codes[1])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(status(server, &admin, &laptop).await, StatusCode::OK);
    let ended = signed(server, &admin, &laptop, Method::DELETE, Vec::new()).await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT);
    assert_eq!(
        status(server, &admin, &laptop).await,
        StatusCode::UNAUTHORIZED
    );
    let again = signed(server, &admin, &laptop, Method::DELETE, Vec::new()).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);

    assert_eq!(
        sign_in(server, &admin, &laptop, &first.codes[2])
            .await
            .status,
        StatusCode::OK
    );
    let second = issued(&run_admin(server, &["recover", &id]));
    assert_ne!(second.uri.secret().expose(), first.uri.secret().expose());
    assert_eq!(
        status(server, &admin, &laptop).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(server, &admin, &laptop, &first.codes[3])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(server, &admin, &laptop, &second.code())
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(status(server, &admin, &laptop).await, StatusCode::OK);

    let revoked = run_admin(server, &["revoke", &id]);
    assert!(revoked.status.success());
    assert!(revoked.stdout.is_empty());
    assert_eq!(
        status(server, &admin, &laptop).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(server, &admin, &laptop, &second.codes[0])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM instance_admin_recovery_codes) \
         + (SELECT COUNT(*) FROM instance_admin_sessions)",
    )
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(left, 0);

    assert_eq!(
        events(server).await,
        [
            "instance.admin.granted",
            "instance.admin.session.refused",
            "instance.admin.session.refused",
            "instance.admin.session.started",
            "instance.admin.session.refused",
            "instance.admin.recovery-code.used",
            "instance.admin.session.started",
            "instance.admin.session.refused",
            "instance.admin.recovery-code.used",
            "instance.admin.session.started",
            "instance.admin.session.ended",
            "instance.admin.recovery-code.used",
            "instance.admin.session.started",
            "instance.admin.recovered",
            "instance.admin.session.refused",
            "instance.admin.session.started",
            "instance.admin.revoked",
            "instance.admin.session.refused",
        ]
    );
    obsidian_server::audit::verify_chain(&server.state.db)
        .await
        .unwrap();
}

async fn wrong_codes_are_limited(server: &TestServer) {
    let admin = sign_up(server, CLIENT_IP).await;
    let laptop = device(server, &admin).await;
    let issued = issued(&run_admin(server, &["grant", &hex(&admin.id.0)]));
    let wrong = format!(
        "{:06}",
        (issued.code().parse::<u32>().unwrap() + 500_000) % 1_000_000
    );
    for _ in 0..5 {
        assert_eq!(
            sign_in(server, &admin, &laptop, &wrong).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        sign_in(server, &admin, &laptop, &issued.codes[0])
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        status(server, &admin, &laptop).await,
        StatusCode::UNAUTHORIZED
    );
}

async fn maintenance_status(server: &TestServer) -> MaintenanceStatus {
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
}

async fn put_maintenance(
    server: &TestServer,
    account: &Account,
    device: &Device,
    body: Vec<u8>,
) -> StatusCode {
    signed_at(
        server,
        account,
        device,
        Method::PUT,
        "/v1/admin/maintenance",
        body,
    )
    .await
    .status
}

async fn console_api(server: &TestServer, dialect: &str) {
    let admin = sign_up(server, CLIENT_IP).await;
    let other = sign_up(server, CLIENT_IP).await;
    let laptop = device(server, &admin).await;
    let phone = device(server, &admin).await;
    let stranger = device(server, &other).await;
    let id = hex(&admin.id.0);
    let first = issued(&run_admin(server, &["grant", &id]));
    let health = async |account: &Account, device: &Device| {
        signed_at(
            server,
            account,
            device,
            Method::GET,
            "/v1/admin/health",
            Vec::new(),
        )
        .await
    };
    let banner = "Upgrading storage\nBack by 14:00 UTC";
    let on = encode(&MaintenanceStatus {
        banner: banner.to_owned(),
        enabled: true,
    });

    assert_eq!(
        health(&admin, &laptop).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        put_maintenance(server, &admin, &laptop, on.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(server, &other, &stranger, &first.code())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        health(&other, &stranger).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        put_maintenance(server, &other, &stranger, on.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(!maintenance_status(server).await.enabled);

    assert_eq!(
        sign_in(server, &admin, &laptop, &first.code()).await.status,
        StatusCode::OK
    );
    let reply = health(&admin, &laptop).await;
    assert_eq!(reply.status, StatusCode::OK);
    let schema = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/sqlite"))
        .unwrap()
        .filter_map(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_str()?
                .get(..4)?
                .parse::<i64>()
                .ok()
        })
        .max()
        .unwrap();
    let expected = |maintenance| InstanceHealth {
        schema,
        version: obsidian_server::VERSION.to_owned(),
        database: dialect.to_owned(),
        maintenance,
    };
    assert_eq!(reply.decode::<InstanceHealth>(), expected(false));
    assert_eq!(
        health(&admin, &phone).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        put_maintenance(server, &admin, &phone, on.clone()).await,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        put_maintenance(server, &admin, &laptop, on.clone()).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        maintenance_status(server).await,
        MaintenanceStatus {
            banner: banner.to_owned(),
            enabled: true,
        }
    );
    assert_eq!(
        health(&admin, &laptop).await.decode::<InstanceHealth>(),
        expected(true)
    );

    let long = "x".repeat(1025);
    for invalid in [
        encode(&MaintenanceStatus {
            banner: "a\u{7}b".to_owned(),
            enabled: true,
        }),
        encode(&MaintenanceStatus {
            banner: long,
            enabled: true,
        }),
        encode(&MaintenanceStatus {
            banner: "still here".to_owned(),
            enabled: false,
        }),
    ] {
        assert_eq!(
            put_maintenance(server, &admin, &laptop, invalid).await,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        put_maintenance(server, &admin, &laptop, encode(&true)).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(maintenance_status(server).await.banner, banner);

    let off = encode(&MaintenanceStatus {
        banner: String::new(),
        enabled: false,
    });
    assert_eq!(
        put_maintenance(server, &admin, &laptop, off.clone()).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        maintenance_status(server).await,
        MaintenanceStatus {
            banner: String::new(),
            enabled: false,
        }
    );

    age_session(server, &laptop, "seen_at", IDLE_SECS + 1).await;
    assert_eq!(
        put_maintenance(server, &admin, &laptop, on.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(!maintenance_status(server).await.enabled);

    assert_eq!(
        sign_in(server, &admin, &laptop, &first.codes[0])
            .await
            .status,
        StatusCode::OK
    );
    assert!(run_admin(server, &["revoke", &id]).status.success());
    assert_eq!(
        health(&admin, &laptop).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        put_maintenance(server, &admin, &laptop, on).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(!maintenance_status(server).await.enabled);

    let audited: Vec<Attributed> = sqlx::query_as(
        "SELECT event, account_id, device_id FROM audit_log \
         WHERE event LIKE 'instance.maintenance.%' ORDER BY seq",
    )
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    let by_laptop = (Some(admin.id.0.to_vec()), Some(laptop.id.to_vec()));
    assert_eq!(
        audited
            .into_iter()
            .map(|(event, account, device)| (event, (account, device)))
            .collect::<Vec<_>>(),
        [
            ("instance.maintenance.enabled".to_owned(), by_laptop.clone()),
            ("instance.maintenance.disabled".to_owned(), by_laptop),
        ]
    );
    obsidian_server::audit::verify_chain(&server.state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn console_api_on_sqlite() {
    console_api(&sqlite_server().await, "sqlite").await;
}

#[tokio::test]
async fn console_api_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    console_api(
        &start(config(&common::temp_dir(), url, SignupMode::Open)).await,
        "postgres",
    )
    .await;
}

#[tokio::test]
async fn console_entry_on_sqlite() {
    console_entry(&sqlite_server().await).await;
}

#[tokio::test]
async fn console_entry_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    console_entry(&start(config(&common::temp_dir(), url, SignupMode::Open)).await).await;
}

#[tokio::test]
async fn wrong_codes_are_limited_on_sqlite() {
    wrong_codes_are_limited(&sqlite_server().await).await;
}

#[tokio::test]
async fn wrong_codes_are_limited_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    wrong_codes_are_limited(&start(config(&common::temp_dir(), url, SignupMode::Open)).await).await;
}
