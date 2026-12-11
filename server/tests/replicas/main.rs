#[path = "../common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use common::{
    Account, CLIENT_IP, PASSWORD, Session, TestServer, config, enrol, hex, now_secs, proof,
    sign_up, temp_dir,
};
use obsidian_account::{CredentialSetup, DeviceKind, LoginClient};
use obsidian_crypto::{Argon2Profile, SigningKey, random_bytes};
use obsidian_server::SignupMode;
use obsidian_server::api::wire::{
    LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    RegisterStartRequest,
};
use obsidian_server::state::SIGNUPS_PER_MINUTE;
use obsidian_server::store::Dialect;
use obsidian_sync::HttpMethod;
use serde_bytes::{ByteArray, ByteBuf};

struct Replicas {
    dialect: Dialect,
    first: TestServer,
    second: TestServer,
}

fn sqlite_url() -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("replicas-{}", hex(&random_bytes::<8>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    format!("sqlite://{}?mode=rwc", dir.join("obsidian.db").display())
}

async fn replicas() -> Vec<Replicas> {
    let mut urls = vec![sqlite_url()];
    match common::postgres_url().await {
        Some(url) => urls.push(url),
        None => eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set"),
    }
    let mut pairs = Vec::new();
    for url in urls {
        let keys = temp_dir();
        pairs.push(Replicas {
            dialect: Dialect::from_url(&url).unwrap(),
            first: common::start(config(&keys, url.clone(), SignupMode::Open)).await,
            second: common::start(config(&keys, url, SignupMode::Open)).await,
        });
    }
    pairs
}

async fn login_across(start_on: &TestServer, finish_on: &TestServer, account: &Account) -> Session {
    let (client, request) = LoginClient::start(&account.secret_key, PASSWORD).unwrap();
    let started = start_on
        .post(
            "/v1/auth/opaque/login/start",
            CLIENT_IP,
            &LoginStartRequest {
                account: ByteArray::new(account.id.0),
                request: ByteBuf::from(request),
            },
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    let started: LoginStartResponse = started.decode();
    let profile = Argon2Profile::from_name(&started.profile).unwrap();
    let outcome = client
        .finish(account.id, profile, &started.response)
        .unwrap();
    let finished = finish_on
        .post(
            "/v1/auth/opaque/login/finish",
            CLIENT_IP,
            &LoginFinishRequest {
                login: started.login,
                finalization: ByteBuf::from(outcome.finalization),
            },
        )
        .await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.error());
    Session {
        login: started.login.into_array(),
        session_key: outcome.session_key,
        export_key: outcome.export_key,
        server_slot: finished
            .decode::<LoginFinishResponse>()
            .server_slot
            .into_vec(),
    }
}

async fn register_start_on(server: &TestServer, client_ip: &str) -> common::Reply {
    let (_, request) = CredentialSetup::with_new_secret_key(PASSWORD).unwrap();
    server
        .post(
            "/v1/auth/opaque/register/start",
            client_ip,
            &RegisterStartRequest {
                email: None,
                account: None,
                request: ByteBuf::from(request),
            },
        )
        .await
}

async fn list_devices(server: &TestServer, header: &str) -> common::Reply {
    server
        .send(
            axum::http::Method::GET,
            "/v1/devices",
            CLIENT_IP,
            &[("obsidian-proof", header.to_owned())],
            Vec::new(),
        )
        .await
}

#[tokio::test]
async fn a_login_started_on_one_replica_finishes_and_enrols_on_another() {
    for pair in replicas().await {
        let name = pair.dialect.name();
        let account = sign_up(&pair.first, CLIENT_IP).await;
        let session = login_across(&pair.first, &pair.second, &account).await;
        let device_key = SigningKey::generate().unwrap();
        let device = enrol(&pair.first, &account, &session, &device_key).await;
        let header = proof(
            &device_key,
            account.id,
            device,
            HttpMethod::Get,
            "/v1/devices",
            b"",
            now_secs(),
        );
        assert_eq!(
            list_devices(&pair.second, &header).await.status,
            StatusCode::OK,
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_replayed_proof_is_refused_on_the_other_replica() {
    for pair in replicas().await {
        let name = pair.dialect.name();
        let account = sign_up(&pair.first, CLIENT_IP).await;
        let session = login_across(&pair.first, &pair.second, &account).await;
        let device_key = SigningKey::generate().unwrap();
        let device = enrol(&pair.second, &account, &session, &device_key).await;
        let header = proof(
            &device_key,
            account.id,
            device,
            HttpMethod::Get,
            "/v1/devices",
            b"",
            now_secs(),
        );
        assert_eq!(
            list_devices(&pair.first, &header).await.status,
            StatusCode::OK,
            "{name}"
        );
        let replayed = list_devices(&pair.second, &header).await;
        assert_eq!(replayed.status, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(
            list_devices(&pair.first, &header).await.status,
            StatusCode::UNAUTHORIZED,
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_rate_limit_counts_the_requests_of_every_replica() {
    for pair in replicas().await {
        let name = pair.dialect.name();
        let source = "203.0.113.41";
        for attempt in 0..SIGNUPS_PER_MINUTE {
            let server = if attempt % 2 == 0 {
                &pair.first
            } else {
                &pair.second
            };
            assert_eq!(
                register_start_on(server, source).await.status,
                StatusCode::OK,
                "{name}: attempt {attempt}"
            );
        }
        for server in [&pair.first, &pair.second] {
            let over = register_start_on(server, source).await;
            assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS, "{name}");
            assert_eq!(over.error(), "rate-limited", "{name}");
        }
        assert_eq!(
            register_start_on(&pair.second, "203.0.113.42").await.status,
            StatusCode::OK,
            "{name}"
        );
    }
}

async fn abandoned_logins(db: &sqlx::AnyPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE event = 'login.abandoned'")
        .fetch_one(db)
        .await
        .unwrap()
}

async fn abandoned_logins_reaching(db: &sqlx::AnyPool, target: i64) -> i64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let recorded = abandoned_logins(db).await;
        if recorded >= target || Instant::now() >= deadline {
            return recorded;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_login_finished_on_another_replica_is_never_recorded_as_abandoned() {
    for pair in replicas().await {
        let name = pair.dialect.name();
        let account = sign_up(&pair.first, CLIENT_IP).await;
        login_across(&pair.first, &pair.second, &account).await;
        for replica in [&pair.first, &pair.second] {
            obsidian_server::auth::opaque::record_abandoned_logins(
                &replica.state,
                Instant::now() + Duration::from_secs(61),
            );
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(abandoned_logins(&pair.first.state.db).await, 0, "{name}");
        obsidian_server::audit::verify_chain(&pair.first.state.db)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn an_abandoned_login_is_recorded_once_by_the_replica_that_started_it() {
    for pair in replicas().await {
        let name = pair.dialect.name();
        let account = sign_up(&pair.first, CLIENT_IP).await;
        let (_, request) = LoginClient::start(&account.secret_key, PASSWORD).unwrap();
        let started = pair
            .first
            .post(
                "/v1/auth/opaque/login/start",
                CLIENT_IP,
                &LoginStartRequest {
                    account: ByteArray::new(account.id.0),
                    request: ByteBuf::from(request),
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{name}");
        obsidian_server::auth::opaque::record_abandoned_logins(
            &pair.first.state,
            Instant::now() + Duration::from_secs(61),
        );
        assert_eq!(
            abandoned_logins_reaching(&pair.first.state.db, 1).await,
            1,
            "{name}"
        );
        for replica in [&pair.second, &pair.first] {
            obsidian_server::auth::opaque::record_abandoned_logins(
                &replica.state,
                Instant::now() + Duration::from_secs(61),
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(abandoned_logins(&pair.first.state.db).await, 1, "{name}");
    }
}

#[tokio::test]
async fn a_device_enrolment_is_single_use_across_replicas() {
    for pair in replicas().await {
        let name = pair.dialect.name();
        let account = sign_up(&pair.first, CLIENT_IP).await;
        let session = login_across(&pair.first, &pair.second, &account).await;
        let device_key = SigningKey::generate().unwrap();
        enrol(&pair.first, &account, &session, &device_key).await;
        let again = pair
            .second
            .post(
                "/v1/auth/devices",
                CLIENT_IP,
                &common::enrolment_request(
                    &account,
                    &session,
                    &SigningKey::generate().unwrap(),
                    DeviceKind::Native,
                ),
            )
            .await;
        assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{name}");
    }
}

async fn processes() -> Option<(TestServer, TestServer)> {
    let url = common::postgres_url().await?;
    let keys = temp_dir();
    let mut first = config(&keys, url.clone(), SignupMode::Open);
    first.listen = format!("127.0.0.1:{}", common::free_port())
        .parse()
        .unwrap();
    let mut second = config(&keys, url, SignupMode::Open);
    second.listen = format!("127.0.0.1:{}", common::free_port())
        .parse()
        .unwrap();
    Some((
        common::start_process(first).await,
        common::start_process(second).await,
    ))
}

#[tokio::test]
async fn two_processes_share_login_state_the_replay_cache_and_rate_limits() {
    let Some((first, second)) = processes().await else {
        eprintln!("postgres skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    let account = sign_up(&first, CLIENT_IP).await;
    let session = login_across(&first, &second, &account).await;
    let device_key = SigningKey::generate().unwrap();
    let device = enrol(&second, &account, &session, &device_key).await;

    let header = proof(
        &device_key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs(),
    );
    assert_eq!(list_devices(&first, &header).await.status, StatusCode::OK);
    assert_eq!(
        list_devices(&second, &header).await.status,
        StatusCode::UNAUTHORIZED
    );

    let source = "203.0.113.77";
    for attempt in 0..SIGNUPS_PER_MINUTE {
        let server = if attempt % 2 == 0 { &first } else { &second };
        assert_eq!(
            register_start_on(server, source).await.status,
            StatusCode::OK,
            "attempt {attempt}"
        );
    }
    for server in [&first, &second] {
        let over = register_start_on(server, source).await;
        assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(over.error(), "rate-limited");
    }
    assert_eq!(
        register_start_on(&second, "203.0.113.78").await.status,
        StatusCode::OK
    );
}
