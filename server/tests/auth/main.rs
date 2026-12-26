#[path = "../common/mod.rs"]
mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{Method, Request, StatusCode};
use common::{
    Account, CLIENT_IP, TestServer, config, enrol, enrolment_request, log_in, now_secs, proof,
    sign_up, sign_up_as, sign_up_with_email, sqlite_server, sqlite_url, start,
};
use http_body_util::{BodyExt, Empty};
use obsidian_account::{
    AccountId, CredentialChange, CredentialSetup, DeviceKind, LoginClient, RegistrationClient,
    RootKeySlot,
};
use obsidian_crypto::{SigningKey, random_bytes};
use obsidian_server::SignupMode;
use obsidian_server::api::client_ip::source_quotas;
use obsidian_server::api::wire::{
    CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
    DeviceList, LoginFinishRequest, LoginFinishResponse, LoginStartRequest, LoginStartResponse,
    RegisterStartRequest,
};
use obsidian_server::audit::verify_chain;
use obsidian_server::auth::proof::{ProofRejected, accept_once, replay_quotas};
use obsidian_server::state::{
    LOGIN_ATTEMPTS_PER_MINUTE, LOGIN_STARTS_PER_SOURCE_PER_MINUTE, PENDING_CAPACITY,
    PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT, PENDING_ENROLMENTS_PER_ACCOUNT,
    PENDING_LOGINS_PER_ADDRESS, PENDING_SIGNUPS_PER_ADDRESS, PENDING_SIGNUPS_PER_NETWORK,
    REPLAYS_PER_DEVICE, SIGNUPS_PER_MINUTE,
};
use obsidian_server::store::pending::delete_expired_proofs;
use obsidian_sync::{HttpMethod, PROOF_CLOCK_WINDOW_SECS, RequestProof};
use serde_bytes::{ByteArray, ByteBuf};
use tower::ServiceExt;

async fn list_devices(server: &TestServer, header: &str) -> common::Reply {
    server
        .send(
            Method::GET,
            "/v1/devices",
            CLIENT_IP,
            &[("obsidian-proof", header.to_owned())],
            Vec::new(),
        )
        .await
}

async fn sign_up_to_signed_requests(server: &TestServer) {
    let account = sign_up(server, CLIENT_IP).await;
    let session = log_in(server, &account, CLIENT_IP).await;
    let root_key = RootKeySlot::from_cbor(&session.server_slot)
        .unwrap()
        .open_server_password(account.id, &session.export_key)
        .unwrap();
    assert_eq!(root_key.user_key_id(), account.root_key.user_key_id());

    let device_key = SigningKey::generate().unwrap();
    let device = enrol(server, &account, &session, &device_key).await;
    let second_use = server
        .post(
            "/v1/auth/devices",
            CLIENT_IP,
            &enrolment_request(
                &account,
                &session,
                &SigningKey::generate().unwrap(),
                DeviceKind::Native,
            ),
        )
        .await;
    assert_eq!(second_use.status, StatusCode::UNAUTHORIZED);

    let header = proof(
        &device_key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs(),
    );
    let listed = list_devices(server, &header).await;
    assert_eq!(listed.status, StatusCode::OK);
    let devices = listed.decode::<DeviceList>().devices;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id.into_array(), device);
    assert_eq!(devices[0].kind, "native");
    assert_eq!(devices[0].status, "active");

    let replayed = list_devices(server, &header).await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replayed.error(), "unauthorized");

    let forged = proof(
        &SigningKey::generate().unwrap(),
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs(),
    );
    assert_eq!(
        list_devices(server, &forged).await.status,
        StatusCode::UNAUTHORIZED
    );

    let stale = proof(
        &device_key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs() - 120,
    );
    assert_eq!(
        list_devices(server, &stale).await.status,
        StatusCode::UNAUTHORIZED
    );

    let other_url = proof(
        &device_key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices?all",
        b"",
        now_secs(),
    );
    assert_eq!(
        list_devices(server, &other_url).await.status,
        StatusCode::UNAUTHORIZED
    );

    let other_account = sign_up(server, CLIENT_IP).await;
    let borrowed = proof(
        &device_key,
        other_account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs(),
    );
    assert_eq!(
        list_devices(server, &borrowed).await.status,
        StatusCode::UNAUTHORIZED
    );

    let unsigned = server
        .send(Method::GET, "/v1/devices", CLIENT_IP, &[], Vec::new())
        .await;
    assert_eq!(unsigned.status, StatusCode::UNAUTHORIZED);

    assert_eq!(verify_chain(&server.state.db).await.unwrap(), 4);
}

#[tokio::test]
async fn sign_up_log_in_enrol_and_sign_requests_on_sqlite() {
    sign_up_to_signed_requests(&sqlite_server().await).await;
}

#[tokio::test]
async fn sign_up_log_in_enrol_and_sign_requests_on_postgres() {
    let Some(url) = common::postgres_url().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    sign_up_to_signed_requests(&start(config(&common::temp_dir(), url, SignupMode::Open)).await)
        .await;
}

async fn login_start(server: &TestServer, account: AccountId, client_ip: &str) -> common::Reply {
    let secret_key = obsidian_account::SecretKey::generate().unwrap();
    let (_, request) = LoginClient::start(&secret_key, common::PASSWORD).unwrap();
    server
        .post(
            "/v1/auth/opaque/login/start",
            client_ip,
            &LoginStartRequest {
                account: ByteArray::new(account.0),
                request: ByteBuf::from(request),
            },
        )
        .await
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

fn time_ratio(known: Vec<Duration>, unknown: Vec<Duration>) -> f64 {
    median(known).as_secs_f64() / median(unknown).as_secs_f64()
}

async fn assert_same_time(what: &str, measure: impl AsyncFn() -> f64) {
    let mut ratios = Vec::new();
    for _ in 0..3 {
        let ratio = measure().await;
        if (1.0 / 3.0..3.0).contains(&ratio) {
            return;
        }
        ratios.push(ratio);
    }
    panic!("every median {what} time ratio known/unknown was outside 1/3 to 3: {ratios:.2?}");
}

#[tokio::test]
async fn an_unknown_account_gets_the_same_login_responses_as_a_real_one() {
    assert_same_time("login start", login_start_time_ratio).await;
}

async fn login_start_time_ratio() -> f64 {
    let server = sqlite_server().await;
    let known = sign_up(&server, CLIENT_IP).await;
    let mut known_times = Vec::new();
    let mut unknown_times = Vec::new();
    for round in 0..25u8 {
        let unknown = AccountId(random_bytes().unwrap());
        let real = login_start(&server, known.id, &format!("203.0.113.{round}")).await;
        let fake = login_start(&server, unknown, &format!("203.0.114.{round}")).await;
        assert_eq!(real.status, StatusCode::OK);
        assert_eq!(fake.status, StatusCode::OK);
        let real_body: LoginStartResponse = real.decode();
        let fake_body: LoginStartResponse = fake.decode();
        assert_eq!(
            real.body.len() - real_body.profile.len(),
            fake.body.len() - fake_body.profile.len()
        );
        assert_eq!(real_body.response.len(), fake_body.response.len());

        for (started, ip) in [(&real_body, "203.0.115.1"), (&fake_body, "203.0.115.2")] {
            let refused = server
                .post(
                    "/v1/auth/opaque/login/finish",
                    ip,
                    &LoginFinishRequest {
                        login: started.login,
                        finalization: ByteBuf::from(vec![round; 64]),
                    },
                )
                .await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
            assert_eq!(refused.error(), "unauthorized");
        }
        known_times.push(real.elapsed);
        unknown_times.push(fake.elapsed);
    }
    time_ratio(known_times, unknown_times)
}

async fn register_start_for(
    server: &TestServer,
    client_ip: &str,
    email: Option<&str>,
    account: Option<AccountId>,
) -> common::Reply {
    let (_, request) = CredentialSetup::with_new_secret_key(common::PASSWORD).unwrap();
    server
        .post(
            "/v1/auth/opaque/register/start",
            client_ip,
            &RegisterStartRequest {
                email: email.map(str::to_owned),
                account: account.map(|id| ByteArray::new(id.0)),
                request: ByteBuf::from(request),
            },
        )
        .await
}

#[tokio::test]
async fn register_start_answers_the_same_for_known_and_unknown_emails() {
    assert_same_time("register start", register_start_time_ratio).await;
}

async fn register_start_time_ratio() -> f64 {
    let server = sqlite_server().await;
    let known = sign_up_with_email(&server, CLIENT_IP, "owner@example.com").await;
    let taken_id = register_start_for(&server, "198.51.102.1", None, Some(known.id)).await;
    let free_id = register_start_for(
        &server,
        "198.51.103.1",
        None,
        Some(AccountId(random_bytes().unwrap())),
    )
    .await;
    assert_eq!(taken_id.status, StatusCode::OK);
    assert_eq!(free_id.status, StatusCode::OK);
    assert_eq!(taken_id.body.len(), free_id.body.len());

    let mut known_times = Vec::new();
    let mut unknown_times = Vec::new();
    for round in 0..15u8 {
        let taken = register_start_for(
            &server,
            &format!("198.51.100.{round}"),
            Some("owner@example.com"),
            None,
        )
        .await;
        let free = register_start_for(
            &server,
            &format!("198.51.101.{round}"),
            Some(&format!("nobody-{round}@example.com")),
            None,
        )
        .await;
        assert_eq!(taken.status, StatusCode::OK);
        assert_eq!(free.status, StatusCode::OK);
        assert_eq!(taken.body.len(), free.body.len());
        known_times.push(taken.elapsed);
        unknown_times.push(free.elapsed);
    }
    time_ratio(known_times, unknown_times)
}

#[tokio::test]
async fn register_start_can_be_repeated_for_the_same_account() {
    let server = sqlite_server().await;
    let account = AccountId(random_bytes().unwrap());
    let first =
        register_start_for(&server, CLIENT_IP, Some("typo@example.com"), Some(account)).await;
    assert_eq!(first.status, StatusCode::OK);
    let again =
        register_start_for(&server, CLIENT_IP, Some("right@example.com"), Some(account)).await;
    assert_eq!(again.status, StatusCode::OK);
    let elsewhere = register_start_for(
        &server,
        "203.0.113.9",
        Some("other@example.com"),
        Some(account),
    )
    .await;
    assert_eq!(elsewhere.status, StatusCode::SERVICE_UNAVAILABLE);
    let signed =
        common::sign_up_with(&server, CLIENT_IP, Some(account), Some("final@example.com")).await;
    assert_eq!(signed.id, account);
    assert_eq!(
        obsidian_server::store::accounts::email(&server.state.db, account)
            .await
            .unwrap(),
        Some("final@example.com".to_owned())
    );
}

#[tokio::test]
async fn a_second_sign_up_with_an_unverified_email_is_not_blocked() {
    let server = sqlite_server().await;
    let first = sign_up_with_email(&server, CLIENT_IP, "shared@example.com").await;
    let second = sign_up_with_email(&server, "203.0.113.7", "shared@example.com").await;
    assert_ne!(first.id, second.id);
    assert!(logs_in_with(&server, &first, common::PASSWORD).await);
    assert!(logs_in_with(&server, &second, common::PASSWORD).await);
}

#[tokio::test]
async fn a_sign_up_that_reuses_an_account_id_keeps_the_first_credential() {
    let server = sqlite_server().await;
    let first = sign_up(&server, CLIENT_IP).await;
    let second = sign_up_as(&server, "203.0.113.8", Some(first.id)).await;
    assert_eq!(second.id, first.id);
    assert!(logs_in_with(&server, &first, common::PASSWORD).await);
    assert!(!logs_in_with(&server, &second, common::PASSWORD).await);
}

#[tokio::test]
async fn login_attempts_are_limited_per_account_and_address() {
    let server = sqlite_server().await;
    let account = AccountId(random_bytes().unwrap());
    for _ in 0..LOGIN_ATTEMPTS_PER_MINUTE {
        assert_eq!(
            login_start(&server, account, CLIENT_IP).await.status,
            StatusCode::OK
        );
    }
    let limited = login_start(&server, account, CLIENT_IP).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error(), "rate-limited");
    assert_eq!(
        login_start(&server, account, "198.51.100.8").await.status,
        StatusCode::OK
    );
    assert_eq!(
        login_start(&server, AccountId(random_bytes().unwrap()), CLIENT_IP)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_closed_server_refuses_sign_up() {
    let dir = common::temp_dir();
    let server = start(config(&dir, sqlite_url(&dir), SignupMode::Closed)).await;
    let reply = server
        .post(
            "/v1/auth/opaque/register/start",
            CLIENT_IP,
            &RegisterStartRequest {
                email: None,
                account: None,
                request: ByteBuf::from(vec![0; 32]),
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.error(), "signup-closed");
}

#[tokio::test]
async fn the_setup_key_is_private_and_survives_a_restart() {
    let first = sqlite_server().await;
    let account: Account = sign_up(&first, CLIENT_IP).await;
    let mode = std::fs::metadata(&first.config.opaque_setup_file)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let restarted = start(first.config.clone()).await;
    log_in(&restarted, &account, CLIENT_IP).await;

    std::fs::set_permissions(
        &first.config.opaque_setup_file,
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(
        obsidian_server::AppState::open(&first.config)
            .await
            .is_err()
    );
}

#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_carry_no_identifiers_credentials_or_proofs() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let server = sqlite_server().await;
    let account = sign_up(&server, CLIENT_IP).await;
    let session = log_in(&server, &account, CLIENT_IP).await;
    let device_key = SigningKey::generate().unwrap();
    let device = enrol(&server, &account, &session, &device_key).await;
    let header = proof(
        &device_key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs(),
    );
    assert_eq!(list_devices(&server, &header).await.status, StatusCode::OK);
    assert_eq!(
        list_devices(&server, &header).await.status,
        StatusCode::UNAUTHORIZED
    );

    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("\"route\":\"/v1/auth/opaque/login/finish\""));
    for canary in [
        common::PASSWORD.to_owned(),
        common::hex(&account.id.0),
        common::hex(&device),
        common::hex(&session.server_slot),
        header.clone(),
        CLIENT_IP.to_owned(),
    ] {
        assert!(!logs.contains(&canary), "logs contain {canary}");
    }
}

async fn profile_for(server: &TestServer, account: AccountId, round: usize) -> String {
    let reply = login_start(
        server,
        account,
        &format!("198.18.{}.{}", round / 250, round % 250),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    reply.decode::<LoginStartResponse>().profile
}

#[tokio::test]
async fn unknown_accounts_get_a_stable_decoy_profile_from_both_profiles() {
    let server = sqlite_server().await;
    let mut constrained = 0;
    for round in 0..160 {
        let unknown = AccountId(random_bytes().unwrap());
        let first = profile_for(&server, unknown, round).await;
        assert_eq!(first, profile_for(&server, unknown, round).await);
        if first == "constrained" {
            constrained += 1;
        }
    }
    assert!((4..60).contains(&constrained), "{constrained} of 160");
}

#[tokio::test]
async fn an_abandoned_login_is_recorded_once_it_expires() {
    let server = sqlite_server().await;
    let known = sign_up(&server, CLIENT_IP).await;
    assert_eq!(
        login_start(&server, known.id, CLIENT_IP).await.status,
        StatusCode::OK
    );
    let unknown = AccountId(random_bytes().unwrap());
    assert_eq!(
        login_start(&server, unknown, CLIENT_IP).await.status,
        StatusCode::OK
    );
    let mut sizes = Vec::new();
    for account in [known.id, unknown] {
        let stored: Vec<i64> = sqlx::query_scalar(
            "SELECT LENGTH(payload) FROM pending_auth WHERE kind = 'login' AND account_id = $1",
        )
        .bind(account.0.to_vec())
        .fetch_all(&server.state.db)
        .await
        .unwrap();
        assert_eq!(stored.len(), 1);
        sizes.extend(stored);
    }
    assert_eq!(sizes[0], sizes[1]);
    let count = |event: &'static str| {
        let db = server.state.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_log WHERE event = $1")
                .bind(event)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    obsidian_server::auth::opaque::record_abandoned_logins(
        &server.state,
        std::time::Instant::now(),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count("login.abandoned").await, 0);
    obsidian_server::auth::opaque::record_abandoned_logins(
        &server.state,
        std::time::Instant::now() + Duration::from_secs(61),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while count("login.abandoned").await == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(count("login.abandoned").await, 1);
    let account: Vec<u8> =
        sqlx::query_scalar("SELECT account_id FROM audit_log WHERE event = 'login.abandoned'")
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(account, known.id.0.to_vec());
    obsidian_server::auth::opaque::record_abandoned_logins(
        &server.state,
        std::time::Instant::now() + Duration::from_secs(61),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count("login.abandoned").await, 1);
    verify_chain(&server.state.db).await.unwrap();
}

async fn change_credential(
    server: &TestServer,
    account: &Account,
    new_password: &str,
    tamper: bool,
) -> StatusCode {
    let session = log_in(server, account, CLIENT_IP).await;
    let (client, request) = RegistrationClient::start(&account.secret_key, new_password).unwrap();
    let started = server
        .post(
            "/v1/auth/opaque/change/start",
            CLIENT_IP,
            &CredentialChangeStartRequest {
                login: ByteArray::new(session.login),
                request: ByteBuf::from(request),
            },
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    let response: CredentialChangeStartResponse = started.decode();
    let outcome = client
        .finish(account.id, common::PROFILE, &response.response)
        .unwrap();
    let server_slot = RootKeySlot::seal_server_password(
        account.id,
        common::EPOCH,
        &account.root_key,
        &outcome.export_key,
    )
    .unwrap()
    .to_cbor();
    let mut mac = CredentialChange {
        account: account.id,
        login: session.login,
        profile: common::PROFILE,
        upload: &outcome.upload,
        server_slot: &server_slot,
    }
    .authenticate(&session.session_key);
    if tamper {
        mac[0] ^= 1;
    }
    server
        .post(
            "/v1/auth/opaque/change/finish",
            CLIENT_IP,
            &CredentialChangeFinishRequest {
                mac: ByteArray::new(mac),
                login: ByteArray::new(session.login),
                upload: ByteBuf::from(outcome.upload),
                profile: common::PROFILE.name().to_owned(),
                server_slot: ByteBuf::from(server_slot),
            },
        )
        .await
        .status
}

async fn logs_in_with(server: &TestServer, account: &Account, password: &str) -> bool {
    let (client, request) = LoginClient::start(&account.secret_key, password).unwrap();
    let started: LoginStartResponse = server
        .post(
            "/v1/auth/opaque/login/start",
            CLIENT_IP,
            &LoginStartRequest {
                account: ByteArray::new(account.id.0),
                request: ByteBuf::from(request),
            },
        )
        .await
        .decode();
    let Ok(outcome) = client.finish(account.id, common::PROFILE, &started.response) else {
        return false;
    };
    let finished = server
        .post(
            "/v1/auth/opaque/login/finish",
            CLIENT_IP,
            &LoginFinishRequest {
                login: started.login,
                finalization: ByteBuf::from(outcome.finalization),
            },
        )
        .await;
    finished.status == StatusCode::OK
        && RootKeySlot::from_cbor(&finished.decode::<LoginFinishResponse>().server_slot)
            .unwrap()
            .open_server_password(account.id, &outcome.export_key)
            .unwrap()
            .user_key_id()
            == account.root_key.user_key_id()
}

#[tokio::test]
async fn a_credential_change_needs_the_login_session_and_replaces_the_password() {
    const NEW_PASSWORD: &str = "a replacement password";
    let server = sqlite_server().await;
    let account = sign_up(&server, CLIENT_IP).await;
    assert_eq!(
        change_credential(&server, &account, NEW_PASSWORD, true).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(logs_in_with(&server, &account, common::PASSWORD).await);
    assert_eq!(
        change_credential(&server, &account, NEW_PASSWORD, false).await,
        StatusCode::NO_CONTENT
    );
    assert!(logs_in_with(&server, &account, NEW_PASSWORD).await);
    assert!(!logs_in_with(&server, &account, common::PASSWORD).await);
    let replayed = server
        .post(
            "/v1/auth/opaque/change/start",
            CLIENT_IP,
            &CredentialChangeStartRequest {
                login: ByteArray::new([0; 16]),
                request: ByteBuf::from(vec![0; 32]),
            },
        )
        .await;
    assert_eq!(replayed.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn one_source_cannot_crowd_out_other_logins() {
    let server = sqlite_server().await;
    let account = sign_up(&server, CLIENT_IP).await;
    for n in 0..LOGIN_STARTS_PER_SOURCE_PER_MINUTE {
        let reply = login_start(
            &server,
            AccountId(random_bytes().unwrap()),
            &format!("2001:db8::{n:x}"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let unknown = login_start(
        &server,
        AccountId(random_bytes().unwrap()),
        "2001:db8::ffff",
    )
    .await;
    let known = login_start(&server, account.id, "2001:db8::fffe").await;
    assert_eq!(unknown.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(unknown.error(), "rate-limited");
    assert_eq!((known.status, known.body), (unknown.status, unknown.body));

    log_in(&server, &account, "2001:db8:0:1::1").await;
    log_in(&server, &account, "198.51.100.9").await;
}

async fn register_start_from(server: &TestServer, client_ip: &str) -> common::Reply {
    let (_, request) = CredentialSetup::with_new_secret_key(common::PASSWORD).unwrap();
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

#[tokio::test]
async fn one_source_cannot_crowd_out_other_sign_ups() {
    let server = sqlite_server().await;
    for n in 0..PENDING_SIGNUPS_PER_NETWORK {
        let reply = register_start_from(&server, &format!("2001:db8:1:{n:x}::1")).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let over = register_start_from(&server, "2001:db8:1:ffff::1").await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.error(), "rate-limited");

    let other_v4 = register_start_from(&server, "203.0.113.50").await;
    let other_v6 = register_start_from(&server, "2a00:1450::9").await;
    assert_eq!(other_v4.status, StatusCode::OK);
    assert_eq!(other_v6.status, StatusCode::OK);
}

fn fill_sign_ups(server: &TestServer, sources: impl IntoIterator<Item = String>) {
    for source in sources {
        let quotas = source_quotas(
            b"signup",
            source.parse().unwrap(),
            PENDING_SIGNUPS_PER_ADDRESS,
            PENDING_SIGNUPS_PER_NETWORK,
        );
        let account = AccountId(random_bytes().unwrap());
        server
            .state
            .registrations
            .insert(account, (), &quotas)
            .unwrap();
    }
}

async fn postgres_server() -> Option<TestServer> {
    let url = common::postgres_url().await?;
    Some(start(config(&common::temp_dir(), url, SignupMode::Open)).await)
}

async fn a_full_sign_up_table_admits_light_sources(server: TestServer) {
    let capacity = PENDING_CAPACITY;
    let networks = capacity / PENDING_SIGNUPS_PER_NETWORK;
    let sources = (0..networks)
        .flat_map(|network| {
            (0..PENDING_SIGNUPS_PER_NETWORK)
                .map(move |host| format!("2001:db8:{network:x}:{host:x}::1"))
        })
        .chain(
            (0..capacity - networks * PENDING_SIGNUPS_PER_NETWORK)
                .map(|n| format!("2a00:1450:{n:x}::1")),
        );
    fill_sign_ups(&server, sources);

    for last in 1..=SIGNUPS_PER_MINUTE {
        let reply = register_start_from(&server, &format!("203.0.113.{last}")).await;
        assert_eq!(reply.status, StatusCode::OK, "light source {last}");
    }
}

#[tokio::test]
async fn a_full_sign_up_table_still_admits_light_sources_by_evicting_the_heaviest() {
    a_full_sign_up_table_admits_light_sources(sqlite_server().await).await;
}

#[tokio::test]
async fn a_full_sign_up_table_still_admits_light_sources_on_postgres() {
    let Some(server) = postgres_server().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    a_full_sign_up_table_admits_light_sources(server).await;
}

async fn a_full_table_refuses_sources_as_heavy_as_the_heaviest(server: TestServer) {
    fill_sign_ups(
        &server,
        (0..PENDING_CAPACITY).map(|n| format!("10.{}.{}.{}", n >> 16, (n >> 8) & 255, n & 255)),
    );
    let refused = register_start_from(&server, "10.0.0.7").await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.error(), "rate-limited");

    let server = Arc::new(server);
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let mut requests = tokio::task::JoinSet::new();
        for n in 0..32 {
            let server = server.clone();
            requests.spawn(async move {
                register_start_from(&server, &format!("192.0.2.{n}"))
                    .await
                    .status
            });
        }
        assert_eq!(requests.join_all().await, vec![expected; 32]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_table_refuses_sources_as_heavy_as_the_heaviest_on_sqlite() {
    a_full_table_refuses_sources_as_heavy_as_the_heaviest(sqlite_server().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_table_refuses_sources_as_heavy_as_the_heaviest_on_postgres() {
    let Some(server) = postgres_server().await else {
        eprintln!("skipped: OBSIDIAN_TEST_POSTGRES_URL is not set");
        return;
    };
    a_full_table_refuses_sources_as_heavy_as_the_heaviest(server).await;
}

async fn log_in_without_enrolling(
    server: &TestServer,
    account: &Account,
    start_ip: &str,
    finish_ip: &str,
) -> common::Reply {
    let (client, request) = LoginClient::start(&account.secret_key, common::PASSWORD).unwrap();
    let started = server
        .post(
            "/v1/auth/opaque/login/start",
            start_ip,
            &LoginStartRequest {
                account: ByteArray::new(account.id.0),
                request: ByteBuf::from(request),
            },
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    let started: LoginStartResponse = started.decode();
    let profile = obsidian_crypto::Argon2Profile::from_name(&started.profile).unwrap();
    let outcome = client
        .finish(account.id, profile, &started.response)
        .unwrap();
    server
        .post(
            "/v1/auth/opaque/login/finish",
            finish_ip,
            &LoginFinishRequest {
                login: started.login,
                finalization: ByteBuf::from(outcome.finalization),
            },
        )
        .await
}

#[tokio::test]
async fn one_account_cannot_fill_enrolments() {
    let server = sqlite_server().await;
    let noisy = sign_up(&server, CLIENT_IP).await;
    let quiet = sign_up(&server, "198.51.100.8").await;
    for n in 0..PENDING_ENROLMENTS_PER_ACCOUNT {
        let ip = format!("203.0.113.{}", n + 1);
        let reply = log_in_without_enrolling(&server, &noisy, &ip, &ip).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let over = log_in_without_enrolling(&server, &noisy, "203.0.113.200", "203.0.113.200").await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.error(), "rate-limited");

    log_in(&server, &quiet, "198.51.100.9").await;
}

#[tokio::test]
async fn one_source_cannot_fill_enrolments_with_many_accounts() {
    let dir = common::temp_dir();
    let mut config = config(&dir, sqlite_url(&dir), SignupMode::Open);
    config.enrolment_ttl = Duration::from_secs(24 * 60 * 60);
    let server = start(config).await;
    let accounts = PENDING_LOGINS_PER_ADDRESS.div_ceil(PENDING_ENROLMENTS_PER_ACCOUNT);
    let mut started = 0;
    for n in 0..accounts {
        let account = sign_up(&server, &format!("198.18.{n}.1")).await;
        for _ in 0..PENDING_ENROLMENTS_PER_ACCOUNT {
            let start_ip = format!("2001:db8:{started:x}::1");
            let reply = log_in_without_enrolling(&server, &account, &start_ip, CLIENT_IP).await;
            assert_eq!(reply.status, StatusCode::OK);
            started += 1;
        }
    }
    let fresh = sign_up(&server, "198.18.255.1").await;
    let over = log_in_without_enrolling(&server, &fresh, "2001:db8:ffff::1", CLIENT_IP).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.error(), "rate-limited");

    log_in(&server, &fresh, "198.51.100.9").await;
}

async fn crowded_server(capacity: usize) -> TestServer {
    let dir = common::temp_dir();
    let mut config = config(&dir, sqlite_url(&dir), SignupMode::Open);
    config.pending_capacity = capacity;
    start(config).await
}

async fn begin_login(
    server: &TestServer,
    account: &Account,
    client_ip: &str,
) -> (LoginClient, common::Reply) {
    let (client, request) = LoginClient::start(&account.secret_key, common::PASSWORD).unwrap();
    let reply = server
        .post(
            "/v1/auth/opaque/login/start",
            client_ip,
            &LoginStartRequest {
                account: ByteArray::new(account.id.0),
                request: ByteBuf::from(request),
            },
        )
        .await;
    (client, reply)
}

async fn end_login(
    server: &TestServer,
    account: &Account,
    client: LoginClient,
    started: &LoginStartResponse,
    client_ip: &str,
) -> StatusCode {
    let outcome = client
        .finish(account.id, common::PROFILE, &started.response)
        .unwrap();
    server
        .post(
            "/v1/auth/opaque/login/finish",
            client_ip,
            &LoginFinishRequest {
                login: started.login,
                finalization: ByteBuf::from(outcome.finalization),
            },
        )
        .await
        .status
}

#[tokio::test]
async fn a_full_login_table_evicts_the_heaviest_source_and_then_refuses_it() {
    const HEAVY: &str = "198.51.100.1";
    let server = crowded_server(4).await;
    let account = sign_up(&server, CLIENT_IP).await;
    let mut heavy = Vec::new();
    for n in 0..4 {
        let (client, reply) = begin_login(&server, &account, HEAVY).await;
        assert_eq!(reply.status, StatusCode::OK, "heavy login {n}");
        heavy.push((client, reply.decode::<LoginStartResponse>()));
    }

    let (light_client, light) = begin_login(&server, &account, "203.0.113.5").await;
    assert_eq!(light.status, StatusCode::OK);
    let light = light.decode::<LoginStartResponse>();

    let (_, refused) = begin_login(&server, &account, HEAVY).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.error(), "rate-limited");

    let mut heavy = heavy.into_iter();
    let (evicted_client, evicted) = heavy.next().unwrap();
    assert_eq!(
        end_login(&server, &account, evicted_client, &evicted, HEAVY).await,
        StatusCode::UNAUTHORIZED
    );
    let (kept_client, kept) = heavy.next().unwrap();
    assert_eq!(
        end_login(&server, &account, kept_client, &kept, HEAVY).await,
        StatusCode::OK
    );
    assert_eq!(
        end_login(&server, &account, light_client, &light, "203.0.113.5").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_full_enrolment_table_evicts_the_heaviest_source_and_then_refuses_it() {
    const HEAVY: &str = "198.51.100.1";
    let server = crowded_server(3).await;
    let account = sign_up(&server, CLIENT_IP).await;
    for n in 0..3 {
        let reply = log_in_without_enrolling(&server, &account, CLIENT_IP, HEAVY).await;
        assert_eq!(reply.status, StatusCode::OK, "heavy enrolment {n}");
    }

    let light = log_in_without_enrolling(&server, &account, CLIENT_IP, "203.0.113.5").await;
    assert_eq!(light.status, StatusCode::OK);

    let refused = log_in_without_enrolling(&server, &account, CLIENT_IP, HEAVY).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.error(), "rate-limited");
}

async fn begin_credential_change(
    server: &TestServer,
    account: &Account,
    login_ip: &str,
    change_ip: &str,
) -> common::Reply {
    let session = log_in(server, account, login_ip).await;
    let (_, request) = RegistrationClient::start(&account.secret_key, common::PASSWORD).unwrap();
    server
        .post(
            "/v1/auth/opaque/change/start",
            change_ip,
            &CredentialChangeStartRequest {
                login: ByteArray::new(session.login),
                request: ByteBuf::from(request),
            },
        )
        .await
}

#[tokio::test]
async fn a_full_credential_change_table_evicts_the_heaviest_source_and_then_refuses_it() {
    const HEAVY: &str = "198.51.100.1";
    let server = crowded_server(3).await;
    let first = sign_up(&server, "198.18.0.1").await;
    let second = sign_up(&server, "198.18.0.2").await;
    let third = sign_up(&server, "198.18.0.3").await;
    for account in [&first, &first, &second] {
        let reply = begin_credential_change(&server, account, CLIENT_IP, HEAVY).await;
        assert_eq!(reply.status, StatusCode::OK);
    }

    let light = begin_credential_change(&server, &third, CLIENT_IP, "203.0.113.5").await;
    assert_eq!(light.status, StatusCode::OK);

    let refused = begin_credential_change(&server, &first, CLIENT_IP, HEAVY).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.error(), "rate-limited");
}

#[tokio::test]
async fn one_account_cannot_fill_credential_changes() {
    let server = sqlite_server().await;
    let noisy = sign_up(&server, CLIENT_IP).await;
    let quiet = sign_up(&server, "198.51.100.8").await;
    for n in 0..PENDING_CREDENTIAL_CHANGES_PER_ACCOUNT {
        let ip = format!("203.0.113.{}", n + 1);
        let reply = begin_credential_change(&server, &noisy, &ip, &ip).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let over = begin_credential_change(&server, &noisy, "203.0.113.200", "203.0.113.200").await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.error(), "rate-limited");

    let other = begin_credential_change(&server, &quiet, "198.51.100.9", "198.51.100.9").await;
    assert_eq!(other.status, StatusCode::OK);
}

async fn enrolled_device(server: &TestServer) -> (Account, SigningKey, [u8; 16]) {
    let account = sign_up(server, CLIENT_IP).await;
    let session = log_in(server, &account, CLIENT_IP).await;
    let device_key = SigningKey::generate().unwrap();
    let device = enrol(server, &account, &session, &device_key).await;
    (account, device_key, device)
}

fn devices_proof(account: &Account, key: &SigningKey, device: [u8; 16]) -> String {
    proof(
        key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        now_secs(),
    )
}

#[tokio::test]
async fn one_device_cannot_fill_the_replay_cache_for_others() {
    let server = sqlite_server().await;
    let (noisy, noisy_key, noisy_device) = enrolled_device(&server).await;
    let (quiet, quiet_key, quiet_device) = enrolled_device(&server).await;
    let first = devices_proof(&noisy, &noisy_key, noisy_device);
    assert_eq!(list_devices(&server, &first).await.status, StatusCode::OK);
    let quotas = replay_quotas(noisy.id.0, noisy_device, CLIENT_IP.parse().unwrap());
    for _ in 2..REPLAYS_PER_DEVICE {
        let replay = (noisy.id.0, noisy_device, random_bytes().unwrap());
        assert_eq!(server.state.replays.insert(replay, (), &quotas), Ok(()));
    }
    let last = devices_proof(&noisy, &noisy_key, noisy_device);
    assert_eq!(list_devices(&server, &last).await.status, StatusCode::OK);
    let over = list_devices(&server, &devices_proof(&noisy, &noisy_key, noisy_device)).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(over.error(), "rate-limited");
    assert_eq!(
        list_devices(&server, &first).await.status,
        StatusCode::UNAUTHORIZED
    );

    let header = devices_proof(&quiet, &quiet_key, quiet_device);
    assert_eq!(list_devices(&server, &header).await.status, StatusCode::OK);
    assert_eq!(
        list_devices(&server, &header).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_replay_that_holds_its_body_back_until_the_record_expires_is_refused() {
    let server = sqlite_server().await;
    let (account, key, device) = enrolled_device(&server).await;
    let header = devices_proof(&account, &key, device);
    assert_eq!(list_devices(&server, &header).await.status, StatusCode::OK);

    let replay = (
        account.id.0,
        device,
        *RequestProof::from_header(&header).unwrap().jti(),
    );
    let state = server.state.clone();
    let held_back = Empty::<Bytes>::new().with_trailers(async move {
        assert_eq!(state.replays.take(&replay), Some(()));
        assert_eq!(delete_expired_proofs(&state.db, u64::MAX).await.unwrap(), 1);
        None
    });
    let request = Request::get("/v1/devices")
        .header("x-forwarded-for", CLIENT_IP)
        .header("obsidian-proof", header)
        .body(Body::new(held_back))
        .unwrap();
    let replayed = server.app.clone().oneshot(request).await.unwrap();
    assert_eq!(replayed.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_device_removed_while_its_request_is_read_is_refused() {
    let server = sqlite_server().await;
    let (account, key, device) = enrolled_device(&server).await;
    let db = server.state.db.clone();
    let held_back = Empty::<Bytes>::new().with_trailers(async move {
        sqlx::query("UPDATE devices SET status = 'revoked' WHERE id = $1")
            .bind(device.to_vec())
            .execute(&db)
            .await
            .unwrap();
        None
    });
    let request = Request::get("/v1/devices")
        .header("x-forwarded-for", CLIENT_IP)
        .header("obsidian-proof", devices_proof(&account, &key, device))
        .body(Body::new(held_back))
        .unwrap();
    let finished = server.app.clone().oneshot(request).await.unwrap();
    assert_eq!(finished.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_proof_that_expired_before_it_was_recorded_is_refused() {
    let server = sqlite_server().await;
    let accept = async |iat: u64| {
        let replay = ([1; 16], [2; 16], random_bytes().unwrap());
        accept_once(&server.state, replay, iat, CLIENT_IP.parse().unwrap()).await
    };
    assert!(accept(now_secs()).await.is_ok());
    assert!(matches!(
        accept(now_secs() - PROOF_CLOCK_WINDOW_SECS - 1).await,
        Err(ProofRejected::Unauthorized)
    ));
}

#[tokio::test]
async fn the_signature_is_checked_before_the_body_is_read() {
    let server = sqlite_server().await;
    let (account, _, device) = enrolled_device(&server).await;
    let oversized = vec![0u8; obsidian_server::api::cbor::MAX_BODY_LEN + 1];
    let send = async |header: String| {
        server
            .send(
                Method::GET,
                "/v1/devices",
                CLIENT_IP,
                &[("obsidian-proof", header)],
                oversized.clone(),
            )
            .await
    };
    let stranger = SigningKey::generate().unwrap();
    let unknown_device = proof(
        &stranger,
        account.id,
        random_bytes().unwrap(),
        HttpMethod::Get,
        "/v1/devices",
        &oversized,
        now_secs(),
    );
    assert_eq!(send(unknown_device).await.status, StatusCode::UNAUTHORIZED);
    let forged = proof(
        &stranger,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        &oversized,
        now_secs(),
    );
    assert_eq!(send(forged).await.status, StatusCode::UNAUTHORIZED);
}
