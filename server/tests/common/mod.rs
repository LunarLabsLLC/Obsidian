#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use obsidian_account::{
    AccountId, CredentialSetup, DeviceEnrolment, DeviceKind, ExportKey, LoginClient, RootKeySlot,
    SecretKey, SessionKey,
};
use obsidian_crypto::{Argon2Profile, RecoveryKey, SigningKey, SymmetricKey, random_bytes};
use obsidian_server::api::cbor::CBOR_MEDIA_TYPE;
use obsidian_server::api::client_ip::TrustedProxies;
use obsidian_server::api::wire::{
    EnrolDeviceRequest, EnrolDeviceResponse, ErrorBody, LoginFinishRequest, LoginFinishResponse,
    LoginStartRequest, LoginStartResponse, RegisterFinishRequest, RegisterFinishResponse,
    RegisterStartRequest, RegisterStartResponse,
};
use obsidian_server::config::BlobBackend;
use obsidian_server::{AppState, Config, SignupMode, router};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::{HttpMethod, RequestProof};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_bytes::{ByteArray, ByteBuf};
use tower::ServiceExt;

pub const PUBLIC_URL: &str = "https://obsidian.test";
pub const PASSWORD: &str = "correct horse battery staple";
pub const PROFILE: Argon2Profile = Argon2Profile::Standard;
pub const EPOCH: u64 = 1;
pub const REGISTER_FINISH: &str = "/v1/auth/opaque/register/finish";
pub const CLIENT_IP: &str = "198.51.100.7";
pub const PROXY: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 41000);

pub struct TestServer {
    pub app: Router,
    pub state: AppState,
    pub config: Config,
    process: Option<std::process::Child>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(child) = &mut self.process {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        if let Some(dir) = self.config.opaque_setup_file.ancestors().nth(2) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn dechunk(body: &[u8]) -> Option<Vec<u8>> {
    let mut rest = body;
    let mut out = Vec::new();
    loop {
        let end = rest.windows(2).position(|window| window == b"\r\n")?;
        let size =
            usize::from_str_radix(std::str::from_utf8(&rest[..end]).ok()?.trim(), 16).ok()?;
        rest = rest.get(end + 2..)?;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size + 2..)?;
    }
}

pub fn temp_dir() -> PathBuf {
    let suffix: [u8; 8] = random_bytes().unwrap();
    let dir = std::env::temp_dir().join(format!("obsidian-server-test-{}", hex(&suffix)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn config(dir: &Path, database_url: String, signup: SignupMode) -> Config {
    Config {
        public_url: PUBLIC_URL.to_owned(),
        listen: "127.0.0.1:0".parse().unwrap(),
        database_url,
        opaque_setup_file: dir.join("keys").join("opaque-server-setup"),
        receipt_key_file: dir.join("keys").join("receipt-signing-key"),
        trusted_proxies: TrustedProxies::parse("127.0.0.1/32").unwrap(),
        signup,
        log_level: "info".to_owned(),
        blobs: BlobBackend::Fs(dir.join("attachments")),
        max_attachment_bytes: 4 * 1024 * 1024,
        default_quota_bytes: 16 * 1024 * 1024,
        pending_capacity: obsidian_server::state::PENDING_CAPACITY,
        enrolment_ttl: std::time::Duration::from_secs(obsidian_server::state::ENROLMENT_TTL_SECS),
        smtp: None,
        pinned_breach_source: None,
        pinned_two_step_minimum: None,
        audit_retention: None,
        deletion_record_secs: None,
        hosted_keys_file: None,
        operator_api: None,
        alias_domain: Some("alias.test".to_owned()),
    }
}

pub fn sqlite_url(dir: &Path) -> String {
    format!("sqlite://{}?mode=rwc", dir.join("obsidian.db").display())
}

pub async fn postgres_url() -> Option<String> {
    let base = std::env::var("OBSIDIAN_TEST_POSTGRES_URL").ok()?;
    let schema = format!("obsidian_test_{}", hex(&random_bytes::<8>().unwrap()));
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&base).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let separator = if base.contains('?') { '&' } else { '?' };
    Some(format!(
        "{base}{separator}options=-c%20search_path%3D{schema}"
    ))
}

pub async fn start(config: Config) -> TestServer {
    let state = AppState::open(&config).await.unwrap();
    TestServer {
        app: router(state.clone()).layer(MockConnectInfo(PROXY)),
        state,
        config,
        process: None,
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub async fn start_process(config: Config) -> TestServer {
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_obsidian-server"));
    let state = AppState::open(&config).await.unwrap();
    let mut command = std::process::Command::new(&binary);
    command
        .env_clear()
        .env("OBSIDIAN_PUBLIC_URL", &config.public_url)
        .env("OBSIDIAN_LISTEN", config.listen.to_string())
        .env("OBSIDIAN_DATABASE_URL", &config.database_url)
        .env("OBSIDIAN_OPAQUE_SETUP_FILE", &config.opaque_setup_file)
        .env("OBSIDIAN_RECEIPT_KEY_FILE", &config.receipt_key_file)
        .env("OBSIDIAN_TRUSTED_PROXIES", "127.0.0.1/32")
        .env("OBSIDIAN_SIGNUP_MODE", "open")
        .env("OBSIDIAN_LOG_LEVEL", "warn")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
    if let BlobBackend::Fs(root) = &config.blobs {
        command.env("OBSIDIAN_BLOB_PATH", root);
    }
    let child = command.spawn().unwrap();
    let server = TestServer {
        app: router(state.clone()).layer(MockConnectInfo(PROXY)),
        state,
        config,
        process: Some(child),
    };
    let started = Instant::now();
    while !server.healthy().await {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "obsidian-server did not start"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    server
}

pub async fn sqlite_server() -> TestServer {
    let dir = temp_dir();
    start(config(&dir, sqlite_url(&dir), SignupMode::Open)).await
}

#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub elapsed: Duration,
}

impl Reply {
    pub fn decode<T: Serialize + DeserializeOwned>(&self) -> T {
        decode_canonical(&self.body, 1 << 16).unwrap()
    }

    pub fn error(&self) -> String {
        self.decode::<ErrorBody>().error
    }
}

impl TestServer {
    async fn healthy(&self) -> bool {
        self.over_tcp(Method::GET, "/healthz", &[], Vec::new())
            .await
            .is_some_and(|(status, _)| status == StatusCode::OK)
    }

    async fn over_tcp(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Option<(StatusCode, Vec<u8>)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\ncontent-length: {}\r\n",
            self.config.listen,
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut stream = tokio::net::TcpStream::connect(self.config.listen)
            .await
            .ok()?;
        stream.write_all(request.as_bytes()).await.ok()?;
        stream.write_all(&body).await.ok()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.ok()?;
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&response[..split]).to_lowercase();
        let code: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
        let body = response[split + 4..].to_vec();
        let body = if head.contains("transfer-encoding: chunked") {
            dechunk(&body)?
        } else {
            body
        };
        Some((StatusCode::from_u16(code).ok()?, body))
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        client_ip: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Reply {
        if self.process.is_some() {
            let mut headers = headers.to_vec();
            headers.push(("x-forwarded-for", client_ip.to_owned()));
            let started = Instant::now();
            let (status, body) = self
                .over_tcp(method, path, &headers, body)
                .await
                .expect("the server answered");
            return Reply {
                status,
                body,
                elapsed: started.elapsed(),
            };
        }
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-forwarded-for", client_ip);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request.body(Body::from(body)).unwrap();
        let started = Instant::now();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let elapsed = started.elapsed();
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        Reply {
            status,
            body,
            elapsed,
        }
    }

    pub async fn post(&self, path: &str, client_ip: &str, body: &impl Serialize) -> Reply {
        self.post_with(path, client_ip, &[], body).await
    }

    pub async fn post_with(
        &self,
        path: &str,
        client_ip: &str,
        headers: &[(&str, String)],
        body: &impl Serialize,
    ) -> Reply {
        let mut headers = headers.to_vec();
        headers.push(("content-type", CBOR_MEDIA_TYPE.to_owned()));
        self.send(Method::POST, path, client_ip, &headers, encode(body))
            .await
    }
}

pub struct Account {
    pub id: AccountId,
    pub secret_key: SecretKey,
    pub root_key: SymmetricKey,
}

pub async fn sign_up(server: &TestServer, client_ip: &str) -> Account {
    sign_up_as(server, client_ip, None).await
}

pub async fn sign_up_as(
    server: &TestServer,
    client_ip: &str,
    wanted: Option<AccountId>,
) -> Account {
    sign_up_with(server, client_ip, wanted, None).await
}

pub async fn sign_up_with_email(server: &TestServer, client_ip: &str, email: &str) -> Account {
    sign_up_with(server, client_ip, None, Some(email)).await
}

pub async fn sign_up_with(
    server: &TestServer,
    client_ip: &str,
    wanted: Option<AccountId>,
    email: Option<&str>,
) -> Account {
    let started = start_sign_up(server, client_ip, wanted, email, &[])
        .await
        .unwrap();
    let finished = server
        .post(REGISTER_FINISH, client_ip, &started.finish)
        .await;
    assert_eq!(finished.status, StatusCode::CREATED);
    let finished: RegisterFinishResponse = finished.decode();
    assert_eq!(finished.account.into_array(), started.account.id.0);
    assert!(finished.ticket.is_none());
    started.account
}

pub struct StartedSignUp {
    pub account: Account,
    pub finish: RegisterFinishRequest,
}

pub async fn start_sign_up(
    server: &TestServer,
    client_ip: &str,
    wanted: Option<AccountId>,
    email: Option<&str>,
    headers: &[(&str, String)],
) -> Result<StartedSignUp, Reply> {
    let (setup, request) = CredentialSetup::with_new_secret_key(PASSWORD).unwrap();
    let started = server
        .post_with(
            "/v1/auth/opaque/register/start",
            client_ip,
            headers,
            &RegisterStartRequest {
                email: email.map(str::to_owned),
                account: wanted.map(|id| ByteArray::new(id.0)),
                request: ByteBuf::from(request),
            },
        )
        .await;
    if started.status != StatusCode::OK {
        return Err(started);
    }
    let started: RegisterStartResponse = started.decode();
    let id = AccountId(started.account.into_array());
    let root_key = SymmetricKey::generate().unwrap();
    let credentials = setup
        .finish(
            id,
            EPOCH,
            &root_key,
            PROFILE,
            Argon2Profile::Constrained,
            &started.response,
        )
        .unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    let recovery_slot = RootKeySlot::seal_recovery(
        id,
        EPOCH,
        &root_key,
        &recovery.sealing_key().unwrap().public_key(),
        &recovery.recovery_id(),
    )
    .unwrap();
    Ok(StartedSignUp {
        account: Account {
            id,
            secret_key: credentials.secret_key,
            root_key,
        },
        finish: RegisterFinishRequest {
            upload: ByteBuf::from(credentials.registration_upload),
            account: ByteArray::new(id.0),
            profile: PROFILE.name().to_owned(),
            server_slot: ByteBuf::from(credentials.server_slot.to_cbor()),
            recovery_slot: ByteBuf::from(recovery_slot.to_cbor()),
        },
    })
}

pub struct Session {
    pub login: [u8; 16],
    pub session_key: SessionKey,
    pub export_key: ExportKey,
    pub server_slot: Vec<u8>,
}

pub async fn log_in(server: &TestServer, account: &Account, client_ip: &str) -> Session {
    let started = start_log_in(server, account, client_ip, &[]).await.unwrap();
    finish_log_in(server, client_ip, started).await.unwrap()
}

pub struct StartedLogIn {
    pub session_key: SessionKey,
    pub export_key: ExportKey,
    pub finish: LoginFinishRequest,
}

pub async fn start_log_in(
    server: &TestServer,
    account: &Account,
    client_ip: &str,
    headers: &[(&str, String)],
) -> Result<StartedLogIn, Reply> {
    let (client, request) = LoginClient::start(&account.secret_key, PASSWORD).unwrap();
    let started = server
        .post_with(
            "/v1/auth/opaque/login/start",
            client_ip,
            headers,
            &LoginStartRequest {
                account: ByteArray::new(account.id.0),
                request: ByteBuf::from(request),
            },
        )
        .await;
    if started.status != StatusCode::OK {
        return Err(started);
    }
    let started: LoginStartResponse = started.decode();
    let profile = Argon2Profile::from_name(&started.profile).unwrap();
    let outcome = client
        .finish(account.id, profile, &started.response)
        .unwrap();
    Ok(StartedLogIn {
        session_key: outcome.session_key,
        export_key: outcome.export_key,
        finish: LoginFinishRequest {
            login: started.login,
            finalization: ByteBuf::from(outcome.finalization),
        },
    })
}

pub async fn finish_log_in(
    server: &TestServer,
    client_ip: &str,
    started: StartedLogIn,
) -> Result<Session, Reply> {
    let finished = server
        .post("/v1/auth/opaque/login/finish", client_ip, &started.finish)
        .await;
    if finished.status != StatusCode::OK {
        return Err(finished);
    }
    Ok(Session {
        login: started.finish.login.into_array(),
        session_key: started.session_key,
        export_key: started.export_key,
        server_slot: finished
            .decode::<LoginFinishResponse>()
            .server_slot
            .into_vec(),
    })
}

pub fn enrolment_request(
    account: &Account,
    session: &Session,
    device_key: &SigningKey,
    kind: DeviceKind,
) -> EnrolDeviceRequest {
    let (mac, signature) = DeviceEnrolment {
        account: account.id,
        login: session.login,
        signing_key: device_key.verifying_key(),
        kind,
    }
    .authenticate(&session.session_key, device_key)
    .unwrap();
    EnrolDeviceRequest {
        mac: ByteArray::new(mac),
        kind: kind.name().to_owned(),
        login: ByteArray::new(session.login),
        signature: ByteArray::new(signature.to_bytes()),
        signing_key: ByteArray::new(device_key.verifying_key().to_bytes()),
    }
}

pub async fn enrol(
    server: &TestServer,
    account: &Account,
    session: &Session,
    device_key: &SigningKey,
) -> [u8; 16] {
    let reply = server
        .post(
            "/v1/auth/devices",
            CLIENT_IP,
            &enrolment_request(account, session, device_key, DeviceKind::Native),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    reply.decode::<EnrolDeviceResponse>().device.into_array()
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn proof(
    key: &SigningKey,
    account: AccountId,
    device: [u8; 16],
    method: HttpMethod,
    path: &str,
    body: &[u8],
    iat: u64,
) -> String {
    RequestProof::sign(
        key,
        method,
        &format!("{PUBLIC_URL}{path}"),
        iat,
        random_bytes().unwrap(),
        body,
        obsidian_vault::AccountId(account.0),
        obsidian_vault::DeviceId(device),
    )
    .unwrap()
    .to_header()
}
