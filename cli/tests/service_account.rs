use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, Pin, ServiceAccountGrant, ServiceAccountSpec, ServiceScope,
    ServiceTokenId,
};
use obsidian_model::VaultId;

const PASSWORD: &str = "demo password for service account tests";

struct Home {
    root: PathBuf,
    runtime: PathBuf,
}

impl Home {
    fn new() -> Self {
        let name = HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap());
        let root = std::env::temp_dir().join(format!("obsidian-cli-sa-test-{name}"));
        let runtime = PathBuf::from(format!("/tmp/obs-sa-{name}"));
        std::fs::create_dir_all(&root).unwrap();
        Self { root, runtime }
    }

    fn data(&self) -> PathBuf {
        self.root.join(".local/share/obsidian")
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        self.run_in(&std::env::current_dir().unwrap(), args, stdin)
    }

    fn run_in(&self, directory: &Path, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_obsidian"))
            .args(args)
            .current_dir(directory)
            .env_clear()
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.runtime.join("no-bus").display()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
        }
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let output = self.run(args, stdin);
        assert!(
            output.status.success(),
            "{args:?} failed: {} {}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, args: &[&str], stdin: &str) -> serde_json::Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        serde_json::from_str(&self.ok(&all, stdin)).unwrap()
    }

    fn with_password(&self, args: &[&str]) -> String {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        self.ok(&all, &format!("{PASSWORD}\n"))
    }

    fn json_with_password(&self, args: &[&str]) -> serde_json::Value {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        self.json(&all, &format!("{PASSWORD}\n"))
    }

    fn run_with_password(&self, args: &[&str]) -> Output {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        self.run(&all, &format!("{PASSWORD}\n"))
    }

    fn init_and_signup(&self, server_url: &str) -> serde_json::Value {
        let kit_file = self.root.join("init-kit.txt");
        let reply = self.json(
            &[
                "init",
                "--password-stdin",
                "--kit-file",
                kit_file.to_str().unwrap(),
            ],
            &format!("{PASSWORD}\n"),
        );
        let kit = read_kit(&kit_file);
        let confirm = self.run(
            &["--password-stdin", "account", "recovery-kit", "--confirm"],
            &format!("{PASSWORD}\n{}\n", kit["recovery_key"].as_str().unwrap()),
        );
        assert!(
            confirm.status.success(),
            "{}",
            String::from_utf8_lossy(&confirm.stderr)
        );
        self.with_password(&["server", "signup", server_url]);
        let mut merged = reply;
        merged["secret_key"] = kit["secret_key"].clone();
        merged["recovery_key"] = kit["recovery_key"].clone();
        merged
    }

    fn identity_keys(&self) -> IdentityKeys {
        let store_path = self.data().join("vault.sqlite");
        let account = obsidian_vault::VaultStore::account_id(&store_path)
            .unwrap()
            .unwrap();
        let secret_key = obsidian_account::SecretKey::parse(
            std::fs::read_to_string(self.data().join("secret-key"))
                .unwrap()
                .trim(),
            account,
        )
        .unwrap();
        let store = obsidian_vault::VaultStore::unlock(
            &store_path,
            obsidian_vault::Unlock::Account(obsidian_vault::AccountCredential {
                secret_key: &secret_key,
                password: PASSWORD,
            }),
        )
        .unwrap();
        store.identity_keys().unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.run(&["lock"], "");
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.runtime);
    }
}

fn read_kit(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap();
    std::fs::remove_file(path).unwrap();
    let field = |label: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap()
            .trim()
            .to_owned()
    };
    serde_json::json!({
        "secret_key": field("Secret Key"),
        "recovery_key": field("Recovery Key"),
    })
}

struct Server {
    child: Child,
    dir: PathBuf,
    url: String,
    listen: String,
}

impl Server {
    fn start() -> Self {
        let listen = free_addr();
        let url = format!("http://{listen}");
        Self::start_with(&listen, &url)
    }

    fn start_with(listen: &str, public_url: &str) -> Self {
        let binary = Self::binary();
        assert!(
            binary.exists(),
            "{} is missing; run `cargo build -p obsidian-server` or `cargo test --workspace`",
            binary.display()
        );
        let name = HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap());
        let dir = std::env::temp_dir().join(format!("obsidian-sa-server-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.with_extension("log");
        let log = std::fs::File::create(&log_path).unwrap();
        let child = Command::new(binary)
            .env_clear()
            .env("OBSIDIAN_PUBLIC_URL", public_url)
            .env("OBSIDIAN_LISTEN", listen)
            .env("OBSIDIAN_DATA_DIR", &dir)
            .env("OBSIDIAN_SIGNUP_MODE", "open")
            .env("OBSIDIAN_TEST_CLOCK_FILE", dir.join("clock"))
            .env("OBSIDIAN_LOG_LEVEL", "info")
            .stdout(log)
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            dir,
            url: public_url.to_owned(),
            listen: listen.to_owned(),
        };
        let started = Instant::now();
        loop {
            let exited = server.child.try_wait().unwrap().is_some();
            let text = std::fs::read_to_string(&log_path).unwrap();
            if text.contains("obsidian-server ready") && server.healthy() {
                break;
            }
            assert!(!exited, "obsidian-server exited: {text}");
            assert!(
                started.elapsed().as_secs() < 120,
                "obsidian-server did not start"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        server
    }

    fn advance_clock(&self, offset_ms: u64) {
        let staged = self.dir.join("clock.staged");
        std::fs::write(&staged, offset_ms.to_string()).unwrap();
        std::fs::rename(staged, self.dir.join("clock")).unwrap();
    }

    fn binary() -> PathBuf {
        Path::new(env!("CARGO_BIN_EXE_obsidian")).with_file_name("obsidian-server")
    }

    fn healthy(&self) -> bool {
        Command::new(Self::binary())
            .arg("healthcheck")
            .env_clear()
            .env("OBSIDIAN_PUBLIC_URL", &self.url)
            .env("OBSIDIAN_LISTEN", &self.listen)
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_file(self.dir.with_extension("log"));
    }
}

fn free_addr() -> String {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + u16::try_from(std::process::id() % 600).unwrap() * 20;
    loop {
        let port = first + NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return format!("127.0.0.1:{port}");
        }
    }
}

#[derive(Clone)]
enum TamperMode {
    PassThrough,
    FlipGrantSignature,
    ReplaceGrant(Vec<u8>),
    ReplayRegistry(Vec<u8>),
}

struct TamperProxy {
    url: String,
    mode: Arc<Mutex<TamperMode>>,
    registry: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TamperProxy {
    fn start(backend: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mode = Arc::new(Mutex::new(TamperMode::PassThrough));
        let registry = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let shared_mode = Arc::clone(&mode);
        let shared_registry = Arc::clone(&registry);
        let shared_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !shared_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let mode = shared_mode.lock().unwrap().clone();
                        forward_once(stream, backend, mode, &shared_registry);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{local}"),
            mode,
            registry,
            stop,
            handle: Some(handle),
        }
    }

    fn set_mode(&self, next: TamperMode) {
        *self.mode.lock().unwrap() = next;
    }

    fn last_registry(&self) -> Vec<u8> {
        self.registry.lock().unwrap().clone()
    }
}

impl Drop for TamperProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn forward_once(
    mut client: TcpStream,
    backend_addr: SocketAddr,
    mode: TamperMode,
    registry: &Mutex<Vec<u8>>,
) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));
    let Some((request_line, headers, body)) = read_http_request(&mut client) else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();

    let mut upstream = TcpStream::connect(backend_addr).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    upstream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    upstream
        .write_all(format!("{request_line}\r\n").as_bytes())
        .unwrap();
    for line in &headers {
        if !line.to_ascii_lowercase().starts_with("connection:") {
            upstream
                .write_all(format!("{line}\r\n").as_bytes())
                .unwrap();
        }
    }
    upstream.write_all(b"connection: close\r\n\r\n").unwrap();
    upstream.write_all(&body).unwrap();

    let mut raw_response = Vec::new();
    upstream.read_to_end(&mut raw_response).unwrap();

    let grant = method == "GET"
        && (path.starts_with("/v1/service-accounts/grants/") && !path.contains("/registry")
            || path.starts_with("/v1/emergency/grants/") && path.ends_with("/release"));
    let registry_read =
        method == "GET" && path.starts_with("/v1/emergency/grants/") && path.contains("/registry");
    let body = raw_response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .filter(|_| raw_response.starts_with(b"HTTP/1.1 200"))
        .map(|split| raw_response[split + 4..].to_vec());
    let replaced = match (mode, body) {
        (TamperMode::FlipGrantSignature, Some(mut body)) if grant => {
            let marker = b"sig\x58\x40";
            let pos = body
                .windows(marker.len())
                .position(|window| window == marker)
                .unwrap();
            body[pos + marker.len()] ^= 0x01;
            Some(body)
        }
        (TamperMode::ReplaceGrant(bytes), Some(_)) if grant => Some(bytes),
        (TamperMode::ReplayRegistry(bytes), Some(_)) if registry_read => Some(bytes),
        (TamperMode::PassThrough, Some(body)) if registry_read => {
            *registry.lock().unwrap() = body;
            None
        }
        _ => None,
    };
    let Some(response_body) = replaced else {
        let _ = client.write_all(&raw_response);
        return;
    };
    let reply_head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/cbor\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        response_body.len()
    );
    let _ = client.write_all(reply_head.as_bytes());
    let _ = client.write_all(&response_body);
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let split = loop {
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    };
    let head = std::str::from_utf8(&buf[..split]).ok()?.to_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let headers: Vec<String> = lines.map(str::to_owned).collect();
    let content_length = headers
        .iter()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = buf[split + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Some((request_line, headers, body))
}

fn assert_no_secrets(text: &str, kit: &serde_json::Value) {
    let secret_key = kit["secret_key"].as_str().unwrap();
    let recovery_key = kit["recovery_key"].as_str().unwrap();
    assert!(!text.contains(PASSWORD), "password leaked: {text}");
    assert!(!text.contains(secret_key), "secret key leaked: {text}");
    assert!(!text.contains(recovery_key), "recovery key leaked: {text}");
}

#[test]
fn service_account_create_inspect_and_revoke_lifecycle() {
    let server = Server::start();
    let issuer = Home::new();
    let service = Home::new();
    let issuer_kit = issuer.init_and_signup(&server.url);
    let service_kit = service.init_and_signup(&server.url);

    let work = issuer.json_with_password(&["vault", "create", "Work"]);
    let secret_vault = issuer.json_with_password(&["vault", "create", "Secret"]);
    let vaults = issuer.json_with_password(&["vault", "list"]);
    let personal_id = vaults
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "Personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let work_id = work["id"].as_str().unwrap().to_owned();
    let secret_id = secret_vault["id"].as_str().unwrap().to_owned();

    let sa_id_file = issuer.root.join("sa.identity");
    let issuer_id_file = service.root.join("issuer.identity");
    let sa_id = service.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        sa_id_file.to_str().unwrap(),
    ]);
    let issuer_id = issuer.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        issuer_id_file.to_str().unwrap(),
    ]);
    assert_no_secrets(&sa_id.to_string(), &service_kit);
    assert_no_secrets(&issuer_id.to_string(), &issuer_kit);
    assert!(
        !service
            .run_with_password(&[
                "service-account",
                "identity",
                "--out",
                sa_id_file.to_str().unwrap(),
            ])
            .status
            .success()
    );

    let sa_fp = sa_id["fingerprint"].as_str().unwrap();
    let issuer_fp = issuer_id["fingerprint"].as_str().unwrap();
    let created = issuer.json_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        sa_id_file.to_str().unwrap(),
        "--service-fingerprint",
        sa_fp,
        "--vault",
        "Personal:view",
        "--vault",
        "Work:edit",
        "--expires",
        "7d",
    ]);
    assert_no_secrets(&created.to_string(), &issuer_kit);
    let token_id = created["token_id"].as_str().unwrap().to_owned();
    assert_eq!(token_id.len(), 32);
    assert_eq!(created["account"], sa_id["account"]);
    assert_eq!(created["issuer"], issuer_id["account"]);
    assert_eq!(created["epoch"], 1);
    assert_eq!(
        created["expires_at"].as_u64().unwrap() - created["issued_at"].as_u64().unwrap(),
        7 * 24 * 3600
    );
    let scope = created["scope"].as_array().unwrap();
    assert_eq!(scope.len(), 2);
    let scope_map: std::collections::BTreeMap<&str, &str> = scope
        .iter()
        .map(|entry| {
            (
                entry["vault"].as_str().unwrap(),
                entry["role"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(scope_map.get(personal_id.as_str()), Some(&"view"));
    assert_eq!(scope_map.get(work_id.as_str()), Some(&"edit"));
    assert!(!scope_map.contains_key(secret_id.as_str()));

    let issuer_text = issuer.with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--service-identity",
        sa_id_file.to_str().unwrap(),
    ]);
    assert_no_secrets(&issuer_text, &issuer_kit);
    assert!(issuer_text.contains(&token_id));
    assert!(issuer_text.contains("Personal"));
    assert!(issuer_text.contains("Work"));
    assert!(issuer_text.contains("view"));
    assert!(issuer_text.contains("edit"));
    assert!(!issuer_text.contains(&secret_id));

    let service_inspected = service.json_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
        "--issuer-fingerprint",
        issuer_fp,
    ]);
    assert_no_secrets(&service_inspected.to_string(), &service_kit);
    assert_eq!(service_inspected["token_id"], token_id);
    assert_eq!(service_inspected["verified"], true);
    assert_eq!(service_inspected["issuer"], issuer_id["account"]);
    assert_eq!(service_inspected["expires_at"], created["expires_at"]);
    assert_eq!(service_inspected["scope"].as_array().unwrap().len(), 2);

    service.with_password(&["unlock"]);
    let agent_out = service.run_in(
        &service.root,
        &[
            "--json",
            "service-account",
            "inspect",
            &token_id,
            "--issuer-identity",
            "issuer.identity",
        ],
        "",
    );
    assert!(
        agent_out.status.success(),
        "{}",
        String::from_utf8_lossy(&agent_out.stderr)
    );
    let agent_json: serde_json::Value = serde_json::from_slice(&agent_out.stdout).unwrap();
    assert_eq!(agent_json["verified"], true);
    assert_eq!(agent_json["token_id"], token_id);
    service.ok(&["lock"], "");

    let service_revoke = service.run_with_password(&["service-account", "revoke", &token_id]);
    assert!(!service_revoke.status.success());

    let without_recovery_key =
        issuer.run_with_password(&["--json", "service-account", "revoke", &token_id]);
    assert!(!without_recovery_key.status.success());
    let unfinished: serde_json::Value =
        serde_json::from_slice(&without_recovery_key.stdout).unwrap();
    assert_eq!(unfinished["revoked"], true);
    assert_eq!(unfinished["finished"], false);
    let mut vaults: Vec<_> = unfinished["unfinished_vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    vaults.sort_unstable();
    assert_eq!(vaults, ["Personal", "Work"]);

    let with_recovery_key = format!(
        "{PASSWORD}\n{}\n",
        issuer_kit["recovery_key"].as_str().unwrap()
    );
    let revoke = ["--password-stdin", "service-account", "revoke", &token_id];
    let revoked = issuer.json(&revoke, &with_recovery_key);
    assert_no_secrets(&revoked.to_string(), &issuer_kit);
    assert_eq!(revoked["token_id"], token_id);
    assert_eq!(revoked["finished"], true);
    assert_eq!(revoked["keys_replaced"], true);

    let revoked_again = issuer.with_password(&["service-account", "revoke", &token_id]);
    assert!(revoked_again.contains("Revoked"));
    assert!(revoked_again.contains("not erased"));
    assert!(!revoked_again.contains("Replaced"));

    let after_revoke_service = service.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
    ]);
    assert!(!after_revoke_service.status.success());
    let stderr = String::from_utf8(after_revoke_service.stderr).unwrap();
    assert!(stderr.contains("revoked"), "{stderr}");
    assert!(after_revoke_service.stdout.is_empty());

    let after_revoke_issuer = issuer.run_with_password(&[
        "--json",
        "service-account",
        "inspect",
        &token_id,
        "--service-identity",
        sa_id_file.to_str().unwrap(),
    ]);
    assert!(!after_revoke_issuer.status.success());
    let error_json: serde_json::Value =
        serde_json::from_slice(&after_revoke_issuer.stdout).unwrap();
    assert!(
        error_json["error"].as_str().unwrap().contains("revoked"),
        "{error_json}"
    );
    assert!(error_json.get("scope").is_none());
}

#[test]
fn service_account_create_refuses_disallowed_empty_duplicate_and_unbounded_grants() {
    let server = Server::start();
    let issuer = Home::new();
    let service = Home::new();
    issuer.init_and_signup(&server.url);
    service.init_and_signup(&server.url);

    let sa_id_file = issuer.root.join("sa.identity");
    let issuer_id_file = issuer.root.join("issuer.identity");
    service.with_password(&[
        "service-account",
        "identity",
        "--out",
        sa_id_file.to_str().unwrap(),
    ]);
    issuer.with_password(&[
        "service-account",
        "identity",
        "--out",
        issuer_id_file.to_str().unwrap(),
    ]);
    let sa_path = sa_id_file.to_str().unwrap();

    let empty =
        issuer.run_with_password(&["service-account", "create", "--service-identity", sa_path]);
    assert!(!empty.status.success());
    let empty_err = String::from_utf8(empty.stderr).unwrap();
    assert!(empty_err.contains("empty"), "{empty_err}");

    for role in ["Personal:manage", "Personal:MANAGE"] {
        let refused = issuer.run_with_password(&[
            "service-account",
            "create",
            "--service-identity",
            sa_path,
            "--vault",
            role,
        ]);
        assert!(!refused.status.success());
        let err = String::from_utf8(refused.stderr).unwrap();
        assert!(err.contains("not allowed"), "{err}");
    }

    for unrestricted in ["*:view", "all:view", "Personal", ":view"] {
        let refused = issuer.run_with_password(&[
            "service-account",
            "create",
            "--service-identity",
            sa_path,
            "--vault",
            unrestricted,
        ]);
        assert!(!refused.status.success(), "{unrestricted} should fail");
    }

    let duplicate = issuer.run_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        sa_path,
        "--vault",
        "Personal:view",
        "--vault",
        "Personal:edit",
    ]);
    assert!(!duplicate.status.success());

    for bad_ttl in ["367d", "0s", "0d", "never", "unlimited"] {
        let refused = issuer.run_with_password(&[
            "service-account",
            "create",
            "--service-identity",
            sa_path,
            "--vault",
            "Personal:view",
            "--expires",
            bad_ttl,
        ]);
        assert!(!refused.status.success(), "{bad_ttl} should fail");
    }

    let zero_epoch = issuer.run_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        sa_path,
        "--vault",
        "Personal:view",
        "--epoch",
        "0",
    ]);
    assert!(!zero_epoch.status.success());

    let self_issue = issuer.run_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        issuer_id_file.to_str().unwrap(),
        "--vault",
        "Personal:view",
    ]);
    assert!(!self_issue.status.success());
    let self_err = String::from_utf8(self_issue.stderr).unwrap();
    assert!(self_err.contains("issuer account"), "{self_err}");

    let wrong_fp = issuer.run_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        sa_path,
        "--service-fingerprint",
        &"00".repeat(32),
        "--vault",
        "Personal:view",
    ]);
    assert!(!wrong_fp.status.success());

    let corrupt_file = issuer.root.join("corrupt.identity");
    let mut corrupt = std::fs::read(&sa_id_file).unwrap();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    std::fs::write(&corrupt_file, corrupt).unwrap();
    let bad_identity = issuer.run_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        corrupt_file.to_str().unwrap(),
        "--vault",
        "Personal:view",
    ]);
    assert!(!bad_identity.status.success());
}

#[test]
fn service_account_inspect_refuses_unverified_wrong_and_tampered_issuer() {
    let backend_listen = free_addr();
    let backend_addr: SocketAddr = backend_listen.parse().unwrap();
    let proxy = TamperProxy::start(backend_addr);
    let _server = Server::start_with(&backend_listen, &proxy.url);

    let issuer = Home::new();
    let service = Home::new();
    let outsider = Home::new();
    issuer.init_and_signup(&proxy.url);
    service.init_and_signup(&proxy.url);
    outsider.init_and_signup(&proxy.url);

    let sa_id_file = issuer.root.join("sa.identity");
    let issuer_id_file = service.root.join("issuer.identity");
    let outsider_id_file = service.root.join("outsider.identity");
    let sa_id = service.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        sa_id_file.to_str().unwrap(),
    ]);
    let _issuer_id = issuer.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        issuer_id_file.to_str().unwrap(),
    ]);
    let outsider_id = outsider.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        outsider_id_file.to_str().unwrap(),
    ]);
    let outsider_fp = outsider_id["fingerprint"].as_str().unwrap();

    let created = issuer.json_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        sa_id_file.to_str().unwrap(),
        "--vault",
        "Personal:view",
        "--expires",
        "1h",
    ]);
    let token_id = created["token_id"].as_str().unwrap().to_owned();
    let vault_hex = created["scope"][0]["vault"].as_str().unwrap().to_owned();

    let unverified_service = service.run_with_password(&["service-account", "inspect", &token_id]);
    assert!(!unverified_service.status.success());
    assert!(unverified_service.stdout.is_empty());
    assert!(
        String::from_utf8(unverified_service.stderr)
            .unwrap()
            .contains("--issuer-identity")
    );

    let unverified_issuer = issuer.run_with_password(&["service-account", "inspect", &token_id]);
    assert!(!unverified_issuer.status.success());
    assert!(unverified_issuer.stdout.is_empty());
    assert!(
        String::from_utf8(unverified_issuer.stderr)
            .unwrap()
            .contains("--service-identity")
    );

    let wrong_issuer = service.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        outsider_id_file.to_str().unwrap(),
    ]);
    assert!(!wrong_issuer.status.success());
    let wrong_issuer_stdout = String::from_utf8(wrong_issuer.stdout).unwrap();
    assert!(!wrong_issuer_stdout.contains(&vault_hex));
    assert!(
        String::from_utf8(wrong_issuer.stderr)
            .unwrap()
            .contains("verification failed")
    );

    let wrong_issuer_fp = service.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
        "--issuer-fingerprint",
        outsider_fp,
    ]);
    assert!(!wrong_issuer_fp.status.success());
    assert!(wrong_issuer_fp.stdout.is_empty());

    let wrong_service = issuer.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--service-identity",
        outsider_id_file.to_str().unwrap(),
    ]);
    assert!(!wrong_service.status.success());
    assert!(wrong_service.stdout.is_empty());

    proxy.set_mode(TamperMode::FlipGrantSignature);
    let tampered_sig = service.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
    ]);
    assert!(!tampered_sig.status.success());
    let tampered_stdout = String::from_utf8(tampered_sig.stdout).unwrap();
    assert!(!tampered_stdout.contains(&vault_hex));
    let tampered_stderr = String::from_utf8(tampered_sig.stderr).unwrap();
    assert!(
        tampered_stderr.contains("verification failed"),
        "{tampered_stderr}"
    );

    let sa_entry = DirectoryEntry::from_cbor(&std::fs::read(&sa_id_file).unwrap()).unwrap();
    let (_, sa_verified, _) = Pin::trust_on_first_use(&sa_entry).unwrap();
    let outsider_entry =
        DirectoryEntry::from_cbor(&std::fs::read(&outsider_id_file).unwrap()).unwrap();
    let (_, outsider_verified, _) = Pin::trust_on_first_use(&outsider_entry).unwrap();
    let outsider_keys = outsider.identity_keys();
    let token_bytes: [u8; 16] = HEXLOWER
        .decode(token_id.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let vault_bytes: [u8; 16] = HEXLOWER
        .decode(vault_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let forged = ServiceAccountGrant::issue(
        &sa_verified,
        ServiceAccountSpec::new(
            ServiceTokenId(token_bytes),
            1,
            created["issued_at"].as_u64().unwrap(),
            created["expires_at"].as_u64().unwrap(),
            ServiceScope::from_roles([(VaultId(vault_bytes), obsidian_keys::Role::Edit)]).unwrap(),
        )
        .unwrap(),
        (&outsider_keys, &outsider_verified),
    )
    .unwrap();
    assert_eq!(HEXLOWER.encode(&forged.account().0), sa_id["account"]);

    proxy.set_mode(TamperMode::ReplaceGrant(forged.to_cbor()));
    let forged_inspect = service.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
    ]);
    assert!(!forged_inspect.status.success());
    assert!(forged_inspect.stdout.is_empty());
    let forged_stderr = String::from_utf8(forged_inspect.stderr).unwrap();
    assert!(
        forged_stderr.contains("verification failed"),
        "{forged_stderr}"
    );
}

#[test]
fn service_account_inspect_handles_expired_grant_cleanly() {
    let server = Server::start();
    let issuer = Home::new();
    let service = Home::new();
    issuer.init_and_signup(&server.url);
    service.init_and_signup(&server.url);

    let sa_id_file = issuer.root.join("sa.identity");
    let issuer_id_file = service.root.join("issuer.identity");
    service.with_password(&[
        "service-account",
        "identity",
        "--out",
        sa_id_file.to_str().unwrap(),
    ]);
    issuer.with_password(&[
        "service-account",
        "identity",
        "--out",
        issuer_id_file.to_str().unwrap(),
    ]);

    let created = issuer.json_with_password(&[
        "service-account",
        "create",
        "--service-identity",
        sa_id_file.to_str().unwrap(),
        "--vault",
        "Personal:view",
        "--expires",
        "15s",
    ]);
    let token_id = created["token_id"].as_str().unwrap().to_owned();

    std::thread::sleep(Duration::from_secs(16));

    let expired_text = service.run_with_password(&[
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
    ]);
    assert!(!expired_text.status.success());
    assert!(expired_text.stdout.is_empty());
    let stderr = String::from_utf8(expired_text.stderr).unwrap();
    assert!(stderr.contains("expired"), "{stderr}");

    let expired_json = service.run_with_password(&[
        "--json",
        "service-account",
        "inspect",
        &token_id,
        "--issuer-identity",
        issuer_id_file.to_str().unwrap(),
    ]);
    assert!(!expired_json.status.success());
    let payload: serde_json::Value = serde_json::from_slice(&expired_json.stdout).unwrap();
    assert!(
        payload["error"].as_str().unwrap().contains("expired"),
        "{payload}"
    );
}

#[test]
fn emergency_grant_create_seals_chosen_vaults_to_a_verified_contact() {
    let server = Server::start();
    let owner = Home::new();
    let contact = Home::new();
    let owner_kit = owner.init_and_signup(&server.url);
    contact.init_and_signup(&server.url);
    let work = owner.json_with_password(&["vault", "create", "Work"]);

    let contact_file = owner.root.join("contact.identity");
    let own_file = owner.root.join("own.identity");
    let contact_id = contact.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        contact_file.to_str().unwrap(),
    ]);
    let own_id = owner.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        own_file.to_str().unwrap(),
    ]);
    let contact_fp = contact_id["fingerprint"].as_str().unwrap();
    let create = |file: &Path, fingerprint: &str, extra: &[&str]| {
        let mut args = vec![
            "emergency",
            "create",
            "--contact-identity",
            file.to_str().unwrap(),
            "--contact-fingerprint",
            fingerprint,
        ];
        args.extend_from_slice(extra);
        owner.run_with_password(&args)
    };

    let other_fp = "ab".repeat(32);
    for (file, fingerprint, extra) in [
        (&contact_file, other_fp.as_str(), &["--vault", "Work"][..]),
        (
            &own_file,
            own_id["fingerprint"].as_str().unwrap(),
            &["--vault", "Work"][..],
        ),
        (
            &contact_file,
            contact_fp,
            &["--vault", "Work", "--vault", "Work"][..],
        ),
        (
            &contact_file,
            contact_fp,
            &["--vault", "Work", "--wait", "23h"][..],
        ),
        (&contact_file, contact_fp, &[][..]),
    ] {
        let refused = create(file, fingerprint, extra);
        assert!(!refused.status.success(), "{extra:?} was accepted");
    }

    let created_output = owner.ok(
        &[
            "--json",
            "--password-stdin",
            "emergency",
            "create",
            "--contact-identity",
            contact_file.to_str().unwrap(),
            "--contact-fingerprint",
            contact_fp,
            "--vault",
            "Personal",
            "--vault",
            "Work",
            "--wait",
            "48h",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_no_secrets(&created_output, &owner_kit);
    let created: serde_json::Value = serde_json::from_str(&created_output).unwrap();
    let grant_id = created["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(grant_id.len(), 32);
    assert_eq!(created["state"], "created");
    assert_eq!(created["contact"], contact_id["account"]);
    assert_eq!(created["contact_fingerprint"], contact_id["fingerprint"]);
    assert_eq!(created["waiting_period_secs"], 48 * 3600);
    let names: Vec<&str> = created["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"Personal") && names.contains(&"Work"));
    assert!(
        created["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["vault"] == work["id"])
    );

    let none = owner.json_with_password(&["emergency", "requests"]);
    assert_eq!(none["requests"], serde_json::json!([]));
    let requested = contact.json_with_password(&["emergency", "request", &grant_id]);
    assert_eq!(requested["state"], "requested");
    let open = owner.json_with_password(&["emergency", "requests"]);
    assert_eq!(open["requests"][0]["grant_id"], grant_id.as_str());
    assert_eq!(open["requests"].as_array().unwrap().len(), 1);
    let synced = owner.with_password(&["sync"]);
    assert!(synced.contains("your emergency contact requested access"));
    assert!(synced.contains(&format!("obsidian emergency deny {grant_id}")));
    assert!(
        !contact
            .with_password(&["sync"])
            .contains("requested access")
    );
    assert_eq!(
        contact.json_with_password(&["emergency", "requests"])["requests"],
        serde_json::json!([])
    );
    let denied = owner.json_with_password(&["emergency", "deny", &grant_id]);
    assert_eq!(denied["state"], "denied");
    let closed = owner.json_with_password(&["emergency", "requests"]);
    assert_eq!(closed["requests"], serde_json::json!([]));
    assert!(!owner.with_password(&["sync"]).contains("requested access"));
    let revoked = owner.json_with_password(&["emergency", "revoke", &grant_id]);
    assert_eq!(revoked["state"], "revoked");
}

#[test]
fn emergency_release_opens_granted_vaults_only_after_the_wait_and_stops_on_revoke() {
    let server = Server::start();
    let owner = Home::new();
    let contact = Home::new();
    let owner_kit = owner.init_and_signup(&server.url);
    contact.init_and_signup(&server.url);
    owner.json_with_password(&["vault", "create", "Work"]);
    owner.with_password(&["item", "add", "--vault", "Work", "--title", "Bank login"]);
    owner.with_password(&["item", "add", "--title", "Private diary"]);
    owner.with_password(&["sync"]);

    let contact_file = owner.root.join("contact.identity");
    let owner_file = contact.root.join("owner.identity");
    let contact_id = contact.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        contact_file.to_str().unwrap(),
    ]);
    let owner_id = owner.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        owner_file.to_str().unwrap(),
    ]);
    let created = owner.json_with_password(&[
        "emergency",
        "create",
        "--contact-identity",
        contact_file.to_str().unwrap(),
        "--contact-fingerprint",
        contact_id["fingerprint"].as_str().unwrap(),
        "--vault",
        "Work",
        "--wait",
        "24h",
    ]);
    let grant = created["grant_id"].as_str().unwrap().to_owned();
    let refused = |args: &[&str], why: &str| {
        let output = contact.run_with_password(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success(), "{args:?} was accepted");
        assert!(stderr.contains(why), "{args:?}: {stderr}");
    };

    refused(&["emergency", "release", &grant], "accept this grant first");
    let accept = |fingerprint: &str| {
        contact.run_with_password(&[
            "emergency",
            "accept",
            &grant,
            "--owner-identity",
            owner_file.to_str().unwrap(),
            "--owner-fingerprint",
            fingerprint,
        ])
    };
    assert!(!accept(&"ab".repeat(32)).status.success());
    let accepted: serde_json::Value = serde_json::from_slice(
        &contact
            .run(
                &[
                    "--json",
                    "--password-stdin",
                    "emergency",
                    "accept",
                    &grant,
                    "--owner-identity",
                    owner_file.to_str().unwrap(),
                    "--owner-fingerprint",
                    owner_id["fingerprint"].as_str().unwrap(),
                ],
                &format!("{PASSWORD}\n"),
            )
            .stdout,
    )
    .unwrap();
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(accepted["contact_fingerprint"], contact_id["fingerprint"]);

    refused(&["emergency", "release", &grant], "not released yet");
    contact.json_with_password(&["emergency", "request", &grant]);
    refused(&["emergency", "release", &grant], "not released yet");
    server.advance_clock(23 * 3_600 * 1_000);
    refused(&["emergency", "release", &grant], "not released yet");

    server.advance_clock(25 * 3_600 * 1_000);
    let output = contact.ok(
        &["--json", "--password-stdin", "emergency", "release", &grant],
        &format!("{PASSWORD}\n"),
    );
    assert_no_secrets(&output, &owner_kit);
    let released: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(released["state"], "released");
    assert_eq!(released["owner"], owner_id["account"]);
    let vaults = released["vaults"].as_array().unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0]["name"], "Work");
    let titles: Vec<&str> = vaults[0]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["Bank login"]);
    assert!(!output.contains("Private diary"));
    let again = contact.with_password(&["emergency", "release", &grant]);
    assert!(again.contains("Bank login") && again.contains("colluding"));

    owner.json_with_password(&["emergency", "revoke", &grant]);
    refused(&["emergency", "release", &grant], "denied or revoked");
    refused(&["emergency", "release", &grant], "stays accepted");
    let forgot = contact.json_with_password(&["emergency", "forget", &grant]);
    assert_eq!(forgot["state"], "forgotten");
    refused(&["emergency", "release", &grant], "accept this grant first");
    refused(&["emergency", "forget", &grant], "not found");
}

fn granted_and_accepted(owner: &Home, contact: &Home, vault: &str) -> (String, PathBuf, String) {
    let contact_file = owner.root.join("contact.identity");
    let owner_file = contact.root.join("owner.identity");
    let contact_id = contact.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        contact_file.to_str().unwrap(),
    ]);
    let owner_id = owner.json_with_password(&[
        "service-account",
        "identity",
        "--out",
        owner_file.to_str().unwrap(),
    ]);
    let created = owner.json_with_password(&[
        "emergency",
        "create",
        "--contact-identity",
        contact_file.to_str().unwrap(),
        "--contact-fingerprint",
        contact_id["fingerprint"].as_str().unwrap(),
        "--vault",
        vault,
        "--wait",
        "24h",
    ]);
    let grant = created["grant_id"].as_str().unwrap().to_owned();
    let fingerprint = owner_id["fingerprint"].as_str().unwrap().to_owned();
    contact.json_with_password(&[
        "emergency",
        "accept",
        &grant,
        "--owner-identity",
        owner_file.to_str().unwrap(),
        "--owner-fingerprint",
        &fingerprint,
    ]);
    (grant, owner_file, fingerprint)
}

#[test]
fn emergency_get_and_copy_read_only_released_items_and_refuse_foreign_tampered_stale_and_revoked() {
    const BANK_PASSWORD: &str = "canary-bank-password-5e1d";
    let backend_listen = free_addr();
    let proxy = TamperProxy::start(backend_listen.parse().unwrap());
    let server = Server::start_with(&backend_listen, &proxy.url);
    let owner = Home::new();
    let contact = Home::new();
    let outsider = Home::new();
    let owner_kit = owner.init_and_signup(&proxy.url);
    contact.init_and_signup(&proxy.url);
    outsider.init_and_signup(&proxy.url);
    owner.json_with_password(&["vault", "create", "Work"]);
    owner.ok(
        &[
            "--password-stdin",
            "item",
            "add",
            "--vault",
            "Work",
            "--title",
            "Bank login",
            "--username",
            "alice",
            "--password",
        ],
        &format!("{PASSWORD}\n{BANK_PASSWORD}\n"),
    );
    owner.with_password(&["item", "add", "--vault", "Work", "--title", "Old router"]);
    owner.with_password(&["item", "rm", "Old router"]);
    owner.with_password(&["item", "add", "--title", "Private diary"]);
    owner.with_password(&["sync"]);
    let owner_items = owner.json_with_password(&["item", "list"]);
    contact.json_with_password(&["vault", "create", "Inherited"]);
    outsider.json_with_password(&["vault", "create", "Inherited"]);

    let (grant, owner_file, owner_fp) = granted_and_accepted(&owner, &contact, "Work");
    let refused = |home: &Home, args: &[&str], why: &str| {
        let output = home.run_with_password(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success(), "{args:?} was accepted");
        assert!(output.stdout.is_empty(), "{args:?} printed output");
        assert!(stderr.contains(why), "{args:?}: {stderr}");
        assert!(!stderr.contains(BANK_PASSWORD));
    };
    let get = ["emergency", "get", &grant, "Work", "Bank login"];
    let copy = ["emergency", "copy", &grant, "Work", "--into", "Inherited"];

    refused(&contact, &get, "not released yet");
    refused(&contact, &copy, "not released yet");
    contact.json_with_password(&["emergency", "request", &grant]);
    server.advance_clock(23 * 3_600 * 1_000);
    refused(&contact, &get, "not released yet");
    server.advance_clock(25 * 3_600 * 1_000);

    let shown = contact.with_password(&get);
    assert!(
        shown.contains("Bank login") && shown.contains("alice"),
        "{shown}"
    );
    assert!(!shown.contains(BANK_PASSWORD));
    assert_no_secrets(&shown, &owner_kit);
    let revealed =
        contact.json_with_password(&["emergency", "get", &grant, "Work", "bank login", "--reveal"]);
    assert_eq!(revealed["title"], "Bank login");
    assert_eq!(revealed["vault"], "Work");
    assert!(revealed.to_string().contains(BANK_PASSWORD));
    let field = contact.with_password(&[
        "emergency",
        "get",
        &grant,
        "Work",
        "Bank login",
        "--field",
        "password",
    ]);
    assert_eq!(field, format!("{BANK_PASSWORD}\n"));
    let released = contact.json_with_password(&["emergency", "release", &grant]);
    let item_id = revealed["id"].as_str().unwrap();
    let by_id = contact.json_with_password(&[
        "emergency",
        "get",
        &grant,
        released["vaults"][0]["vault"].as_str().unwrap(),
        &item_id[..8],
    ]);
    assert_eq!(by_id["id"], item_id);
    refused(
        &contact,
        &[
            "emergency",
            "get",
            &grant,
            "Work",
            "Bank login",
            "--field",
            "pin",
        ],
        "field pin not found",
    );
    refused(
        &contact,
        &["emergency", "get", &grant, "Work", "Private diary"],
        "item Private diary not found",
    );
    refused(
        &contact,
        &["emergency", "get", &grant, "Work", "Old router"],
        "item Old router not found",
    );
    assert!(!released.to_string().contains("Old router"), "{released}");
    refused(
        &contact,
        &["emergency", "get", &grant, "Personal", "Private diary"],
        "released vault Personal not found",
    );
    refused(
        &contact,
        &["emergency", "copy", &grant, "Work", "--into", "Nowhere"],
        "vault Nowhere not found",
    );

    let copied = contact.json_with_password(&copy);
    assert_eq!(copied["copied"].as_array().unwrap().len(), 1, "{copied}");
    assert!(copied["earlier_copy_into"].is_null(), "{copied}");
    contact.with_password(&["sync"]);
    let mine = contact.json_with_password(&["item", "get", "Bank login", "--reveal"]);
    assert_eq!(mine["vault"], "Inherited");
    assert!(mine.to_string().contains(BANK_PASSWORD));
    assert!(
        !contact
            .with_password(&["item", "list"])
            .contains("Old router")
    );
    owner.with_password(&["sync"]);
    assert_eq!(owner.json_with_password(&["item", "list"]), owner_items);

    let mine = |home: &Home| {
        home.json_with_password(&["item", "list"])
            .as_array()
            .unwrap()
            .len()
    };
    refused(
        &contact,
        &copy,
        "this release of Work was already copied into your vault Inherited; pass --again",
    );
    assert_eq!(mine(&contact), 1);
    let again = [&copy[..], &["--again"]].concat();
    let copied = contact.json_with_password(&again);
    assert_eq!(copied["copied"].as_array().unwrap().len(), 1, "{copied}");
    assert!(copied["earlier_copy_into"].is_null(), "{copied}");
    assert_eq!(mine(&contact), 2);
    refused(&contact, &copy, "already copied");
    owner.with_password(&["item", "add", "--vault", "Work", "--title", "Card"]);
    owner.with_password(&["sync"]);
    let copied = contact.with_password(&copy);
    assert!(
        copied.starts_with("Copied 2 items from Work into your vault Inherited.")
            && copied.contains(
                "An earlier release of Work was already copied into your vault Inherited; all of its items were copied again"
            ),
        "{copied}"
    );
    assert!(!copied.contains(BANK_PASSWORD));
    assert_eq!(mine(&contact), 4);
    refused(&contact, &copy, "already copied");

    refused(&outsider, &get, "accept this grant first");
    let outsider_file = outsider.root.join("owner.identity");
    std::fs::copy(&owner_file, &outsider_file).unwrap();
    outsider.json_with_password(&[
        "emergency",
        "accept",
        &grant,
        "--owner-identity",
        outsider_file.to_str().unwrap(),
        "--owner-fingerprint",
        &owner_fp,
    ]);
    refused(&outsider, &get, "not found");
    refused(&outsider, &copy, "not found");

    proxy.set_mode(TamperMode::FlipGrantSignature);
    refused(&contact, &get, "failed verification");
    refused(&contact, &copy, "failed verification");
    refused(&contact, &again, "failed verification");
    proxy.set_mode(TamperMode::PassThrough);
    assert!(contact.with_password(&get).contains("Bank login"));

    let older = proxy.last_registry();
    owner.json_with_password(&["vault", "create", "Later"]);
    owner.with_password(&["sync"]);
    assert!(contact.with_password(&get).contains("Bank login"));
    assert_ne!(
        older,
        proxy.last_registry(),
        "the owner registry did not advance"
    );
    proxy.set_mode(TamperMode::ReplayRegistry(older));
    refused(&contact, &get, "went backwards");
    refused(&contact, &copy, "went backwards");
    refused(&contact, &again, "went backwards");
    refused(
        &contact,
        &["emergency", "release", &grant],
        "went backwards",
    );
    proxy.set_mode(TamperMode::PassThrough);
    assert_eq!(mine(&contact), 4);

    let rotated = owner.json(
        &["--password-stdin", "account", "rotate-keys"],
        &format!(
            "{PASSWORD}\n{}\n",
            owner_kit["recovery_key"].as_str().unwrap()
        ),
    );
    assert_eq!(rotated["synced"], true, "{rotated}");
    refused(&contact, &get, "rotated since");
    refused(&contact, &copy, "rotated since");

    owner.json_with_password(&["emergency", "revoke", &grant]);
    refused(&contact, &get, "denied or revoked");
    refused(&contact, &copy, "denied or revoked");
}

struct Pipeline {
    issuer: Home,
    issuer_kit: serde_json::Value,
    runner: Home,
    runner_kit: serde_json::Value,
    issuer_file: PathBuf,
}

impl Pipeline {
    const DEPLOY_TOKEN: &'static str = "canary-deploy-token-71c0";
    const HIDDEN_TOKEN: &'static str = "canary-hidden-token-93ab";
    const REFERENCE: &'static str = "obsidian://Work/Deploy/password";

    fn new(url: &str) -> Self {
        let (issuer, runner) = (Home::new(), Home::new());
        let issuer_kit = issuer.init_and_signup(url);
        let runner_kit = runner.init_and_signup(url);
        issuer.json_with_password(&["vault", "create", "Work"]);
        issuer.json_with_password(&["vault", "create", "Secret"]);
        for (vault, title, value) in [
            ("Work", "Deploy", Self::DEPLOY_TOKEN),
            ("Secret", "Root", Self::HIDDEN_TOKEN),
        ] {
            issuer.ok(
                &[
                    "--password-stdin",
                    "item",
                    "add",
                    "--vault",
                    vault,
                    "--title",
                    title,
                    "--password",
                ],
                &format!("{PASSWORD}\n{value}\n"),
            );
        }
        issuer.with_password(&["sync"]);
        let issuer_file = runner.root.join("issuer.identity");
        Self {
            issuer,
            issuer_kit,
            runner,
            runner_kit,
            issuer_file,
        }
    }

    fn issuer_fingerprint(&self) -> String {
        let _ = std::fs::remove_file(&self.issuer_file);
        let out = self.issuer_file.to_str().unwrap();
        self.issuer
            .json_with_password(&["service-account", "identity", "--out", out])["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn grant(&self, scope: &str, expires: &str) -> String {
        let file = self.issuer.root.join("runner.identity");
        let _ = std::fs::remove_file(&file);
        let file = file.to_str().unwrap();
        self.runner
            .with_password(&["service-account", "identity", "--out", file]);
        self.issuer.json_with_password(&[
            "service-account",
            "create",
            "--service-identity",
            file,
            "--vault",
            scope,
            "--expires",
            expires,
        ])["token_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn revoke(&self, token: &str, flags: &[&str]) -> serde_json::Value {
        let mut args = vec!["--password-stdin", "service-account", "revoke", token];
        args.extend_from_slice(flags);
        let recovery_key = self.issuer_kit["recovery_key"].as_str().unwrap();
        self.issuer
            .json(&args, &format!("{PASSWORD}\n{recovery_key}\n"))
    }

    fn read(&self, token: &str, reference: &str, fingerprint: &str) -> Output {
        self.read_with(token, reference, fingerprint, &[])
    }

    fn read_with(&self, token: &str, reference: &str, fingerprint: &str, flags: &[&str]) -> Output {
        let mut args = vec![
            "service-account",
            "read",
            token,
            reference,
            "--issuer-identity",
            self.issuer_file.to_str().unwrap(),
            "--issuer-fingerprint",
            fingerprint,
        ];
        args.extend_from_slice(flags);
        self.runner.run_with_password(&args)
    }

    fn write(&self, token: &str, reference: &str, fingerprint: &str, value: &str) -> Output {
        self.runner.run(
            &[
                "--password-stdin",
                "service-account",
                "write",
                token,
                reference,
                "--issuer-identity",
                self.issuer_file.to_str().unwrap(),
                "--issuer-fingerprint",
                fingerprint,
            ],
            &format!("{PASSWORD}\n{value}"),
        )
    }

    fn reads(&self, token: &str, reference: &str, fingerprint: &str) {
        let output = self.read(token, reference, fingerprint);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert_eq!(stderr, "");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            Self::DEPLOY_TOKEN
        );
    }

    fn refuses(&self, token: &str, reference: &str, fingerprint: &str, why: &str) {
        let output = self.read(token, reference, fingerprint);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success(), "{reference} was read");
        assert!(output.stdout.is_empty(), "{reference} printed something");
        assert!(stderr.contains(why), "{stderr}");
        self.assert_quiet(&stderr);
    }

    fn assert_quiet(&self, text: &str) {
        assert!(!text.contains(Self::DEPLOY_TOKEN), "{text}");
        assert!(!text.contains(Self::HIDDEN_TOKEN), "{text}");
        assert_no_secrets(text, &self.issuer_kit);
        assert_no_secrets(text, &self.runner_kit);
    }
}

#[test]
fn service_account_read_prints_only_an_in_scope_value_until_the_grant_is_revoked() {
    let server = Server::start();
    let pipeline = Pipeline::new(&server.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let token = pipeline.grant("Work:view", "1h");
    let vaults = pipeline.issuer.json_with_password(&["vault", "list"]);
    let id = |name: &str| {
        vaults
            .as_array()
            .unwrap()
            .iter()
            .find(|vault| vault["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    pipeline.reads(&token, Pipeline::REFERENCE, &fingerprint);
    let by_id = format!("obsidian://{}/Deploy/password", id("Work"));
    pipeline.reads(&token, &by_id, &fingerprint);
    pipeline.runner.with_password(&["unlock"]);
    let through_agent = pipeline.runner.run_in(
        &pipeline.runner.root,
        &[
            "--json",
            "service-account",
            "read",
            &token,
            Pipeline::REFERENCE,
            "--issuer-identity",
            "issuer.identity",
            "--issuer-fingerprint",
            &fingerprint,
        ],
        "",
    );
    pipeline.runner.ok(&["lock"], "");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&through_agent.stdout).unwrap(),
        serde_json::json!({"value": Pipeline::DEPLOY_TOKEN})
    );

    for vault in ["Secret".to_owned(), id("Secret"), id("Personal")] {
        let outside = format!("obsidian://{vault}/Root/password");
        pipeline.refuses(&token, &outside, &fingerprint, "in the scope of this grant");
    }
    for (reference, why) in [
        ("obsidian://Work/Missing/password", "not found"),
        ("obsidian://Work/Deploy/missing", "not found"),
        ("obsidian://Work/Deploy", "not an env-file item"),
    ] {
        pipeline.refuses(&token, reference, &fingerprint, why);
    }
    pipeline.refuses(
        &token,
        Pipeline::REFERENCE,
        &"ab".repeat(32),
        "identity key changed",
    );

    let identity_file = pipeline.issuer_file.to_str().unwrap();
    let on_a_terminal = Command::new("script")
        .args([
            "-qec",
            &format!(
                "'{}' service-account read {token} {} --issuer-identity '{identity_file}' --issuer-fingerprint {fingerprint}",
                env!("CARGO_BIN_EXE_obsidian"),
                Pipeline::REFERENCE
            ),
            "/dev/null",
        ])
        .env("HOME", &pipeline.runner.root)
        .env("XDG_RUNTIME_DIR", &pipeline.runner.runtime)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!on_a_terminal.status.success());
    let shown = String::from_utf8(on_a_terminal.stdout).unwrap();
    assert!(shown.contains("pass --reveal"), "{shown}");
    pipeline.assert_quiet(&shown);

    for flag in ["--password", "--secret-key", "--identity", "--kit-file"] {
        let output = pipeline.runner.run_with_password(&[
            "service-account",
            "read",
            &token,
            Pipeline::REFERENCE,
            "--issuer-identity",
            identity_file,
            "--issuer-fingerprint",
            &fingerprint,
            flag,
            "value",
        ]);
        assert!(!output.status.success(), "{flag} was accepted");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("unexpected argument"), "{stderr}");
    }

    let revoked = pipeline.revoke(&token, &[]);
    assert_eq!(revoked["keys_replaced"], true);
    pipeline.refuses(&token, Pipeline::REFERENCE, &fingerprint, "revoked");

    let log = std::fs::read_to_string(server.dir.with_extension("log")).unwrap();
    pipeline.assert_quiet(&log);
}

#[test]
fn service_account_read_moves_a_saved_pin_only_after_a_successful_read() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start();
    let mut pipeline = Pipeline::new(&server.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let token = pipeline.grant("Work:view", "1h");
    let path = pipeline.runner.root.join("runner.pin");
    let file = path.to_str().unwrap().to_owned();
    let read = |pipeline: &Pipeline, token: &str, reference: &str, flag: &str| {
        let output = pipeline.read_with(token, reference, &fingerprint, &[flag, &file]);
        let stderr = String::from_utf8(output.stderr).unwrap();
        pipeline.assert_quiet(&stderr);
        assert_eq!(output.status.success(), !output.stdout.is_empty());
        output.status.success().then_some(()).ok_or(stderr)
    };
    let refused = |result: Result<(), String>, why: &str| {
        let stderr = result.unwrap_err();
        assert!(stderr.contains(why), "{stderr}");
    };
    let missing = "obsidian://Work/Missing/password";

    refused(
        read(&pipeline, &token, Pipeline::REFERENCE, "--pin"),
        "there is no pin",
    );
    refused(read(&pipeline, &token, missing, "--new-pin"), "not found");
    assert!(!path.exists());
    read(&pipeline, &token, Pipeline::REFERENCE, "--new-pin").unwrap();
    let first = std::fs::read(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    refused(
        read(&pipeline, &token, Pipeline::REFERENCE, "--new-pin"),
        "already exists",
    );

    pipeline.issuer.ok(
        &[
            "--password-stdin",
            "item",
            "add",
            "--vault",
            "Work",
            "--title",
            "Later",
            "--password",
        ],
        &format!("{PASSWORD}\nlater\n"),
    );
    pipeline.issuer.with_password(&["sync"]);
    refused(read(&pipeline, &token, missing, "--pin"), "not found");
    assert_eq!(std::fs::read(&path).unwrap(), first);
    read(&pipeline, &token, Pipeline::REFERENCE, "--pin").unwrap();
    let second = std::fs::read(&path).unwrap();
    assert_ne!(second, first);

    std::fs::write(&path, &second[..second.len() - 1]).unwrap();
    refused(
        read(&pipeline, &token, Pipeline::REFERENCE, "--pin"),
        "is damaged",
    );
    std::fs::write(&path, &second).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    refused(
        read(&pipeline, &token, Pipeline::REFERENCE, "--pin"),
        "chmod 600",
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut other = Home::new();
    other.init_and_signup(&server.url);
    std::mem::swap(&mut pipeline.runner, &mut other);
    let foreign = pipeline.grant("Work:view", "1h");
    refused(
        read(&pipeline, &foreign, Pipeline::REFERENCE, "--pin"),
        "belongs to another",
    );
    assert_eq!(std::fs::read(&path).unwrap(), second);
}

#[test]
fn service_account_revoke_carries_over_only_the_grants_it_is_told_to_keep() {
    let server = Server::start();
    let mut pipeline = Pipeline::new(&server.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let leaked = pipeline.grant("Work:view", "1h");
    let mut other = Home::new();
    other.init_and_signup(&server.url);
    std::mem::swap(&mut pipeline.runner, &mut other);
    let kept = pipeline.grant("Work:view", "1h");
    let mut third = Home::new();
    third.init_and_signup(&server.url);
    std::mem::swap(&mut pipeline.runner, &mut third);
    let dropped = pipeline.grant("Work:view", "1h");
    std::mem::swap(&mut pipeline.runner, &mut third);
    let pin = pipeline.runner.root.join("reads.pin");
    let pinned = |flag: &str| {
        let output = pipeline.read_with(
            &kept,
            Pipeline::REFERENCE,
            &fingerprint,
            &[flag, pin.to_str().unwrap()],
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            Pipeline::DEPLOY_TOKEN
        );
    };
    pinned("--new-pin");

    let stopped = |flags: &[&str], expected: &[&str]| {
        let mut args = vec!["service-account", "revoke", &leaked];
        args.extend_from_slice(flags);
        let output = pipeline.issuer.run_with_password(&args);
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        for expected in expected {
            assert!(stderr.contains(expected), "{stderr}");
        }
    };
    stopped(&["--keep", &leaked], &["at the same time"]);
    stopped(
        &[],
        &["for Work", "--end-other-grants", "--keep", &kept, &dropped],
    );
    stopped(
        &["--keep", &kept],
        &["1 other service account grant", &dropped],
    );
    stopped(&["--keep", &"ab".repeat(16)], &["to keep"]);
    pipeline.reads(&kept, Pipeline::REFERENCE, &fingerprint);

    let finished = pipeline.revoke(&leaked, &["--keep", &kept, "--end-other-grants"]);
    assert_eq!(finished["keys_replaced"], true);
    assert_eq!(finished["kept_grants"], serde_json::json!([kept]));
    assert_eq!(finished["ended_grants"], serde_json::json!([dropped]));
    pipeline.reads(&kept, Pipeline::REFERENCE, &fingerprint);
    pinned("--pin");

    let rerun = pipeline.revoke(&leaked, &["--keep", &kept, "--keep", &dropped]);
    assert_eq!(rerun["keys_replaced"], false);
    assert_eq!(rerun["ended_grants"], serde_json::json!([]));
    pinned("--pin");

    std::mem::swap(&mut pipeline.runner, &mut third);
    pipeline.reads(&dropped, Pipeline::REFERENCE, &fingerprint);
    std::mem::swap(&mut pipeline.runner, &mut third);
    std::mem::swap(&mut pipeline.runner, &mut other);
    pipeline.refuses(&leaked, Pipeline::REFERENCE, &fingerprint, "revoked");
}

#[test]
fn service_account_keeps_its_other_grant_for_the_same_vault_when_told_to() {
    let server = Server::start();
    let pipeline = Pipeline::new(&server.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let first = pipeline.grant("Work:view", "1h");
    let second = pipeline.grant("Work:view", "1h");
    let revoked = pipeline.revoke(&first, &["--keep", &second]);
    assert_eq!(revoked["keys_replaced"], false);
    pipeline.refuses(&first, Pipeline::REFERENCE, &fingerprint, "revoked");
    pipeline.reads(&second, Pipeline::REFERENCE, &fingerprint);
    let revoked = pipeline.revoke(&second, &[]);
    assert_eq!(revoked["keys_replaced"], true);
    pipeline.refuses(&second, Pipeline::REFERENCE, &fingerprint, "revoked");
}

#[test]
fn service_account_read_refuses_an_expired_grant_while_a_live_one_still_reads() {
    let server = Server::start();
    let pipeline = Pipeline::new(&server.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let live = pipeline.grant("Work:view", "1h");
    let brief = pipeline.grant("Work:view", "15s");
    std::thread::sleep(Duration::from_secs(16));
    pipeline.refuses(&brief, Pipeline::REFERENCE, &fingerprint, "expired");
    pipeline.reads(&live, Pipeline::REFERENCE, &fingerprint);
}

#[test]
fn service_account_read_refuses_tampered_grants_and_needs_a_new_grant_after_key_rotation() {
    let backend_listen = free_addr();
    let proxy = TamperProxy::start(backend_listen.parse().unwrap());
    let _server = Server::start_with(&backend_listen, &proxy.url);
    let pipeline = Pipeline::new(&proxy.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let token = pipeline.grant("Work:view", "1h");
    pipeline.reads(&token, Pipeline::REFERENCE, &fingerprint);

    proxy.set_mode(TamperMode::FlipGrantSignature);
    pipeline.refuses(
        &token,
        Pipeline::REFERENCE,
        &fingerprint,
        "failed verification",
    );
    proxy.set_mode(TamperMode::PassThrough);

    let rotated = pipeline.issuer.json(
        &["--password-stdin", "account", "rotate-keys"],
        &format!(
            "{PASSWORD}\n{}\n",
            pipeline.issuer_kit["recovery_key"].as_str().unwrap()
        ),
    );
    assert_eq!(rotated["synced"], true, "{rotated}");
    pipeline.refuses(&token, Pipeline::REFERENCE, &fingerprint, "new grant");

    let fingerprint = pipeline.issuer_fingerprint();
    let token = pipeline.grant("Work:edit", "1h");
    pipeline.reads(&token, Pipeline::REFERENCE, &fingerprint);
}

#[test]
fn service_account_write_changes_one_field_at_the_owners_next_sync() {
    const WRITTEN: &str = "canary-written-token-5d2e";
    let server = Server::start();
    let pipeline = Pipeline::new(&server.url);
    let fingerprint = pipeline.issuer_fingerprint();
    let owner_reads = || {
        let args = ["read", Pipeline::REFERENCE];
        pipeline.issuer.with_password(&args)
    };
    let refused = |output: Output, why: &str| {
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(stderr.contains(why), "{stderr}");
        assert!(!stderr.contains(WRITTEN), "{stderr}");
        pipeline.assert_quiet(&stderr);
    };

    let view = pipeline.grant("Work:view", "1h");
    refused(
        pipeline.write(&view, Pipeline::REFERENCE, &fingerprint, WRITTEN),
        "only allows reading",
    );
    pipeline.revoke(&view, &[]);

    let token = pipeline.grant("Work:edit", "1h");
    let fingerprint = pipeline.issuer_fingerprint();
    for (reference, why) in [
        ("obsidian://Secret/Root/password", "in the scope"),
        ("obsidian://Work/Missing/password", "not found"),
        ("obsidian://Work/Deploy/missing", "not found"),
    ] {
        refused(
            pipeline.write(&token, reference, &fingerprint, WRITTEN),
            why,
        );
    }
    let first = pipeline.write(&token, Pipeline::REFERENCE, &fingerprint, "first try");
    assert!(first.status.success());
    let sent = pipeline.write(&token, Pipeline::REFERENCE, &fingerprint, WRITTEN);
    let shown = [sent.stdout, sent.stderr].concat();
    let shown = String::from_utf8(shown).unwrap();
    assert!(sent.status.success(), "{shown}");
    assert!(shown.contains("syncs next"), "{shown}");
    assert!(!shown.contains(WRITTEN), "{shown}");
    assert_eq!(owner_reads(), Pipeline::DEPLOY_TOKEN);
    pipeline.issuer.with_password(&["sync"]);
    assert_eq!(owner_reads(), WRITTEN);
    let read = pipeline.read(&token, Pipeline::REFERENCE, &fingerprint);
    assert_eq!(String::from_utf8(read.stdout).unwrap(), WRITTEN);

    pipeline.revoke(&token, &[]);
    refused(
        pipeline.write(&token, Pipeline::REFERENCE, &fingerprint, WRITTEN),
        "revoked",
    );
    let log = std::fs::read_to_string(server.dir.with_extension("log")).unwrap();
    pipeline.assert_quiet(&log);
    assert!(!log.contains(WRITTEN));
}
