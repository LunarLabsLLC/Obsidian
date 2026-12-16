#![cfg(unix)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use obsidian_ssh::agent::{
    AgentHandler, AgentIdentity, AgentRequest, AgentResponse, SSH_AGENTC_SIGN_REQUEST, SignRequest,
    UnixAgentConfig, UnixAgentError, UnixAgentServer, frame_payload, read_frame_payload,
};
use obsidian_ssh::{NewKey, SignFlags, SshError, SshKey};
use tempfile::TempDir;

fn shared_rsa_3072() -> &'static SshKey {
    static KEY: OnceLock<SshKey> = OnceLock::new();
    KEY.get_or_init(|| SshKey::generate(NewKey::Rsa3072, "unix-agent-rsa").unwrap())
}

#[derive(Clone)]
struct SharedState {
    approve: Arc<AtomicBool>,
    identity_calls: Arc<AtomicUsize>,
    sign_calls: Arc<AtomicUsize>,
}

impl SharedState {
    fn new(approve: bool) -> Self {
        Self {
            approve: Arc::new(AtomicBool::new(approve)),
            identity_calls: Arc::new(AtomicUsize::new(0)),
            sign_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct TestAgentHandler {
    keys: Vec<SshKey>,
    state: SharedState,
}

impl TestAgentHandler {
    fn new(keys: Vec<SshKey>, state: SharedState) -> Self {
        Self { keys, state }
    }
}

impl Clone for TestAgentHandler {
    fn clone(&self) -> Self {
        Self {
            keys: self.keys.iter().map(clone_key).collect(),
            state: self.state.clone(),
        }
    }
}

impl AgentHandler for TestAgentHandler {
    fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        self.state.identity_calls.fetch_add(1, Ordering::SeqCst);
        self.keys.iter().map(AgentIdentity::from_key).collect()
    }

    fn sign(&mut self, request: &SignRequest) -> Result<Vec<u8>, SshError> {
        self.state.sign_calls.fetch_add(1, Ordering::SeqCst);
        let key = self
            .keys
            .iter()
            .find(|candidate| {
                candidate
                    .public_key_blob()
                    .map(|blob| blob == request.key_blob)
                    .unwrap_or(false)
            })
            .ok_or(SshError::PublicKeyMismatch)?;
        key.check_sign_request(&request.key_blob, request.flags.bits())?;
        if !self.state.approve.load(Ordering::SeqCst) {
            return Err(SshError::Denied);
        }
        key.sign(&request.key_blob, &request.data, request.flags.bits())
    }
}

fn clone_key(key: &SshKey) -> SshKey {
    let encoded = key.private_openssh_unencrypted().unwrap();
    SshKey::import(&encoded, None).unwrap()
}

fn round_trip_frame(stream: &mut UnixStream, frame: &[u8]) -> AgentResponse {
    stream.write_all(frame).unwrap();
    stream.flush().unwrap();
    let payload = read_frame_payload(stream).unwrap().unwrap();
    AgentResponse::decode_payload(&payload).unwrap()
}

fn raw_sign_request_frame(key_blob: &[u8], data: &[u8], raw_flags: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(SSH_AGENTC_SIGN_REQUEST);
    payload.extend_from_slice(&(key_blob.len() as u32).to_be_bytes());
    payload.extend_from_slice(key_blob);
    payload.extend_from_slice(&(data.len() as u32).to_be_bytes());
    payload.extend_from_slice(data);
    payload.extend_from_slice(&raw_flags.to_be_bytes());
    frame_payload(&payload).unwrap()
}

fn wait_until_closed(stream: &mut UnixStream, max_wait: Duration) {
    stream.set_read_timeout(Some(max_wait)).unwrap();
    let mut buf = [0u8; 8];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected server to close connection, got {other:?}"),
    }
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn socket_permissions_directory_creation_and_clean_shutdown_removal() {
    let dir = TempDir::new().unwrap();
    let nested_dir = dir.path().join("agent-dir");
    let socket_path = nested_dir.join("ssh-agent.sock");

    let server = UnixAgentServer::bind(&socket_path, UnixAgentConfig::default()).unwrap();
    let dir_mode = fs::symlink_metadata(&nested_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = fs::symlink_metadata(&socket_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    let in_use = UnixAgentServer::bind(&socket_path, UnixAgentConfig::default());
    assert!(matches!(in_use, Err(UnixAgentError::SocketInUse)));

    let state = SharedState::new(true);
    let handle = server
        .spawn(TestAgentHandler::new(Vec::new(), state))
        .unwrap();
    assert!(socket_path.exists());
    handle.shutdown();
    assert!(!socket_path.exists());

    let drop_only = UnixAgentServer::bind(&socket_path, UnixAgentConfig::default()).unwrap();
    assert!(socket_path.exists());
    drop(drop_only);
    assert!(!socket_path.exists());

    let stale_listener = UnixListener::bind(&socket_path).unwrap();
    drop(stale_listener);
    assert!(socket_path.exists());
    let recovered = UnixAgentServer::bind(&socket_path, UnixAgentConfig::default()).unwrap();
    let handle = recovered
        .spawn(TestAgentHandler::new(Vec::new(), SharedState::new(true)))
        .unwrap();
    drop(handle);
    assert!(!socket_path.exists());
}

#[test]
fn symlinks_insecure_directories_and_invalid_inputs_are_refused() {
    let dir = TempDir::new().unwrap();

    for bad_config in [
        UnixAgentConfig {
            io_timeout: Duration::ZERO,
            max_connections: 4,
        },
        UnixAgentConfig {
            io_timeout: Duration::MAX,
            max_connections: 4,
        },
        UnixAgentConfig {
            io_timeout: Duration::from_secs(1),
            max_connections: 0,
        },
    ] {
        let err = UnixAgentServer::bind(dir.path().join("bad-cfg.sock"), bad_config);
        assert!(matches!(err, Err(UnixAgentError::InvalidConfig)));
    }

    for bad_path in [
        Path::new(""),
        Path::new("bare.sock"),
        &dir.path().join("../escape.sock"),
    ] {
        let err = UnixAgentServer::bind(bad_path, UnixAgentConfig::default());
        assert!(matches!(err, Err(UnixAgentError::InvalidSocketPath)));
    }

    let real_parent = dir.path().join("real-parent");
    fs::create_dir(&real_parent).unwrap();
    fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
    let linked_parent = dir.path().join("linked-parent");
    symlink(&real_parent, &linked_parent).unwrap();
    let err = UnixAgentServer::bind(linked_parent.join("agent.sock"), UnixAgentConfig::default());
    assert!(matches!(err, Err(UnixAgentError::SymlinkPath)));

    let private_parent = dir.path().join("private-parent");
    fs::create_dir(&private_parent).unwrap();
    fs::set_permissions(&private_parent, fs::Permissions::from_mode(0o700)).unwrap();

    let target_file = dir.path().join("target.txt");
    fs::write(&target_file, b"keep-me").unwrap();
    let linked_socket = private_parent.join("linked.sock");
    symlink(&target_file, &linked_socket).unwrap();
    let err = UnixAgentServer::bind(&linked_socket, UnixAgentConfig::default());
    assert!(matches!(err, Err(UnixAgentError::SymlinkPath)));
    assert_eq!(fs::read(&target_file).unwrap(), b"keep-me");

    let regular_file = private_parent.join("regular.sock");
    fs::write(&regular_file, b"do-not-delete").unwrap();
    let err = UnixAgentServer::bind(&regular_file, UnixAgentConfig::default());
    assert!(matches!(err, Err(UnixAgentError::NotASocket)));
    assert_eq!(fs::read(&regular_file).unwrap(), b"do-not-delete");

    for bad_mode in [0o750, 0o755, 0o770, 0o777, 0o701] {
        let loose_dir = dir.path().join(format!("mode-{bad_mode:o}"));
        fs::create_dir(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(bad_mode)).unwrap();
        let err = UnixAgentServer::bind(loose_dir.join("agent.sock"), UnixAgentConfig::default());
        assert!(
            matches!(err, Err(UnixAgentError::InsecureDirectory)),
            "mode {bad_mode:o} must be rejected"
        );
    }
}

#[test]
fn partial_and_silent_frames_timeout_without_invoking_handler() {
    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("agent").join("timeout.sock");
    let state = SharedState::new(true);
    let key = SshKey::generate(NewKey::Ed25519, "timeout-ed").unwrap();
    let server = UnixAgentServer::bind(
        &socket_path,
        UnixAgentConfig {
            io_timeout: Duration::from_millis(120),
            max_connections: 4,
        },
    )
    .unwrap();
    let handle = server
        .spawn(TestAgentHandler::new(vec![key], state.clone()))
        .unwrap();

    let mut silent = UnixStream::connect(handle.socket_path()).unwrap();
    let started = Instant::now();
    wait_until_closed(&mut silent, Duration::from_secs(2));
    assert!(started.elapsed() >= Duration::from_millis(100));

    let mut partial_header = UnixStream::connect(handle.socket_path()).unwrap();
    partial_header.write_all(&[0, 0, 0]).unwrap();
    wait_until_closed(&mut partial_header, Duration::from_secs(2));

    let mut partial_payload = UnixStream::connect(handle.socket_path()).unwrap();
    partial_payload
        .write_all(&[0, 0, 0, 32, SSH_AGENTC_SIGN_REQUEST, 0, 0])
        .unwrap();
    wait_until_closed(&mut partial_payload, Duration::from_secs(2));

    handle.shutdown();
    assert_eq!(state.identity_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.sign_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn unsupported_opcodes_and_denials_return_failure_without_breaking_session() {
    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("agent").join("protocol.sock");
    let ed = SshKey::generate(NewKey::Ed25519, "session-ed").unwrap();
    let ed_blob = ed.public_key_blob().unwrap();
    let ed_identity = AgentIdentity::from_key(&ed).unwrap();
    let state = SharedState::new(false);

    let server = UnixAgentServer::bind(
        &socket_path,
        UnixAgentConfig {
            io_timeout: Duration::from_secs(2),
            max_connections: 4,
        },
    )
    .unwrap();
    let handle = server
        .spawn(TestAgentHandler::new(vec![clone_key(&ed)], state.clone()))
        .unwrap();

    let mut stream = UnixStream::connect(handle.socket_path()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    for unsupported_payload in [
        vec![17u8, 1, 2, 3],
        vec![19u8],
        vec![22u8, 0, 0, 0, 1, b'x'],
        vec![27u8, 0, 0, 0, 5, b'q', b'u', b'e', b'r', b'y'],
    ] {
        let frame = frame_payload(&unsupported_payload).unwrap();
        assert_eq!(
            round_trip_frame(&mut stream, &frame),
            AgentResponse::Failure
        );
    }

    let bad_flags = raw_sign_request_frame(&ed_blob, b"payload", 0x08);
    assert_eq!(
        round_trip_frame(&mut stream, &bad_flags),
        AgentResponse::Failure
    );
    assert_eq!(state.identity_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.sign_calls.load(Ordering::SeqCst), 0);

    let list_frame = AgentRequest::RequestIdentities.encode_frame().unwrap();
    assert_eq!(
        round_trip_frame(&mut stream, &list_frame),
        AgentResponse::Identities(vec![ed_identity])
    );
    assert_eq!(state.identity_calls.load(Ordering::SeqCst), 1);

    let sign_frame = AgentRequest::Sign(SignRequest {
        key_blob: ed_blob.clone(),
        data: b"denied-message".to_vec(),
        flags: SignFlags::Default,
    })
    .encode_frame()
    .unwrap();
    assert_eq!(
        round_trip_frame(&mut stream, &sign_frame),
        AgentResponse::Failure
    );
    assert_eq!(state.sign_calls.load(Ordering::SeqCst), 1);

    state.approve.store(true, Ordering::SeqCst);
    let expected_sig = ed.sign(&ed_blob, b"approved-message", 0).unwrap();
    let approved_frame = AgentRequest::Sign(SignRequest {
        key_blob: ed_blob,
        data: b"approved-message".to_vec(),
        flags: SignFlags::Default,
    })
    .encode_frame()
    .unwrap();
    assert_eq!(
        round_trip_frame(&mut stream, &approved_frame),
        AgentResponse::SignResponse(expected_sig)
    );
    assert_eq!(state.sign_calls.load(Ordering::SeqCst), 2);

    drop(stream);
    handle.shutdown();
}

#[test]
fn connection_cap_rejects_excess_clients_until_slots_free() {
    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("agent").join("cap.sock");
    let state = SharedState::new(true);

    let server = UnixAgentServer::bind(
        &socket_path,
        UnixAgentConfig {
            io_timeout: Duration::from_secs(2),
            max_connections: 2,
        },
    )
    .unwrap();
    let handle = server
        .spawn(TestAgentHandler::new(Vec::new(), state.clone()))
        .unwrap();

    let list_frame = AgentRequest::RequestIdentities.encode_frame().unwrap();
    let mut holder_one = UnixStream::connect(handle.socket_path()).unwrap();
    holder_one
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        round_trip_frame(&mut holder_one, &list_frame),
        AgentResponse::Identities(Vec::new())
    );

    let mut holder_two = UnixStream::connect(handle.socket_path()).unwrap();
    holder_two
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        round_trip_frame(&mut holder_two, &list_frame),
        AgentResponse::Identities(Vec::new())
    );
    assert_eq!(state.identity_calls.load(Ordering::SeqCst), 2);

    let mut overflow = UnixStream::connect(handle.socket_path()).unwrap();
    overflow
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let _ = overflow.write_all(&list_frame);
    wait_until_closed(&mut overflow, Duration::from_secs(2));
    assert_eq!(state.identity_calls.load(Ordering::SeqCst), 2);

    drop(holder_one);
    drop(holder_two);

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut client = UnixStream::connect(handle.socket_path()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        if client.write_all(&list_frame).is_ok()
            && let Ok(Some(payload)) = read_frame_payload(&mut client)
        {
            assert_eq!(
                AgentResponse::decode_payload(&payload).unwrap(),
                AgentResponse::Identities(Vec::new())
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connection slot did not free after holders closed"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(state.identity_calls.load(Ordering::SeqCst), 3);

    handle.shutdown();
}

#[test]
fn openssh_tools_and_git_tag_signing_interoperate_over_unix_socket() {
    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("agent").join("openssh.sock");
    let ed = SshKey::generate(NewKey::Ed25519, "unix-agent-ed").unwrap();
    let rsa = clone_key(shared_rsa_3072());
    let state = SharedState::new(true);

    let server = UnixAgentServer::bind(
        &socket_path,
        UnixAgentConfig {
            io_timeout: Duration::from_secs(5),
            max_connections: 8,
        },
    )
    .unwrap();
    let handle = server
        .spawn(TestAgentHandler::new(
            vec![clone_key(&ed), clone_key(&rsa)],
            state.clone(),
        ))
        .unwrap();

    let list_out = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", handle.socket_path())
        .output()
        .expect("ssh-add from OpenSSH must be installed");
    assert!(
        list_out.status.success(),
        "ssh-add -L failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let listed = String::from_utf8(list_out.stdout).unwrap();
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], ed.public_openssh().unwrap());
    assert_eq!(lines[1], rsa.public_openssh().unwrap());

    let remove_out = Command::new("ssh-add")
        .arg("-D")
        .env("SSH_AUTH_SOCK", handle.socket_path())
        .output()
        .unwrap();
    assert!(!remove_out.status.success());

    let list_after_refusal = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", handle.socket_path())
        .output()
        .unwrap();
    assert!(list_after_refusal.status.success());

    for (label, key) in [("ed25519", &ed), ("rsa3072", &rsa)] {
        let pub_file = dir.path().join(format!("{label}.pub"));
        fs::write(&pub_file, format!("{}\n", key.public_openssh().unwrap())).unwrap();
        let msg_file = dir.path().join(format!("{label}.msg"));
        fs::write(&msg_file, format!("obsidian unix socket {label}")).unwrap();
        let allowed = dir.path().join(format!("{label}.allowed_signers"));
        fs::write(
            &allowed,
            format!(
                "test@obsidian {}\n",
                key.canonical_public_openssh().unwrap()
            ),
        )
        .unwrap();

        let sign_out = Command::new("ssh-keygen")
            .args([
                "-Y",
                "sign",
                "-n",
                "file",
                "-f",
                path_str(&pub_file),
                path_str(&msg_file),
            ])
            .env("SSH_AUTH_SOCK", handle.socket_path())
            .output()
            .unwrap();
        assert!(
            sign_out.status.success(),
            "ssh-keygen -Y sign ({label}) failed: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );
        let sig_file = dir.path().join(format!("{label}.msg.sig"));
        assert!(sig_file.exists());

        let verify_out = Command::new("ssh-keygen")
            .args([
                "-Y",
                "verify",
                "-f",
                path_str(&allowed),
                "-I",
                "test@obsidian",
                "-n",
                "file",
                "-s",
                path_str(&sig_file),
            ])
            .stdin(fs::File::open(&msg_file).unwrap())
            .output()
            .unwrap();
        assert!(
            verify_out.status.success(),
            "ssh-keygen -Y verify ({label}) failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
    }

    state.approve.store(false, Ordering::SeqCst);
    let denied_msg = dir.path().join("denied.msg");
    fs::write(&denied_msg, b"should-not-sign").unwrap();
    let rsa_pub = dir.path().join("rsa3072.pub");
    let denied_out = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-n",
            "file",
            "-f",
            path_str(&rsa_pub),
            path_str(&denied_msg),
        ])
        .env("SSH_AUTH_SOCK", handle.socket_path())
        .output()
        .unwrap();
    assert!(!denied_out.status.success());
    assert!(!dir.path().join("denied.msg.sig").exists());

    state.approve.store(true, Ordering::SeqCst);
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let git_home = dir.path().join("git-home");
    fs::create_dir(&git_home).unwrap();
    let git_allowed = dir.path().join("git.allowed_signers");
    fs::write(
        &git_allowed,
        format!(
            "test@obsidian.invalid {}\n",
            ed.canonical_public_openssh().unwrap()
        ),
    )
    .unwrap();
    let signing_key = format!("key::{}", ed.canonical_public_openssh().unwrap());

    let run_git = |args: &[&str]| {
        Command::new("git")
            .current_dir(&repo)
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_COMMON_DIR")
            .env("HOME", &git_home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("SSH_AUTH_SOCK", handle.socket_path())
            .output()
            .expect("git must be installed")
    };

    assert!(run_git(&["init", "-q", "-b", "main"]).status.success());
    assert!(
        run_git(&["config", "user.name", "Test User"])
            .status
            .success()
    );
    assert!(
        run_git(&["config", "user.email", "test@obsidian.invalid"])
            .status
            .success()
    );
    assert!(run_git(&["config", "gpg.format", "ssh"]).status.success());
    assert!(
        run_git(&["config", "user.signingkey", &signing_key])
            .status
            .success()
    );
    assert!(
        run_git(&[
            "config",
            "gpg.ssh.allowedSignersFile",
            path_str(&git_allowed)
        ])
        .status
        .success()
    );
    let commit = run_git(&["commit", "--no-gpg-sign", "--allow-empty", "-m", "init"]);
    assert!(
        commit.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );

    let signed_tag = run_git(&["tag", "-s", "v0.1.0", "-m", "obsidian ssh tag"]);
    assert!(
        signed_tag.status.success(),
        "git tag -s failed: {}",
        String::from_utf8_lossy(&signed_tag.stderr)
    );
    let verify_tag = run_git(&["tag", "-v", "v0.1.0"]);
    assert!(
        verify_tag.status.success(),
        "git tag -v failed: {}",
        String::from_utf8_lossy(&verify_tag.stderr)
    );

    state.approve.store(false, Ordering::SeqCst);
    let before = state.sign_calls.load(Ordering::SeqCst);
    let denied_tag = run_git(&["tag", "-s", "v0.2.0", "-m", "denied tag"]);
    assert!(state.sign_calls.load(Ordering::SeqCst) > before);
    assert!(!run_git(&["tag", "-v", "v0.2.0"]).status.success());
    if denied_tag.status.success() {
        let object = run_git(&["cat-file", "-p", "refs/tags/v0.2.0"]);
        assert!(object.status.success());
        assert!(!String::from_utf8_lossy(&object.stdout).contains("SSH SIGNATURE"));
    } else {
        let list_tags = run_git(&["tag", "-l", "v0.2.0"]);
        assert!(list_tags.status.success());
        assert!(list_tags.stdout.is_empty());
    }

    handle.shutdown();
    assert!(!socket_path.exists());
}
