use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use obsidian_model::{Field, ItemKind};
use obsidian_ssh::{
    AgentHandler, AgentIdentity, SignRequest, SshError, UnixAgentConfig, UnixAgentHandle,
    UnixAgentServer, public_identity,
};
use obsidian_vault::{AccountCredential, ItemId, VaultId, VaultStore};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime};
use zeroize::Zeroizing;

use super::Session;
use super::account::parse_secret_key;
use super::settings;
use super::ssh_approval::{
    RequesterIdentity, SshApprovalError, SshApprovalInput, SshApprovalSummary, SshReauthCredential,
};
use crate::error::{AppError, AppResult};

pub const APPROVAL_EVENT: &str = "ssh-approval-requested";
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const SOCKET_DIR: &str = "obsidian";
const SOCKET_NAME: &str = "ssh-agent.sock";
const WAIT_SLICE: Duration = Duration::from_millis(100);

pub trait AgentHost: Clone + Send + Sync + 'static {
    fn session(&self) -> &Session;
    fn announce(&self, summary: &SshApprovalSummary);
}

impl<R: Runtime> AgentHost for AppHandle<R> {
    fn session(&self) -> &Session {
        self.state::<Session>().inner()
    }

    fn announce(&self, summary: &SshApprovalSummary) {
        let _ = self.emit(APPROVAL_EVENT, summary);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentStatus {
    pub enabled: bool,
    pub socket: Option<String>,
}

struct Running {
    handle: UnixAgentHandle,
    stopped: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct AgentState {
    running: Mutex<Option<Running>>,
    waiters: Mutex<HashMap<String, SyncSender<Vec<u8>>>>,
}

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl AgentState {
    pub fn stop(&self) {
        let mut slot = hold(&self.running);
        let running = slot.take();
        if let Some(running) = &running {
            running.stopped.store(true, Ordering::SeqCst);
            let _ = std::fs::remove_file(running.handle.socket_path());
        }
        drop(slot);
        hold(&self.waiters).clear();
        if let Some(running) = running {
            std::thread::spawn(move || running.handle.shutdown());
        }
    }

    fn socket(&self) -> Option<PathBuf> {
        hold(&self.running)
            .as_ref()
            .map(|running| running.handle.socket_path().to_path_buf())
    }
}

#[cfg(target_os = "macos")]
const RUNTIME_DIR_VARIABLE: &str = "TMPDIR";
#[cfg(not(target_os = "macos"))]
const RUNTIME_DIR_VARIABLE: &str = "XDG_RUNTIME_DIR";

pub fn runtime_dir() -> Option<PathBuf> {
    std::env::var_os(RUNTIME_DIR_VARIABLE).map(PathBuf::from)
}

pub fn status(session: &Session) -> SshAgentStatus {
    SshAgentStatus {
        enabled: settings::load(&session.dir).ssh_agent,
        socket: session
            .ssh_agent
            .socket()
            .map(|path| path.display().to_string()),
    }
}

pub fn resume<H: AgentHost>(
    host: &H,
    runtime_dir: Option<&Path>,
    approval_timeout: Duration,
) -> AppResult<Option<PathBuf>> {
    let session = host.session();
    if !settings::load(&session.dir).ssh_agent || !session.is_unlocked() {
        return Ok(None);
    }
    launch(host, runtime_dir, approval_timeout).map(Some)
}

pub fn set_enabled<H: AgentHost>(
    host: &H,
    enabled: bool,
    runtime_dir: Option<&Path>,
    approval_timeout: Duration,
) -> AppResult<SshAgentStatus> {
    let session = host.session();
    if enabled && session.is_unlocked() {
        launch(host, runtime_dir, approval_timeout)?;
    }
    if !enabled {
        session.ssh_agent.stop();
    }
    settings::save(
        &session.dir,
        settings::Settings {
            ssh_agent: enabled,
            ..settings::load(&session.dir)
        },
    )?;
    Ok(status(session))
}

fn launch<H: AgentHost>(
    host: &H,
    runtime_dir: Option<&Path>,
    approval_timeout: Duration,
) -> AppResult<PathBuf> {
    let session = host.session();
    let mut running = hold(&session.ssh_agent.running);
    if let Some(current) = running.as_ref() {
        return Ok(current.handle.socket_path().to_path_buf());
    }
    let generation = session.unlocked_generation().ok_or(AppError::Locked)?;
    let runtime_dir = runtime_dir.ok_or_else(|| {
        AppError::Invalid(format!(
            "{RUNTIME_DIR_VARIABLE} is not set, so the SSH agent cannot start"
        ))
    })?;
    let socket = socket_path(runtime_dir, rustix::process::geteuid().as_raw())?;
    let server = UnixAgentServer::bind(&socket, UnixAgentConfig::default())
        .map_err(|error| AppError::Invalid(error.to_string()))?;
    let stopped = Arc::new(AtomicBool::new(false));
    let handle = server.spawn(VaultAgent {
        host: host.clone(),
        generation,
        stopped: Arc::clone(&stopped),
        approval_timeout,
    })?;
    if session.unlocked_generation() != Some(generation) {
        stopped.store(true, Ordering::SeqCst);
        handle.shutdown();
        return Err(AppError::Locked);
    }
    let path = handle.socket_path().to_path_buf();
    *running = Some(Running { handle, stopped });
    Ok(path)
}

fn socket_path(runtime_dir: &Path, uid: u32) -> AppResult<PathBuf> {
    let refused = || {
        AppError::Invalid(
            "the runtime directory for the SSH agent is not private to this user".to_owned(),
        )
    };
    if !runtime_dir.is_absolute() {
        return Err(refused());
    }
    let metadata = std::fs::symlink_metadata(runtime_dir).map_err(|_| refused())?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(refused());
    }
    Ok(runtime_dir.join(SOCKET_DIR).join(SOCKET_NAME))
}

pub fn approve(
    session: &Session,
    request_id: &str,
    password: &str,
    typed_key: Option<&str>,
) -> AppResult<()> {
    let waiter = hold(&session.ssh_agent.waiters).remove(request_id);
    let signature = match VaultStore::account_id(&session.store_path())? {
        None => session.approve_and_sign_ssh_request(
            request_id,
            SshReauthCredential::LocalPassword(password.as_bytes()),
        ),
        Some(account) => {
            let text = match typed_key {
                Some(typed) => Zeroizing::new(typed.to_owned()),
                None => {
                    session
                        .secret_keys()
                        .load()
                        .ok_or(AppError::NeedsSecretKey)?
                        .0
                }
            };
            let secret_key = parse_secret_key(&text, account, typed_key.is_some())?;
            session.approve_and_sign_ssh_request(
                request_id,
                SshReauthCredential::Account(AccountCredential {
                    secret_key: &secret_key,
                    password,
                }),
            )
        }
    }
    .map_err(approval_error)?;
    if let Some(waiter) = waiter {
        let _ = waiter.try_send(signature);
    }
    Ok(())
}

pub fn deny(session: &Session, request_id: &str) -> AppResult<()> {
    let result = session.deny_ssh_request(request_id).map_err(approval_error);
    hold(&session.ssh_agent.waiters).remove(request_id);
    result
}

fn approval_error(error: SshApprovalError) -> AppError {
    match error {
        SshApprovalError::Locked => AppError::Locked,
        SshApprovalError::ReauthenticationFailed => AppError::WrongPassword,
        other => AppError::Invalid(other.to_string()),
    }
}

struct AgentKey {
    vault: VaultId,
    item: ItemId,
    name: String,
    blob: Vec<u8>,
    fingerprint: String,
}

fn agent_keys(session: &Session) -> AppResult<Vec<AgentKey>> {
    session.with(|open| {
        let mut keys: Vec<AgentKey> = Vec::new();
        for (vault, _) in open.store.vaults() {
            for (item, record) in open.store.items(vault)? {
                let entry = record.item();
                if *entry.kind() != ItemKind::SshKey {
                    continue;
                }
                let Some(Ok((blob, fingerprint))) = entry
                    .field("public-key")
                    .and_then(Field::as_text)
                    .map(public_identity)
                else {
                    continue;
                };
                if keys.iter().any(|key| key.blob == blob) {
                    continue;
                }
                keys.push(AgentKey {
                    vault,
                    item,
                    name: entry.title().to_owned(),
                    blob,
                    fingerprint,
                });
            }
        }
        Ok(keys)
    })
}

#[derive(Clone)]
struct VaultAgent<H> {
    host: H,
    generation: u64,
    stopped: Arc<AtomicBool>,
    approval_timeout: Duration,
}

impl<H: AgentHost> VaultAgent<H> {
    fn live(&self) -> bool {
        !self.stopped.load(Ordering::SeqCst)
            && self.host.session().unlocked_generation() == Some(self.generation)
    }

    fn await_signature(&self, receiver: &Receiver<Vec<u8>>, deadline: Instant) -> Option<Vec<u8>> {
        loop {
            if !self.live() {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match receiver.recv_timeout(remaining.min(WAIT_SLICE)) {
                Ok(signature) => return Some(signature),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }
}

impl<H: AgentHost> AgentHandler for VaultAgent<H> {
    fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        if !self.live() {
            return Err(SshError::Denied);
        }
        let keys = agent_keys(self.host.session()).map_err(|_| SshError::Denied)?;
        Ok(keys
            .into_iter()
            .map(|key| AgentIdentity {
                key_blob: key.blob,
                comment: key.name,
            })
            .collect())
    }

    fn sign(&mut self, request: &SignRequest) -> Result<Vec<u8>, SshError> {
        if !self.live() {
            return Err(SshError::Denied);
        }
        let session = self.host.session();
        let key = agent_keys(session)
            .map_err(|_| SshError::Denied)?
            .into_iter()
            .find(|key| key.blob == request.key_blob)
            .ok_or(SshError::Denied)?;
        let deadline = Instant::now() + self.approval_timeout;
        let summary = session
            .create_ssh_approval(SshApprovalInput {
                vault_id: key.vault,
                key_item_id: key.item,
                public_key_fingerprint: key.fingerprint,
                public_key_identity: key.blob,
                signing_payload: Zeroizing::new(request.data.clone()),
                signing_flags: request.flags.bits(),
                requester: RequesterIdentity::Unknown,
                deadline,
            })
            .map_err(|_| SshError::Denied)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        hold(&session.ssh_agent.waiters).insert(summary.request_id.clone(), sender);
        self.host.announce(&summary);
        let signature = self.await_signature(&receiver, deadline);
        hold(&session.ssh_agent.waiters).remove(&summary.request_id);
        if signature.is_none() {
            let _ = session.withdraw_ssh_request(&summary.request_id);
        }
        signature.ok_or(SshError::Denied)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::Command;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use obsidian_model::{Field, FieldKind, Item, ItemKind};
    use obsidian_ssh::{AgentRequest, AgentResponse, NewKey, SshKey};
    use tempfile::TempDir;

    use super::{
        AgentHost, SshApprovalSummary, approve, deny, resume, set_enabled, socket_path, status,
    };
    use crate::error::AppError;
    use crate::vault::Session;
    use crate::vault::testing::{PASSWORD, Scratch};

    #[derive(Clone)]
    struct TestHost {
        scratch: Arc<Scratch>,
        announced: Arc<Mutex<Sender<SshApprovalSummary>>>,
    }

    impl AgentHost for TestHost {
        fn session(&self) -> &Session {
            &self.scratch.session
        }

        fn announce(&self, summary: &SshApprovalSummary) {
            let _ = self.announced.lock().unwrap().send(summary.clone());
        }
    }

    struct Fixture {
        host: TestHost,
        announced: Receiver<SshApprovalSummary>,
        runtime: TempDir,
        key: SshKey,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let scratch = Scratch::new(name);
            scratch
                .session
                .create_account(PASSWORD, None, None)
                .unwrap();
            scratch.session.confirm_kit(false).unwrap();
            let key = SshKey::generate(NewKey::Ed25519, "agent-test").unwrap();
            scratch
                .session
                .with(|open| {
                    let vault = open.store.personal_vault();
                    let mut item = Item::new(ItemKind::SshKey, "Work SSH Key")?;
                    item.push(Field::text(
                        "private-key",
                        FieldKind::Hidden,
                        key.private_openssh_unencrypted().unwrap().as_str(),
                    )?)?;
                    item.push(Field::text(
                        "public-key",
                        FieldKind::Multiline,
                        &key.public_openssh().unwrap(),
                    )?)?;
                    item.push(Field::text(
                        "fingerprint",
                        FieldKind::Text,
                        &key.fingerprint(),
                    )?)?;
                    open.store.add_item(vault, item)?;
                    Ok(())
                })
                .unwrap();
            let runtime = TempDir::new().unwrap();
            fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let (sender, announced) = mpsc::channel();
            Self {
                host: TestHost {
                    scratch: Arc::new(scratch),
                    announced: Arc::new(Mutex::new(sender)),
                },
                announced,
                runtime,
                key,
            }
        }

        fn session(&self) -> &Session {
            self.host.session()
        }

        fn enable(&self, timeout: Duration) -> std::path::PathBuf {
            let state = set_enabled(&self.host, true, Some(self.runtime.path()), timeout).unwrap();
            assert!(state.enabled);
            std::path::PathBuf::from(state.socket.unwrap())
        }
    }

    fn exchange(socket: &Path, request: &AgentRequest) -> AgentResponse {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(&request.encode_frame().unwrap()).unwrap();
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).unwrap();
        let mut payload = vec![0u8; u32::from_be_bytes(header) as usize];
        stream.read_exact(&mut payload).unwrap();
        AgentResponse::decode_payload(&payload).unwrap()
    }

    #[test]
    fn the_agent_is_off_by_default() {
        let fixture = Fixture::new("ssh-agent-off");
        let started = resume(
            &fixture.host,
            Some(fixture.runtime.path()),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(started, None);
        assert_eq!(status(fixture.session()).socket, None);
        assert!(!status(fixture.session()).enabled);
        assert!(!fixture.runtime.path().join("obsidian").exists());
    }

    #[test]
    fn the_socket_is_private_and_lists_identities_only_while_unlocked() {
        let fixture = Fixture::new("ssh-agent-list");
        let socket = fixture.enable(Duration::from_secs(5));
        assert_eq!(
            socket,
            fixture.runtime.path().join("obsidian/ssh-agent.sock")
        );
        let socket_meta = fs::symlink_metadata(&socket).unwrap();
        assert!(socket_meta.file_type().is_socket());
        assert_eq!(socket_meta.permissions().mode() & 0o777, 0o600);
        let dir_meta = fs::symlink_metadata(socket.parent().unwrap()).unwrap();
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

        match exchange(&socket, &AgentRequest::RequestIdentities) {
            AgentResponse::Identities(identities) => {
                assert_eq!(identities.len(), 1);
                assert_eq!(
                    identities[0].key_blob,
                    fixture.key.public_key_blob().unwrap()
                );
                assert_eq!(identities[0].comment, "Work SSH Key");
            }
            other => panic!("expected identities, got {other:?}"),
        }

        assert!(fixture.session().lock());
        assert!(!socket.exists());
        assert!(UnixStream::connect(&socket).is_err());
        assert_eq!(status(fixture.session()).socket, None);
        assert!(status(fixture.session()).enabled);

        fixture.session().unlock(PASSWORD, None).unwrap();
        let resumed = resume(
            &fixture.host,
            Some(fixture.runtime.path()),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(resumed, Some(socket.clone()));
        assert!(matches!(
            exchange(&socket, &AgentRequest::RequestIdentities),
            AgentResponse::Identities(_)
        ));

        set_enabled(
            &fixture.host,
            false,
            Some(fixture.runtime.path()),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(!socket.exists());
    }

    #[test]
    fn runtime_directories_not_private_to_the_user_are_refused() {
        let runtime = TempDir::new().unwrap();
        fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        assert!(socket_path(runtime.path(), uid).is_ok());
        assert!(matches!(
            socket_path(runtime.path(), uid.wrapping_add(1)),
            Err(AppError::Invalid(_))
        ));
        fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            socket_path(runtime.path(), uid),
            Err(AppError::Invalid(_))
        ));
        assert!(socket_path(Path::new("relative"), uid).is_err());

        let fixture = Fixture::new("ssh-agent-refused");
        fs::set_permissions(fixture.runtime.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            set_enabled(
                &fixture.host,
                true,
                Some(fixture.runtime.path()),
                Duration::from_secs(5)
            )
            .is_err()
        );
        assert!(!status(fixture.session()).enabled);
        assert!(set_enabled(&fixture.host, true, None, Duration::from_secs(5)).is_err());
    }

    #[test]
    fn a_sign_request_without_approval_times_out_with_failure() {
        let fixture = Fixture::new("ssh-agent-timeout");
        let socket = fixture.enable(Duration::from_millis(300));
        let request = AgentRequest::Sign(obsidian_ssh::SignRequest {
            key_blob: fixture.key.public_key_blob().unwrap(),
            data: b"unapproved".to_vec(),
            flags: obsidian_ssh::SignFlags::Default,
        });
        assert_eq!(exchange(&socket, &request), AgentResponse::Failure);
        let summary = fixture.announced.try_recv().unwrap();
        assert_eq!(summary.key_name, "Work SSH Key");
        assert_eq!(summary.requester_label, "Unknown requester");
        assert_eq!(fixture.session().pending_ssh_approval_count(), 0);
        assert!(approve(fixture.session(), &summary.request_id, PASSWORD, None).is_err());
        fixture.session().lock();
    }

    #[test]
    fn a_locked_vault_fails_a_waiting_sign_request_and_removes_the_socket() {
        let fixture = Fixture::new("ssh-agent-lock");
        let socket = fixture.enable(Duration::from_secs(30));
        let request = AgentRequest::Sign(obsidian_ssh::SignRequest {
            key_blob: fixture.key.public_key_blob().unwrap(),
            data: b"locked".to_vec(),
            flags: obsidian_ssh::SignFlags::Default,
        });
        let client = {
            let socket = socket.clone();
            std::thread::spawn(move || exchange(&socket, &request))
        };
        let summary = fixture
            .announced
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(fixture.session().lock());
        assert!(!socket.exists());
        assert_eq!(fixture.session().pending_ssh_approval_count(), 0);
        let response = client.join();
        assert!(!matches!(response, Ok(AgentResponse::SignResponse(_))));
        assert!(approve(fixture.session(), &summary.request_id, PASSWORD, None).is_err());
    }

    #[test]
    fn identities_are_listed_while_another_client_waits_for_approval() {
        let fixture = Fixture::new("ssh-agent-concurrent");
        let socket = fixture.enable(Duration::from_secs(30));
        let request = AgentRequest::Sign(obsidian_ssh::SignRequest {
            key_blob: fixture.key.public_key_blob().unwrap(),
            data: b"waiting".to_vec(),
            flags: obsidian_ssh::SignFlags::Default,
        });
        let waiting = {
            let socket = socket.clone();
            std::thread::spawn(move || exchange(&socket, &request))
        };
        let summary = fixture
            .announced
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let started = Instant::now();
        let AgentResponse::Identities(identities) =
            exchange(&socket, &AgentRequest::RequestIdentities)
        else {
            panic!("expected identities while a sign request waits");
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(identities.len(), 1);
        deny(fixture.session(), &summary.request_id).unwrap();
        assert!(fixture.session().lock());
        assert!(!matches!(
            waiting.join(),
            Ok(AgentResponse::SignResponse(_))
        ));
    }

    #[test]
    fn an_approved_request_returns_a_signature_that_ssh_keygen_verifies() {
        let fixture = Fixture::new("ssh-agent-approve");
        let socket = fixture.enable(Duration::from_secs(30));
        let dir = TempDir::new().unwrap();
        let public = dir.path().join("key.pub");
        fs::write(
            &public,
            format!("{}\n", fixture.key.public_openssh().unwrap()),
        )
        .unwrap();
        let message = dir.path().join("message");
        fs::write(&message, b"obsidian desktop agent").unwrap();
        let allowed = dir.path().join("allowed_signers");
        fs::write(
            &allowed,
            format!(
                "test@obsidian.invalid {}\n",
                fixture.key.canonical_public_openssh().unwrap()
            ),
        )
        .unwrap();

        let signer = {
            let (socket, public, message) = (socket.clone(), public.clone(), message.clone());
            std::thread::spawn(move || {
                Command::new("ssh-keygen")
                    .args(["-Y", "sign", "-n", "file", "-f"])
                    .arg(&public)
                    .arg(&message)
                    .env("SSH_AUTH_SOCK", &socket)
                    .output()
                    .expect("ssh-keygen from OpenSSH must be installed")
            })
        };
        let summary = fixture
            .announced
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        assert!(matches!(
            approve(
                fixture.session(),
                &summary.request_id,
                "wrong password",
                None
            ),
            Err(AppError::WrongPassword)
        ));
        let denied = signer.join().unwrap();
        assert!(!denied.status.success());

        let signer = {
            let (socket, public, message) = (socket.clone(), public.clone(), message.clone());
            std::thread::spawn(move || {
                Command::new("ssh-keygen")
                    .args(["-Y", "sign", "-n", "file", "-f"])
                    .arg(&public)
                    .arg(&message)
                    .env("SSH_AUTH_SOCK", &socket)
                    .output()
                    .unwrap()
            })
        };
        let summary = fixture
            .announced
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        approve(fixture.session(), &summary.request_id, PASSWORD, None).unwrap();
        let signed = signer.join().unwrap();
        assert!(
            signed.status.success(),
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&signed.stderr)
        );

        let verified = Command::new("ssh-keygen")
            .args([
                "-Y",
                "verify",
                "-I",
                "test@obsidian.invalid",
                "-n",
                "file",
                "-f",
            ])
            .arg(&allowed)
            .arg("-s")
            .arg(dir.path().join("message.sig"))
            .stdin(fs::File::open(&message).unwrap())
            .output()
            .unwrap();
        assert!(
            verified.status.success(),
            "ssh-keygen -Y verify failed: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
        fixture.session().lock();
        assert!(!socket.exists());
    }

    #[test]
    fn git_tags_are_signed_only_after_desktop_approval() {
        let fixture = Fixture::new("ssh-agent-git-tag");
        let socket = fixture.enable(Duration::from_secs(30));
        let dir = TempDir::new().unwrap();
        let repo = dir.path().join("repo");
        let home = dir.path().join("home");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&home).unwrap();
        let allowed = dir.path().join("allowed_signers");
        let public = fixture.key.canonical_public_openssh().unwrap();
        fs::write(&allowed, format!("test@obsidian.invalid {public}\n")).unwrap();
        let signing_key = format!("key::{public}");

        let git = {
            let (repo, home, socket) = (repo.clone(), home.clone(), socket.clone());
            move |args: &[&str]| {
                Command::new("git")
                    .current_dir(&repo)
                    .args(args)
                    .env("HOME", &home)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_SYSTEM", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("SSH_AUTH_SOCK", &socket)
                    .output()
                    .expect("git must be installed")
            }
        };
        for args in [
            vec!["init", "-q", "-b", "main"],
            vec!["config", "user.name", "Test User"],
            vec!["config", "user.email", "test@obsidian.invalid"],
            vec!["config", "gpg.format", "ssh"],
            vec!["config", "user.signingkey", signing_key.as_str()],
            vec![
                "config",
                "gpg.ssh.allowedSignersFile",
                allowed.to_str().unwrap(),
            ],
            vec!["commit", "--no-gpg-sign", "--allow-empty", "-m", "init"],
        ] {
            let output = git(&args);
            assert!(
                output.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let tagger = {
            let git = git.clone();
            std::thread::spawn(move || git(&["tag", "-s", "v0.1.0", "-m", "approved"]))
        };
        let summary = fixture
            .announced
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        assert_eq!(summary.key_name, "Work SSH Key");
        approve(fixture.session(), &summary.request_id, PASSWORD, None).unwrap();
        let tagged = tagger.join().unwrap();
        assert!(
            tagged.status.success(),
            "git tag -s failed: {}",
            String::from_utf8_lossy(&tagged.stderr)
        );
        let verified = git(&["tag", "-v", "v0.1.0"]);
        assert!(
            verified.status.success(),
            "git tag -v failed: {}",
            String::from_utf8_lossy(&verified.stderr)
        );

        let tagger = {
            let git = git.clone();
            std::thread::spawn(move || git(&["tag", "-s", "v0.2.0", "-m", "denied"]))
        };
        let summary = fixture
            .announced
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        deny(fixture.session(), &summary.request_id).unwrap();
        let denied = tagger.join().unwrap();
        assert!(!git(&["tag", "-v", "v0.2.0"]).status.success());
        let object = git(&["cat-file", "-p", "refs/tags/v0.2.0"]).stdout;
        assert!(!String::from_utf8_lossy(&object).contains("SSH SIGNATURE"));
        if !denied.status.success() {
            assert!(
                !git(&["show-ref", "--verify", "--quiet", "refs/tags/v0.2.0"])
                    .status
                    .success()
            );
        }
        assert_eq!(fixture.session().pending_ssh_approval_count(), 0);
        fixture.session().lock();
        assert!(!socket.exists());
    }
}
