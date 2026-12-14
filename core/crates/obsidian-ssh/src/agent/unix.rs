use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_socket_timeout};

use super::dispatch::{AgentHandler, dispatch_request};
use super::error::AgentError;
use super::protocol::{AgentRequest, AgentResponse};
use super::wire::{read_frame_payload, write_frame};

pub const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_CONNECTIONS: usize = 16;

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);
const IO_POLL_SLICE: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixAgentConfig {
    pub io_timeout: Duration,
    pub max_connections: usize,
}

impl Default for UnixAgentConfig {
    fn default() -> Self {
        Self {
            io_timeout: DEFAULT_CLIENT_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UnixAgentError {
    #[error("the SSH agent configuration is invalid")]
    InvalidConfig,
    #[error("the SSH agent socket path is invalid")]
    InvalidSocketPath,
    #[error("the SSH agent socket directory or path is a symlink")]
    SymlinkPath,
    #[error("the SSH agent socket directory has insecure ownership or permissions")]
    InsecureDirectory,
    #[error("the SSH agent socket path exists and is not a Unix socket")]
    NotASocket,
    #[error("another SSH agent is already listening on the socket path")]
    SocketInUse,
    #[error("peer credential verification is unsupported on this platform")]
    UnsupportedPlatform,
    #[error(transparent)]
    Io(#[from] io::Error),
}

struct SocketIdentity {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl SocketIdentity {
    fn matches_on_disk(&self) -> bool {
        let Ok(metadata) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        !metadata.file_type().is_symlink()
            && metadata.file_type().is_socket()
            && metadata.dev() == self.dev
            && metadata.ino() == self.ino
    }
}

struct SocketGuard {
    identity: SocketIdentity,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if self.identity.matches_on_disk() {
            let _ = fs::remove_file(&self.identity.path);
        }
    }
}

pub struct UnixAgentServer {
    listener: UnixListener,
    guard: SocketGuard,
    config: UnixAgentConfig,
    allowed_uid: u32,
}

impl UnixAgentServer {
    pub fn bind(
        socket_path: impl AsRef<Path>,
        config: UnixAgentConfig,
    ) -> Result<Self, UnixAgentError> {
        ensure_supported_platform()?;
        if config.io_timeout.is_zero()
            || config.max_connections == 0
            || Instant::now().checked_add(config.io_timeout).is_none()
        {
            return Err(UnixAgentError::InvalidConfig);
        }

        let socket_path = socket_path.as_ref();
        let parent = validate_socket_path(socket_path)?;
        let own_uid = current_uid();
        ensure_private_directory(parent, own_uid)?;
        prepare_socket_path(socket_path, own_uid)?;

        let listener = UnixListener::bind(socket_path)?;
        let bound_meta = match fs::symlink_metadata(socket_path) {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = fs::remove_file(socket_path);
                return Err(UnixAgentError::Io(error));
            }
        };
        if bound_meta.file_type().is_symlink()
            || !bound_meta.file_type().is_socket()
            || bound_meta.uid() != own_uid
        {
            if !bound_meta.file_type().is_symlink() && bound_meta.file_type().is_socket() {
                let _ = fs::remove_file(socket_path);
            }
            return Err(UnixAgentError::NotASocket);
        }

        let guard = SocketGuard {
            identity: SocketIdentity {
                path: socket_path.to_path_buf(),
                dev: bound_meta.dev(),
                ino: bound_meta.ino(),
            },
        };

        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        let verified = fs::symlink_metadata(socket_path)?;
        if verified.file_type().is_symlink()
            || !verified.file_type().is_socket()
            || verified.uid() != own_uid
            || verified.dev() != guard.identity.dev
            || verified.ino() != guard.identity.ino
            || verified.permissions().mode() & 0o777 != 0o600
        {
            return Err(UnixAgentError::NotASocket);
        }

        let _ = set_socket_timeout(&listener, Timeout::Recv, Some(ACCEPT_POLL_INTERVAL));

        Ok(Self {
            listener,
            guard,
            config,
            allowed_uid: own_uid,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.guard.identity.path
    }

    pub fn spawn<H>(self, handler: H) -> io::Result<UnixAgentHandle>
    where
        H: AgentHandler + Clone + Send + 'static,
    {
        let identity = SocketIdentity {
            path: self.guard.identity.path.clone(),
            dev: self.guard.identity.dev,
            ino: self.guard.identity.ino,
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let accept_thread = thread::Builder::new()
            .name("obsidian-ssh-agent".to_owned())
            .spawn(move || self.serve_until(handler, worker_shutdown))?;
        Ok(UnixAgentHandle {
            identity,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn serve_until<H>(self, handler: H, shutdown: Arc<AtomicBool>)
    where
        H: AgentHandler + Clone + Send + 'static,
    {
        let Self {
            listener,
            guard,
            config,
            allowed_uid,
        } = self;
        let tracker = Arc::new(ConnectionTracker::new(config.max_connections));

        loop {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(ACCEPT_ERROR_BACKOFF);
                    continue;
                }
            };
            if shutdown.load(Ordering::Acquire) {
                drop(stream);
                break;
            }
            if !is_peer_authorized(&stream, allowed_uid) {
                drop(stream);
                continue;
            }
            let Some(slot) = tracker.try_acquire() else {
                drop(stream);
                continue;
            };
            let mut connection_handler = handler.clone();
            let connection_shutdown = Arc::clone(&shutdown);
            let io_timeout = config.io_timeout;
            let spawned = thread::Builder::new()
                .name("obsidian-ssh-agent-conn".to_owned())
                .spawn(move || {
                    let _slot = slot;
                    serve_connection(
                        stream,
                        &mut connection_handler,
                        io_timeout,
                        &connection_shutdown,
                    );
                });
            if spawned.is_err() {
                continue;
            }
        }

        drop(listener);
        drop(guard);
        tracker.wait_until_idle();
    }

    #[cfg(test)]
    fn with_allowed_uid(mut self, uid: u32) -> Self {
        self.allowed_uid = uid;
        self
    }
}

pub struct UnixAgentHandle {
    identity: SocketIdentity,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl UnixAgentHandle {
    pub fn socket_path(&self) -> &Path {
        &self.identity.path
    }

    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if self.identity.matches_on_disk() {
            let _ = UnixStream::connect(&self.identity.path);
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for UnixAgentHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ConnectionTracker {
    active: Mutex<usize>,
    idle: Condvar,
    max_connections: usize,
}

struct ConnectionSlot {
    tracker: Arc<ConnectionTracker>,
}

impl ConnectionTracker {
    fn new(max_connections: usize) -> Self {
        Self {
            active: Mutex::new(0),
            idle: Condvar::new(),
            max_connections,
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Option<ConnectionSlot> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *active >= self.max_connections {
            return None;
        }
        *active += 1;
        Some(ConnectionSlot {
            tracker: Arc::clone(self),
        })
    }

    fn wait_until_idle(&self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *active > 0 {
            active = self
                .idle
                .wait(active)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut active = self
            .tracker
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.tracker.idle.notify_all();
        }
    }
}

struct BoundedStream<'a> {
    stream: &'a UnixStream,
    deadline: Option<Instant>,
    shutdown: &'a AtomicBool,
}

impl<'a> BoundedStream<'a> {
    fn new(stream: &'a UnixStream, timeout: Duration, shutdown: &'a AtomicBool) -> Self {
        Self {
            stream,
            deadline: Instant::now().checked_add(timeout),
            shutdown,
        }
    }

    fn next_slice(&self) -> io::Result<Duration> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(io::Error::new(
                ErrorKind::ConnectionAborted,
                "agent server is shutting down",
            ));
        }
        let Some(deadline) = self.deadline else {
            return Ok(IO_POLL_SLICE);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::from(ErrorKind::TimedOut));
        }
        Ok(remaining.min(IO_POLL_SLICE))
    }
}

impl Read for BoundedStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let slice = self.next_slice()?;
            self.stream.set_read_timeout(Some(slice))?;
            let mut stream = self.stream;
            match stream.read(buf) {
                Ok(n) => return Ok(n),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Write for BoundedStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let slice = self.next_slice()?;
            self.stream.set_write_timeout(Some(slice))?;
            let mut stream = self.stream;
            match stream.write(buf) {
                Ok(n) => return Ok(n),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serve_connection<H: AgentHandler>(
    stream: UnixStream,
    handler: &mut H,
    io_timeout: Duration,
    shutdown: &AtomicBool,
) {
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let mut reader = BoundedStream::new(&stream, io_timeout, shutdown);
        let payload = match read_frame_payload(&mut reader) {
            Ok(Some(payload)) => payload,
            Ok(None) | Err(_) => break,
        };
        let response = match AgentRequest::decode_payload(&payload) {
            Ok(request) => dispatch_request(handler, &request),
            Err(AgentError::UnsupportedOpcode(_) | AgentError::UnsupportedFlags(_)) => {
                AgentResponse::Failure
            }
            Err(_) => break,
        };
        let mut writer = BoundedStream::new(&stream, io_timeout, shutdown);
        if write_frame(&mut writer, &response).is_err() {
            break;
        }
    }
}

fn validate_socket_path(socket_path: &Path) -> Result<&Path, UnixAgentError> {
    if socket_path.as_os_str().is_empty() {
        return Err(UnixAgentError::InvalidSocketPath);
    }
    if socket_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(UnixAgentError::InvalidSocketPath);
    }
    let Some(file_name) = socket_path.file_name() else {
        return Err(UnixAgentError::InvalidSocketPath);
    };
    if file_name.is_empty() {
        return Err(UnixAgentError::InvalidSocketPath);
    }
    let Some(parent) = socket_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    else {
        return Err(UnixAgentError::InvalidSocketPath);
    };
    Ok(parent)
}

fn ensure_private_directory(parent: &Path, own_uid: u32) -> Result<(), UnixAgentError> {
    match fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {
            match fs::DirBuilder::new().mode(0o700).create(parent) {
                Ok(()) => {}
                Err(create_error) if create_error.kind() == ErrorKind::AlreadyExists => {}
                Err(create_error) => return Err(UnixAgentError::Io(create_error)),
            }
        }
        Err(error) => return Err(UnixAgentError::Io(error)),
    }

    let metadata = fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() {
        return Err(UnixAgentError::SymlinkPath);
    }
    if !metadata.file_type().is_dir() {
        return Err(UnixAgentError::InsecureDirectory);
    }
    if metadata.uid() != own_uid {
        return Err(UnixAgentError::InsecureDirectory);
    }
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 || mode & 0o700 != 0o700 {
        return Err(UnixAgentError::InsecureDirectory);
    }
    Ok(())
}

fn prepare_socket_path(socket_path: &Path, own_uid: u32) -> Result<(), UnixAgentError> {
    match fs::symlink_metadata(socket_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(UnixAgentError::SymlinkPath);
            }
            if !metadata.file_type().is_socket() || metadata.uid() != own_uid {
                return Err(UnixAgentError::NotASocket);
            }
            match UnixStream::connect(socket_path) {
                Ok(_) => Err(UnixAgentError::SocketInUse),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    Err(UnixAgentError::SocketInUse)
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(socket_path)?;
                    Ok(())
                }
                Err(error) => Err(UnixAgentError::Io(error)),
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UnixAgentError::Io(error)),
    }
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn is_peer_authorized(stream: &UnixStream, allowed_uid: u32) -> bool {
    peer_uid(stream).is_ok_and(|uid| uid == allowed_uid)
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn ensure_supported_platform() -> Result<(), UnixAgentError> {
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn ensure_supported_platform() -> Result<(), UnixAgentError> {
    Err(UnixAgentError::UnsupportedPlatform)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let peer = rustix::net::sockopt::socket_peercred(stream)
        .map_err(|errno| io::Error::from_raw_os_error(errno.raw_os_error()))?;
    Ok(peer.uid.as_raw())
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let (uid, _) = nix::unistd::getpeereid(stream)?;
    Ok(uid.as_raw())
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn peer_uid(_stream: &UnixStream) -> io::Result<u32> {
    Err(io::Error::new(
        ErrorKind::Unsupported,
        "peer credential verification is unsupported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tempfile::TempDir;

    use super::*;
    use crate::SshError;
    use crate::agent::{AgentIdentity, SignRequest};

    #[derive(Clone)]
    struct CountingHandler {
        identity_calls: Arc<AtomicUsize>,
        sign_calls: Arc<AtomicUsize>,
    }

    impl AgentHandler for CountingHandler {
        fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
            self.identity_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        fn sign(&mut self, _request: &SignRequest) -> Result<Vec<u8>, SshError> {
            self.sign_calls.fetch_add(1, Ordering::SeqCst);
            Err(SshError::Denied)
        }
    }

    #[derive(Clone)]
    struct GatedSignHandler {
        sign_started: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }

    impl AgentHandler for GatedSignHandler {
        fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
            Ok(Vec::new())
        }

        fn sign(&mut self, _request: &SignRequest) -> Result<Vec<u8>, SshError> {
            self.sign_started.store(true, Ordering::SeqCst);
            while !self.release.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(10));
            }
            Err(SshError::Denied)
        }
    }

    fn exchange(stream: &mut UnixStream, request: &AgentRequest) -> AgentResponse {
        stream.write_all(&request.encode_frame().unwrap()).unwrap();
        let payload = read_frame_payload(stream).unwrap().unwrap();
        AgentResponse::decode_payload(&payload).unwrap()
    }

    #[test]
    fn identities_are_served_while_another_connection_waits_in_sign() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("agent").join("concurrent.sock");
        let server = UnixAgentServer::bind(
            &socket,
            UnixAgentConfig {
                io_timeout: Duration::from_secs(2),
                max_connections: 4,
            },
        )
        .unwrap();
        let sign_started = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let handle = server
            .spawn(GatedSignHandler {
                sign_started: Arc::clone(&sign_started),
                release: Arc::clone(&release),
            })
            .unwrap();

        let path = handle.socket_path().to_path_buf();
        let waiting = thread::spawn(move || {
            let mut client = UnixStream::connect(path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            exchange(
                &mut client,
                &AgentRequest::Sign(SignRequest {
                    key_blob: vec![1, 2, 3],
                    data: b"wait".to_vec(),
                    flags: crate::SignFlags::Default,
                }),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sign_started.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "sign request never reached the handler"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let mut lister = UnixStream::connect(handle.socket_path()).unwrap();
        lister
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(
            exchange(&mut lister, &AgentRequest::RequestIdentities),
            AgentResponse::Identities(Vec::new())
        );
        assert!(!release.load(Ordering::SeqCst));

        release.store(true, Ordering::SeqCst);
        assert_eq!(waiting.join().unwrap(), AgentResponse::Failure);
        handle.shutdown();
    }

    #[test]
    fn peer_uid_mismatch_refuses_connection_before_reading_frame() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("agent").join("agent.sock");
        let server = UnixAgentServer::bind(
            &socket,
            UnixAgentConfig {
                io_timeout: Duration::from_secs(2),
                max_connections: 4,
            },
        )
        .unwrap()
        .with_allowed_uid(current_uid().wrapping_add(1));

        let identity_calls = Arc::new(AtomicUsize::new(0));
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let handle = server
            .spawn(CountingHandler {
                identity_calls: Arc::clone(&identity_calls),
                sign_calls: Arc::clone(&sign_calls),
            })
            .unwrap();

        let mut client = UnixStream::connect(handle.socket_path()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let request = AgentRequest::RequestIdentities.encode_frame().unwrap();
        let _ = client.write_all(&request);
        let mut buf = [0u8; 16];
        match client.read(&mut buf) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) => {}
            other => panic!("expected rejected connection, got {other:?}"),
        }

        handle.shutdown();
        assert_eq!(identity_calls.load(Ordering::SeqCst), 0);
        assert_eq!(sign_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn trickling_frame_expires_within_budget_without_invoking_handler() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("agent").join("trickle.sock");
        let server = UnixAgentServer::bind(
            &socket,
            UnixAgentConfig {
                io_timeout: Duration::from_millis(150),
                max_connections: 4,
            },
        )
        .unwrap();

        let identity_calls = Arc::new(AtomicUsize::new(0));
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let handle = server
            .spawn(CountingHandler {
                identity_calls: Arc::clone(&identity_calls),
                sign_calls: Arc::clone(&sign_calls),
            })
            .unwrap();

        let mut client = UnixStream::connect(handle.socket_path()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client.write_all(&[0, 0, 0, 20]).unwrap();
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(30));
            if client.write_all(&[0x41]).is_err() {
                break;
            }
        }
        let mut buf = [0u8; 8];
        match client.read(&mut buf) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) => {}
            other => panic!("expected timed-out trickle connection to close, got {other:?}"),
        }

        handle.shutdown();
        assert_eq!(identity_calls.load(Ordering::SeqCst), 0);
        assert_eq!(sign_calls.load(Ordering::SeqCst), 0);
    }
}
