use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use obsidian_vault::{AccountCredential, Unlock, VaultStore};
use zeroize::Zeroizing;

use super::protocol::{Request, Response, receive, send};
use crate::args::{Cli, Command};
use crate::commands::init::read_secret_key;
use crate::commands::{Secrets, execute};
use crate::error::CliError;
use crate::paths::{Paths, private_dir};
use crate::secret::SecretJson;
use crate::secret::prompt::stdin_line;

const CLIENT_WAIT: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 16;

struct Patience<'a> {
    stream: &'a UnixStream,
    left: Duration,
}

impl Patience<'_> {
    fn spend<T>(
        &mut self,
        step: impl FnOnce(&mut &UnixStream) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        if self.left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(self.left))?;
        self.stream.set_write_timeout(Some(self.left))?;
        let started = Instant::now();
        let result = step(&mut self.stream);
        self.left = self.left.saturating_sub(started.elapsed());
        result
    }
}

impl Read for Patience<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.spend(|stream| stream.read(buffer))
    }
}

impl Write for Patience<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.spend(|stream| stream.write(data))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn run(timeout: u64) -> std::process::ExitCode {
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    let mut ready = std::io::stdout();
    match start() {
        Ok((paths, listener, store)) => {
            let _ = writeln!(ready, "ready");
            let _ = ready.flush();
            serve(&paths, &listener, store, Duration::from_secs(timeout));
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(ready, "error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn start() -> Result<(Paths, UnixListener, VaultStore), CliError> {
    let paths = Paths::from_env()?;
    let password = stdin_line()?;
    let secret_key = read_secret_key(&paths)?;
    let store = VaultStore::unlock(
        &paths.store(),
        Unlock::Account(AccountCredential {
            secret_key: &secret_key,
            password: &password,
        }),
    )?;
    private_dir(&paths.runtime)?;
    let socket = paths.socket();
    if UnixStream::connect(&socket).is_ok() {
        return Err(CliError::Agent(
            "another agent is already running".to_owned(),
        ));
    }
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    Ok((paths, listener, store))
}

fn serve(paths: &Paths, listener: &UnixListener, store: VaultStore, timeout: Duration) {
    let store = Arc::new(Mutex::new(Some(store)));
    let last_used = Arc::new(Mutex::new(Instant::now()));
    {
        let (store, last_used, socket) = (store.clone(), last_used.clone(), paths.socket());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let mut held = store
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let idle = last_used.lock().map(|at| at.elapsed()).unwrap_or(timeout);
                if idle >= timeout {
                    held.take();
                    let _ = std::fs::remove_file(&socket);
                    std::process::exit(0);
                }
            }
        });
    }
    let own_uid = rustix::process::getuid();
    let busy = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        let same_user =
            rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|peer| peer.uid == own_uid);
        if !same_user {
            continue;
        }
        if busy.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            busy.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (store, last_used, socket, busy) = (
            store.clone(),
            last_used.clone(),
            paths.socket(),
            busy.clone(),
        );
        std::thread::spawn(move || {
            answer(&stream, &store, &last_used, &socket);
            busy.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn answer(
    stream: &UnixStream,
    store: &Mutex<Option<VaultStore>>,
    last_used: &Mutex<Instant>,
    socket: &std::path::Path,
) {
    let mut client = Patience {
        stream,
        left: CLIENT_WAIT,
    };
    let Ok(request) = receive::<Request>(&mut client) else {
        return;
    };
    let Request { argv, secrets, cwd } = request;
    let mut held = store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(vault) = held.as_mut() else {
        return;
    };
    let (response, stop) = handle(&argv, cwd.as_deref(), vault, secrets);
    if let Ok(mut at) = last_used.lock() {
        *at = Instant::now();
    }
    if stop {
        held.take();
        let _ = std::fs::remove_file(socket);
    }
    drop(held);
    let _ = send(&mut client, &response);
    if stop {
        std::process::exit(0);
    }
}

fn handle(
    argv: &[Zeroizing<String>],
    cwd: Option<&std::path::Path>,
    store: &mut VaultStore,
    secrets: Vec<Zeroizing<String>>,
) -> (Response, bool) {
    let mut secrets: Secrets = secrets.into();
    let mut cli = match Cli::try_parse_from(argv.iter().map(|word| word.as_str())) {
        Ok(cli) => cli,
        Err(error) => return (failure(error.to_string()), false),
    };
    let json = cli.json;
    if matches!(cli.command, Command::Lock) {
        return (
            Response {
                text: Zeroizing::new("Locked\n".to_owned()),
                json: SecretJson(serde_json::json!({"locked": true})),
                error: None,
                copy: None,
            }
            .only_format(json),
            true,
        );
    }
    if let Some(cwd) = cwd {
        cli.command.rebase(cwd);
    }
    match execute(&cli.command, store, &mut secrets) {
        Ok(reply) => (
            Response {
                text: reply.text,
                json: reply.json,
                error: None,
                copy: reply.copy,
            }
            .only_format(json),
            false,
        ),
        Err(error) => (failure(error.to_string()), false),
    }
}

fn failure(error: String) -> Response {
    Response {
        text: Zeroizing::default(),
        json: SecretJson::default(),
        error: Some(error),
        copy: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_that_trickles_its_request_runs_out_of_time() {
        const BYTES: usize = 500;
        let (agent, mut client) = UnixStream::pair().unwrap();
        let (wanted, next) = std::sync::mpsc::channel();
        let trickle = std::thread::spawn(move || {
            for () in next {
                std::thread::sleep(Duration::from_millis(20));
                client.write_all(b"x").unwrap();
            }
        });
        let mut patience = Patience {
            stream: &agent,
            left: Duration::from_millis(200),
        };
        let stopped = (0..BYTES).find_map(|_| {
            wanted.send(()).unwrap();
            patience.read(&mut [0]).err()
        });
        drop(wanted);
        trickle.join().unwrap();
        assert!(matches!(
            stopped.map(|error| error.kind()),
            Some(ErrorKind::TimedOut | ErrorKind::WouldBlock)
        ));
    }
}
