use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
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
                let idle = last_used.lock().map(|at| at.elapsed()).unwrap_or(timeout);
                if idle >= timeout {
                    let mut held = store
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    held.take();
                    let _ = std::fs::remove_file(&socket);
                    std::process::exit(0);
                }
            }
        });
    }
    let own_uid = rustix::process::getuid();
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let same_user =
            rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|peer| peer.uid == own_uid);
        if !same_user {
            continue;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let Ok(request) = receive::<Request>(&stream) else {
            continue;
        };
        let Request { argv, secrets, cwd } = request;
        let mut held = store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(vault) = held.as_mut() else {
            return;
        };
        let (response, stop) = handle(&argv, cwd.as_deref(), vault, secrets);
        let _ = send(&mut stream, &response);
        if let Ok(mut at) = last_used.lock() {
            *at = Instant::now();
        }
        if stop {
            held.take();
            let _ = std::fs::remove_file(paths.socket());
            return;
        }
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
