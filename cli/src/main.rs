mod args;
mod commands;
mod crash;
mod paths;
mod secret;
mod session;

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;
use obsidian_cli::{VERSION, error, net};
use obsidian_vault::{AccountCredential, Unlock, VaultStore};
use serde_json::json;
use zeroize::Zeroizing;

use args::{
    AccountCommand, Ask, Cli, Command, DeviceCommand, OrgCommand, ServerCommand,
    ServiceAccountCommand, ShareCommand, SshCommand,
};
use commands::{Reply, Secrets};
use error::CliError;
use paths::Paths;
use secret::{clipboard, prompt};
use session::{client, protocol::Request};

fn main() -> ExitCode {
    crash::install();
    let cli = Cli::parse();
    match cli.command {
        Command::Agent { timeout } => return session::agent::run(timeout),
        Command::ClearClipboard { after } => {
            clipboard::clear_later(after);
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    if let Command::Run(args) = &cli.command {
        let (error, code) = commands::run::exec(&cli, args);
        report(&cli, &error);
        return ExitCode::from(code);
    }
    let streamed = match &cli.command {
        Command::Server(ServerCommand::Org(OrgCommand::AuditExport { org, after, limit })) => {
            Some(export_org_audit(&cli, org, *after, *limit))
        }
        Command::Server(ServerCommand::Org(OrgCommand::AuditReport { org, after, limit })) => {
            Some(download_org_audit_report(&cli, org, *after, *limit))
        }
        _ => None,
    };
    if let Some(result) = streamed {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("obsidian: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Ssh(SshCommand::Agent {
        socket,
        vault,
        timeout,
    }) = &cli.command
    {
        return match run_ssh_agent(&cli, socket.as_deref(), vault.as_deref(), *timeout) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                report(&cli, &error);
                ExitCode::FAILURE
            }
        };
    }
    match run(&cli) {
        Ok(reply) => {
            if cli.json {
                let rendered =
                    Zeroizing::new(serde_json::to_string_pretty(&*reply.json).unwrap_or_default());
                println!("{}", rendered.as_str());
            } else {
                print!("{}", reply.text.as_str());
            }
            if let Some(value) = reply.copy {
                match clipboard::copy(&value) {
                    Ok(seconds) => eprintln!("Copied. The clipboard clears in {seconds} seconds."),
                    Err(reason) => eprintln!("warning: {reason}"),
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report(&cli, &error);
            ExitCode::FAILURE
        }
    }
}

fn report(cli: &Cli, error: &CliError) {
    if cli.json {
        let mut body = match error {
            CliError::Undelivered(_, details) | CliError::UnknownOutcome(_, details) => {
                details.clone()
            }
            _ => json!({}),
        };
        body["error"] = json!(error.to_string());
        println!("{body}");
    } else {
        eprintln!("obsidian: {error}");
    }
}

fn run(cli: &Cli) -> Result<Reply, CliError> {
    let paths = Paths::from_env()?;
    match &cli.command {
        Command::Init { kit_file } => {
            let password = new_password(cli)?;
            commands::init::init(&paths, &password, kit_file.as_deref(), cli.json)
        }
        Command::Unlock { timeout } => {
            initialised(&paths)?;
            if client::connect(&paths).is_some() {
                return Ok(Reply::new(
                    "Already unlocked\n".to_owned(),
                    json!({"unlocked": true}),
                ));
            }
            let password = master_password(cli)?;
            client::spawn(&paths, &password, *timeout)?;
            Ok(Reply::new(
                format!("Unlocked. Locks after {timeout} idle seconds or `obsidian lock`.\n"),
                json!({"unlocked": true, "timeout": timeout}),
            ))
        }
        Command::Lock => match client::connect(&paths) {
            Some(stream) => agent_reply(client::call(stream, &request(&mut Secrets::new()))?),
            None => Ok(Reply::new(
                "Not unlocked\n".to_owned(),
                json!({"locked": true}),
            )),
        },
        Command::Status => {
            initialised(&paths)?;
            let (_, location) = commands::init::read_secret_key_from(&paths)?;
            Ok(Reply::new(String::new(), json!({}))
                .with_secret_key_storage(location, &paths.secret_key()))
        }
        Command::Generate { copy, kind } => commands::generate::generate(kind, *copy, cli.json),
        Command::Server(ServerCommand::Maintenance { url: Some(url) }) => {
            commands::server::maintenance_url(url)
        }
        Command::Server(ServerCommand::Info { url: Some(url) }) => commands::server::info_url(url),
        Command::Share(ShareCommand::Open { out }) => commands::share::open(out.as_deref()),
        Command::Read { reveal, .. }
        | Command::Resolve { reveal, .. }
        | Command::ServiceAccount(ServiceAccountCommand::Read { reveal, .. })
            if !reveal && std::io::stdout().is_terminal() =>
        {
            Err(CliError::Invalid(
                "this would show the value on the terminal; pipe it or pass --reveal".to_owned(),
            ))
        }
        Command::Totp { qr: true, .. } if cli.json || !std::io::stdout().is_terminal() => {
            Err(CliError::Invalid(
                "the setup QR code is shown only on a terminal, without --json".to_owned(),
            ))
        }
        Command::Server(ServerCommand::Signin {
            url,
            account,
            kit_file,
        }) => {
            let password = master_password(cli)?;
            let secret_key = match kit_file {
                Some(kit_file) => kit_secret_key(kit_file)?,
                None => prompt::secret("Secret Key: ", cli.password_stdin)?,
            };
            commands::server::signin(&paths, url, account, &password, &secret_key)
        }
        Command::Server(ServerCommand::Recover {
            url,
            account,
            kit_file,
        }) => {
            let recovery = prompt::secret("Recovery Key: ", cli.password_stdin)?;
            commands::recovery::recover(
                &paths,
                url,
                account,
                &recovery,
                || new_password(cli),
                kit_file.as_deref(),
                cli.json,
            )
        }
        Command::Server(ServerCommand::Signup {
            url,
            email,
            all_devices_updated,
        }) => {
            initialised(&paths)?;
            lock_agent(&paths)?;
            let password = master_password(cli)?;
            commands::server::signup(
                &paths,
                url,
                email.as_deref(),
                *all_devices_updated,
                &password,
            )
        }
        Command::Device(DeviceCommand::Add { url }) => {
            let password = master_password(cli)?;
            commands::device::add(&paths, url, &password)
        }
        Command::Device(DeviceCommand::Approve { request, code }) => {
            initialised(&paths)?;
            lock_agent(&paths)?;
            let password = master_password(cli)?;
            commands::device::approve(
                &paths,
                &password,
                request,
                code.as_deref(),
                cli.password_stdin,
            )
        }
        Command::Device(DeviceCommand::Revoke { device }) => {
            initialised(&paths)?;
            lock_agent(&paths)?;
            let password = master_password(cli)?;
            commands::account::rotate_keys(&paths, &password, None, Some(device), cli.json)
        }
        Command::ServiceAccount(ServiceAccountCommand::Revoke {
            token,
            keep,
            end_other_grants,
        }) => {
            initialised(&paths)?;
            lock_agent(&paths)?;
            let password = master_password(cli)?;
            let others = (keep.as_slice(), *end_other_grants);
            commands::service_account::revoke(&paths, &password, token, others, || {
                prompt::secret(
                    "Replacing the keys also ends emergency access you gave; leave this empty to stop here.\nRecovery Key: ",
                    cli.password_stdin,
                )
            })
        }
        Command::Account(command) => {
            initialised(&paths)?;
            lock_agent(&paths)?;
            let password = master_password(cli)?;
            match command {
                AccountCommand::ChangePassword => {
                    let new = new_password(cli)?;
                    commands::account::change_password(&paths, &password, &new)
                }
                AccountCommand::RotateSecretKey { kit_file } => {
                    commands::account::rotate_secret_key(
                        &paths,
                        &password,
                        kit_file.as_deref(),
                        cli.json,
                    )
                }
                AccountCommand::RecoveryKit { kit_file, confirm } => {
                    let typed = match confirm {
                        true => Some(prompt::secret("Recovery Key: ", cli.password_stdin)?),
                        false => None,
                    };
                    commands::account::recovery_kit(
                        &paths,
                        &password,
                        kit_file.as_deref(),
                        typed.as_deref().map(String::as_str),
                        cli.json,
                    )
                }
                AccountCommand::ReplaceRecoveryKey { kit_file } => {
                    commands::account::replace_recovery_key(
                        &paths,
                        &password,
                        kit_file.as_deref(),
                        cli.json,
                    )
                }
                AccountCommand::Delete { status, cancel } => commands::account::delete(
                    &paths,
                    &password,
                    *status,
                    *cancel,
                    cli.password_stdin,
                ),
                AccountCommand::RotateKeys => {
                    let recovery = prompt::secret("Recovery Key: ", cli.password_stdin)?;
                    commands::account::rotate_keys(
                        &paths,
                        &password,
                        Some(&recovery),
                        None,
                        cli.json,
                    )
                }
            }
        }
        command => {
            initialised(&paths)?;
            if let Some(stream) = client::connect(&paths) {
                let mut secrets = item_secrets(command, cli.password_stdin)?;
                return agent_reply(client::call(stream, &request(&mut secrets))?);
            }
            let password = master_password(cli)?;
            let mut secrets = item_secrets(command, false)?;
            let mut store = unlock_store(&paths, &password)?;
            commands::execute(command, &mut store, &mut secrets)
        }
    }
}

fn export_org_audit(
    cli: &Cli,
    org: &str,
    after: i64,
    limit: Option<usize>,
) -> Result<(), CliError> {
    write_org_stdout(cli, org, after, limit, commands::server::org::audit_export)
}

fn download_org_audit_report(
    cli: &Cli,
    org: &str,
    after: i64,
    limit: Option<usize>,
) -> Result<(), CliError> {
    write_org_stdout(cli, org, after, limit, commands::server::org::audit_report)
}

type OrgAuditWriter =
    fn(&VaultStore, &str, i64, Option<usize>, &mut dyn std::io::Write) -> Result<(), CliError>;

fn write_org_stdout(
    cli: &Cli,
    org: &str,
    after: i64,
    limit: Option<usize>,
    write: OrgAuditWriter,
) -> Result<(), CliError> {
    if after < 0 {
        return Err(CliError::Invalid(
            "--after must be a non-negative sequence number".to_owned(),
        ));
    }
    if limit == Some(0) {
        return Err(CliError::Invalid(
            "--limit must be a positive count".to_owned(),
        ));
    }
    let paths = Paths::from_env()?;
    initialised(&paths)?;
    let password = master_password(cli)?;
    let store = unlock_store(&paths, &password)?;
    let mut out = std::io::stdout().lock();
    write(&store, org, after, limit, &mut out)?;
    out.flush()?;
    Ok(())
}

fn unlock_store(paths: &Paths, password: &str) -> Result<VaultStore, CliError> {
    let secret_key = commands::init::read_secret_key(paths)?;
    Ok(VaultStore::unlock(
        &paths.store(),
        Unlock::Account(AccountCredential {
            secret_key: &secret_key,
            password,
        }),
    )?)
}

fn lock_agent(paths: &Paths) -> Result<(), CliError> {
    if let Some(stream) = client::connect(paths) {
        client::call(
            stream,
            &Request {
                argv: ["obsidian", "lock"]
                    .map(|word| Zeroizing::new(word.to_owned()))
                    .into(),
                secrets: Vec::new(),
                cwd: None,
            },
        )?;
    }
    Ok(())
}

fn kit_secret_key(path: &std::path::Path) -> Result<Zeroizing<String>, CliError> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|_| CliError::Invalid(format!("cannot read {}", path.display())))?,
    );
    text.lines()
        .find_map(|line| line.strip_prefix("Secret Key"))
        .map(|value| Zeroizing::new(value.trim().to_owned()))
        .ok_or_else(|| CliError::Invalid(format!("{} has no Secret Key line", path.display())))
}

fn initialised(paths: &Paths) -> Result<(), CliError> {
    if paths.store().exists() {
        Ok(())
    } else {
        Err(CliError::NotInitialised)
    }
}

fn master_password(cli: &Cli) -> Result<Zeroizing<String>, CliError> {
    prompt::secret("Password: ", cli.password_stdin)
}

fn new_password(cli: &Cli) -> Result<Zeroizing<String>, CliError> {
    if cli.password_stdin {
        return prompt::secret("", true);
    }
    let first = prompt::secret("New password: ", false)?;
    let second = prompt::secret("Repeat the password: ", false)?;
    if first == second {
        Ok(first)
    } else {
        Err(CliError::PasswordMismatch)
    }
}

fn item_secrets(command: &Command, skip_account_line: bool) -> Result<Secrets, CliError> {
    let from_stdin = !std::io::stdin().is_terminal();
    let mut asks = command.asks(!from_stdin)?;
    if let Command::Import(args) = command
        && commands::import::needs_password(&args.file)
    {
        asks.push(Ask::Secret("Password of the file to import: "));
    }
    if let Command::Ssh(SshCommand::Import { file, .. }) = command
        && commands::ssh::needs_passphrase(file)
    {
        asks.push(Ask::Secret("Passphrase for the SSH key: "));
    }
    if skip_account_line && !asks.is_empty() {
        prompt::stdin_line()?;
    }
    prompt::answers(&asks, from_stdin)
}

fn request(secrets: &mut Secrets) -> Request {
    Request {
        argv: std::env::args().map(Zeroizing::new).collect(),
        secrets: secrets.drain(..).collect(),
        cwd: std::env::current_dir().ok(),
    }
}

fn agent_reply(response: session::protocol::Response) -> Result<Reply, CliError> {
    if let Some(error) = response.error {
        return Err(CliError::Invalid(error));
    }
    Ok(Reply {
        text: response.text,
        json: response.json,
        copy: response.copy,
    })
}

fn run_ssh_agent(
    cli: &Cli,
    socket: Option<&std::path::Path>,
    vault: Option<&str>,
    timeout: Option<u64>,
) -> Result<(), CliError> {
    let paths = Paths::from_env()?;
    initialised(&paths)?;
    let password = master_password(cli)?;
    let secret_key = commands::init::read_secret_key(&paths)?;
    let store = VaultStore::unlock(
        &paths.store(),
        Unlock::Account(AccountCredential {
            secret_key: &secret_key,
            password: &password,
        }),
    )?;
    let loaded = commands::ssh::load_agent_keys(&store, vault)?;
    drop(store);
    drop(secret_key);
    drop(password);
    let socket_path = socket
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| paths.ssh_agent_socket());
    commands::ssh::serve_agent(loaded, &socket_path, timeout, cli.json)
}
