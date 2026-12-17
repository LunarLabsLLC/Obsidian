use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::process::ExitCode;

use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_keys::OrgId;
use obsidian_server::admin::factor::Enrolment;
use obsidian_server::admin::operator::{self, OperatorError};
use obsidian_server::audit::{export_json_lines, export_org_json_lines};
use obsidian_server::auth::sealed::Sealer;
use obsidian_server::auth::setup_key;
use obsidian_server::instance::{MaintenanceUpdateError, set_maintenance};
use obsidian_server::serve::connections::{Connections, connection_capacity};
use obsidian_server::serve::serve;
use obsidian_server::store::{Dialect, connect_for_operator, connect_for_read};
use obsidian_server::{AppState, Config, router};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

const UNFINISHED_UPLOAD_SECS: i64 = 7 * 24 * 3600;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let operator = match args.next().as_deref().and_then(OsStr::to_str) {
        Some("audit-export") => Some(audit_export(args).await),
        Some("maintenance") => Some(maintenance(args).await),
        Some("admin") => Some(admin(args).await),
        _ => None,
    };
    if let Some(result) = operator {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("obsidian-server: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("obsidian-server: {error}");
            return ExitCode::FAILURE;
        }
    };
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return match healthcheck(config.listen) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("obsidian-server: unhealthy: {error}");
                ExitCode::FAILURE
            }
        };
    }
    tracing_subscriber::fmt()
        .json()
        .with_current_span(false)
        .with_span_list(false)
        .with_env_filter(EnvFilter::new(format!(
            "warn,obsidian_server={}",
            config.log_level
        )))
        .init();
    match run(&config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "obsidian-server stopped");
            ExitCode::FAILURE
        }
    }
}

fn database_url(missing: &'static str) -> Result<String, &'static str> {
    std::env::var("OBSIDIAN_DATABASE_URL")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or(missing)
}

async fn maintenance(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    const USAGE: &str = "usage: obsidian-server maintenance on [--message <text>] | off";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (enabled, banner) = match args.as_slice() {
        ["on"] => (true, ""),
        ["on", "--message", message] => (true, *message),
        ["off"] => (false, ""),
        _ => return Err(USAGE),
    };
    let url = database_url("maintenance requires OBSIDIAN_DATABASE_URL")?;
    let db = connect_for_operator(&url)
        .await
        .map_err(|_| "maintenance could not open the database")?;
    set_maintenance(&db, enabled, banner)
        .await
        .map_err(|error| match error {
            MaintenanceUpdateError::InvalidBanner => {
                "maintenance message must be at most 1024 bytes without control characters"
            }
            MaintenanceUpdateError::Database(_) => "maintenance could not update the instance",
        })
}

async fn admin(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    const USAGE: &str = "usage: obsidian-server admin grant|recover|revoke <account id hex>";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [command @ ("grant" | "recover" | "revoke"), id] = args.as_slice() else {
        return Err(USAGE);
    };
    let account = AccountId(
        HEXLOWER
            .decode(id.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(USAGE)?,
    );
    let config = Config::from_env().map_err(|_| "admin could not read the server configuration")?;
    let db = connect_for_operator(&config.database_url)
        .await
        .map_err(|_| "admin could not open the database")?;
    let explain = |error: OperatorError| match error {
        OperatorError::UnknownAccount => "admin found no account with that id",
        OperatorError::AlreadyAdmin => "admin: the account is already an instance admin",
        OperatorError::NotAdmin => "admin: the account is not an instance admin",
        OperatorError::Factor | OperatorError::Database(_) => "admin could not update the instance",
    };
    if *command == "revoke" {
        return operator::revoke(&db, account).await.map_err(explain);
    }
    let sealer = Sealer::from_setup(
        &setup_key::load_existing(&config.opaque_setup_file)
            .map_err(|_| "admin could not read the OPAQUE server setup")?,
    );
    let enrolment = if *command == "grant" {
        operator::grant(&db, &sealer, account).await
    } else {
        operator::recover(&db, &sealer, account).await
    }
    .map_err(explain)?;
    print_enrolment(&enrolment).map_err(|_| "admin could not write stdout")
}

fn print_enrolment(enrolment: &Enrolment) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "Add this key to an authenticator app. It is shown only once.\n{}\n\n\
         Recovery codes. Each works once. They are shown only once.",
        enrolment.uri.as_str()
    )?;
    for code in &enrolment.recovery_codes {
        writeln!(stdout, "{}", code.as_str())?;
    }
    stdout.flush()
}

async fn audit_export(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    const USAGE: &str = "usage: obsidian-server audit-export [--org <org id hex>]";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let org = match args.as_slice() {
        [] => None,
        ["--org", id] => Some(OrgId(
            HEXLOWER
                .decode(id.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(USAGE)?,
        )),
        _ => return Err(USAGE),
    };
    let url = database_url("audit export requires OBSIDIAN_DATABASE_URL")?;
    let db = connect_for_read(&url)
        .await
        .map_err(|_| "audit export could not open the database")?;
    let output = match org {
        Some(org) => export_org_json_lines(&db, org).await,
        None => export_json_lines(&db).await,
    }
    .map_err(|_| "audit export could not verify and encode the ledger")?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&output)
        .and_then(|()| stdout.flush())
        .map_err(|_| "audit export could not write stdout")
}

fn healthcheck(mut address: SocketAddr) -> std::io::Result<()> {
    if address.ip().is_unspecified() {
        address.set_ip(match address.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        });
    }
    let timeout = std::time::Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut status = [0; 12];
    stream.read_exact(&mut status)?;
    if &status == b"HTTP/1.1 200" {
        Ok(())
    } else {
        Err(std::io::Error::other(
            String::from_utf8_lossy(&status).into_owned(),
        ))
    }
}

async fn run(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState::open(config).await?;
    let sweeper = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            interval.tick().await;
            obsidian_server::auth::opaque::record_abandoned_logins(
                &sweeper,
                std::time::Instant::now(),
            );
            let now = obsidian_server::state::now_secs();
            let _writing = sweeper.writing().await;
            for (name, swept) in [
                (
                    "pending_auth",
                    obsidian_server::store::pending::delete_expired(&sweeper.db, now).await,
                ),
                (
                    "proof_replays",
                    obsidian_server::store::pending::delete_expired_proofs(&sweeper.db, now).await,
                ),
                (
                    "rate_windows",
                    obsidian_server::store::pending::delete_expired_windows(&sweeper.db, now).await,
                ),
            ] {
                match swept {
                    Ok(0) => {}
                    Ok(removed) => tracing::debug!(removed, table = name, "expired rows removed"),
                    Err(error) => tracing::warn!(%error, table = name, "expiry sweep failed"),
                }
            }
        }
    });
    let collector = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let cutoff = obsidian_server::state::timestamp() - UNFINISHED_UPLOAD_SECS;
            match obsidian_server::store::blobs::collect_unfinished(
                &collector.db,
                &collector.blobs,
                cutoff,
            )
            .await
            {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "unfinished attachments removed"),
                Err(error) => tracing::warn!(%error, "unfinished attachment sweep failed"),
            }
            match obsidian_server::store::sync::delete_expired_mailboxes(
                &collector.db,
                obsidian_server::state::now_ms(),
            )
            .await
            {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "expired mailboxes removed"),
                Err(error) => tracing::warn!(%error, "expired mailbox sweep failed"),
            }
            match obsidian_server::account::deletion::delete_due(
                &collector,
                obsidian_server::state::now_secs(),
            )
            .await
            {
                Ok(0) => {}
                Ok(deleted) => tracing::info!(deleted, "due accounts deleted"),
                Err(error) => tracing::warn!(%error, "account deletion sweep failed"),
            }
        }
    });
    let links = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            let now = obsidian_server::state::now_secs();
            match obsidian_server::store::links::sweep(&links.db, &links.blobs, now).await {
                Ok(0) => {}
                Ok(cleared) => tracing::info!(cleared, "ended share links cleared"),
                Err(error) => tracing::warn!(%error, "share link sweep failed"),
            }
        }
    });
    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(
        listen = %config.listen,
        database = Dialect::from_url(&config.database_url).map_or("unknown", Dialect::name),
        "obsidian-server ready"
    );
    let connections = Connections::new(config.trusted_proxies.clone(), connection_capacity());
    serve(listener, router(state), connections, shutdown()).await;
    Ok(())
}

async fn shutdown() {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}
