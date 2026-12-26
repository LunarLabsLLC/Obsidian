use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_crypto::{KEY_LEN, PUBLIC_KEY_LEN, SigningKey, SymmetricKey, VerifyingKey};
use obsidian_keys::OrgId;
use obsidian_server::account::operator as account_operator;
use obsidian_server::admin::factor::Enrolment;
use obsidian_server::admin::operator::{self, OperatorError};
use obsidian_server::api::client_ip::TrustedProxies;
use obsidian_server::audit::{
    AuditCheckpoint, ChainError, ExportError, ExportStart, MAX_CHECKPOINT_LEN, create_checkpoint,
    export_json_lines, export_org_json_lines, export_start, page_json_lines, record_checkpoint_at,
};
use obsidian_server::auth::sealed::Sealer;
use obsidian_server::auth::setup_key;
use obsidian_server::config::{audit_retention_from_env, days};
use obsidian_server::entitlement::operator as plan_operator;
use obsidian_server::instance::{MaintenanceUpdateError, maintenance_status, set_maintenance};
use obsidian_server::mail::{Mailer, format_utc};
use obsidian_server::operator::keys as operator_keys;
use obsidian_server::serve::connections::{Connections, connection_capacity};
use obsidian_server::serve::serve;
use obsidian_server::state::now_secs;
use obsidian_server::store::operator::OperatorScope;
use obsidian_server::store::{Dialect, connect_for_operator, connect_for_read};
use obsidian_server::{AppState, Config, operator_router, router};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

const UNFINISHED_UPLOAD_SECS: i64 = 7 * 24 * 3600;

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let operator: Option<Result<(), Cow<'static, str>>> =
        match args.next().as_deref().and_then(OsStr::to_str) {
            Some("--version" | "-V") => {
                println!("obsidian-server {}", obsidian_server::VERSION);
                return ExitCode::SUCCESS;
            }
            Some("audit-export") => Some(audit_export(args).await.map_err(Cow::Borrowed)),
            Some("audit-checkpoint") => Some(audit_checkpoint(args).await),
            Some("audit-verify") => Some(audit_verify(args)),
            Some("maintenance") => Some(maintenance(args).await.map_err(Cow::Borrowed)),
            Some("admin") => Some(admin(args).await.map_err(Cow::Borrowed)),
            Some("account") => Some(account(args).await),
            Some("plan") => Some(plan(args).await),
            Some("operator-key") => Some(operator_key(args).await),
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
    const USAGE: &str =
        "usage: obsidian-server maintenance on [--message <text>] | off | status [--json]";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["status"] => return print_maintenance_status(false).await,
        ["status", "--json"] => return print_maintenance_status(true).await,
        _ => {}
    }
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

async fn print_maintenance_status(json_output: bool) -> Result<(), &'static str> {
    let url = database_url("maintenance requires OBSIDIAN_DATABASE_URL")?;
    let db = connect_for_read(&url)
        .await
        .map_err(|_| "maintenance could not open the database")?;
    let (enabled, banner) = maintenance_status(&db)
        .await
        .map_err(|_| "maintenance could not read the instance")?;
    let mut stdout = std::io::stdout().lock();
    if json_output {
        let payload = serde_json::json!({
            "enabled": enabled,
            "banner": banner,
        });
        serde_json::to_writer(&mut stdout, &payload)
            .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
            .map_err(|_| "maintenance could not write stdout")?;
    } else {
        writeln!(
            stdout,
            "status={}",
            if enabled { "maintenance" } else { "open" }
        )
        .map_err(|_| "maintenance could not write stdout")?;
        if !banner.is_empty() {
            writeln!(stdout, "banner={banner}")
                .map_err(|_| "maintenance could not write stdout")?;
        }
    }
    Ok(())
}

async fn admin(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    const USAGE: &str =
        "usage: obsidian-server admin grant|recover|revoke <account id hex> | list [--json]";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list"] => return list_admins(false).await,
        ["list", "--json"] => return list_admins(true).await,
        _ => {}
    }
    let [command @ ("grant" | "recover" | "revoke"), id] = args.as_slice() else {
        return Err(USAGE);
    };
    let account = account_id(id).ok_or(USAGE)?;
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

fn account_id(hex: &str) -> Option<AccountId> {
    HEXLOWER
        .decode(hex.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(AccountId)
}

async fn account(args: impl Iterator<Item = OsString>) -> Result<(), Cow<'static, str>> {
    const USAGE: &str = "usage: obsidian-server account delete|cancel <account id hex> | block <account id hex> --reason <code> | unblock <account id hex>";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let explain = |error: account_operator::OperatorError| -> Cow<'static, str> {
        use account_operator::OperatorError;
        match error {
            OperatorError::Blocked(orgs) => format!(
                "account: remove the other members of these organizations first: {}",
                orgs.iter()
                    .map(|org| HEXLOWER.encode(&org.0))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .into(),
            OperatorError::Database(_) => "account could not update the instance".into(),
            error => format!("account: {error}").into(),
        }
    };
    let message = match args.as_slice() {
        ["block", id, "--reason", reason] => {
            let account = account_id(id).ok_or(USAGE)?;
            let url = database_url("account block requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "account could not open the database")?;
            let outcome = account_operator::block_account(&db, account, reason)
                .await
                .map_err(explain)?;
            if outcome.changed {
                format!("account blocked (reason={})", outcome.reason)
            } else {
                format!(
                    "account was already blocked (reason={}), nothing changed",
                    outcome.reason
                )
            }
        }
        ["unblock", id] => {
            let account = account_id(id).ok_or(USAGE)?;
            let url = database_url("account unblock requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "account could not open the database")?;
            account_operator::unblock_account(&db, account)
                .await
                .map_err(explain)?;
            "account unblocked".to_owned()
        }
        [command @ ("delete" | "cancel"), id] => {
            let account = account_id(id).ok_or(USAGE)?;
            let config = Config::from_env()
                .map_err(|_| "account could not read the server configuration")?;
            let mailer = config
                .smtp
                .as_ref()
                .map(Mailer::new)
                .transpose()
                .map_err(|_| "account could not read the mail settings")?;
            let db = connect_for_operator(&config.database_url)
                .await
                .map_err(|_| "account could not open the database")?;
            if *command == "delete" {
                let scheduled = account_operator::schedule_deletion(&db, account)
                    .await
                    .map_err(explain)?;
                let notice = match &mailer {
                    _ if !scheduled.added => "deletion was already scheduled, nothing changed",
                    None => "no notice was sent: mail is off",
                    Some(mailer) => match account_operator::notify(
                        &db,
                        mailer,
                        &config.public_url,
                        account,
                        scheduled.due_at,
                    )
                    .await
                    {
                        Ok(true) => "the owner was notified by mail",
                        Ok(false) => "no notice was sent: no contact email, or the mail failed",
                        Err(_) => {
                            "the owner was notified by mail, but the audit log has no entry for it"
                        }
                    },
                };
                format!("deletion due {}; {notice}", format_utc(scheduled.due_at))
            } else {
                account_operator::cancel_deletion(&db, account)
                    .await
                    .map_err(explain)?;
                "deletion cancelled".to_owned()
            }
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(std::io::stdout().lock(), "{message}")
        .map_err(|_| "account could not write stdout".into())
}

fn grant_id(hex: &str) -> Option<[u8; 16]> {
    HEXLOWER
        .decode(hex.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
}

fn default_quota_bytes() -> u64 {
    std::env::var("OBSIDIAN_DEFAULT_QUOTA_MB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(1024)
        .saturating_mul(1024 * 1024)
}

fn optional_limit(value: &str) -> Option<u64> {
    value.parse().ok()
}

fn megabytes(value: u64) -> Option<u64> {
    value.checked_mul(1024 * 1024)
}

fn limit_text(value: Option<u64>) -> String {
    value.map_or_else(|| "none".to_owned(), |limit| limit.to_string())
}

async fn plan(args: impl Iterator<Item = OsString>) -> Result<(), Cow<'static, str>> {
    const USAGE: &str = "usage: obsidian-server plan define <id> [--aliases N] [--attachment-mb N] [--file-mb N] [--team-hosting] | retire <id> | default <id> | grant <account hex> <id> [--until <RFC 3339>] | revoke <grant hex> | list | show <account hex>";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let explain = |error: plan_operator::OperatorError| -> Cow<'static, str> {
        match error {
            plan_operator::OperatorError::Database(_) => {
                "plan could not update the instance".into()
            }
            error => format!("plan: {error}").into(),
        }
    };
    let message = match args.as_slice() {
        ["define", id, flags @ ..] => {
            let mut aliases = None;
            let mut attachment_bytes = None;
            let mut attachment_file_bytes = None;
            let mut team_hosting = false;
            let mut rest = flags.iter().copied();
            while let Some(flag) = rest.next() {
                match flag {
                    "--aliases" => {
                        aliases = Some(rest.next().and_then(optional_limit).ok_or(USAGE)?);
                    }
                    "--attachment-mb" => {
                        attachment_bytes = Some(
                            rest.next()
                                .and_then(optional_limit)
                                .and_then(megabytes)
                                .ok_or(USAGE)?,
                        );
                    }
                    "--file-mb" => {
                        attachment_file_bytes = Some(
                            rest.next()
                                .and_then(optional_limit)
                                .and_then(megabytes)
                                .ok_or(USAGE)?,
                        );
                    }
                    "--team-hosting" => team_hosting = true,
                    _ => return Err(USAGE.into()),
                }
            }
            let url = database_url("plan define requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "plan could not open the database")?;
            plan_operator::define(
                &db,
                plan_operator::DefinedPlan {
                    id: (*id).to_owned(),
                    alias_limit: aliases,
                    attachment_bytes,
                    attachment_file_bytes,
                    team_hosting,
                },
                default_quota_bytes(),
            )
            .await
            .map_err(explain)?;
            format!("plan {id} defined")
        }
        ["retire", id] => {
            let url = database_url("plan retire requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "plan could not open the database")?;
            plan_operator::retire(&db, id).await.map_err(explain)?;
            format!("plan {id} retired")
        }
        ["default", id] => {
            let url = database_url("plan default requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "plan could not open the database")?;
            plan_operator::set_default(&db, id).await.map_err(explain)?;
            format!("default plan {id}")
        }
        ["grant", account, id] => grant_plan(account, id, None).await?,
        ["grant", account, id, "--until", until] => {
            let ends_at = plan_operator::parse_until(until).ok_or(USAGE)?;
            grant_plan(account, id, Some(ends_at)).await?
        }
        ["revoke", id] => {
            let grant = grant_id(id).ok_or(USAGE)?;
            let url = database_url("plan revoke requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "plan could not open the database")?;
            plan_operator::revoke(&db, grant).await.map_err(explain)?;
            "plan grant revoked".to_owned()
        }
        ["list"] => {
            let url = database_url("plan list requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_read(&url)
                .await
                .map_err(|_| "plan could not open the database")?;
            let (default, plans) = plan_operator::list(&db).await.map_err(explain)?;
            let mut lines = vec![format!("default {default}")];
            for plan in plans {
                lines.push(format!(
                    "{} aliases={} attachment={} file={} team-hosting={}{}",
                    plan.id,
                    limit_text(plan.alias_limit),
                    limit_text(plan.attachment_bytes),
                    limit_text(plan.attachment_file_bytes),
                    if plan.team_hosting { "yes" } else { "no" },
                    if plan.retired_at.is_some() {
                        " retired"
                    } else {
                        ""
                    }
                ));
            }
            lines.join("\n")
        }
        ["show", id] => {
            let account = account_id(id).ok_or(USAGE)?;
            let url = database_url("plan show requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_read(&url)
                .await
                .map_err(|_| "plan could not open the database")?;
            let (resolved, used) = plan_operator::show(&db, account).await.map_err(explain)?;
            format!(
                "default={} plans={} aliases={} attachment={} file={} team-hosting={} used={}",
                resolved.default_plan,
                resolved.plans.join(","),
                limit_text(resolved.alias_limit),
                limit_text(resolved.attachment_bytes),
                limit_text(resolved.attachment_file_bytes),
                if resolved.team_hosting { "yes" } else { "no" },
                used
            )
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(std::io::stdout().lock(), "{message}")
        .map_err(|_| "plan could not write stdout".into())
}

async fn grant_plan(
    account: &str,
    plan_id: &str,
    ends_at: Option<u64>,
) -> Result<String, Cow<'static, str>> {
    const USAGE: &str = "usage: obsidian-server plan define <id> [--aliases N] [--attachment-mb N] [--file-mb N] [--team-hosting] | retire <id> | default <id> | grant <account hex> <id> [--until <RFC 3339>] | revoke <grant hex> | list | show <account hex>";
    let account = account_id(account).ok_or(USAGE)?;
    let url = database_url("plan grant requires OBSIDIAN_DATABASE_URL")?;
    let db = connect_for_operator(&url)
        .await
        .map_err(|_| "plan could not open the database")?;
    let grant = plan_operator::grant(&db, account, plan_id, ends_at)
        .await
        .map_err(|error| match error {
            plan_operator::OperatorError::Database(_) => {
                Cow::Borrowed("plan could not update the instance")
            }
            error => Cow::Owned(format!("plan: {error}")),
        })?;
    Ok(format!("plan grant {}", HEXLOWER.encode(&grant.id)))
}

async fn operator_key(args: impl Iterator<Item = OsString>) -> Result<(), Cow<'static, str>> {
    const USAGE: &str = "usage: obsidian-server operator-key add <name> <pubkey hex> <scope> | revoke <credential hex> [--revoke-grants] | list [--json]";
    let args: Vec<String> = args
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| USAGE)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list"] => list_operator_keys(false).await.map_err(Cow::Borrowed),
        ["list", "--json"] => list_operator_keys(true).await.map_err(Cow::Borrowed),
        ["add", name, pubkey_hex, scope_name] => {
            let public_key = parse_verifying_key(pubkey_hex).map_err(|_| USAGE)?;
            let scope = OperatorScope::from_name(scope_name).ok_or(USAGE)?;
            let url = database_url("operator-key requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "operator-key could not open the database")?;
            let id = operator_keys::add(&db, name, public_key, scope)
                .await
                .map_err(|error| match error {
                    operator_keys::KeyError::Database(_) => {
                        Cow::Borrowed("operator-key could not update the instance")
                    }
                    error => Cow::Owned(format!("operator-key: {error}")),
                })?;
            writeln!(std::io::stdout().lock(), "{}", HEXLOWER.encode(&id))
                .map_err(|_| Cow::Borrowed("operator-key could not write stdout"))
        }
        ["revoke", id_hex, flags @ ..] if matches!(flags, [] | ["--revoke-grants"]) => {
            let id: [u8; 16] = HEXLOWER
                .decode(id_hex.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(USAGE)?;
            let url = database_url("operator-key requires OBSIDIAN_DATABASE_URL")?;
            let db = connect_for_operator(&url)
                .await
                .map_err(|_| "operator-key could not open the database")?;
            operator_keys::revoke(&db, id, !flags.is_empty())
                .await
                .map_err(|error| match error {
                    operator_keys::KeyError::Database(_) => {
                        Cow::Borrowed("operator-key could not update the instance")
                    }
                    error => Cow::Owned(format!("operator-key: {error}")),
                })
        }
        _ => Err(USAGE.into()),
    }
}

async fn list_operator_keys(json_output: bool) -> Result<(), &'static str> {
    let url = database_url("operator-key list requires OBSIDIAN_DATABASE_URL")?;
    let db = connect_for_read(&url)
        .await
        .map_err(|_| "operator-key list could not open the database")?;
    let credentials = operator_keys::list(&db)
        .await
        .map_err(|_| "operator-key list could not read the instance")?;
    let mut stdout = std::io::stdout().lock();
    if json_output {
        let rows: Vec<serde_json::Value> = credentials
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "id": HEXLOWER.encode(&entry.id),
                    "name": entry.name,
                    "scope": entry.scope.name(),
                    "created_at": entry.created_at,
                    "revoked_at": entry.revoked_at,
                })
            })
            .collect();
        serde_json::to_writer(&mut stdout, &rows)
            .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
            .map_err(|_| "operator-key list could not write stdout")?;
    } else {
        for entry in &credentials {
            let status = match entry.revoked_at {
                Some(revoked) => format!("revoked_at={revoked}"),
                None => "active".to_owned(),
            };
            writeln!(
                stdout,
                "{} name={} scope={} created_at={} {status}",
                HEXLOWER.encode(&entry.id),
                entry.name,
                entry.scope.name(),
                entry.created_at
            )
            .map_err(|_| "operator-key list could not write stdout")?;
        }
    }
    Ok(())
}

async fn list_admins(json_output: bool) -> Result<(), &'static str> {
    let url = database_url("admin list requires OBSIDIAN_DATABASE_URL")?;
    let db = connect_for_read(&url)
        .await
        .map_err(|_| "admin list could not open the database")?;
    let admins = operator::list(&db)
        .await
        .map_err(|_| "admin list could not read the instance")?;
    let mut stdout = std::io::stdout().lock();
    if json_output {
        let rows: Vec<serde_json::Value> = admins
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "account_id": HEXLOWER.encode(&entry.account.0),
                    "granted_at": entry.granted_at,
                })
            })
            .collect();
        serde_json::to_writer(&mut stdout, &rows)
            .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
            .map_err(|_| "admin list could not write stdout")?;
    } else {
        for entry in &admins {
            writeln!(
                stdout,
                "{} granted_at={}",
                HEXLOWER.encode(&entry.account.0),
                entry.granted_at
            )
            .map_err(|_| "admin list could not write stdout")?;
        }
    }
    Ok(())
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

async fn audit_export(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    const USAGE: &str = "usage: obsidian-server audit-export [--org <org id hex>] [--after <seq>] [--limit <count>] [--out <file>] | --start [--out <file>]";
    let mut org: Option<OrgId> = None;
    let mut after: Option<i64> = None;
    let mut limit: Option<usize> = None;
    let mut start = false;
    let mut out_path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--start") => {
                if start {
                    return Err(USAGE);
                }
                start = true;
            }
            Some("--org") => {
                if org.is_some() {
                    return Err(USAGE);
                }
                let id = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or(USAGE)?;
                org = Some(OrgId(
                    HEXLOWER
                        .decode(id.as_bytes())
                        .ok()
                        .and_then(|bytes| bytes.try_into().ok())
                        .ok_or(USAGE)?,
                ));
            }
            Some("--after") => {
                if after.is_some() {
                    return Err(USAGE);
                }
                let raw = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or(USAGE)?;
                let parsed = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|seq| *seq >= 0)
                    .ok_or(USAGE)?;
                after = Some(parsed);
            }
            Some("--limit") => {
                if limit.is_some() {
                    return Err(USAGE);
                }
                let raw = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or(USAGE)?;
                let parsed = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|count| *count >= 1)
                    .ok_or(USAGE)?;
                limit = Some(parsed);
            }
            Some("--out") => {
                if out_path.is_some() {
                    return Err(USAGE);
                }
                let value = args.next().ok_or(USAGE)?;
                if value.is_empty() {
                    return Err(USAGE);
                }
                out_path = Some(PathBuf::from(value));
            }
            _ => return Err(USAGE),
        }
    }
    if start && (org.is_some() || after.is_some() || limit.is_some()) {
        return Err(USAGE);
    }
    let url = database_url("audit export requires OBSIDIAN_DATABASE_URL")?;
    let retention = audit_retention_from_env()
        .map_err(|_| "audit export could not read the audit retention settings")?;
    let check = retention.as_ref().map(|retention| &retention.check);
    let db = connect_for_read(&url)
        .await
        .map_err(|_| "audit export could not open the database")?;
    let output = match org {
        _ if start => match export_start(&db, check).await {
            Ok(None) => return Err("audit export: no entries were removed, the log starts at 1"),
            Ok(Some(checkpoint)) => {
                let mut json = checkpoint.to_json();
                json.push(b'\n');
                Ok(json)
            }
            Err(error) => Err(error.into()),
        },
        Some(org) => export_org_json_lines(&db, org, check).await,
        None => export_json_lines(&db, check).await,
    }
    .map_err(|error| match error {
        ExportError::Chain(ChainError::StartUnchecked) => {
            "audit export needs OBSIDIAN_AUDIT_RETENTION_DAYS and \
             OBSIDIAN_AUDIT_CHECKPOINT_PUBLIC_KEY: older entries were removed"
        }
        _ => "audit export could not verify and encode the ledger",
    })?;
    let output = if after.is_some() || limit.is_some() {
        page_json_lines(&output, after.unwrap_or(0), limit.unwrap_or(usize::MAX))
            .map_err(|_| "audit export could not verify and encode the ledger")?
    } else {
        output
    };
    if let Some(path) = out_path {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(directory)
            .map_err(|_| "audit export could not create the output file")?;
        file.write_all(&output)
            .and_then(|()| file.as_file().sync_all())
            .map_err(|_| "audit export could not write the output file")?;
        file.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                "audit export output file already exists"
            } else {
                "audit export could not publish the output file"
            }
        })?;
        return Ok(());
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&output)
        .and_then(|()| stdout.flush())
        .map_err(|_| "audit export could not write stdout")
}

fn required_os_env(name: &str, missing: &'static str) -> Result<OsString, &'static str> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .ok_or(missing)
}

fn load_checkpoint_signing_key(path: &Path) -> Result<SigningKey, &'static str> {
    let file =
        File::open(path).map_err(|_| "audit checkpoint could not open the signing key file")?;
    let metadata = file
        .metadata()
        .map_err(|_| "audit checkpoint could not read the signing key file")?;
    if !metadata.is_file() {
        return Err("audit checkpoint signing key must be a regular file");
    }
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err("audit checkpoint signing key must be owned by the current user");
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(
            "audit checkpoint signing key must not be accessible by group or others (chmod 600)",
        );
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_LEN + 1));
    file.take((KEY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "audit checkpoint could not read the signing key file")?;
    if bytes.len() != KEY_LEN {
        return Err("audit checkpoint signing key must be a 32-byte raw Ed25519 seed");
    }
    let mut seed = Zeroizing::new([0u8; KEY_LEN]);
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_seed(SymmetricKey::from_zeroizing(seed)))
}

async fn audit_checkpoint(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), Cow<'static, str>> {
    const USAGE: &str =
        "usage: obsidian-server audit-checkpoint [--record] [--cbor] [--out <file>]";
    let mut cbor = false;
    let mut record = false;
    let mut out_path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--record") => {
                if record {
                    return Err(Cow::Borrowed(USAGE));
                }
                record = true;
            }
            Some("--cbor") => {
                if cbor {
                    return Err(Cow::Borrowed(USAGE));
                }
                cbor = true;
            }
            Some("--out") => {
                if out_path.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                let value = args.next().ok_or(Cow::Borrowed(USAGE))?;
                if value.is_empty() {
                    return Err(Cow::Borrowed(USAGE));
                }
                out_path = Some(PathBuf::from(value));
            }
            _ => return Err(Cow::Borrowed(USAGE)),
        }
    }
    let url =
        database_url("audit checkpoint requires OBSIDIAN_DATABASE_URL").map_err(Cow::Borrowed)?;
    let key_path = PathBuf::from(
        required_os_env(
            "OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE",
            "audit checkpoint requires OBSIDIAN_AUDIT_CHECKPOINT_KEY_FILE",
        )
        .map_err(Cow::Borrowed)?,
    );
    let signing_key = load_checkpoint_signing_key(&key_path).map_err(Cow::Borrowed)?;
    let retention = audit_retention_from_env()
        .map_err(|_| "audit checkpoint could not read the audit retention settings")?;
    let check = retention.as_ref().map(|retention| &retention.check);
    if check.is_some_and(|check| check.signer != signing_key.verifying_key()) {
        return Err(
            "audit checkpoint signing key does not match OBSIDIAN_AUDIT_CHECKPOINT_PUBLIC_KEY"
                .into(),
        );
    }
    let db = if record {
        connect_for_operator(&url).await
    } else {
        connect_for_read(&url).await
    }
    .map_err(|_| Cow::Borrowed("audit checkpoint could not open the database"))?;
    let checkpoint = if record {
        record_checkpoint_at(&db, &signing_key, check, now_secs()).await
    } else {
        create_checkpoint(&db, &signing_key, check).await
    }
    .map_err(|error| Cow::Owned(error.to_string()))?;
    let output = if cbor {
        checkpoint.to_cbor()
    } else {
        let mut json = checkpoint.to_json();
        json.push(b'\n');
        json
    };
    if let Some(path) = out_path {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    Cow::Borrowed("audit checkpoint output file already exists")
                } else {
                    Cow::Borrowed("audit checkpoint could not create the output file")
                }
            })?;
        return file
            .write_all(&output)
            .and_then(|()| file.sync_all())
            .map_err(|_| Cow::Borrowed("audit checkpoint could not write the output file"));
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&output)
        .and_then(|()| stdout.flush())
        .map_err(|_| Cow::Borrowed("audit checkpoint could not write stdout"))
}

fn parse_verifying_key(hex: &str) -> Result<VerifyingKey, &'static str> {
    const BAD_FORMAT: &str =
        "audit verify --key must be a 64-character lowercase hex Ed25519 public key";
    if hex.len() != PUBLIC_KEY_LEN * 2 {
        return Err(BAD_FORMAT);
    }
    let bytes: [u8; PUBLIC_KEY_LEN] = HEXLOWER
        .decode(hex.as_bytes())
        .ok()
        .and_then(|decoded| decoded.try_into().ok())
        .ok_or(BAD_FORMAT)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| "audit verify --key is not a valid Ed25519 public key")
}

fn read_checkpoint_file(
    path: &Path,
    cbor_only: bool,
    read_error: &'static str,
    prefix: Option<&'static str>,
) -> Result<AuditCheckpoint, Cow<'static, str>> {
    let file = File::open(path).map_err(|_| Cow::Borrowed(read_error))?;
    let mut bytes = Vec::new();
    file.take((MAX_CHECKPOINT_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Cow::Borrowed(read_error))?;
    let decoded = if cbor_only {
        AuditCheckpoint::from_cbor(&bytes)
    } else if bytes
        .iter()
        .copied()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        == Some(b'{')
    {
        AuditCheckpoint::from_json(&bytes)
    } else {
        AuditCheckpoint::from_cbor(&bytes)
    };
    decoded.map_err(|error| match prefix {
        Some(label) => Cow::Owned(format!("{label}: {error}")),
        None => Cow::Owned(error.to_string()),
    })
}

fn read_export_input(path: &Path) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    if path == Path::new("-") {
        std::io::stdin()
            .lock()
            .read_to_end(&mut bytes)
            .map_err(|_| "audit verify could not read the audit export from stdin")?;
    } else {
        File::open(path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|_| "audit verify could not read the audit export file")?;
    }
    Ok(bytes)
}

fn audit_verify(mut args: impl Iterator<Item = OsString>) -> Result<(), Cow<'static, str>> {
    const USAGE: &str = "usage: obsidian-server audit-verify --key <pubkey hex> --checkpoint <file> [--previous <file>] [--export <file> [--start <file> --retention-days <days>]] [--cbor] [--json]";
    let mut key_hex: Option<String> = None;
    let mut checkpoint_path: Option<PathBuf> = None;
    let mut previous_path: Option<PathBuf> = None;
    let mut export_path: Option<PathBuf> = None;
    let mut start_path: Option<PathBuf> = None;
    let mut min_age_secs: Option<u64> = None;
    let mut cbor_only = false;
    let mut json_output = false;

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--key") => {
                if key_hex.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                let value = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or(Cow::Borrowed(USAGE))?;
                key_hex = Some(value);
            }
            Some("--checkpoint") => {
                if checkpoint_path.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                let value = args.next().ok_or(Cow::Borrowed(USAGE))?;
                if value.is_empty() {
                    return Err(Cow::Borrowed(USAGE));
                }
                checkpoint_path = Some(PathBuf::from(value));
            }
            Some("--previous") => {
                if previous_path.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                let value = args.next().ok_or(Cow::Borrowed(USAGE))?;
                if value.is_empty() {
                    return Err(Cow::Borrowed(USAGE));
                }
                previous_path = Some(PathBuf::from(value));
            }
            Some("--export") => {
                if export_path.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                let value = args.next().ok_or(Cow::Borrowed(USAGE))?;
                if value.is_empty() {
                    return Err(Cow::Borrowed(USAGE));
                }
                export_path = Some(PathBuf::from(value));
            }
            Some("--start") => {
                if start_path.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                let value = args.next().ok_or(Cow::Borrowed(USAGE))?;
                if value.is_empty() {
                    return Err(Cow::Borrowed(USAGE));
                }
                start_path = Some(PathBuf::from(value));
            }
            Some("--retention-days") => {
                if min_age_secs.is_some() {
                    return Err(Cow::Borrowed(USAGE));
                }
                min_age_secs = Some(
                    args.next()
                        .and_then(|value| value.to_str().and_then(days))
                        .ok_or(Cow::Borrowed(USAGE))?,
                );
            }
            Some("--cbor") => {
                if cbor_only {
                    return Err(Cow::Borrowed(USAGE));
                }
                cbor_only = true;
            }
            Some("--json") => {
                if json_output {
                    return Err(Cow::Borrowed(USAGE));
                }
                json_output = true;
            }
            _ => return Err(Cow::Borrowed(USAGE)),
        }
    }

    let key_hex = key_hex.ok_or(Cow::Borrowed(USAGE))?;
    let checkpoint_path = checkpoint_path.ok_or(Cow::Borrowed(USAGE))?;
    if start_path.is_some() != min_age_secs.is_some()
        || (start_path.is_some() && export_path.is_none())
    {
        return Err(Cow::Borrowed(USAGE));
    }
    let verifying_key = parse_verifying_key(&key_hex).map_err(Cow::Borrowed)?;
    let checkpoint = read_checkpoint_file(
        &checkpoint_path,
        cbor_only,
        "audit verify could not read the checkpoint file",
        None,
    )?;
    let previous = previous_path
        .as_deref()
        .map(|path| {
            read_checkpoint_file(
                path,
                cbor_only,
                "audit verify could not read the previous checkpoint file",
                Some("previous checkpoint"),
            )
        })
        .transpose()?;
    let start = start_path
        .zip(min_age_secs)
        .map(|(path, min_age_secs)| {
            read_checkpoint_file(
                &path,
                cbor_only,
                "audit verify could not read the start checkpoint file",
                Some("start checkpoint"),
            )
            .map(|checkpoint| ExportStart {
                checkpoint,
                min_age_secs,
            })
        })
        .transpose()?;
    let export = export_path
        .as_deref()
        .map(read_export_input)
        .transpose()
        .map_err(Cow::Borrowed)?;

    match (&previous, export.as_deref()) {
        (Some(previous), Some(export)) => {
            checkpoint.verify_export_continuity(previous, &verifying_key, export, start.as_ref())
        }
        (Some(previous), None) => checkpoint.verify_continuity(previous, &verifying_key),
        (None, Some(export)) => {
            checkpoint.verify_against_export(&verifying_key, export, start.as_ref())
        }
        (None, None) => checkpoint.verify(&verifying_key),
    }
    .map_err(|error| Cow::Owned(error.to_string()))?;

    let mut stdout = std::io::stdout().lock();
    if json_output {
        let mut payload = serde_json::json!({
            "verified": true,
            "seq": checkpoint.seq,
            "row_count": checkpoint.row_count,
            "hash": HEXLOWER.encode(&checkpoint.hash),
            "export_verified": export.is_some(),
        });
        if let Some(previous) = &previous {
            payload["previous_seq"] = serde_json::json!(previous.seq);
        }
        if let Some(start) = &start {
            payload["start_seq"] = serde_json::json!(start.checkpoint.seq);
        }
        return serde_json::to_writer(&mut stdout, &payload)
            .and_then(|()| writeln!(stdout).map_err(serde_json::Error::io))
            .and_then(|()| stdout.flush().map_err(serde_json::Error::io))
            .map_err(|_| Cow::Borrowed("audit verify could not write stdout"));
    }

    let mut summary = format!(
        "verified checkpoint seq={} rows={} hash={}",
        checkpoint.seq,
        checkpoint.row_count,
        HEXLOWER.encode(&checkpoint.hash)
    );
    if let Some(previous) = &previous {
        let _ = write!(summary, " previous_seq={}", previous.seq);
    }
    if let Some(start) = &start {
        let _ = write!(summary, " start_seq={}", start.checkpoint.seq);
    }
    if export.is_some() {
        summary.push_str(" export=ok");
    }
    summary.push('\n');

    stdout
        .write_all(summary.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| Cow::Borrowed("audit verify could not write stdout"))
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
    let deletion_record_secs = config.deletion_record_secs;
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
                (
                    "account_deletion_operations",
                    obsidian_server::store::deletion::operations::delete_old(&sweeper.db, now)
                        .await,
                ),
                (
                    "hosted_tickets",
                    obsidian_server::store::hosted::delete_expired_tickets(&sweeper.db, now).await,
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
            let now = obsidian_server::state::now_secs();
            if let Some(kept) = deletion_record_secs {
                let retired = obsidian_server::store::deletion::retire_records(
                    &collector.db,
                    now.saturating_sub(kept),
                );
                match retired.await {
                    Ok(0) => {}
                    Ok(retired) => tracing::info!(retired, "old deletion records reduced"),
                    Err(error) => tracing::warn!(%error, "deletion record sweep failed"),
                }
            }
            match obsidian_server::audit::retention::remove_expired(&collector, now).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "expired audit log entries removed"),
                Err(error) => tracing::warn!(%error, "audit log retention failed"),
            }
            match obsidian_server::store::operator::delete_old_requests(&collector.db, now).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "expired operator requests removed"),
                Err(error) => tracing::warn!(%error, "operator request sweep failed"),
            }
            match obsidian_server::store::hosted::delete_old_notices(&collector.db, now).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "expired owner notices removed"),
                Err(error) => tracing::warn!(%error, "owner notice sweep failed"),
            }
            match obsidian_server::store::aliases::release_expired(&collector.db, now).await {
                Ok(0) => {}
                Ok(released) => tracing::info!(released, "expired email aliases released"),
                Err(error) => tracing::warn!(%error, "email alias release sweep failed"),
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
    let operator_listener = match &config.operator_api {
        Some(operator) => Some((TcpListener::bind(operator.listen).await?, operator.listen)),
        None => None,
    };
    tracing::info!(
        listen = %config.listen,
        operator_listen = operator_listener.as_ref().map(|(_, addr)| tracing::field::display(addr)),
        database = Dialect::from_url(&config.database_url).map_or("unknown", Dialect::name),
        "obsidian-server ready"
    );
    let connections = Connections::new(config.trusted_proxies.clone(), connection_capacity());
    if let Some((operator_listener, _)) = operator_listener {
        let (tx, mut rx_public) = tokio::sync::watch::channel(false);
        let mut rx_operator = tx.subscribe();
        tokio::spawn(async move {
            shutdown().await;
            let _ = tx.send(true);
        });
        let operator_connections =
            Connections::new(TrustedProxies::default(), connection_capacity());
        tokio::join!(
            serve(listener, router(state.clone()), connections, async move {
                let _ = rx_public.wait_for(|stopped| *stopped).await;
            }),
            serve(
                operator_listener,
                operator_router(state),
                operator_connections,
                async move {
                    let _ = rx_operator.wait_for(|stopped| *stopped).await;
                }
            ),
        );
    } else {
        serve(listener, router(state), connections, shutdown()).await;
    }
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
