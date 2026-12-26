use std::time::Duration;

use obsidian_sync::session::{HttpRequest, HttpResponse, Session, SessionError, Transport};
use obsidian_sync::{
    PairingApproval, PairingJoin, PairingQr, ServerInfo, SyncError, SyncErrorCode,
};
use obsidian_vault::{AccountCredential, DeviceId, Unlock, VaultStore};
use serde_json::json;

use super::init::read_secret_key;
use super::server::{expect_ok, install, linked, now_ms};
use super::{Reply, hex};
use crate::error::CliError;
use crate::net::http::{Http, refused};
use crate::paths::Paths;
use crate::secret::prompt;

const POLL: Duration = Duration::from_secs(2);

pub fn list(store: &VaultStore) -> Result<Reply, CliError> {
    let this = store.device_id();
    let devices = store.devices();
    let mut text = String::new();
    for listed in &devices {
        let status = match listed.revoked {
            Some(seq) => format!("revoked at registry entry {seq}"),
            None => "active".to_owned(),
        };
        let joined = listed.joined.map_or("first device", |via| via.name());
        let marker = if listed.device == this {
            "  (this device)"
        } else {
            ""
        };
        text.push_str(&format!(
            "{}  {status}  joined by {joined} at registry entry {}{marker}\n",
            hex(listed.device.0),
            listed.added
        ));
    }
    Ok(Reply::new(
        text,
        json!(
            devices
                .iter()
                .map(|listed| json!({
                    "device": hex(listed.device.0),
                    "this_device": listed.device == this,
                    "joined": listed.joined.map(|via| via.name()),
                    "via": listed.via.map(|via| via.name()),
                    "added": listed.added,
                    "revoked": listed.revoked,
                }))
                .collect::<Vec<_>>()
        ),
    ))
}

pub fn resolve(store: &VaultStore, wanted: &str) -> Result<DeviceId, CliError> {
    let wanted = wanted.trim().to_ascii_lowercase();
    let mut matches = store
        .devices()
        .into_iter()
        .filter(|listed| listed.revoked.is_none())
        .map(|listed| listed.device)
        .filter(|device| wanted.len() >= 4 && hex(device.0).starts_with(&wanted));
    match (matches.next(), matches.next()) {
        (Some(device), None) => Ok(device),
        (Some(_), Some(_)) => Err(CliError::Invalid(format!(
            "{wanted} matches more than one device"
        ))),
        (None, _) => Err(CliError::Invalid(format!("no active device {wanted}"))),
    }
}

struct Wire<'a> {
    http: &'a Http,
    failure: Option<CliError>,
}

impl Transport for Wire<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        self.http.exchange(request).map_err(|error| {
            self.failure = Some(error);
            SessionError::Unreachable
        })
    }
}

fn over(http: &Http) -> Session<Wire<'_>> {
    Session::new(Wire {
        http,
        failure: None,
    })
}

fn failed(session: &mut Session<Wire<'_>>, error: SessionError) -> CliError {
    match error {
        SessionError::Unreachable => session
            .transport
            .failure
            .take()
            .unwrap_or_else(|| error.into()),
        SessionError::Refused { status, code } => {
            refused(status, code.as_ref().map_or("", SyncErrorCode::as_str))
        }
        SessionError::Sync(SyncError::UnsupportedVersion) => CliError::Server(
            "this server does not support pairing commit-reveal; update it before pairing devices"
                .to_owned(),
        ),
        SessionError::Sync(SyncError::Expired) => CliError::Invalid(
            "the pairing request expired; run `obsidian device add` again".to_owned(),
        ),
        SessionError::Sync(SyncError::PairingOver) => CliError::Invalid(
            "another device already answered this pairing request; run `obsidian device add` again"
                .to_owned(),
        ),
        SessionError::Sync(SyncError::PairingUnconfirmed) => CliError::Invalid(
            "the new device may already have finished pairing; check `obsidian device list`"
                .to_owned(),
        ),
        SessionError::Sync(error @ SyncError::NoSecretKey) => CliError::Invalid(error.to_string()),
        error => error.into(),
    }
}

fn poll<T>(
    session: &mut Session<Wire<'_>>,
    mut step: impl FnMut(&mut Session<Wire<'_>>) -> Result<Option<T>, SessionError>,
) -> Result<T, SessionError> {
    loop {
        if let Some(value) = step(session)? {
            return Ok(value);
        }
        std::thread::sleep(POLL);
    }
}

pub fn add(paths: &Paths, url: &str, password: &str) -> Result<Reply, CliError> {
    if paths.store().exists() || paths.secret_key().exists() {
        return Err(CliError::AlreadyInitialised);
    }
    let http = Http::new(url)?;
    let info = ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?)?;
    let mut session = over(&http);
    let mut join = PairingJoin::new(http.server.clone(), &info, now_ms())
        .map_err(|error| failed(&mut session, error.into()))?;
    eprintln!(
        "On a device that is already signed in, run:\n\n  obsidian device approve {}\n\nWaiting for that device...",
        join.request()
    );
    let code = poll(&mut session, |session| join.code(session, now_ms))
        .map_err(|error| failed(&mut session, error))?;
    eprintln!(
        "Verification code: {}\n\nApprove the device only if it shows this code. Waiting for approval...",
        code.formatted()
    );
    poll(&mut session, |session| {
        join.account(session, password, now_ms)
    })
    .map_err(|error| failed(&mut session, error))?;
    let paired = join
        .finish(&mut session, now_ms)
        .map_err(|error| failed(&mut session, error))?;
    let account = paired.account;
    let store = install(
        paths,
        paired.pairing,
        &paired.secret_key,
        account,
        &paired.password,
    )?;
    Ok(Reply::new(
        format!(
            "This device is approved and signed in to {} as device {}.\n",
            http.server,
            hex(store.device_id().0)
        ),
        json!({"account": hex(account.0), "server": http.server, "device": hex(store.device_id().0)}),
    )
    .with_secret_key_storage(paths.secret_keys().location(), &paths.secret_key()))
}

pub fn approve(
    paths: &Paths,
    password: &str,
    request: &str,
    typed_code: Option<&str>,
    code_from_stdin: bool,
) -> Result<Reply, CliError> {
    let secret_key = read_secret_key(paths)?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = VaultStore::unlock(&paths.store(), Unlock::Account(credential))?;
    let (mut client, http) = linked(&store)?;
    let device = PairingQr::from_request(request)
        .map(|qr| DeviceId(*qr.pairing_id()))
        .map_err(|_| CliError::Invalid("that is not a pairing request".to_owned()))?;
    let added = hex(device.0);
    let mut session = over(&http);
    let lapsed = |session: &mut Session<Wire<'_>>, store: &VaultStore, error| match error {
        SessionError::Sync(SyncError::Expired) if store.active_devices().contains(&device) => {
            CliError::Invalid(format!(
                "the pairing request expired; if device {added} never finished signing in, remove it with `obsidian device revoke {added}`"
            ))
        }
        error => failed(session, error),
    };
    let info = ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?)?;
    let mut approval = PairingApproval::start(
        &mut session,
        &mut client,
        &mut store,
        request,
        &info,
        &secret_key,
        now_ms,
    )
    .map_err(|error| lapsed(&mut session, &store, error))?;
    let typed = if approval.needs_code() {
        poll(&mut session, |session| {
            Ok(approval
                .ready(session, &client, &store, now_ms)?
                .then_some(()))
        })
        .map_err(|error| lapsed(&mut session, &store, error))?;
        Some(match typed_code {
            Some(typed) => typed.to_owned(),
            None => {
                eprintln!("Device {added} is waiting for approval.");
                if code_from_stdin {
                    prompt::stdin_line()?.to_string()
                } else {
                    prompt::visible("Type the verification code it shows: ")?.to_string()
                }
            }
        })
    } else {
        None
    };
    approval
        .approve(
            &mut session,
            &mut client,
            &mut store,
            typed.as_deref(),
            Unlock::Account(credential),
            now_ms,
        )
        .map_err(|error| match (error, approval.code()) {
            (SessionError::Sync(SyncError::WrongCode), Ok(code)) => CliError::Invalid(format!(
                "this request has code {}, not {}; do not approve a device you cannot see",
                code.formatted(),
                typed.as_deref().unwrap_or_default()
            )),
            (error, _) => lapsed(&mut session, &store, error),
        })?;
    #[cfg(debug_assertions)]
    if approval.needs_code() && std::env::var_os("OBSIDIAN_TEST_STOP_AFTER_APPEND").is_some() {
        return Err(CliError::Invalid("stopped for the test".to_owned()));
    }
    approval
        .publish(&mut session, &client, &store, now_ms)
        .map_err(|error| lapsed(&mut session, &store, error))?;
    Ok(Reply::new(
        format!("Approved device {added}. It finishes signing in on its own.\n"),
        json!({"approved": added}),
    ))
}
