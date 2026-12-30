use std::time::Duration;

use obsidian_sync::session::{HttpRequest, Session, SessionError, stamp};
use obsidian_sync::{
    Client, PairingApproval, PairingJoin, PairingQr, ServerInfo, SyncError, SyncedDevicesResponse,
};
use obsidian_vault::{
    AccountCredential, DeviceId, DeviceLabel, ListedDevice, SignInReplaced, Unlock, VaultError,
    VaultStore, Via,
};
use serde_json::{Value, json};

use super::init::read_secret_key;
use super::server::{expect_ok, install, linked, now_ms};
use super::{Reply, hex};
use crate::error::CliError;
use crate::net::http::{self, Http, Wire, over};
use crate::paths::Paths;
use crate::secret::prompt;

const POLL: Duration = Duration::from_secs(2);
const ANSWER_WAIT: Duration = Duration::from_secs(3);

pub fn sign_in_warning(replaced: Option<&SignInReplaced>) -> String {
    let Some(replaced) = replaced else {
        return String::new();
    };
    let [devices, removed] = [&replaced.devices, &replaced.removed].map(|ids| {
        ids.iter()
            .map(|id| hex(id.0))
            .collect::<Vec<_>>()
            .join(", ")
    });
    let named = match devices.is_empty() {
        true => String::new(),
        false => format!(
            " Look first at {devices}. This is only a hint: sign-in data joins the account the same way."
        ),
    };
    let removed = match removed.is_empty() {
        true => String::new(),
        false => format!(
            " That data named {removed}, which is removed now: if you still have it, sign in on it again."
        ),
    };
    format!(
        "warning: the sign-in data the server kept for this account did not fit its keys, so someone may have replaced it. Check `obsidian device list` and run `obsidian device revoke <DEVICE>` for every device you do not know or no longer have.{named}{removed} `obsidian device dismiss-warning` ends this warning.\n"
    )
}

pub fn sign_in_json(replaced: Option<&SignInReplaced>) -> Value {
    json!(replaced.map(|replaced| json!({
        "devices": replaced.devices.iter().map(|id| hex(id.0)).collect::<Vec<_>>(),
        "removed": replaced.removed.iter().map(|id| hex(id.0)).collect::<Vec<_>>()
    })))
}

pub fn dismiss_warning(store: &mut VaultStore) -> Result<Reply, CliError> {
    let replaced = store.sign_in_replaced()?;
    store.dismiss_sign_in_replaced()?;
    Ok(Reply::new(
        match replaced {
            Some(_) => "Dismissed the warning about replaced sign-in data.\n",
            None => "There is no warning to dismiss.\n",
        }
        .to_owned(),
        json!({"dismissed": replaced.is_some()}),
    ))
}

fn synced_devices(store: &VaultStore) -> Option<SyncedDevicesResponse> {
    let client = Client::open(store).ok()?;
    let http = Http::within(store.linked_server()?, ANSWER_WAIT).ok()?;
    let signer = store.sync_signer().ok()?;
    let request = client.synced_devices(&signer, stamp().ok()?).ok()?;
    let response = http.exchange(HttpRequest::from_client(&request)).ok()?;
    SyncedDevicesResponse::from_cbor(&expect_ok(response).ok()?).ok()
}

pub fn list(store: &VaultStore) -> Result<Reply, CliError> {
    let this = store.device_id();
    let replaced = store.sign_in_replaced()?;
    let devices = store.devices();
    let known = synced_devices(store);
    let synced = |listed: &ListedDevice| {
        let known = known.as_ref()?;
        if known.synced.contains(&listed.device) {
            return Some(true);
        }
        let unsynced = known.unsynced.contains(&listed.device);
        (unsynced && listed.joined != Some(Via::PasswordCredential)).then_some(false)
    };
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
        let label = store.device_label(listed.device);
        let missing = || "unknown".to_owned();
        let shown =
            listed.revoked.is_none() && listed.device != this && store.linked_server().is_some();
        let sync = match synced(listed) {
            _ if !shown => "",
            Some(true) => ", sync recorded by server",
            Some(false) => ", no sync recorded by server",
            None => ", sync unknown",
        };
        text.push_str(&format!(
            "{}  {status}  joined by {joined} at registry entry {}{marker}  name {}, added on {}{sync}\n",
            hex(listed.device.0),
            listed.added,
            label.name.map_or_else(missing, |name| format!("{name:?}")),
            label.added_on.unwrap_or_else(missing)
        ));
    }
    text.push_str(&sign_in_warning(replaced.as_ref()));
    let suspicious = |device| {
        replaced
            .as_ref()
            .is_some_and(|replaced| replaced.devices.contains(&device))
    };
    Ok(Reply::new(
        text,
        json!(
            devices
                .iter()
                .map(|listed| (listed, store.device_label(listed.device)))
                .map(|(listed, label)| json!({
                    "device": hex(listed.device.0),
                    "this_device": listed.device == this,
                    "joined": listed.joined.map(|via| via.name()),
                    "via": listed.via.map(|via| via.name()),
                    "added": listed.added,
                    "revoked": listed.revoked,
                    "name": label.name,
                    "added_on": label.added_on,
                    "synced": synced(listed),
                    "suspicious": suspicious(listed.device),
                }))
                .collect::<Vec<_>>()
        ),
    ))
}

pub fn system_name() -> Option<String> {
    let system = rustix::system::uname();
    system.nodename().to_str().ok().map(str::to_owned)
}

pub fn rename(store: &mut VaultStore, wanted: &str, name: &str) -> Result<Reply, CliError> {
    let device = resolve(store, wanted)?;
    if !store.active_devices().contains(&device) {
        return Err(CliError::Invalid(format!("no active device {wanted}")));
    }
    let label = DeviceLabel {
        name: Some(name.to_owned()),
        ..store.device_label(device)
    };
    store.set_device_label(device, &label)?;
    let name = store.device_label(device).name;
    Ok(Reply::new(
        format!(
            "Named device {} {:?}. Devices on Obsidian 1.0.0 must be updated to keep syncing.\n",
            hex(device.0),
            name.as_deref().unwrap_or_default()
        ),
        json!({"device": hex(device.0), "name": name}),
    ))
}

pub fn resolve(store: &VaultStore, wanted: &str) -> Result<DeviceId, CliError> {
    let wanted = wanted.trim().to_ascii_lowercase();
    let matching = |revoked: bool| {
        store
            .devices()
            .into_iter()
            .filter(|listed| listed.revoked.is_some() == revoked)
            .map(|listed| listed.device)
            .filter(|device| wanted.len() >= 4 && hex(device.0).starts_with(&wanted))
            .collect::<Vec<_>>()
    };
    let mut matches = matching(false);
    if matches.is_empty() {
        matches = matching(true);
    }
    match matches.as_slice() {
        [device] => Ok(*device),
        [_, _, ..] => Err(CliError::Invalid(format!(
            "{wanted} matches more than one device"
        ))),
        [] => Err(CliError::Invalid(format!("no active device {wanted}"))),
    }
}

fn failed(session: &mut Session<Wire<'_>>, error: SessionError) -> CliError {
    match error {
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
        error => http::failed(session, error),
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
    let lapsed = |session: &mut Session<Wire<'_>>, store: &VaultStore, error| {
        let active = store.active_devices().contains(&device);
        let why = match &error {
            SessionError::Sync(SyncError::Expired) if active => "the pairing request expired",
            SessionError::Sync(SyncError::Vault(VaultError::NotFound)) if active => {
                "this pairing can no longer be finished"
            }
            _ => return failed(session, error),
        };
        let paired = store.devices().iter().any(|listed| {
            listed.device == device
                && listed.joined == Some(Via::Pairing)
                && device != store.device_id()
        });
        let removal = if paired {
            format!(
                ", and if device {added} never finished signing in, remove it with `obsidian device revoke {added}`"
            )
        } else {
            String::new()
        };
        CliError::Invalid(format!("{why}; check `obsidian device list`{removal}"))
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
