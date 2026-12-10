use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_account::{AccountId, SecretKey};
use obsidian_sync::HttpMethod;
use obsidian_sync::session::{HttpRequest, Session, stamp};
use obsidian_sync::{PairingOffer, PairingQr, PairingScan, ServerInfo, SyncError};
use obsidian_vault::{AccountCredential, DeviceId, Unlock, VaultStore};
use serde_json::json;

use super::init::read_secret_key;
use super::server::{expect_ok, install, linked, now_ms};
use super::{Reply, hex};
use crate::error::CliError;
use crate::net::auth;
use crate::net::http::{Http, refusal};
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

pub fn add(paths: &Paths, url: &str, password: &str) -> Result<Reply, CliError> {
    if paths.store().exists() || paths.secret_key().exists() {
        return Err(CliError::AlreadyInitialised);
    }
    let http = Http::new(url)?;
    let info = ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?)?;
    let mut offer = PairingOffer::new(http.server.clone(), now_ms(), &info).map_err(unsupported)?;
    eprintln!(
        "On a device that is already signed in, run:\n\n  obsidian device approve {}\n\nWaiting for that device...",
        BASE64URL_NOPAD.encode(&offer.qr().to_cbor()?)
    );
    let challenge = loop {
        let read = offer.challenge_read(now_ms()).map_err(expired)?;
        let response = http.exchange(bearer(HttpMethod::Get, read, Vec::new()))?;
        match response.status {
            200 => break response.body,
            404 => std::thread::sleep(POLL),
            _ => return Err(refusal(&response)),
        }
    };
    let code = {
        let (target, body, code) = offer.reveal(&challenge, now_ms()).map_err(expired)?;
        let response = http.exchange(bearer(HttpMethod::Post, target, body))?;
        if response.status == 409 {
            return Err(CliError::Invalid(
                "another device already answered this pairing request; run `obsidian device add` again".to_owned(),
            ));
        }
        if response.status != 204 {
            return Err(refusal(&response));
        }
        offer.accept_reveal(response.status, code)?;
        code
    };
    eprintln!(
        "Verification code: {}\n\nApprove the device only if it shows this code. Waiting for approval...",
        code.formatted()
    );
    let body = loop {
        let read = offer.read(code, now_ms()).map_err(expired)?;
        let response = http.exchange(HttpRequest {
            method: HttpMethod::Get,
            url: read.url,
            headers: vec![(
                "authorization",
                format!("Bearer {}", BASE64URL_NOPAD.encode(read.secret)),
            )],
            body: Vec::new(),
        })?;
        match response.status {
            200 => break response.body,
            404 => std::thread::sleep(POLL),
            _ => return Err(refusal(&response)),
        }
    };
    let pending = offer.accept(code, &body, now_ms()).map_err(expired)?;
    let account = AccountId(pending.account().0);
    let secret_key = pending
        .secret_key()
        .map(|bytes| SecretKey::from_bytes(*bytes))
        .ok_or_else(|| {
            CliError::Invalid("the approving device sent no Secret Key; update it".to_owned())
        })?;
    auth::login(&http, account, &secret_key, password)?;
    let verified = Session::new(&http).join(pending, now_ms())?;
    let store = install(paths, verified, &secret_key, account, password)?;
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

fn bearer(method: HttpMethod, read: obsidian_sync::PairingRead<'_>, body: Vec<u8>) -> HttpRequest {
    HttpRequest {
        method,
        url: read.url,
        headers: vec![(
            "authorization",
            format!("Bearer {}", BASE64URL_NOPAD.encode(read.secret)),
        )],
        body,
    }
}

fn unsupported(error: SyncError) -> CliError {
    match error {
        SyncError::UnsupportedVersion => CliError::Server(
            "this server does not support pairing commit-reveal; update it before pairing devices"
                .to_owned(),
        ),
        error => error.into(),
    }
}

fn expired(error: SyncError) -> CliError {
    match error {
        SyncError::Expired => CliError::Invalid(
            "the pairing request expired; run `obsidian device add` again".to_owned(),
        ),
        error => error.into(),
    }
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
    let mut session = Session::new(&http);
    session.sync(&mut client, &mut store)?;
    let qr = BASE64URL_NOPAD
        .decode(request.trim().as_bytes())
        .map_err(|_| CliError::Invalid("that is not a pairing request".to_owned()))?;
    let now = now_ms();
    let pairing = PairingQr::from_cbor(&qr)?;
    let added = HEXLOWER.encode(pairing.pairing_id());
    let resuming = store
        .devices()
        .iter()
        .any(|listed| listed.device == DeviceId(*pairing.pairing_id()) && listed.revoked.is_none());
    let lapsed = |error| match error {
        SyncError::Expired if resuming => CliError::Invalid(format!(
            "the pairing request expired; if device {added} never finished signing in, remove it with `obsidian device revoke {added}`"
        )),
        error => expired(error),
    };
    let info = ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?)?;
    let mut scan = PairingScan::new(&client, &qr, now, &info)
        .map_err(|error| match error {
            SyncError::UnsupportedVersion => unsupported(error),
            error => lapsed(error),
        })?
        .with_secret_key(secret_key.to_bytes());
    let mailbox = if resuming {
        scan.resume(
            &client,
            &store,
            Unlock::Account(credential),
            None,
            now,
            stamp()?,
        )
        .map_err(lapsed)?
    } else {
        let challenge = scan.challenge(&client, &store, stamp()?).map_err(lapsed)?;
        let created = expect_ok(session.send(HttpRequest::from_client(&challenge))?)?;
        scan.accept_challenge(&created, now_ms()).map_err(lapsed)?;
        loop {
            let read = scan
                .reveal_read(&client, &store, now_ms(), stamp()?)
                .map_err(lapsed)?;
            let response = session.send(HttpRequest::from_client(&read))?;
            match response.status {
                200 => {
                    scan.accept_reveal(&response.body, now_ms())
                        .map_err(lapsed)?;
                    break;
                }
                404 => std::thread::sleep(POLL),
                _ => return Err(refusal(&response)),
            }
        }
        let code = scan.code()?;
        let digits = |text: &str| -> String { text.chars().filter(char::is_ascii_digit).collect() };
        let typed = match typed_code {
            Some(typed) => typed.to_owned(),
            None => {
                eprintln!("Device {added} is waiting for approval.");
                let prompt = "Type the verification code it shows: ";
                if code_from_stdin {
                    prompt::stdin_line()?.to_string()
                } else {
                    prompt::visible(prompt)?.to_string()
                }
            }
        };
        if digits(&typed) != digits(&code.formatted()) {
            return Err(CliError::Invalid(format!(
                "this request has code {}, not {typed}; do not approve a device you cannot see",
                code.formatted()
            )));
        }
        let append = scan
            .confirm(
                &client,
                &store,
                Unlock::Account(credential),
                code,
                now,
                stamp()?,
            )
            .map_err(lapsed)?;
        let appended = expect_ok(session.send(HttpRequest::from_client(append.request()))?)?;
        let mailbox = append.accept(&mut client, &mut store, &appended, now, stamp()?)?;
        #[cfg(debug_assertions)]
        if std::env::var_os("OBSIDIAN_TEST_STOP_AFTER_APPEND").is_some() {
            return Err(CliError::Invalid("stopped for the test".to_owned()));
        }
        mailbox
    };
    let created = expect_ok(session.send(HttpRequest::from_client(mailbox.request(now)?))?)?;
    mailbox.accept(&created, now_ms())?;
    Ok(Reply::new(
        format!("Approved device {added}. It finishes signing in on its own.\n"),
        json!({"approved": added}),
    ))
}
