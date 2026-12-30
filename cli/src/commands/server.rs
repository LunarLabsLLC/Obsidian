pub mod org;
pub mod org_forget;
pub mod org_owner;
pub mod org_recovery;
pub mod org_restart;

use obsidian_account::SecretKey;
use obsidian_sync::auth::{account_email_request, normalize_email};
use obsidian_sync::session::{HttpRequest, Session, SyncOutcome, stamp};
use obsidian_sync::{Client, MaintenanceStatus, RequestProof, ServerInfo, SignIn, whole_registry};
use obsidian_vault::{AccountCredential, Protection, Unlock, VaultStore};
use serde_json::json;

use super::init::read_secret_key;
use super::{Reply, hex};
use crate::error::CliError;
use crate::net::auth::{self, PROFILE, Registration};
use crate::net::http::{Http, failed, over, refusal};
use crate::paths::{Paths, private_dir};

pub fn email(raw: &str) -> Result<String, CliError> {
    normalize_email(raw).ok_or_else(|| CliError::Invalid(format!("{raw} is not an email address")))
}

pub fn account_id(raw: &str) -> Result<obsidian_account::AccountId, CliError> {
    obsidian_account::AccountId::parse(raw)
        .ok_or_else(|| CliError::Invalid(obsidian_account::ACCOUNT_ID_REFUSED.to_owned()))
}

pub fn wrong_server_credentials(error: CliError) -> CliError {
    match error {
        CliError::WrongCredentials => {
            CliError::Invalid("wrong Account ID, password or Secret Key".to_owned())
        }
        other => other,
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

pub fn expect_ok(response: obsidian_sync::session::HttpResponse) -> Result<Vec<u8>, CliError> {
    if (200..300).contains(&response.status) {
        Ok(response.body)
    } else {
        Err(refusal(&response))
    }
}

pub fn linked(store: &VaultStore) -> Result<(Client, Http), CliError> {
    let (client, http) = connect(store)?;
    if matches!(
        Session::new(&http).waiting_keys_landed(&client, store),
        Ok(true)
    ) {
        return Err(CliError::KeysWaiting(super::account::finishing(store)?));
    }
    Ok((client, http))
}

pub fn connect(store: &VaultStore) -> Result<(Client, Http), CliError> {
    let client = Client::open(store).map_err(|_| CliError::NotLinked)?;
    let (server, _) = client.state().server_pin().ok_or(CliError::NotLinked)?;
    let http = Http::new(server)?;
    Ok((client, http))
}

pub fn signup(
    paths: &Paths,
    url: &str,
    email_address: Option<&str>,
    all_devices_updated: bool,
    password: &str,
) -> Result<Reply, CliError> {
    let http = Http::new(url)?;
    let email = email_address.map(email).transpose()?;
    let secret_key = read_secret_key(paths)?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = VaultStore::unlock(&paths.store(), Unlock::Account(credential))?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let existing = Client::open(&store).ok();
    if let Some((server, _)) = existing
        .as_ref()
        .and_then(|client| client.state().server_pin())
        && server != http.server
    {
        return Err(CliError::Invalid(format!(
            "this vault is already linked to {server}"
        )));
    }
    store.require_confirmed_recovery_key()?;
    store.require_sign_up_room()?;
    if !all_devices_updated && store.holds_restored_vault_key()? {
        return Err(CliError::Invalid(
            "a restore added vaults here, and Obsidian 1.0.0 cannot sign in to such an account; update Obsidian on every device you sign in on, then run this again with --all-devices-updated. Nothing was sent"
                .to_owned(),
        ));
    }
    http.require_current_server()?;
    let (root_key, epoch) = store.account_root_key(credential)?;
    let recovery = store.recovery_target().ok_or_else(|| {
        CliError::Invalid("this vault has no recovery key; it cannot be linked".to_owned())
    })?;
    auth::register(
        &http,
        &Registration {
            email: email.as_deref(),
            account,
            epoch,
            root_key: &root_key,
            recovery,
        },
        &secret_key,
        password,
    )?;
    let login =
        auth::login(&http, account, &secret_key, password).map_err(auth::registered_elsewhere)?;
    if login.finished.identity.is_none()
        || existing
            .as_ref()
            .is_none_or(|client| client.state().registry_receipt().is_none())
    {
        store.require_matching_signup_key(&login.root_key()?)?;
    }
    let mut session = over(&http);
    let mut client = match existing {
        Some(client) => client,
        None => {
            let info = ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?)?;
            Client::turn_on_sync(&mut store, &http.server, info.receipt_key)?
        }
    };
    if client.state().registry_receipt().is_none() {
        store.settle_device_labels(super::device::system_name().as_deref(), Some(0))?;
        let (owner_key, owner_device) = auth::enrol(&http, &login)?;
        session.register(&mut client, &mut store, |request| {
            let stamp = stamp()?;
            Ok(RequestProof::sign(
                &owner_key,
                request.method,
                &request.url,
                stamp.now_secs,
                stamp.jti,
                &request.body,
                obsidian_vault::AccountId(account.0),
                obsidian_vault::DeviceId(owner_device),
            )?
            .to_header())
        })?;
    }
    session.push(&mut client, &mut store)?;
    if login.finished.identity.is_none() {
        session
            .store_sign_in_identity(&mut client, &mut store, credential)
            .map_err(|error| failed(&mut session, error))?;
    }
    Ok(Reply::new(
        format!(
            "Linked account {0} to {1}. Sign in on another device with `obsidian server signin {1} --account {0}`.\n",
            hex(account.0),
            http.server
        ),
        json!({"account": hex(account.0), "server": http.server}),
    ))
}

pub fn signin(
    paths: &Paths,
    url: &str,
    account: &str,
    password: &str,
    secret_key: &str,
) -> Result<Reply, CliError> {
    if paths.store().exists() || paths.secret_key().exists() {
        return Err(CliError::AlreadyInitialised);
    }
    let http = Http::new(url)?;
    let account = account_id(account)?;
    let secret_key = SecretKey::parse(secret_key.trim(), account)
        .map_err(|_| wrong_server_credentials(CliError::WrongCredentials))?;
    let login =
        auth::login(&http, account, &secret_key, password).map_err(wrong_server_credentials)?;
    let root_key = login.root_key()?;
    let identity = login.finished.identity.as_deref().ok_or_else(|| {
        CliError::Server(
            "this account has no sign-in identity yet; finish `obsidian server signup` on the first device"
                .to_owned(),
        )
    })?;
    let sign_in = SignIn::new(
        http.server.clone(),
        obsidian_vault::AccountId(account.0),
        (root_key, login.root_epoch()?),
        identity,
        login
            .finished
            .recovery
            .clone()
            .map(serde_bytes::ByteBuf::into_vec),
        now_ms(),
    )?;
    let mut session = Session::new(&http);
    let entries = whole_registry(|after| {
        let proof = sign_in.registry_request(after, stamp()?)?;
        expect_ok(session.send(HttpRequest::from_proof(&proof))?)
    })?;
    let append = sign_in.append(entries, stamp()?)?;
    let appended = expect_ok(session.send(append.request().clone())?)?;
    let verified = session.join(append.accept(&appended)?, now_ms())?;
    let store = install(paths, verified, &secret_key, account, password)?;
    let items: usize = store
        .vaults()
        .into_iter()
        .map(|(vault, _)| store.items(vault).map_or(0, |items| items.len()))
        .sum();
    Ok(Reply::new(
        format!(
            "Signed in to {} as account {}. This device has {items} items.\n",
            http.server,
            hex(account.0)
        ),
        json!({"account": hex(account.0), "server": http.server, "items": items}),
    )
    .with_secret_key_storage(paths.secret_keys().location(), &paths.secret_key()))
}

pub fn install(
    paths: &Paths,
    verified: obsidian_sync::VerifiedPairing,
    secret_key: &SecretKey,
    account: obsidian_account::AccountId,
    password: &str,
) -> Result<VaultStore, CliError> {
    private_dir(&paths.data)?;
    let installed = verified
        .install(
            &paths.store(),
            Protection::Account(
                AccountCredential {
                    secret_key,
                    password,
                },
                PROFILE,
            ),
            None,
        )
        .map_err(CliError::from)
        .and_then(|mut store| {
            store.settle_device_labels(super::device::system_name().as_deref(), Some(0))?;
            paths.secret_keys().save(&secret_key.encode(account))?;
            Ok(store)
        });
    installed.inspect_err(|_| {
        let _ = std::fs::remove_file(paths.store());
        let _ = paths.secret_keys().forget();
    })
}

pub fn set_email(store: &VaultStore, address: Option<&str>) -> Result<Reply, CliError> {
    let (client, http) = linked(store)?;
    let address = address.map(email).transpose()?;
    let request = account_email_request(&client, store, address.as_deref(), stamp()?)?;
    expect_ok(http.exchange(HttpRequest::from_client(&request))?)?;
    let text = match address.as_deref() {
        Some(address) => format!(
            "{address} is the contact address for recovery notices on {}. It is not verified and never signs you in.\n",
            http.server
        ),
        None => format!("Cleared the contact address on {}.\n", http.server),
    };
    Ok(Reply::new(
        text,
        json!({"server": http.server, "email": address}),
    ))
}

pub fn status(store: &VaultStore) -> Result<Reply, CliError> {
    let (client, http) = connect(store)?;
    let state = client.state();
    let vaults: Vec<_> = store
        .vaults()
        .into_iter()
        .map(|(vault, named)| {
            (
                named.name().to_owned(),
                client
                    .last_synced(vault)
                    .map(|ms| super::date_time(ms / 1000)),
            )
        })
        .collect();
    let mut text = format!(
        "Server   {}\nAccount  {}\nDevice   {}\n",
        http.server,
        hex(state.account().0),
        hex(state.device().0)
    );
    for (name, synced) in &vaults {
        text.push_str(&format!(
            "Vault    {name}: {}\n",
            synced.as_deref().unwrap_or("never synced")
        ));
    }
    Ok(Reply::new(
        text,
        json!({
            "server": http.server,
            "account": hex(state.account().0),
            "device": hex(state.device().0),
            "vaults": vaults.iter().map(|(name, synced)| json!({"name": name, "last_synced": synced})).collect::<Vec<_>>(),
        }),
    ))
}

pub fn maintenance_url(url: &str) -> Result<Reply, CliError> {
    let http = Http::new(url)?;
    maintenance_on(&http)
}

pub fn maintenance_linked(store: &VaultStore) -> Result<Reply, CliError> {
    let (_, http) = connect(store)?;
    maintenance_on(&http)
}

fn maintenance_on(http: &Http) -> Result<Reply, CliError> {
    let body = expect_ok(http.get("/v1/instance/maintenance")?)?;
    let status =
        MaintenanceStatus::from_cbor(&body).map_err(|error| CliError::Server(error.to_string()))?;
    let banner = (status.enabled && !status.banner.trim().is_empty()).then_some(status.banner);
    let mut text = format!(
        "Server   {}\nStatus   {}\n",
        http.server,
        if status.enabled {
            "maintenance"
        } else {
            "normal"
        }
    );
    if let Some(raw) = banner.as_deref() {
        text.push_str(&format!(
            "Banner   {}\n",
            super::share::printable(raw).as_str()
        ));
    }
    Ok(Reply::new(
        text,
        json!({
            "server": http.server,
            "maintenance": status.enabled,
            "banner": banner,
        }),
    ))
}

pub fn info_url(url: &str) -> Result<Reply, CliError> {
    let http = Http::new(url)?;
    info_on(&http)
}

pub fn info_linked(store: &VaultStore) -> Result<Reply, CliError> {
    let (_, http) = connect(store)?;
    info_on(&http)
}

fn info_on(http: &Http) -> Result<Reply, CliError> {
    let body = expect_ok(http.get("/v1/info")?)?;
    let info = ServerInfo::from_cbor(&body).map_err(|error| CliError::Server(error.to_string()))?;
    let signup_mode = info.signup_mode.as_str();
    let breach_source = info
        .breach_source
        .as_ref()
        .map(|source| source.as_str().to_owned());
    let versions: Vec<String> = info.versions.iter().map(u64::to_string).collect();
    let mut text = format!(
        "Server       {}\nSignup       {}\nVersions     {}\n",
        http.server,
        signup_mode,
        versions.join(", "),
    );
    if let Some(source) = breach_source.as_deref() {
        text.push_str(&format!("Breach check {source}\n"));
    }
    Ok(Reply::new(
        text,
        json!({
            "server": http.server,
            "signup_mode": signup_mode,
            "versions": info.versions,
            "pairing_commit_reveal": info.pairing_commit_reveal,
            "breach_source": breach_source,
        }),
    ))
}

pub fn create_vault(
    store: &mut VaultStore,
    name: &str,
) -> Result<obsidian_vault::VaultId, CliError> {
    let (mut client, http) = linked(store)?;
    Ok(Session::new(&http).create_vault(&mut client, store, name)?)
}

pub fn delete_vault(
    store: &mut VaultStore,
    vault: obsidian_vault::VaultId,
    into_trash: bool,
) -> Result<(), CliError> {
    let (mut client, http) = linked(store)?;
    Ok(Session::new(&http).delete_vault(&mut client, store, vault, into_trash)?)
}

pub fn sync(store: &mut VaultStore) -> Result<Reply, CliError> {
    let (mut client, http) = linked(store)?;
    let mut session = Session::new(&http);
    let name = super::device::system_name();
    let outcome = session.sync_unless_maintenance(&mut client, store, name.as_deref())?;
    let replaced = store.sign_in_replaced()?;
    let sign_in = super::device::sign_in_json(replaced.as_ref());
    let sign_in_warning = super::device::sign_in_warning(replaced.as_ref());
    let requests = session.emergency_requests(&client, store);
    let emergency_notice = match &requests {
        Ok(requests) => super::emergency::warning(requests),
        Err(_) => "Could not check for open emergency access requests. Run `obsidian emergency requests` to try again.\n".to_owned(),
    };
    let emergency_requests = requests.ok().map(|requests| requests.len());
    if let SyncOutcome::Maintenance { banner } = outcome {
        let notice = banner.as_deref().map(super::share::printable);
        return Ok(Reply::new(
            format!(
                "Pulled from {}. The server is in maintenance; local changes stay on this device \
                 until `obsidian sync` runs after it ends.\n{}{sign_in_warning}{emergency_notice}",
                http.server,
                notice
                    .as_ref()
                    .map_or(String::new(), |text| format!("{}\n", text.as_str()))
            ),
            json!({"server": http.server, "maintenance": true, "banner": banner, "emergency_requests": emergency_requests, "sign_in_replaced": sign_in}),
        ));
    }
    let resealed = super::attachment::reseal_with(&mut client, store, &http);
    let note = resealed.note(true);
    let swept =
        super::attachment::sweep_unreferenced(&client, store, &http).unwrap_or_else(|error| {
            format!("Removing unused attachments stopped ({error}); `obsidian sync` tries again.\n")
        });
    let held = super::recovery::held(&client, store, &http)?;
    let (deletion_due_at, outdated) = match super::account::deletion(&client, store, &http) {
        Ok((due_at, _)) => (due_at, false),
        Err(CliError::ServerOutdated) => (None, true),
        Err(error) => return Err(error),
    };
    let update_notice = if outdated {
        "warning: the server runs an older version of Obsidian; update the server.\n"
    } else {
        ""
    };
    let items: usize = store
        .vaults()
        .into_iter()
        .map(|(vault, _)| store.items(vault).map_or(0, |items| items.len()))
        .sum();
    Ok(Reply::new(
        format!(
            "Synced with {}. {items} items.\n{update_notice}{note}{swept}{}{}{sign_in_warning}{emergency_notice}",
            http.server,
            super::account::deletion_warning(&http.server, deletion_due_at),
            super::recovery::warning(&held)
        ),
        json!({"server": http.server, "maintenance": false, "items": items, "recoveries_on_hold": held.len(), "emergency_requests": emergency_requests, "deletion_due_at": deletion_due_at, "server_outdated": outdated, "attachments": resealed.json(), "sign_in_replaced": sign_in}),
    ))
}
