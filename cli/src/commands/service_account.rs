use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, Fingerprint, IdentityKeys, KeyError, MembershipEntry, Pin, ScopedVaultKey,
    ServiceAccountGrant, ServiceAccountSpec, ServiceRole, ServiceScope, ServiceTokenId, ShareGrant,
    VaultScope, VerifiedIdentity,
};
use obsidian_model::{Field, ItemKind};
use obsidian_sync::membership::{
    GrantBatch, MAX_MEMBERSHIP_BATCH_ENTRIES, MembershipBatch, append_request, read_grant_request,
    read_request, store_grants_request,
};
use obsidian_sync::service_account::{
    LiveServiceGrant, MAX_SERVICE_GRANT_LIFETIME_SECS, RevokedServiceGrant,
    SERVICE_GRANT_EXPIRED_CODE, SERVICE_GRANT_REVOKED_CODE, create_grant, read_grant,
    read_registry, read_snapshot, revoke_grant, store_write,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, Session, stamp};
use obsidian_sync::{Client, ClientRequest, SyncError, SyncErrorBody, whole_registry};
use obsidian_vault::{
    AccountCredential, ItemId, MAX_SERVICE_PIN_LEN, Record, ServicePin, ServiceReader, VaultError,
    VaultId, VaultStore,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::account::ROTATE_KEYS;
use super::emergency::{granted_snapshot, released_item};
use super::init::read_secret_key;
use super::reference::{self, Reference};
use super::server::org_owner::Report;
use super::server::{expect_ok, linked};
use super::{Reply, Secrets, date_time, hex, same_name, unix_now, vault};
use crate::args::{GrantedValue, ServiceAccountCommand};
use crate::error::CliError;
use crate::net::http::{Http, refusal};
use crate::paths::{Paths, create_private, write_private};

const MAX_IDENTITY_FILE_LEN: usize = 4096;
const MAX_MEMBERSHIP_ENTRIES: usize = 4096;

pub fn execute(
    command: &ServiceAccountCommand,
    store: &VaultStore,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    match command {
        ServiceAccountCommand::Identity { out } => identity(store, out.as_deref()),
        ServiceAccountCommand::Create {
            service_identity,
            service_fingerprint,
            vaults,
            expires,
            epoch,
        } => create(
            store,
            service_identity,
            service_fingerprint.as_deref(),
            vaults,
            *expires,
            *epoch,
        ),
        ServiceAccountCommand::Inspect {
            token,
            issuer_identity,
            issuer_fingerprint,
            service_identity,
            service_fingerprint,
        } => inspect(
            store,
            token,
            issuer_identity.as_deref(),
            issuer_fingerprint.as_deref(),
            service_identity.as_deref(),
            service_fingerprint.as_deref(),
        ),
        ServiceAccountCommand::Read { granted, .. } => read(store, granted),
        ServiceAccountCommand::Write { granted } => write(
            store,
            granted,
            &secrets.pop_front().ok_or(CliError::NoPassword)?,
        ),
        ServiceAccountCommand::Revoke { .. } => Err(CliError::Invalid(
            "this command does not use the store".to_owned(),
        )),
    }
}

fn identity(store: &VaultStore, out: Option<&Path>) -> Result<Reply, CliError> {
    let account = AccountId(store.sync_state()?.account().0);
    let (entry, verified) = own_directory(store, account)?;
    let encoded = entry.to_cbor();
    let account_hex = hex(verified.account().0);
    let fingerprint_hex = HEXLOWER.encode(&verified.fingerprint().0);
    let safety_number = verified.fingerprint().safety_number();
    let identity_b64 = BASE64URL_NOPAD.encode(&encoded);
    let mut text = format!(
        "Account        {account_hex}\nFingerprint    {fingerprint_hex}\nSafety number  {safety_number}\n"
    );
    let mut payload = json!({
        "account": account_hex,
        "fingerprint": fingerprint_hex,
        "safety_number": safety_number,
        "identity": identity_b64,
    });
    if let Some(path) = out {
        write_new_identity(path, &encoded)?;
        text.push_str(&format!("Saved          {}\n", path.display()));
        payload["out"] = json!(path.display().to_string());
    } else {
        text.push_str(&format!("Identity       {identity_b64}\n"));
    }
    Ok(Reply::new(text, payload))
}

fn create(
    store: &VaultStore,
    service_identity_path: &Path,
    service_fingerprint: Option<&str>,
    vaults: &[String],
    expires: u64,
    epoch: u64,
) -> Result<Reply, CliError> {
    if !(1..=MAX_SERVICE_GRANT_LIFETIME_SECS).contains(&expires) {
        return Err(CliError::Invalid(
            "grant expiry must be between 1 second and 366 days".to_owned(),
        ));
    }
    if epoch == 0 {
        return Err(CliError::Invalid(
            "grant epoch must be at least 1".to_owned(),
        ));
    }
    let scope = parse_scope(store, vaults)?;
    let expected_service_fp = service_fingerprint.map(parse_fingerprint).transpose()?;
    let service_id = load_identity(service_identity_path, expected_service_fp)?;
    let (client, http) = linked(store)?;
    let issuer_account = AccountId(client.state().account().0);
    let (issuer_keys, _, issuer_id) = account_identity(store, issuer_account)?;
    if service_id.account() == issuer_id.account()
        || service_id.fingerprint() == issuer_id.fingerprint()
    {
        return Err(CliError::Invalid(
            "a service account grant cannot be issued to the issuer account".to_owned(),
        ));
    }
    let issued_at = unix_now();
    let expires_at = issued_at
        .checked_add(expires)
        .ok_or_else(|| CliError::Invalid("grant expiry timestamp overflow".to_owned()))?;
    let token_id = ServiceTokenId::generate()?;
    let spec = ServiceAccountSpec::new(token_id, epoch, issued_at, expires_at, scope)?;
    let grant = ServiceAccountGrant::issue(&service_id, spec, (&issuer_keys, &issuer_id))?;
    drop(issuer_keys);
    for entry in grant.scope().vaults() {
        seal_vault(
            store,
            (&client, &http),
            &grant,
            entry.vault(),
            (&issuer_id, &service_id),
        )?;
    }
    register_grant(store, (&client, &http), &grant)?;
    Ok(format_grant(store, &grant, false))
}

fn register_grant(
    store: &VaultStore,
    (client, http): (&Client, &Http),
    grant: &ServiceAccountGrant,
) -> Result<(), CliError> {
    let request = create_grant(client, store, grant, stamp()?)?;
    let body = service_account_response(
        http.exchange(HttpRequest::from_client(&request))?,
        grant.token_id(),
    )?;
    let stored = ServiceAccountGrant::from_cbor(&body).map_err(|_| {
        CliError::Damaged("the server returned an invalid service account grant".to_owned())
    })?;
    if stored != *grant {
        return Err(CliError::Damaged(
            "the server returned a different service account grant than the one registered"
                .to_owned(),
        ));
    }
    Ok(())
}

fn inspect(
    store: &VaultStore,
    token: &str,
    issuer_identity_path: Option<&Path>,
    issuer_fingerprint: Option<&str>,
    service_identity_path: Option<&Path>,
    service_fingerprint: Option<&str>,
) -> Result<Reply, CliError> {
    let token_id = parse_token_id(token)?;
    let expected_issuer_fp = issuer_fingerprint.map(parse_fingerprint).transpose()?;
    let expected_service_fp = service_fingerprint.map(parse_fingerprint).transpose()?;
    let provided_issuer = issuer_identity_path
        .map(|path| load_identity(path, expected_issuer_fp))
        .transpose()?;
    let provided_service = service_identity_path
        .map(|path| load_identity(path, expected_service_fp))
        .transpose()?;
    let (client, http) = linked(store)?;
    let own_account = AccountId(client.state().account().0);
    let (_, own_id) = own_directory(store, own_account)?;
    let grant = fetch_grant(store, &client, &http, token_id)?;
    let (service_id, issuer_id) = match (provided_service, provided_issuer) {
        (Some(service), Some(issuer)) => {
            if issuer.account() != own_id.account() && service.account() != own_id.account() {
                return Err(CliError::Damaged(
                    "this service account grant does not belong to this account".to_owned(),
                ));
            }
            if issuer.account() == own_id.account() && issuer != own_id {
                return Err(CliError::Damaged(
                    "the issuer identity file does not match this account".to_owned(),
                ));
            }
            if service.account() == own_id.account() && service != own_id {
                return Err(CliError::Damaged(
                    "the service account identity file does not match this account".to_owned(),
                ));
            }
            (service, issuer)
        }
        (None, Some(issuer)) => (own_id, issuer),
        (Some(service), None) => (service, own_id),
        (None, None) => {
            let hint = if grant.issuer() == own_id.account() {
                "pass --service-identity <FILE> with the service account identity to verify this grant"
            } else {
                "pass --issuer-identity <FILE> with the pinned issuer identity to verify this grant"
            };
            return Err(CliError::Invalid(hint.to_owned()));
        }
    };
    if let Some(expected) = expected_issuer_fp
        && issuer_id.fingerprint() != expected
    {
        return Err(CliError::Damaged(format!(
            "service account grant verification failed: {}",
            KeyError::KeyChanged
        )));
    }
    if let Some(expected) = expected_service_fp
        && service_id.fingerprint() != expected
    {
        return Err(CliError::Damaged(format!(
            "service account grant verification failed: {}",
            KeyError::KeyChanged
        )));
    }
    verify_grant(&grant, &service_id, &issuer_id)?;
    Ok(format_grant(store, &grant, true))
}

fn fetch_grant(
    store: &VaultStore,
    client: &Client,
    http: &Http,
    token_id: ServiceTokenId,
) -> Result<ServiceAccountGrant, CliError> {
    let request = read_grant(client, store, token_id, stamp()?)?;
    let body =
        service_account_response(http.exchange(HttpRequest::from_client(&request))?, token_id)?;
    let grant = ServiceAccountGrant::from_cbor(&body).map_err(|error| {
        CliError::Damaged(format!(
            "the server returned an invalid service account grant: {error}"
        ))
    })?;
    if grant.token_id() != token_id {
        return Err(CliError::Damaged(
            "the server returned a grant for a different token ID".to_owned(),
        ));
    }
    Ok(grant)
}

fn verify_grant(
    grant: &ServiceAccountGrant,
    service: &VerifiedIdentity,
    issuer: &VerifiedIdentity,
) -> Result<(), CliError> {
    grant.verify(service, issuer, unix_now()).map_err(|error| {
        CliError::Damaged(format!(
            "service account grant verification failed: {error}"
        ))
    })
}

fn seal_vault(
    store: &VaultStore,
    (client, http): (&Client, &Http),
    grant: &ServiceAccountGrant,
    vault: VaultId,
    (issuer, service): (&VerifiedIdentity, &VerifiedIdentity),
) -> Result<(), CliError> {
    let entries = membership(store, client, http, vault)?;
    let (fresh, share) = store.seal_service_vault(grant, vault, issuer, service, &entries)?;
    let send = |request: &ClientRequest| {
        let response = http.exchange(HttpRequest::from_client(request))?;
        match response.status {
            200..300 => Ok(()),
            400 => Err(CliError::Server(
                "the server refused to store the vault key: the service account must be signed up on this server"
                    .to_owned(),
            )),
            409 => Err(CliError::Server(
                "the server refused to store the vault key: this device or the service identity file is out of date; run `obsidian sync`, export the identity again and retry"
                    .to_owned(),
            )),
            _ => Err(refusal(&response)),
        }
    };
    if !fresh.is_empty() {
        let batch = MembershipBatch { entries: fresh };
        send(&append_request(client, store, vault, &batch, stamp()?)?)?;
    }
    let batch = GrantBatch {
        grants: vec![share],
    };
    send(&store_grants_request(
        client,
        store,
        vault,
        &batch,
        stamp()?,
    )?)
}

fn membership(
    store: &VaultStore,
    client: &Client,
    http: &Http,
    vault: VaultId,
) -> Result<Vec<MembershipEntry>, CliError> {
    let mut entries: Vec<MembershipEntry> = Vec::new();
    loop {
        let after = entries.last().map(MembershipEntry::seq);
        let request = read_request(client, store, vault, after, stamp()?)?;
        let response = http.exchange(HttpRequest::from_client(&request))?;
        match response.status {
            200 => {}
            404 if entries.is_empty() => return Ok(entries),
            _ => return Err(refusal(&response)),
        }
        let page = MembershipBatch::from_cbor(&response.body)?.entries;
        let full = page.len() == MAX_MEMBERSHIP_BATCH_ENTRIES;
        entries.extend(page);
        if entries.len() > MAX_MEMBERSHIP_ENTRIES {
            return Err(SyncError::TooLarge.into());
        }
        if !full {
            return Ok(entries);
        }
    }
}

struct GrantedVault {
    reference: Reference,
    token_id: ServiceTokenId,
    client: Client,
    http: Http,
    pin_file: Option<PinFile>,
    reader: ServiceReader,
    key: ScopedVaultKey,
    items: Vec<(ItemId, Record)>,
}

impl GrantedVault {
    fn save_pin(self) -> Result<(), CliError> {
        match self.pin_file {
            Some(file) => file.save(self.reader.pin()),
            None => Ok(()),
        }
    }
}

fn read(store: &VaultStore, granted: &GrantedValue) -> Result<Reply, CliError> {
    let vault = open_granted(store, granted)?;
    let (_, record) = released_item(&vault.items, vault.reference.item())?;
    let value = reference::value(&vault.reference, record)?;
    vault.save_pin()?;
    Ok(reference::reply(&value))
}

fn write(store: &VaultStore, granted: &GrantedValue, value: &str) -> Result<Reply, CliError> {
    let vault = open_granted(store, granted)?;
    if vault.key.require_write().is_err() {
        return Err(CliError::Invalid(
            "this grant only allows reading this vault; ask the issuer for one with edit"
                .to_owned(),
        ));
    }
    let (item, record) = released_item(&vault.items, vault.reference.item())?;
    if *record.item().kind() == ItemKind::Passkey {
        return Err(CliError::Invalid(
            "a passkey cannot be changed by a service account".to_owned(),
        ));
    }
    reference::value(&vault.reference, record)?;
    let name = vault.reference.field_name();
    let field = record
        .item()
        .field_or_website(name)
        .and_then(|field| Field::text(field.name(), field.kind().clone(), value).ok())
        .ok_or_else(|| {
            CliError::Invalid(format!("this value does not fit the type of field {name}"))
        })?;
    let write = vault
        .reader
        .seal_write(&vault.key, *item, field, unix_now())
        .map_err(unverified)?;
    let request = store_write(&vault.client, store, &write, stamp()?)?;
    let response = vault.http.exchange(HttpRequest::from_client(&request))?;
    match response.status {
        404 | 405 => return Err(CliError::ServerOutdated),
        413 => {
            return Err(CliError::Server(
                "the server refused: too many changes with this grant still wait for one of the owner's devices"
                    .to_owned(),
            ));
        }
        _ => service_account_response(response, vault.token_id)?,
    };
    let reply = Reply::new(
        "Sent. The item changes when one of the owner's devices syncs next.\n".to_owned(),
        json!({"write_id": hex(write.id().0), "stored": false}),
    );
    vault.save_pin()?;
    Ok(reply)
}

fn open_granted(store: &VaultStore, granted: &GrantedValue) -> Result<GrantedVault, CliError> {
    let pin_file = match (&granted.pin, &granted.new_pin) {
        (Some(path), _) => Some(PinFile::open(path)?),
        (None, Some(path)) => Some(PinFile::create(path)?),
        (None, None) => None,
    };
    let reference = Reference::parse(&granted.reference)?;
    let token_id = parse_token_id(&granted.token)?;
    let issuer = load_identity(
        &granted.issuer_identity,
        Some(parse_fingerprint(&granted.issuer_fingerprint)?),
    )?;
    reference.check_account(|| Ok(Some(issuer.account())))?;
    let (client, http) = linked(store)?;
    let grant = fetch_grant(store, &client, &http, token_id)?;
    let pin = pin_file.as_ref().and_then(|file| file.pin.clone());
    if pin.as_ref().is_some_and(|pin| !pin.belongs_to(&grant)) {
        return Err(CliError::Invalid(
            "this pin belongs to another service account or issuer; nothing is shown".to_owned(),
        ));
    }
    let mut candidates: Vec<_> = grant.scope().vaults().map(VaultScope::vault).collect();
    if let Some(id) = candidates
        .iter()
        .copied()
        .find(|id| hex(id.0) == reference.vault())
    {
        candidates = vec![id];
    }
    let send = |request: &ClientRequest| {
        service_account_response(http.exchange(HttpRequest::from_client(request))?, token_id)
    };
    let registry =
        whole_registry(|after| send(&read_registry(&client, store, token_id, after, stamp()?)?))?;
    let mut reader = store
        .service_reader(grant, &issuer, &registry, unix_now(), pin)
        .map_err(unverified)?;
    let mut opened = Vec::new();
    for vault in candidates {
        let request = read_grant_request(&client, store, vault, stamp()?)?;
        let response = http.exchange(HttpRequest::from_client(&request))?;
        let share = match response.status {
            200 => ShareGrant::from_cbor(&response.body).map_err(VaultError::from),
            404 => Err(VaultError::StaleGrant),
            _ => return Err(refusal(&response)),
        }
        .map_err(unverified)?;
        let entries = membership(store, &client, &http, vault)?;
        let key = reader
            .open_key(vault, &entries, &share, unix_now())
            .map_err(unverified)?;
        let (head, commit, records) = granted_snapshot(&client, vault, |page| {
            let request = read_snapshot(&client, store, token_id, vault, page, stamp()?)?;
            let body = send(&request)?;
            Ok((request, body))
        })?;
        let (meta, items) = reader
            .open_snapshot(&key, head, &commit, records)
            .map_err(unverified)?;
        if hex(vault.0) == reference.vault() || same_name(meta.name(), reference.vault()) {
            opened.push((key, items));
        }
    }
    if opened.len() > 1 {
        return Err(CliError::Ambiguous(format!("vault {}", reference.vault())));
    }
    let Some((key, items)) = opened.pop() else {
        return Err(CliError::NotFound(format!(
            "vault {} in the scope of this grant",
            reference.vault()
        )));
    };
    Ok(GrantedVault {
        reference,
        token_id,
        client,
        http,
        pin_file,
        reader,
        key,
        items,
    })
}

struct PinFile {
    path: PathBuf,
    pin: Option<ServicePin>,
    _lock: File,
}

impl PinFile {
    fn open(path: &Path) -> Result<Self, CliError> {
        if !path.exists() {
            return Err(CliError::Invalid(format!(
                "there is no pin at {}; make one from a read you trust with --new-pin",
                path.display()
            )));
        }
        let lock = Self::lock(path)?;
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if metadata.uid() != rustix::process::getuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(CliError::Invalid(format!(
                "{} must belong to you and be closed to other users (chmod 600)",
                path.display()
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_SERVICE_PIN_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        let pin = ServicePin::from_cbor(&bytes).map_err(|error| {
            CliError::Damaged(format!(
                "the pin at {} is damaged: {error}; nothing is shown",
                path.display()
            ))
        })?;
        Ok(Self {
            path: path.to_owned(),
            pin: Some(pin),
            _lock: lock,
        })
    }

    fn create(path: &Path) -> Result<Self, CliError> {
        let lock = Self::lock(path)?;
        if path.symlink_metadata().is_ok() {
            return Err(CliError::Invalid(format!(
                "{} already exists; use it with --pin",
                path.display()
            )));
        }
        Ok(Self {
            path: path.to_owned(),
            pin: None,
            _lock: lock,
        })
    }

    fn lock(path: &Path) -> Result<File, CliError> {
        let lock = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(beside(path, "lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    fn save(self, pin: &ServicePin) -> Result<(), CliError> {
        let staged = beside(&self.path, "new");
        match std::fs::remove_file(&staged) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        write_private(&staged, &pin.to_cbor())?;
        std::fs::rename(&staged, &self.path)?;
        let folder = self
            .path
            .parent()
            .filter(|folder| !folder.as_os_str().is_empty());
        Ok(File::open(folder.unwrap_or(Path::new(".")))?.sync_all()?)
    }
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    name.into()
}

fn unverified(error: VaultError) -> CliError {
    match error {
        VaultError::StaleGrant => CliError::Invalid(
            "the vault key is not sealed to this service account, or was rotated since; ask the issuer to create a new grant"
                .to_owned(),
        ),
        VaultError::Rollback => CliError::Damaged(
            "the server sent older data than the pin has seen, or this computer's clock went back; nothing is shown"
                .to_owned(),
        ),
        VaultError::Fork => CliError::Damaged(
            "the server sent a vault history that does not match the pin; nothing is shown"
                .to_owned(),
        ),
        other => CliError::Damaged(format!(
            "the granted vault data failed verification and is not shown: {other}"
        )),
    }
}

pub fn revoke(
    paths: &Paths,
    password: &str,
    token: &str,
    (keep, end_other_grants): (&[String], bool),
    recovery: impl Fn() -> Result<Zeroizing<String>, CliError>,
) -> Result<Reply, CliError> {
    let token_id = parse_token_id(token)?;
    let keep = keep
        .iter()
        .map(|kept| parse_token_id(kept))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if keep.contains(&token_id) {
        return Err(CliError::Invalid(
            "a grant cannot be revoked and kept at the same time".to_owned(),
        ));
    }
    let secret_key = read_secret_key(paths)?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = super::account::unlock(paths, credential)?;
    let mut replaced: Option<Report> = None;
    let (client, http) = match linked(&store) {
        Err(CliError::KeysWaiting(command)) if command == ROTATE_KEYS => {
            replaced = Some(
                super::account::replace_keys(paths, password, Some(&recovery()?), None)?
                    .into_orgs(),
            );
            store = super::account::unlock(paths, credential)?;
            linked(&store)?
        }
        link => link?,
    };
    let request = revoke_grant(&client, &store, token_id, stamp()?)?;
    let body = http
        .exchange(HttpRequest::from_client(&request))
        .and_then(|response| service_account_response(response, token_id))
        .map_err(|why| match &replaced {
            Some(orgs) => orgs.with_failure(why),
            None => why,
        })?;
    let token_hex = hex(token_id.0);
    let unfinished = |why: CliError, vaults: Vec<String>, orgs: &Report| {
        let named = if vaults.is_empty() {
            String::new()
        } else {
            format!(" for {}", vaults.join(", "))
        };
        let notice = match orgs.text.trim_end() {
            "" => String::new(),
            text => format!("\n{text}"),
        };
        let sign_in = match &why {
            CliError::Undelivered(_, details) => details["sign_in_replaced"].clone(),
            _ => orgs.sign_in_json(),
        };
        let why = why.to_string();
        let why = why.trim_end_matches('.');
        CliError::Undelivered(
            format!(
                "revoked service account grant {token_hex}, so the server refuses it from now on, but this is not finished yet{named}: {why}. Run `obsidian service-account revoke {token_hex}` again with the same options to finish. Values it already read are not erased{notice}"
            ),
            json!({"token_id": token_hex, "revoked": true, "finished": false, "unfinished_vaults": vaults, "organizations": orgs.json(), "sign_in_replaced": sign_in}),
        )
    };
    if body.is_empty() {
        return Err(unfinished(
            CliError::ServerOutdated,
            Vec::new(),
            replaced.as_ref().unwrap_or(&Report::default()),
        ));
    }
    let revoked = RevokedServiceGrant::from_cbor(&body).map_err(|error| {
        let orgs = replaced.as_ref();
        unfinished(error.into(), Vec::new(), orgs.unwrap_or(&Report::default()))
    })?;
    let mut pending: Vec<_> = revoked
        .grant
        .scope()
        .vaults()
        .map(|entry| {
            let id = entry.vault();
            let name = store
                .vault(id)
                .map_or_else(|| hex(id.0), |vault| vault.name().to_owned());
            (id, name)
        })
        .collect();
    let (kept, others): (Vec<_>, Vec<_>) = revoked
        .live
        .into_iter()
        .partition(|live| keep.contains(&live.grant.token_id()));
    let finish = || -> Result<_, CliError> {
        let (mut client, http) = linked(&store)?;
        Session::new(&http).sync_unless_maintenance(&mut client, &mut store, None)?;
        if revoked.grant.token_id() != token_id
            || !std::iter::once(&revoked.grant)
                .chain(kept.iter().chain(&others).map(|live| &live.grant))
                .all(|grant| store.issued_service_grant(grant))
        {
            return Err(CliError::Damaged(
                "the server returned a service account grant this account did not sign".to_owned(),
            ));
        }
        let kept = kept_grants(&keep, kept)?;
        let member = revoked.grant.account();
        pending.retain(|(vault, _)| {
            !kept
                .iter()
                .any(|(grant, _)| grant.account() == member && grant.scope().contains(*vault))
        });
        match remove_member(&store, member, &mut pending) {
            Err(CliError::Vault(VaultError::RotationRequired)) if replaced.is_some() => {
                return Err(CliError::Invalid(
                    "the account keys have to be replaced once more".to_owned(),
                ));
            }
            Err(CliError::Vault(VaultError::RotationRequired)) => {
                let working = outdated(&store, &others, false)?;
                if !working.is_empty() && !end_other_grants {
                    return Err(CliError::Invalid(format!(
                        "replacing the keys also ends {}. Pass --keep <TOKEN> for each one you still trust, and --end-other-grants to let the rest end. Never keep a grant you revoked before",
                        other_grants(&store, &working)
                    )));
                }
                replaced = Some(
                    super::account::replace_keys(paths, password, Some(&recovery()?), None)?
                        .into_orgs(),
                );
                store = super::account::unlock(paths, credential)?;
                remove_member(&store, member, &mut pending)?;
            }
            done => done?,
        }
        renew_grants(&store, &kept)?;
        let ended = outdated(&store, &others, true)?;
        let still_reads = kept.iter().any(|(grant, _)| grant.account() == member);
        Ok((still_reads, ended))
    };
    let finished = finish();
    let (still_reads, ended) = finished.map_err(|why| {
        let vaults = pending.into_iter().map(|(_, name)| name).collect();
        unfinished(why, vaults, replaced.as_ref().unwrap_or(&Report::default()))
    })?;
    let access = if still_reads {
        "The service account still reads the vaults of its other grants that you kept."
    } else {
        "The service account can no longer read its vaults or get their keys."
    };
    let mut text = format!(
        "Revoked service account grant {token_hex}. {access} Values it already read are not erased.\n"
    );
    if let Some(orgs) = &replaced {
        text.push_str(
            "Replaced the account keys. Your other devices switch to them on their next sync. Your identity file changed too: export it again before you create a grant. Emergency access you gave has to be created again.\n",
        );
        text.push_str(&orgs.text);
    }
    if !keep.is_empty() {
        text.push_str(&format!(
            "Renewed {} for the new keys.\n",
            super::count(keep.len(), "other grant")
        ));
    }
    if !ended.is_empty() {
        text.push_str(&format!(
            "No longer working, because the account keys changed: {}. Create a new grant for each one you still need.\n",
            other_grants(&store, &ended)
        ));
    }
    Ok(Reply::new(
        text,
        json!({
            "token_id": token_hex,
            "revoked": true,
            "finished": true,
            "keys_replaced": replaced.is_some(),
            "organizations": replaced.as_ref().map_or_else(|| json!([]), Report::json),
            "sign_in_replaced": replaced.as_ref().map(Report::sign_in_json),
            "kept_grants": keep.iter().map(|token| hex(token.0)).collect::<Vec<_>>(),
            "ended_grants": ended.iter().map(|grant| hex(grant.token_id().0)).collect::<Vec<_>>(),
        }),
    ))
}

fn other_grants(store: &VaultStore, grants: &[&ServiceAccountGrant]) -> String {
    let named: Vec<_> = grants
        .iter()
        .map(|grant| {
            let vaults: Vec<_> = grant
                .scope()
                .vaults()
                .map(|entry| {
                    store
                        .vault(entry.vault())
                        .map_or_else(|| hex(entry.vault().0), |vault| vault.name().to_owned())
                })
                .collect();
            format!(
                "{} (service account {}, {})",
                hex(grant.token_id().0),
                hex(grant.account().0),
                vaults.join(", ")
            )
        })
        .collect();
    format!(
        "{}: {}",
        super::count(named.len(), "other service account grant"),
        named.join("; ")
    )
}

fn outdated<'a>(
    store: &VaultStore,
    grants: &'a [LiveServiceGrant],
    outdated: bool,
) -> Result<Vec<&'a ServiceAccountGrant>, CliError> {
    let (_, own) = own_directory(store, AccountId(store.sync_state()?.account().0))?;
    Ok(grants
        .iter()
        .map(|live| &live.grant)
        .filter(|grant| (grant.issuer_fingerprint() != own.fingerprint()) == outdated)
        .collect())
}

fn kept_grants(
    keep: &BTreeSet<ServiceTokenId>,
    live: Vec<LiveServiceGrant>,
) -> Result<Vec<(ServiceAccountGrant, VerifiedIdentity)>, CliError> {
    if let Some(missing) = keep
        .iter()
        .find(|token| !live.iter().any(|live| live.grant.token_id() == **token))
    {
        return Err(CliError::NotFound(format!(
            "live service account grant {} to keep",
            hex(missing.0)
        )));
    }
    live.into_iter()
        .map(|LiveServiceGrant { grant, service }| {
            let token = hex(grant.token_id().0);
            grant.check_time(unix_now()).map_err(|error| {
                CliError::Invalid(format!("grant {token} cannot be kept: {error}"))
            })?;
            let service = service
                .filter(|service| service.fingerprint() == grant.account_fingerprint())
                .ok_or_else(|| {
                    CliError::Invalid(format!(
                        "grant {token} cannot be kept: its service account changed its own keys and needs a new grant"
                    ))
                })?;
            Ok((grant, service))
        })
        .collect()
}

fn renew_grants(
    store: &VaultStore,
    kept: &[(ServiceAccountGrant, VerifiedIdentity)],
) -> Result<(), CliError> {
    let (client, http) = linked(store)?;
    let (keys, _, issuer) = account_identity(store, AccountId(client.state().account().0))?;
    let mut seals = BTreeMap::new();
    for (grant, service) in kept {
        let renewed = if grant.issuer_fingerprint() == issuer.fingerprint() {
            grant.clone()
        } else {
            let spec = ServiceAccountSpec::new(
                grant.token_id(),
                grant.epoch().saturating_add(1),
                grant.issued_at(),
                grant.expires_at(),
                grant.scope().clone(),
            )?;
            let renewed = ServiceAccountGrant::issue(service, spec, (&keys, &issuer))?;
            register_grant(store, (&client, &http), &renewed)?;
            renewed
        };
        for entry in grant.scope().vaults() {
            let place = (entry.vault(), grant.account().0);
            if store.vault(entry.vault()).is_some()
                && (entry.role() == ServiceRole::View || !seals.contains_key(&place))
            {
                seals.insert(place, (renewed.clone(), service));
            }
        }
    }
    for ((vault, _), (grant, service)) in &seals {
        seal_vault(store, (&client, &http), grant, *vault, (&issuer, service))?;
    }
    Ok(())
}

fn remove_member(
    store: &VaultStore,
    member: AccountId,
    pending: &mut Vec<(VaultId, String)>,
) -> Result<(), CliError> {
    let (client, http) = linked(store)?;
    let (_, issuer) = own_directory(store, AccountId(client.state().account().0))?;
    while let Some((vault, _)) = pending.last() {
        let entries = membership(store, &client, &http, *vault)?;
        let fresh = store.remove_service_member(member, *vault, &issuer, &entries)?;
        if !fresh.is_empty() {
            let batch = MembershipBatch { entries: fresh };
            let request = append_request(&client, store, *vault, &batch, stamp()?)?;
            expect_ok(http.exchange(HttpRequest::from_client(&request))?)?;
        }
        pending.pop();
    }
    Ok(())
}

pub(super) fn own_directory(
    store: &VaultStore,
    account: AccountId,
) -> Result<(DirectoryEntry, VerifiedIdentity), CliError> {
    let (_, entry, verified) = account_identity(store, account)?;
    Ok((entry, verified))
}

fn account_identity(
    store: &VaultStore,
    account: AccountId,
) -> Result<(IdentityKeys, DirectoryEntry, VerifiedIdentity), CliError> {
    let keys = store.identity_keys()?;
    let entry = DirectoryEntry::first(account, &keys);
    let (_, verified, _) = Pin::trust_on_first_use(&entry)?;
    Ok((keys, entry, verified))
}

fn write_new_identity(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = create_private(path).map_err(|error| match error {
        CliError::Io(io) if io.kind() == ErrorKind::AlreadyExists => CliError::Invalid(format!(
            "{} already exists; choose a new file",
            path.display()
        )),
        other => other,
    })?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}

pub(super) fn load_identity(
    path: &Path,
    expected_fingerprint: Option<Fingerprint>,
) -> Result<VerifiedIdentity, CliError> {
    let entry = load_entry(path)?;
    let (_, verified, _) = match expected_fingerprint {
        Some(fingerprint) => Pin::verified_out_of_band(&entry, &fingerprint)?,
        None => Pin::trust_on_first_use(&entry)?,
    };
    Ok(verified)
}

pub(super) fn load_entry(path: &Path) -> Result<DirectoryEntry, CliError> {
    let file = std::fs::File::open(path)
        .map_err(|_| CliError::Invalid(format!("cannot read {}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(MAX_IDENTITY_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_IDENTITY_FILE_LEN {
        return Err(CliError::Invalid(format!(
            "{} is too large to be an account identity",
            path.display()
        )));
    }
    DirectoryEntry::from_cbor(&bytes).map_err(|error| {
        CliError::Invalid(format!(
            "{} is not a valid account identity: {error}",
            path.display()
        ))
    })
}

fn parse_scope(store: &VaultStore, specs: &[String]) -> Result<ServiceScope, CliError> {
    let mut entries = Vec::with_capacity(specs.len());
    for raw in specs {
        let (vault_spec, role) = parse_vault_role(raw)?;
        let vault_id = vault(store, Some(vault_spec))?;
        entries.push(VaultScope::from_service_role(vault_id, role));
    }
    Ok(ServiceScope::new(entries)?)
}

fn parse_vault_role(raw: &str) -> Result<(&str, ServiceRole), CliError> {
    let (vault_spec, role_spec) = raw.rsplit_once(':').ok_or_else(|| {
        CliError::Invalid(format!("{raw} must be VAULT:ROLE with role view or edit"))
    })?;
    let role = parse_role(role_spec)?;
    if vault_spec.is_empty() {
        return Err(CliError::Invalid(
            "--vault requires a vault name or ID before :ROLE".to_owned(),
        ));
    }
    Ok((vault_spec, role))
}

fn parse_role(raw: &str) -> Result<ServiceRole, CliError> {
    if raw.eq_ignore_ascii_case("manage") {
        return Err(CliError::Invalid(format!(
            "{}; use view or edit",
            KeyError::DisallowedRole
        )));
    }
    ServiceRole::from_name(raw)
        .ok_or_else(|| CliError::Invalid(format!("unknown role {raw}; use view or edit")))
}

fn parse_token_id(raw: &str) -> Result<ServiceTokenId, CliError> {
    HEXLOWER
        .decode(raw.trim().as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(ServiceTokenId)
        .ok_or_else(|| {
            CliError::Invalid(
                "expected a 32-digit lowercase hex service account token ID".to_owned(),
            )
        })
}

pub(super) fn parse_fingerprint(raw: &str) -> Result<Fingerprint, CliError> {
    HEXLOWER
        .decode(raw.trim().as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(Fingerprint)
        .ok_or_else(|| {
            CliError::Invalid("expected a 64-digit lowercase hex identity fingerprint".to_owned())
        })
}

fn service_account_response(
    response: HttpResponse,
    token_id: ServiceTokenId,
) -> Result<Vec<u8>, CliError> {
    if (200..300).contains(&response.status) {
        return Ok(response.body);
    }
    let code = SyncErrorBody::from_cbor(&response.body)
        .ok()
        .map(|body| body.error.as_str().to_owned());
    match (response.status, code.as_deref()) {
        (410, Some(SERVICE_GRANT_REVOKED_CODE)) => Err(CliError::Invalid(
            "this service account grant has been revoked".to_owned(),
        )),
        (410, Some(SERVICE_GRANT_EXPIRED_CODE)) => Err(CliError::Invalid(
            "this service account grant has expired".to_owned(),
        )),
        (410, _) => Err(CliError::Invalid(
            "this service account grant is no longer active".to_owned(),
        )),
        (404, Some("not-found")) => Err(CliError::NotFound(format!(
            "service account grant {}",
            hex(token_id.0)
        ))),
        (413, Some("quota-exceeded")) => Err(CliError::Server(
            "the server refused: this account already has the maximum number of active service account grants"
                .to_owned(),
        )),
        (403, Some("unsupported")) => Err(CliError::Server(
            "the server refused: this operation requires an enrolled native device".to_owned(),
        )),
        _ => Err(refusal(&response)),
    }
}

fn format_grant(store: &VaultStore, grant: &ServiceAccountGrant, verified: bool) -> Reply {
    let token_hex = hex(grant.token_id().0);
    let account_hex = hex(grant.account().0);
    let account_fp_hex = HEXLOWER.encode(&grant.account_fingerprint().0);
    let issuer_hex = hex(grant.issuer().0);
    let issuer_fp_hex = HEXLOWER.encode(&grant.issuer_fingerprint().0);
    let mut text = format!(
        "Token       {token_hex}\nService     {account_hex}\nIssuer      {issuer_hex}\nEpoch       {}\nIssued      {}\nExpires     {}\nScope\n",
        grant.epoch(),
        date_time(grant.issued_at()),
        date_time(grant.expires_at()),
    );
    let mut scope_json = Vec::new();
    for entry in grant.scope().vaults() {
        let vault_hex = hex(entry.vault().0);
        let role = entry.role().name();
        let name = store.vault(entry.vault()).map(|named| named.name());
        if let Some(name) = name {
            text.push_str(&format!("  {vault_hex}  {name}  {role}\n"));
            scope_json.push(json!({
                "vault": vault_hex,
                "name": name,
                "role": role,
            }));
        } else {
            text.push_str(&format!("  {vault_hex}  {role}\n"));
            scope_json.push(json!({
                "vault": vault_hex,
                "role": role,
            }));
        }
    }
    if !verified {
        text.push_str(&format!(
            "Revoke it with `obsidian service-account revoke {token_hex}`\n"
        ));
    }
    let mut payload = json!({
        "token_id": token_hex,
        "account": account_hex,
        "account_fingerprint": account_fp_hex,
        "issuer": issuer_hex,
        "issuer_fingerprint": issuer_fp_hex,
        "epoch": grant.epoch(),
        "issued_at": grant.issued_at(),
        "expires_at": grant.expires_at(),
        "scope": Value::Array(scope_json),
    });
    if verified {
        payload["verified"] = json!(true);
    }
    Reply::new(text, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::service_grant_lifetime;

    #[test]
    fn service_grant_lifetime_enforces_bounds() {
        assert_eq!(service_grant_lifetime("1s"), Ok(1));
        assert_eq!(service_grant_lifetime("30m"), Ok(1800));
        assert_eq!(service_grant_lifetime("12h"), Ok(43_200));
        assert_eq!(service_grant_lifetime("7d"), Ok(7 * 86_400));
        assert_eq!(
            service_grant_lifetime("366d"),
            Ok(MAX_SERVICE_GRANT_LIFETIME_SECS)
        );
        assert!(service_grant_lifetime("0s").is_err());
        assert!(service_grant_lifetime("0d").is_err());
        assert!(service_grant_lifetime("367d").is_err());
        assert!(service_grant_lifetime("31622401s").is_err());
        assert!(service_grant_lifetime("never").is_err());
        assert!(service_grant_lifetime("unlimited").is_err());
        assert!(service_grant_lifetime("-1d").is_err());
        assert!(service_grant_lifetime("99999999999999999999d").is_err());
    }

    #[test]
    fn parse_role_allows_only_view_and_edit() {
        assert_eq!(parse_role("view").unwrap(), ServiceRole::View);
        assert_eq!(parse_role("edit").unwrap(), ServiceRole::Edit);
        assert!(
            parse_role("manage")
                .unwrap_err()
                .to_string()
                .contains("not allowed")
        );
        assert!(
            parse_role("MANAGE")
                .unwrap_err()
                .to_string()
                .contains("not allowed")
        );
        assert!(parse_role("admin").is_err());
        assert!(parse_role("").is_err());
    }

    #[test]
    fn parse_vault_role_splits_from_the_right() {
        assert_eq!(
            parse_vault_role("Prod:EU:view").unwrap(),
            ("Prod:EU", ServiceRole::View)
        );
        assert_eq!(
            parse_vault_role("Personal:edit").unwrap(),
            ("Personal", ServiceRole::Edit)
        );
        assert!(parse_vault_role("Personal").is_err());
        assert!(parse_vault_role(":view").is_err());
        assert!(parse_vault_role("Personal:manage").is_err());
    }

    #[test]
    fn parse_token_id_and_fingerprint_require_strict_lowercase_hex() {
        let token_hex = "a1".repeat(16);
        assert_eq!(
            parse_token_id(&token_hex).unwrap(),
            ServiceTokenId([0xa1; 16])
        );
        assert!(parse_token_id(&"A1".repeat(16)).is_err());
        assert!(parse_token_id("a1").is_err());
        assert!(parse_token_id(&"zz".repeat(16)).is_err());

        let fp_hex = "b2".repeat(32);
        assert_eq!(parse_fingerprint(&fp_hex).unwrap(), Fingerprint([0xb2; 32]));
        assert!(parse_fingerprint(&"B2".repeat(32)).is_err());
        assert!(parse_fingerprint(&"b2".repeat(16)).is_err());
    }

    #[test]
    fn load_identity_verifies_signature_and_optional_fingerprint() {
        let dir = std::env::temp_dir().join(format!(
            "obsidian-sa-unit-{}",
            HEXLOWER.encode(&obsidian_crypto::random_bytes::<6>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("id.cbor");
        let keys = IdentityKeys::generate().unwrap();
        let entry = DirectoryEntry::first(AccountId([0x44; 16]), &keys);
        std::fs::write(&path, entry.to_cbor()).unwrap();

        let verified = load_identity(&path, None).unwrap();
        assert_eq!(verified.account(), AccountId([0x44; 16]));
        assert_eq!(verified.fingerprint(), entry.fingerprint());

        let pinned = load_identity(&path, Some(entry.fingerprint())).unwrap();
        assert_eq!(pinned, verified);

        let wrong_fp = Fingerprint([0xff; 32]);
        assert!(load_identity(&path, Some(wrong_fp)).is_err());

        let mut tampered = entry.to_cbor();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let bad_path = dir.join("bad.cbor");
        std::fs::write(&bad_path, tampered).unwrap();
        assert!(load_identity(&bad_path, None).is_err());

        let huge_path = dir.join("huge.cbor");
        std::fs::write(&huge_path, vec![0u8; MAX_IDENTITY_FILE_LEN + 1]).unwrap();
        assert!(load_identity(&huge_path, None).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
