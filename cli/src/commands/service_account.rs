use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, Fingerprint, IdentityKeys, KeyError, Pin, ServiceAccountGrant,
    ServiceAccountSpec, ServiceRole, ServiceScope, ServiceTokenId, VaultScope, VerifiedIdentity,
};
use obsidian_sync::SyncErrorBody;
use obsidian_sync::service_account::{
    MAX_SERVICE_GRANT_LIFETIME_SECS, SERVICE_GRANT_EXPIRED_CODE, SERVICE_GRANT_REVOKED_CODE,
    create_grant, read_grant, revoke_grant,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_vault::VaultStore;
use serde_json::{Value, json};

use super::server::linked;
use super::{Reply, date_time, hex, unix_now, vault};
use crate::args::ServiceAccountCommand;
use crate::error::CliError;
use crate::net::http::refusal;
use crate::paths::create_private;

const MAX_IDENTITY_FILE_LEN: usize = 4096;

pub fn execute(command: &ServiceAccountCommand, store: &VaultStore) -> Result<Reply, CliError> {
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
        ServiceAccountCommand::Revoke { token } => revoke(store, token),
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
    let request = create_grant(&client, store, &grant, stamp()?)?;
    let body = service_account_response(
        http.exchange(HttpRequest::from_client(&request))?,
        grant.token_id(),
    )?;
    let stored = ServiceAccountGrant::from_cbor(&body).map_err(|_| {
        CliError::Damaged("the server returned an invalid service account grant".to_owned())
    })?;
    if stored != grant {
        return Err(CliError::Damaged(
            "the server returned a different service account grant than the one registered"
                .to_owned(),
        ));
    }
    Ok(format_grant(store, &stored, false))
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
    let request = read_grant(&client, store, token_id, stamp()?)?;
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
    grant
        .verify(&service_id, &issuer_id, unix_now())
        .map_err(|error| {
            CliError::Damaged(format!(
                "service account grant verification failed: {error}"
            ))
        })?;
    Ok(format_grant(store, &grant, true))
}

fn revoke(store: &VaultStore, token: &str) -> Result<Reply, CliError> {
    let token_id = parse_token_id(token)?;
    let (client, http) = linked(store)?;
    let request = revoke_grant(&client, store, token_id, stamp()?)?;
    service_account_response(http.exchange(HttpRequest::from_client(&request))?, token_id)?;
    let token_hex = hex(token_id.0);
    Ok(Reply::new(
        format!(
            "Revoked service account grant {token_hex}. Future server access is stopped; already-read secrets are not erased.\n"
        ),
        json!({
            "token_id": token_hex,
            "revoked": true,
        }),
    ))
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
