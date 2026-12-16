use std::path::Path;

use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId};
use obsidian_sync::SyncErrorBody;
use obsidian_sync::emergency::{create_grant, deny_access, request_access, revoke_grant};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_vault::VaultStore;
use serde_json::json;

use super::server::linked;
use super::service_account::{load_identity, own_directory, parse_fingerprint};
use super::{Reply, hex, vault};
use crate::args::EmergencyCommand;
use crate::error::CliError;
use crate::net::http::refusal;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Request,
    Deny,
    Revoke,
}

impl Action {
    fn conflict(self) -> &'static str {
        match self {
            Self::Request => "this emergency grant was already denied or revoked",
            Self::Deny => "this emergency grant was revoked, or nobody has requested access yet",
            Self::Revoke => "the grant changed while it was being revoked; try again",
        }
    }
}

pub fn execute(command: &EmergencyCommand, store: &VaultStore) -> Result<Reply, CliError> {
    match command {
        EmergencyCommand::Create {
            contact_identity,
            contact_fingerprint,
            vaults,
            wait,
        } => create(store, contact_identity, contact_fingerprint, vaults, *wait),
        EmergencyCommand::Request { grant } => run(store, Action::Request, grant),
        EmergencyCommand::Deny { grant } => run(store, Action::Deny, grant),
        EmergencyCommand::Revoke { grant } => run(store, Action::Revoke, grant),
    }
}

fn create(
    store: &VaultStore,
    contact_identity: &Path,
    contact_fingerprint: &str,
    wanted: &[String],
    wait: u64,
) -> Result<Reply, CliError> {
    let contact = load_identity(
        contact_identity,
        Some(parse_fingerprint(contact_fingerprint)?),
    )?;
    let mut vaults = Vec::with_capacity(wanted.len());
    for name in wanted {
        let id = vault(store, Some(name))?;
        if vaults.contains(&id) {
            return Err(CliError::Invalid(format!(
                "{name} names a vault that is already chosen"
            )));
        }
        vaults.push(id);
    }
    let (client, http) = linked(store)?;
    let (_, owner) = own_directory(store, AccountId(client.state().account().0))?;
    if contact.account() == owner.account() || contact.fingerprint() == owner.fingerprint() {
        return Err(CliError::Invalid(
            "an emergency contact must be another account".to_owned(),
        ));
    }
    let grant = store.seal_emergency_grant(
        EmergencyGrantId::generate()?,
        &vaults,
        wait,
        &owner,
        &contact,
    )?;
    let request = create_grant(&client, store, &grant, stamp()?)?;
    let response = http.exchange(HttpRequest::from_client(&request))?;
    if response.status == 404 {
        return Err(CliError::NotFound(
            "a chosen vault on the server; sync this device first".to_owned(),
        ));
    }
    let body = outcome(
        "this emergency grant ID is already used; try again",
        grant.id(),
        response,
    )?;
    if EmergencyGrant::from_cbor(&body).ok().as_ref() != Some(&grant) {
        return Err(CliError::Damaged(
            "the server returned a different emergency grant than the one registered".to_owned(),
        ));
    }
    Ok(created(store, &grant))
}

fn created(store: &VaultStore, grant: &EmergencyGrant) -> Reply {
    let grant_hex = hex(grant.id().0);
    let contact_hex = hex(grant.contact().0);
    let fingerprint_hex = HEXLOWER.encode(&grant.contact_fingerprint().0);
    let wait = grant.waiting_period_secs();
    let mut text = format!(
        "Created emergency grant {grant_hex}\nContact      {contact_hex}\nFingerprint  {fingerprint_hex}\nWaiting      {}\nVaults\n",
        waiting(wait)
    );
    let mut vaults = Vec::new();
    for (id, epoch) in grant.vaults() {
        let vault_hex = hex(id.0);
        let name = store.vault(id).map(|named| named.name()).unwrap_or("");
        text.push_str(&format!("  {vault_hex}  {name}\n"));
        vaults.push(json!({"vault": vault_hex, "name": name, "epoch": epoch}));
    }
    text.push_str(&format!(
        "The contact can request access; you are notified and can deny it until the waiting period ends. A server that colludes with the contact can skip the wait.\nRevoke it with `obsidian emergency revoke {grant_hex}`\n"
    ));
    Reply::new(
        text,
        json!({
            "grant_id": grant_hex,
            "state": "created",
            "contact": contact_hex,
            "contact_fingerprint": fingerprint_hex,
            "waiting_period_secs": wait,
            "vaults": vaults,
        }),
    )
}

fn waiting(secs: u64) -> String {
    match (secs % 86_400, secs % 3_600) {
        _ if secs == 86_400 => "1 day".to_owned(),
        (0, _) => format!("{} days", secs / 86_400),
        (_, 0) => format!("{} hours", secs / 3_600),
        _ => format!("{secs} seconds"),
    }
}

fn run(store: &VaultStore, action: Action, raw: &str) -> Result<Reply, CliError> {
    let grant = parse_grant_id(raw)?;
    let (client, http) = linked(store)?;
    let request = match action {
        Action::Request => request_access(&client, store, grant, stamp()?)?,
        Action::Deny => deny_access(&client, store, grant, stamp()?)?,
        Action::Revoke => revoke_grant(&client, store, grant, stamp()?)?,
    };
    outcome(
        action.conflict(),
        grant,
        http.exchange(HttpRequest::from_client(&request))?,
    )?;
    Ok(reply(action, grant))
}

fn reply(action: Action, grant: EmergencyGrantId) -> Reply {
    let grant_hex = hex(grant.0);
    let (text, state) = match action {
        Action::Request => (
            format!(
                "Requested emergency access to grant {grant_hex}. The owner is notified and can deny it until the waiting period ends.\n"
            ),
            "requested",
        ),
        Action::Deny => (
            format!("Denied the emergency access request on grant {grant_hex}.\n"),
            "denied",
        ),
        Action::Revoke => (
            format!(
                "Revoked emergency grant {grant_hex}. Future release is stopped; anything already released is not erased.\n"
            ),
            "revoked",
        ),
    };
    Reply::new(text, json!({"grant_id": grant_hex, "state": state}))
}

fn parse_grant_id(raw: &str) -> Result<EmergencyGrantId, CliError> {
    HEXLOWER
        .decode(raw.trim().as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(EmergencyGrantId)
        .ok_or_else(|| {
            CliError::Invalid("expected a 32-digit lowercase hex emergency grant ID".to_owned())
        })
}

fn outcome(
    conflict: &str,
    grant: EmergencyGrantId,
    response: HttpResponse,
) -> Result<Vec<u8>, CliError> {
    if (200..300).contains(&response.status) {
        return Ok(response.body);
    }
    let code = SyncErrorBody::from_cbor(&response.body)
        .ok()
        .map(|body| body.error.as_str().to_owned());
    match (response.status, code.as_deref()) {
        (404, Some("not-found")) => Err(CliError::NotFound(format!(
            "emergency grant {}",
            hex(grant.0)
        ))),
        (409, Some("conflict")) => Err(CliError::Invalid(conflict.to_owned())),
        (403, Some("unsupported")) => Err(CliError::Server(
            "the server refused: this operation requires an enrolled native device".to_owned(),
        )),
        (413, Some("quota-exceeded")) => Err(CliError::Server(
            "the server refused: this account already has the maximum number of active emergency grants"
                .to_owned(),
        )),
        _ => Err(refusal(&response)),
    }
}

#[cfg(test)]
mod tests {
    use obsidian_sync::SyncErrorCode;

    use super::*;
    use crate::args::emergency_wait;

    fn failure(status: u16, error: SyncErrorCode) -> HttpResponse {
        HttpResponse {
            status,
            body: SyncErrorBody {
                error,
                head: None,
                retry_after: None,
            }
            .to_cbor()
            .unwrap(),
        }
    }

    #[test]
    fn grant_ids_require_strict_lowercase_hex() {
        assert_eq!(
            parse_grant_id(&"a1".repeat(16)).unwrap(),
            EmergencyGrantId([0xa1; 16])
        );
        assert!(parse_grant_id(&"A1".repeat(16)).is_err());
        assert!(parse_grant_id("a1").is_err());
        assert!(parse_grant_id(&"zz".repeat(16)).is_err());
    }

    #[test]
    fn successful_and_idempotent_replies_are_accepted() {
        for status in [200, 204] {
            let response = HttpResponse {
                status,
                body: Vec::new(),
            };
            assert!(outcome("", EmergencyGrantId([1; 16]), response).is_ok());
        }
    }

    #[test]
    fn refusals_map_to_clear_errors_per_action() {
        let grant = EmergencyGrantId([2; 16]);
        let missing = outcome(
            Action::Request.conflict(),
            grant,
            failure(404, SyncErrorCode::NotFound),
        )
        .unwrap_err();
        assert!(matches!(missing, CliError::NotFound(what) if what.contains(&"02".repeat(16))));
        for action in [Action::Request, Action::Deny, Action::Revoke] {
            let conflict = outcome(
                action.conflict(),
                grant,
                failure(409, SyncErrorCode::Conflict),
            )
            .unwrap_err();
            assert!(matches!(conflict, CliError::Invalid(why) if why == action.conflict()));
        }
        let unsupported = outcome(
            Action::Revoke.conflict(),
            grant,
            failure(403, SyncErrorCode::Unsupported),
        )
        .unwrap_err();
        assert!(matches!(unsupported, CliError::Server(why) if why.contains("native device")));
        let full = outcome("", grant, failure(413, SyncErrorCode::QuotaExceeded)).unwrap_err();
        assert!(matches!(full, CliError::Server(why) if why.contains("emergency grants")));
    }

    #[test]
    fn waiting_periods_stay_between_a_day_and_a_year() {
        assert_eq!(emergency_wait("24h"), Ok(86_400));
        assert_eq!(emergency_wait("7d"), Ok(7 * 86_400));
        assert_eq!(emergency_wait("365d"), Ok(365 * 86_400));
        for refused in ["23h", "86399s", "0d", "366d", "-1d", "7", "never"] {
            assert!(emergency_wait(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn waiting_periods_read_in_the_largest_whole_unit() {
        assert_eq!(waiting(86_400), "1 day");
        assert_eq!(waiting(7 * 86_400), "7 days");
        assert_eq!(waiting(36 * 3_600), "36 hours");
        assert_eq!(waiting(86_401), "86401 seconds");
    }
}
