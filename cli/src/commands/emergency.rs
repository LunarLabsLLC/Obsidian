use std::path::Path;

use data_encoding::HEXLOWER;
use obsidian_account::AccountId;
use obsidian_keys::{EmergencyGrant, EmergencyGrantId};
use obsidian_model::Item;
use obsidian_sync::emergency::{
    EmergencyRequest, create_grant, deny_access, read_registry, read_snapshot, release_grant,
    request_access, revoke_grant, verify_snapshot_page,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, Session, stamp};
use obsidian_sync::{
    Client, ClientRequest, MAX_REGISTRY_BATCH_ENTRIES, RegistryResponse, SyncError, SyncErrorBody,
    ensure_snapshot_capacity,
};
use obsidian_vault::{
    Hash, ItemId, MAX_REGISTRY_ENTRIES, Record, ReleasedVault, SyncRecord, VaultError, VaultId,
    VaultStore,
};
use serde_json::json;

use super::server::linked;
use super::service_account::{load_entry, load_identity, own_directory, parse_fingerprint};
use super::{Reply, count, date_time, hex, item, same_name, unix_now, vault};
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

const NOT_RELEASED: &str = "this emergency grant is not released yet: request access first, then wait for the waiting period to end";

pub fn execute(command: &EmergencyCommand, store: &mut VaultStore) -> Result<Reply, CliError> {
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
        EmergencyCommand::Requests => requests(store),
        EmergencyCommand::Accept {
            grant,
            owner_identity,
            owner_fingerprint,
        } => accept(store, grant, owner_identity, owner_fingerprint),
        EmergencyCommand::Release { grant } => release(store, grant),
        EmergencyCommand::Get {
            grant,
            vault,
            item,
            field,
            reveal,
        } => get(store, grant, vault, item, field.as_deref(), *reveal),
        EmergencyCommand::Copy {
            grant,
            vault,
            into,
            again,
        } => copy(store, grant, vault, into, *again),
        EmergencyCommand::Forget { grant } => forget(store, grant),
    }
}

fn forget(store: &mut VaultStore, raw: &str) -> Result<Reply, CliError> {
    let grant = parse_grant_id(raw)?;
    let grant_hex = hex(grant.0);
    if !store.forget_emergency_grant(grant)? {
        return Err(CliError::NotFound(format!(
            "accepted emergency grant {grant_hex}"
        )));
    }
    Ok(Reply::new(
        format!(
            "Forgot emergency grant {grant_hex} on this device and deleted any older keys kept only to open it. Using it again needs a new accept with the owner's verified fingerprint.\n"
        ),
        json!({"grant_id": grant_hex, "state": "forgotten"}),
    ))
}

fn accept(
    store: &mut VaultStore,
    raw: &str,
    owner_identity: &Path,
    owner_fingerprint: &str,
) -> Result<Reply, CliError> {
    let grant = parse_grant_id(raw)?;
    let fingerprint = parse_fingerprint(owner_fingerprint)?;
    let owner = load_identity(owner_identity, Some(fingerprint))?;
    let entry = load_entry(owner_identity)?;
    let contact = match store.accept_emergency_grant(grant, &entry, &fingerprint) {
        Ok(contact) => contact,
        Err(VaultError::InvalidField) => {
            return Err(CliError::Invalid(
                "an emergency grant owner must be another account".to_owned(),
            ));
        }
        Err(VaultError::AlreadyExists) => {
            return Err(CliError::Invalid(
                "this emergency grant was already accepted for a different owner".to_owned(),
            ));
        }
        Err(VaultError::TooLarge) => {
            return Err(CliError::Invalid(format!(
                "at most {} emergency grants can be accepted at once",
                obsidian_vault::MAX_EMERGENCY_PINS
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let grant_hex = hex(grant.0);
    let owner_hex = hex(owner.account().0);
    let owner_fp = HEXLOWER.encode(&fingerprint.0);
    let contact_fp = HEXLOWER.encode(&contact.0);
    Ok(Reply::new(
        format!(
            "Accepted emergency grant {grant_hex}\nOwner        {owner_hex}\nFingerprint  {owner_fp}\nYour keys    {contact_fp}\nRequest access with `obsidian emergency request {grant_hex}`, then run `obsidian emergency release {grant_hex}` once the waiting period ends.\n"
        ),
        json!({
            "grant_id": grant_hex,
            "state": "accepted",
            "owner": owner_hex,
            "owner_fingerprint": owner_fp,
            "contact_fingerprint": contact_fp,
        }),
    ))
}

fn release(store: &mut VaultStore, raw: &str) -> Result<Reply, CliError> {
    let (grant, owner, opened) = open_release(store, raw)?;
    Ok(released(grant, owner, &opened))
}

fn get(
    store: &mut VaultStore,
    raw: &str,
    wanted_vault: &str,
    wanted_item: &str,
    field: Option<&str>,
    reveal: bool,
) -> Result<Reply, CliError> {
    let (_, _, opened) = open_release(store, raw)?;
    let source = released_vault(&opened, wanted_vault)?;
    let (id, record) = released_item(&source.items, wanted_item)?;
    let Some(name) = field else {
        return Ok(item::show(source.vault.name(), *id, record, reveal));
    };
    let value = record
        .item()
        .field(name)
        .and_then(item::field_value)
        .ok_or_else(|| CliError::NotFound(format!("field {name}")))?;
    Ok(Reply::new(
        format!("{value}\n"),
        json!({"id": hex(id.0), "field": name, "value": value}),
    ))
}

fn copy(
    store: &mut VaultStore,
    raw: &str,
    wanted_vault: &str,
    into: &str,
    again: bool,
) -> Result<Reply, CliError> {
    let target = vault(store, Some(into))?;
    let (grant, owner, opened) = open_release(store, raw)?;
    let source = released_vault(&opened, wanted_vault)?;
    if let (Some(earlier), false) = (source.copied_into, again) {
        return Err(CliError::Invalid(format!(
            "this release of {} was already copied into your vault {}; pass --again to copy it anyway",
            source.vault.name(),
            own_vault_name(store, earlier)
        )));
    }
    let now = unix_now();
    let records = source
        .items
        .iter()
        .map(|(_, record)| {
            Ok(Record::new(
                Item::from_cbor(&record.item().to_cbor()?)?,
                now,
            ))
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    let ids = store.import_items(target, records, None, &mut |_, _| {})?;
    store.record_emergency_copy(grant, source, target)?;
    let into_name = own_vault_name(store, target);
    let from_name = source.vault.name();
    let mut text = format!(
        "Copied {} from {from_name} into your vault {into_name}. Tags, folders, history and attachments were not copied. The copies are yours; revoking the grant does not remove them.\n",
        count(ids.len(), "item")
    );
    if let Some(earlier) = source.earlier_copy_into {
        text.push_str(&format!(
            "An earlier release of {from_name} was already copied into your vault {}; all of its items were copied again, so some may now be duplicates.\n",
            own_vault_name(store, earlier)
        ));
    }
    Ok(Reply::new(
        text,
        json!({
            "grant_id": hex(grant.0),
            "owner": hex(owner.0),
            "vault": hex(source.id.0),
            "into": hex(target.0),
            "copied": ids.iter().map(|id| hex(id.0)).collect::<Vec<_>>(),
            "earlier_copy_into": source.earlier_copy_into.map(|id| hex(id.0)),
        }),
    ))
}

fn own_vault_name(store: &VaultStore, id: VaultId) -> String {
    store
        .vault(id)
        .map_or_else(|| hex(id.0), |vault| vault.name().to_owned())
}

fn released_vault<'a>(
    opened: &'a [ReleasedVault],
    wanted: &str,
) -> Result<&'a ReleasedVault, CliError> {
    let matches: Vec<_> = opened
        .iter()
        .filter(|vault| hex(vault.id.0) == wanted || same_name(vault.vault.name(), wanted))
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(CliError::NotFound(format!("released vault {wanted}"))),
        _ => Err(CliError::Ambiguous(format!("vault {wanted}"))),
    }
}

pub(super) fn released_item<'a>(
    items: &'a [(ItemId, Record)],
    wanted: &str,
) -> Result<&'a (ItemId, Record), CliError> {
    let lower = wanted.to_lowercase();
    let by_title: Vec<_> = items
        .iter()
        .filter(|(_, record)| same_name(record.item().title(), wanted))
        .collect();
    let found = if by_title.is_empty() && wanted.len() >= 4 {
        items
            .iter()
            .filter(|(id, _)| hex(id.0).starts_with(&lower))
            .collect()
    } else {
        by_title
    };
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(CliError::NotFound(format!("item {wanted}"))),
        _ => Err(CliError::Ambiguous(wanted.to_owned())),
    }
}

fn open_release(
    store: &mut VaultStore,
    raw: &str,
) -> Result<(EmergencyGrantId, AccountId, Vec<ReleasedVault>), CliError> {
    let grant = parse_grant_id(raw)?;
    if !store.has_emergency_pin(grant)? {
        return Err(CliError::Invalid(format!(
            "accept this grant first with `obsidian emergency accept {raw}` and the owner's verified fingerprint"
        )));
    }
    let (client, http) = linked(store)?;
    let request = release_grant(&client, store, grant, stamp()?)?;
    let response = http.exchange(HttpRequest::from_client(&request))?;
    if response.status == 403
        && !SyncErrorBody::from_cbor(&response.body)
            .is_ok_and(|body| body.error.as_str() == "unsupported")
    {
        return Err(CliError::Invalid(format!(
            "the server says this emergency grant was denied or revoked; it stays accepted on this device, and `obsidian emergency forget {raw}` removes it"
        )));
    }
    let bytes = outcome(NOT_RELEASED, grant, response)?;
    let mut release = store
        .open_emergency_grant(grant, &bytes)
        .map_err(unverified)?;
    let send = |request: &ClientRequest| {
        let response = http.exchange(HttpRequest::from_client(request))?;
        outcome(NOT_RELEASED, grant, response)
    };
    let entries =
        granted_registry(|after| send(&read_registry(&client, store, grant, after, stamp()?)?))?;
    release.receive_registry(&entries).map_err(unverified)?;
    let vaults: Vec<_> = release.grant().vaults().map(|(vault, _)| vault).collect();
    let mut opened = Vec::with_capacity(vaults.len());
    for vault in vaults {
        let (receipt_head, commit, records) = granted_snapshot(&client, vault, |page| {
            let request = read_snapshot(&client, store, grant, vault, page, stamp()?)?;
            let body = send(&request)?;
            Ok((request, body))
        })?;
        opened.push(
            release
                .receive_vault(vault, receipt_head, &commit, records)
                .map_err(unverified)?,
        );
    }
    store.save_emergency_release(&release)?;
    Ok((grant, release.grant().owner(), opened))
}

pub(super) fn granted_registry(
    fetch: impl Fn(Option<u64>) -> Result<Vec<u8>, CliError>,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut entries = Vec::new();
    loop {
        let after = entries.len().checked_sub(1).map(|last| last as u64);
        let page = RegistryResponse::from_cbor(&fetch(after)?)?;
        let full = page.entries.len() == MAX_REGISTRY_BATCH_ENTRIES;
        entries.extend(page.entries);
        if entries.len() > MAX_REGISTRY_ENTRIES {
            return Err(SyncError::TooLarge.into());
        }
        if !full {
            return Ok(entries);
        }
    }
}

type Snapshot = ((u64, Hash), Vec<u8>, Vec<SyncRecord>);

pub(super) fn granted_snapshot(
    client: &Client,
    vault: VaultId,
    fetch: impl Fn(Option<&str>) -> Result<(ClientRequest, Vec<u8>), CliError>,
) -> Result<Snapshot, CliError> {
    let mut page: Option<String> = None;
    let mut head = None;
    let mut records = Vec::new();
    loop {
        let (request, body) = fetch(page.as_deref())?;
        let (response, receipt_head) = verify_snapshot_page(client, &request, vault, &body)?;
        let (commit, pinned) = head.get_or_insert_with(|| (response.commit.clone(), receipt_head));
        if *commit != response.commit || *pinned != receipt_head {
            return Err(CliError::Server(
                "the vault changed while it was read; try again".to_owned(),
            ));
        }
        ensure_snapshot_capacity(records.len(), response.records.len())?;
        records.extend(response.records);
        page = response.next_page;
        if page.is_none() {
            break;
        }
    }
    let (commit, receipt_head) =
        head.ok_or_else(|| CliError::Server("the server returned no vault snapshot".to_owned()))?;
    Ok((receipt_head, commit, records))
}

fn unverified(error: VaultError) -> CliError {
    match error {
        VaultError::StaleGrant | VaultError::NotFound | VaultError::Stale => error.into(),
        other => CliError::Damaged(format!(
            "the released emergency data failed verification and is not shown: {other}"
        )),
    }
}

fn released(grant: EmergencyGrantId, owner: AccountId, vaults: &[ReleasedVault]) -> Reply {
    let grant_hex = hex(grant.0);
    let owner_hex = hex(owner.0);
    let mut text = format!(
        "Released emergency grant {grant_hex} from {owner_hex}, read only.\nA compromised or colluding server could have released this before the waiting period ended. The owner can revoke later reads but cannot erase what was shown.\n"
    );
    let mut listed = Vec::with_capacity(vaults.len());
    for opened in vaults {
        let vault_hex = hex(opened.id.0);
        let name = opened.vault.name();
        text.push_str(&format!("\n{name}  ({vault_hex})\n"));
        let mut items = Vec::with_capacity(opened.items.len());
        for (id, record) in &opened.items {
            let title = record.item().title();
            text.push_str(&format!("  {title}\n"));
            items.push(json!({"id": hex(id.0), "title": title}));
        }
        listed.push(json!({"vault": vault_hex, "name": name, "items": items}));
    }
    Reply::new(
        text,
        json!({
            "grant_id": grant_hex,
            "state": "released",
            "owner": owner_hex,
            "vaults": listed,
        }),
    )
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

fn requests(store: &VaultStore) -> Result<Reply, CliError> {
    let (client, http) = linked(store)?;
    let requests = Session::new(&http).emergency_requests(&client, store)?;
    let text = if requests.is_empty() {
        "No emergency access request is open.\n".to_owned()
    } else {
        warning(&requests)
    };
    let listed: Vec<_> = requests
        .iter()
        .map(|request| {
            json!({"grant_id": hex(request.grant.0), "requested_at": request.requested_at, "release_at": request.release_at})
        })
        .collect();
    Ok(Reply::new(text, json!({"requests": listed})))
}

pub(super) fn warning(requests: &[EmergencyRequest]) -> String {
    requests
            .iter()
            .map(|request| {
                let grant = hex(request.grant.0);
                format!(
                    "warning: your emergency contact requested access to grant {grant} on {}. From {} they can open the granted vaults. If you did not expect it, run `obsidian emergency deny {grant}`.\n",
                    date_time(request.requested_at),
                    date_time(request.release_at)
                )
            })
            .collect()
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
