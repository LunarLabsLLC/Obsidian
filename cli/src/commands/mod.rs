pub mod account;
pub mod attachment;
pub mod backup;
pub mod device;
pub mod dotenv;
pub mod emergency;
pub mod export;
pub mod generate;
pub mod import;
pub mod init;
pub mod item;
pub mod recovery;
pub mod reference;
pub mod run;
pub mod security;
pub mod server;
pub mod service_account;
pub mod share;
pub mod ssh;

use std::collections::VecDeque;

use data_encoding::HEXLOWER;
use obsidian_vault::{ItemId, VaultId, VaultStore};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::args::{
    BackupCommand, Command, DeviceCommand, OrgCommand, SecurityCommand, ServerCommand, VaultCommand,
};
use crate::error::CliError;
use crate::secret::SecretJson;

pub struct Reply {
    pub text: Zeroizing<String>,
    pub json: SecretJson,
    pub copy: Option<Zeroizing<String>>,
}

impl Reply {
    pub fn new(text: String, json: Value) -> Self {
        Self {
            text: Zeroizing::new(text),
            json: SecretJson(json),
            copy: None,
        }
    }
}

impl Reply {
    pub fn with_hint(mut self, hint: &str) -> Self {
        self.text.push_str(hint);
        self
    }

    pub fn with_orgs(mut self, report: &server::org_owner::Report) -> Self {
        self.text.push_str(&report.text);
        if let Value::Object(fields) = &mut self.json.0 {
            fields.insert("organizations".to_owned(), report.json());
            fields.insert("sign_in_replaced".to_owned(), report.sign_in_json());
        }
        self
    }

    pub fn with_secret_key_storage(
        mut self,
        location: obsidian_keystore::Location,
        file: &std::path::Path,
    ) -> Self {
        self.text
            .push_str(&init::secret_key_storage(location, file));
        if let Value::Object(fields) = &mut self.json.0 {
            fields.insert("secret_key_storage".to_owned(), location.id().into());
        }
        self
    }
}

pub type Secrets = VecDeque<Zeroizing<String>>;

pub fn execute(
    command: &Command,
    store: &mut VaultStore,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    match command {
        Command::Vault(VaultCommand::Create { name }) => {
            let id = match store.linked_server() {
                Some(_) => server::create_vault(store, name)?,
                None => store.create_vault(name)?,
            };
            Ok(Reply::new(
                format!("Created vault {name} ({})\n", hex(id.0)),
                json!({"id": hex(id.0), "name": name}),
            ))
        }
        Command::Vault(VaultCommand::Delete {
            vault: wanted,
            trash,
        }) => {
            let id = vault(store, Some(wanted))?;
            match store.linked_server() {
                Some(_) => server::delete_vault(store, id, *trash)?,
                None => store.delete_vault(id, *trash)?,
            }
            Ok(Reply::new(
                format!("Deleted vault {wanted}; its items are in the personal vault\n"),
                json!({"deleted": hex(id.0)}),
            ))
        }
        Command::Vault(VaultCommand::List) => {
            let vaults: Vec<_> = store
                .vaults()
                .into_iter()
                .map(|(id, vault)| {
                    let count = store.items(id).map(|items| items.len()).unwrap_or(0);
                    (hex(id.0), vault.name().to_owned(), count)
                })
                .collect();
            let text = vaults
                .iter()
                .map(|(id, name, count)| format!("{id}  {name}  ({count} items)\n"))
                .collect();
            let json = vaults
                .iter()
                .map(|(id, name, count)| json!({"id": id, "name": name, "items": count}))
                .collect();
            Ok(Reply::new(text, Value::Array(json)))
        }
        Command::Item(command) => item::execute(command, store, secrets),
        Command::Share(command) => share::execute(command, store, secrets),
        Command::ServiceAccount(command) => service_account::execute(command, store, secrets),
        Command::Emergency(command) => emergency::execute(command, store),
        Command::Import(args) => import::import(store, args, secrets),
        Command::Export { out, vaults } => export::export(store, out, vaults, secrets),
        Command::Backup(BackupCommand::Create { out }) => backup::create(store, out),
        Command::Backup(BackupCommand::Restore { file }) => backup::restore(store, file, secrets),
        Command::Search { query } => item::search(store, query),
        Command::Read { reference, .. } => reference::read(store, reference),
        Command::Resolve { references, .. } => reference::resolve_all(store, references),
        Command::Totp { item, qr: true, .. } => item::setup_qr(store, item),
        Command::Totp { item, copy, .. } => item::totp(store, item, *copy),
        Command::Server(ServerCommand::Org(OrgCommand::HandOver {
            org,
            recovery_key,
            new_recovery_key,
            no_recovery_key,
            policy,
        })) => {
            let recovery_key = match (recovery_key, new_recovery_key) {
                (Some(confirmed), _) => Some(server::org_owner::KeyArg::Keep(confirmed)),
                (None, Some(file)) => Some(server::org_owner::KeyArg::Replace(file)),
                (None, None) => no_recovery_key.then_some(server::org_owner::KeyArg::Remove),
            };
            server::org_owner::hand_over(store, org.as_deref(), recovery_key, policy.as_deref())
        }
        Command::Server(ServerCommand::Org(OrgCommand::RestartOwner { org, policy })) => {
            server::org_restart::restart_owner(store, org, policy.as_deref())
        }
        Command::Server(ServerCommand::Org(OrgCommand::ConfirmOwner {
            org,
            owner_fingerprint,
            policy,
        })) => server::org_restart::confirm_owner(
            store,
            org,
            owner_fingerprint.as_deref(),
            policy.as_deref(),
        ),
        Command::Server(ServerCommand::Org(OrgCommand::Forget { org, state })) => {
            server::org_forget::forget(store, org, state.as_deref())
        }
        Command::Server(ServerCommand::Org(OrgCommand::Recovery(command))) => {
            server::org_recovery::execute(command, store)
        }
        Command::Server(ServerCommand::Status) => server::status(store),
        Command::Server(ServerCommand::Maintenance { url: None }) => {
            server::maintenance_linked(store)
        }
        Command::Server(ServerCommand::Info { url: None }) => server::info_linked(store),
        Command::Sync => server::sync(store),
        Command::Server(ServerCommand::Email { address, .. }) => {
            server::set_email(store, address.as_deref())
        }
        Command::Server(ServerCommand::Recovery { cancel }) => recovery::claims(store, *cancel),
        Command::Device(DeviceCommand::List) => device::list(store),
        Command::Device(DeviceCommand::Rename { device, name }) => {
            device::rename(store, device, name)
        }
        Command::Device(DeviceCommand::DismissWarning) => device::dismiss_warning(store),
        Command::Security(SecurityCommand::Report) => security::report(store),
        Command::Security(SecurityCommand::Breaches { check, source }) => {
            security::breaches(store, *check, source.as_deref())
        }
        Command::Security(SecurityCommand::Dismiss { item, check }) => {
            security::dismiss(store, item, *check)
        }
        Command::Security(SecurityCommand::Show { item, check }) => {
            security::show(store, item, *check)
        }
        Command::Ssh(command) => ssh::execute(command, store, secrets),
        _ => Err(CliError::Invalid(
            "this command does not use the store".to_owned(),
        )),
    }
}

pub fn count(number: usize, noun: &str) -> String {
    if number == 1 {
        format!("1 {noun}")
    } else {
        format!("{number} {noun}s")
    }
}

pub fn hex(bytes: [u8; 16]) -> String {
    HEXLOWER.encode(&bytes)
}

pub fn same_name(name: &str, wanted: &str) -> bool {
    name.to_lowercase() == wanted.to_lowercase()
}

pub fn vault(store: &VaultStore, wanted: Option<&str>) -> Result<VaultId, CliError> {
    let Some(wanted) = wanted else {
        return Ok(store.personal_vault());
    };
    let matches: Vec<_> = store
        .vaults()
        .into_iter()
        .filter(|(id, vault)| hex(id.0) == wanted || same_name(vault.name(), wanted))
        .map(|(id, _)| id)
        .collect();
    match matches.as_slice() {
        [id] => Ok(*id),
        [] => Err(CliError::NotFound(format!("vault {wanted}"))),
        _ => Err(CliError::Ambiguous(format!("vault {wanted}"))),
    }
}

pub fn find_item(store: &VaultStore, wanted: &str) -> Result<(VaultId, ItemId), CliError> {
    find_item_in(store, None, wanted)
}

pub fn find_item_in(
    store: &VaultStore,
    scope: Option<VaultId>,
    wanted: &str,
) -> Result<(VaultId, ItemId), CliError> {
    let wanted_lower = wanted.to_lowercase();
    let mut by_id = Vec::new();
    let mut by_title = Vec::new();
    let mut candidates = store.trash();
    for (vault, _) in store.vaults() {
        candidates.extend(store.items(vault)?.into_iter().map(|(id, _)| (vault, id)));
    }
    for (vault, id) in candidates {
        if scope.is_some_and(|scope| scope != vault) {
            continue;
        }
        if same_name(store.item(vault, id)?.item().title(), wanted) {
            by_title.push((vault, id));
        } else if wanted.len() >= 4 && hex(id.0).starts_with(&wanted_lower) {
            by_id.push((vault, id));
        }
    }
    let found = if by_title.is_empty() { by_id } else { by_title };
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(CliError::NotFound(format!("item {wanted}"))),
        _ => Err(CliError::Ambiguous(wanted.to_owned())),
    }
}

pub fn date_time(unix: u64) -> String {
    let days = unix / 86_400;
    let seconds = unix % 86_400;
    let shifted = days as i64 + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates_match_known_instants() {
        assert_eq!(super::date_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(super::date_time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(super::date_time(1_764_374_400), "2025-11-29 00:00:00 UTC");
        assert_eq!(super::date_time(1_798_761_599), "2026-12-31 23:59:59 UTC");
    }

    #[test]
    fn names_match_with_one_unicode_lowercase() {
        assert!(super::same_name("Wörk Café", "WÖRK CAFÉ"));
        assert!(super::same_name("Work", "work"));
        assert!(!super::same_name("Work", "Work "));
        assert!(!super::same_name("e\u{301}", "é"));
        assert!(!super::same_name("straße", "STRASSE"));
    }
}
