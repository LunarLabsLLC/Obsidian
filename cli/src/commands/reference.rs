use obsidian_account::AccountId;
use obsidian_model::{Field, ItemKind};
use obsidian_vault::{Record, VaultStore};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{Reply, find_item_in, hex, vault};
use crate::error::CliError;
use crate::paths::Paths;

pub const SCHEME: &str = "obsidian://";
pub const SHAPE: &str = "obsidian://<vault>/<item>[/<field>]";
const WHOLE_ITEM_FIELD: &str = "contents";

pub struct Reference {
    vault: String,
    item: String,
    field: Option<String>,
    account: Option<String>,
}

pub fn looks_like_one(text: &str) -> bool {
    text.starts_with(SCHEME)
}

impl Reference {
    pub fn parse(text: &str) -> Result<Self, CliError> {
        let refused = || CliError::Invalid(format!("a secret reference reads {SHAPE}"));
        let rest = text.strip_prefix(SCHEME).ok_or_else(refused)?;
        let (path, account) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(account(query)?)),
            None => (rest, None),
        };
        let mut segments = path.split('/');
        let (Some(vault), Some(item), field, None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(refused());
        };
        if vault.is_empty() || item.is_empty() || field.is_some_and(str::is_empty) {
            return Err(refused());
        }
        Ok(Self {
            vault: vault.to_owned(),
            item: item.to_owned(),
            field: field.map(str::to_owned),
            account,
        })
    }

    pub fn vault(&self) -> &str {
        &self.vault
    }

    pub fn item(&self) -> &str {
        &self.item
    }

    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }

    pub fn field_name(&self) -> &str {
        self.field().unwrap_or(WHOLE_ITEM_FIELD)
    }

    pub fn check_account(
        &self,
        holder: impl FnOnce() -> Result<Option<AccountId>, CliError>,
    ) -> Result<(), CliError> {
        let Some(wanted) = &self.account else {
            return Ok(());
        };
        if holder()?.map(|id| hex(id.0)).as_ref() == Some(wanted) {
            Ok(())
        } else {
            Err(CliError::Invalid(
                "that secret reference belongs to another account".to_owned(),
            ))
        }
    }
}

fn account(query: &str) -> Result<String, CliError> {
    let typed = query.strip_prefix("account=").ok_or_else(|| {
        CliError::Invalid("a secret reference takes no query but ?account=<id>".to_owned())
    })?;
    AccountId::parse(typed)
        .map(|id| hex(id.0))
        .ok_or_else(|| CliError::Invalid(obsidian_account::ACCOUNT_ID_REFUSED.to_owned()))
}

pub fn resolve(store: &VaultStore, reference: &Reference) -> Result<Zeroizing<String>, CliError> {
    reference.check_account(|| Ok(VaultStore::account_id(&Paths::from_env()?.store())?))?;
    let scope = vault(store, Some(&reference.vault))?;
    let (scope, id) = find_item_in(store, Some(scope), &reference.item)?;
    let record = store.item(scope, id)?;
    if record.trashed().is_some() {
        return Err(CliError::Invalid(format!(
            "item {} is in the trash",
            reference.item
        )));
    }
    value(reference, record)
}

pub fn value(reference: &Reference, record: &Record) -> Result<Zeroizing<String>, CliError> {
    if reference.field().is_none() && *record.item().kind() != ItemKind::EnvFile {
        return Err(CliError::Invalid(format!(
            "item {} is not an env-file item, so it has no whole-item value",
            reference.item
        )));
    }
    let name = reference.field_name();
    record
        .item()
        .field_or_website(name)
        .and_then(Field::as_text)
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or_else(|| CliError::NotFound(format!("field {name} of item {}", reference.item)))
}

pub fn resolve_all(store: &VaultStore, references: &[String]) -> Result<Reply, CliError> {
    let mut values = Map::new();
    for text in references {
        if values.contains_key(text) {
            continue;
        }
        let value = resolve(store, &Reference::parse(text)?)?;
        values.insert(text.clone(), Value::String(value.as_str().to_owned()));
    }
    Ok(Reply::new(String::new(), Value::Object(values)))
}

pub fn read(store: &VaultStore, text: &str) -> Result<Reply, CliError> {
    let reference = Reference::parse(text)?;
    if reference.field().is_none() {
        return Err(CliError::Invalid(format!(
            "`obsidian read` needs a field: {SHAPE}"
        )));
    }
    Ok(reply(&resolve(store, &reference)?))
}

pub fn reply(value: &str) -> Reply {
    Reply::new(value.to_owned(), json!({"value": value}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_names_a_vault_an_item_and_an_optional_field() {
        let parsed = Reference::parse("obsidian://Personal/My App/password").unwrap();
        assert_eq!(parsed.vault, "Personal");
        assert_eq!(parsed.item, "My App");
        assert_eq!(parsed.field(), Some("password"));
        assert!(parsed.account.is_none());
        let whole = Reference::parse("obsidian://work/api-env").unwrap();
        assert_eq!(whole.vault, "work");
        assert_eq!(whole.item, "api-env");
        assert_eq!(whole.field(), None);
    }

    #[test]
    fn a_reference_may_pin_the_account() {
        let id = "0f".repeat(16);
        let parsed = Reference::parse(&format!("obsidian://work/api/token?account={id}")).unwrap();
        assert_eq!(parsed.account.as_deref(), Some(id.as_str()));
        assert_eq!(parsed.field(), Some("token"));
    }

    #[test]
    fn malformed_references_are_refused() {
        for text in [
            "obsidian:/work/api/token",
            "https://work/api/token",
            "obsidian://work",
            "obsidian://work/api/token/extra",
            "obsidian:///api/token",
            "obsidian://work//token",
            "obsidian://work/api/",
            "obsidian://work/api/token?vault=other",
            "obsidian://work/api/token?account=nothex",
        ] {
            assert!(Reference::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn only_the_scheme_marks_a_value_as_a_reference() {
        assert!(looks_like_one("obsidian://work/api/token"));
        assert!(!looks_like_one("plain value"));
        assert!(!looks_like_one(" obsidian://work/api/token"));
    }
}
