use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{ItemId, Record, RecordEdit, VaultId};

use super::{ObsidianStore, hex, item, vault};
use crate::{ObsidianError, SecretBytes};

const USERNAME: &str = "username";
const PASSWORD: &str = "password";
const URL: &str = "url";
const NOTE: &str = "note";

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    pub vault_id: String,
    pub item_id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub host: Option<String>,
    pub updated_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemFieldView {
    pub name: String,
    pub kind: String,
    pub concealed: bool,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemView {
    pub summary: ItemSummary,
    pub fields: Vec<ItemFieldView>,
}

#[derive(uniffi::Record)]
pub struct LoginInput {
    pub vault_id: String,
    pub item_id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: Option<SecretBytes>,
    pub website: String,
    pub note: String,
}

#[uniffi::export]
impl ObsidianStore {
    pub fn items(&self, query: Option<String>) -> Result<Vec<ItemSummary>, ObsidianError> {
        self.with(|session| {
            let wanted = query.unwrap_or_default().trim().to_lowercase();
            let mut found = Vec::new();
            for (vault, _) in session.store.vaults() {
                for (id, record) in session.store.items(vault)? {
                    if wanted.is_empty() || record.matches(&wanted) {
                        found.push(summary(vault, id, record));
                    }
                }
            }
            found.sort_by(|left, right| {
                right
                    .updated_unix_seconds
                    .cmp(&left.updated_unix_seconds)
                    .then_with(|| left.title.to_lowercase().cmp(&right.title.to_lowercase()))
            });
            Ok(found)
        })
    }

    pub fn item(&self, vault_id: String, item_id: String) -> Result<ItemView, ObsidianError> {
        self.with(|session| {
            let (vault, id) = (vault(&vault_id)?, item(&item_id)?);
            let record = session.store.item(vault, id)?;
            Ok(ItemView {
                summary: summary(vault, id, record),
                fields: record
                    .item()
                    .fields()
                    .iter()
                    .map(|field| {
                        let concealed = field.kind().is_concealed();
                        ItemFieldView {
                            name: field.name().to_owned(),
                            kind: field.kind().name().to_owned(),
                            concealed,
                            value: if concealed { None } else { visible(field) },
                        }
                    })
                    .collect(),
            })
        })
    }

    pub fn reveal_field(
        &self,
        vault_id: String,
        item_id: String,
        field_name: String,
    ) -> Result<SecretBytes, ObsidianError> {
        self.with(|session| {
            let record = session.store.item(vault(&vault_id)?, item(&item_id)?)?;
            let field = record
                .item()
                .field(&field_name)
                .ok_or(ObsidianError::NotFound)?;
            let text = field.as_text().ok_or(ObsidianError::NotFound)?;
            Ok(SecretBytes::from(text.as_bytes().to_vec()))
        })
    }

    pub fn save_login(&self, input: LoginInput) -> Result<String, ObsidianError> {
        let title = input.title.trim();
        if title.is_empty() {
            return Err(ObsidianError::InvalidInput);
        }
        self.with(|session| {
            let target = vault(&input.vault_id)?;
            let existing = input.item_id.as_deref().map(item).transpose()?;
            let previous = existing
                .map(|id| session.store.item(target, id))
                .transpose()?
                .map(Record::item);
            let mut built = Item::new(ItemKind::Login, title)?;
            built.set_fields(login_fields(&input, previous)?)?;
            match existing {
                Some(id) => {
                    session
                        .store
                        .edit_item(target, id, RecordEdit::Item(built))?;
                    Ok(hex(&id.0))
                }
                None => Ok(hex(&session.store.add_item(target, built)?.0)),
            }
        })
    }
}

fn login_fields(input: &LoginInput, previous: Option<&Item>) -> Result<Vec<Field>, ObsidianError> {
    let mut fields = Vec::new();
    push_text(
        &mut fields,
        USERNAME,
        FieldKind::Text,
        input.username.trim(),
    )?;
    match &input.password {
        Some(password) => push_text(&mut fields, PASSWORD, FieldKind::Hidden, password.text()?)?,
        None => carry(&mut fields, previous, PASSWORD)?,
    }
    push_text(&mut fields, URL, FieldKind::Url, input.website.trim())?;
    push_text(&mut fields, NOTE, FieldKind::Multiline, input.note.trim())?;
    if let Some(previous) = previous {
        for field in previous.fields() {
            if ![USERNAME, PASSWORD, URL, NOTE].contains(&field.name()) {
                fields.push(copy_field(field)?);
            }
        }
    }
    Ok(fields)
}

fn push_text(
    fields: &mut Vec<Field>,
    name: &str,
    kind: FieldKind,
    value: &str,
) -> Result<(), ObsidianError> {
    if !value.is_empty() {
        fields.push(Field::text(name, kind, value)?);
    }
    Ok(())
}

fn carry(
    fields: &mut Vec<Field>,
    previous: Option<&Item>,
    name: &str,
) -> Result<(), ObsidianError> {
    if let Some(field) = previous.and_then(|item| item.field(name)) {
        fields.push(copy_field(field)?);
    }
    Ok(())
}

fn copy_field(field: &Field) -> Result<Field, ObsidianError> {
    let copied = if let Some(text) = field.as_text() {
        Field::text(field.name(), field.kind().clone(), text)?
    } else if let Some(value) = field.as_bool() {
        Field::boolean(field.name(), value)?
    } else if let Some(id) = field.reference_id() {
        Field::reference(field.name(), id)?
    } else if let Some(id) = field.attachment_id() {
        Field::attachment(field.name(), id)?
    } else {
        return Err(ObsidianError::InvalidInput);
    };
    match field.section() {
        Some(section) => Ok(copied.with_section(section)?),
        None => Ok(copied),
    }
}

fn summary(vault: VaultId, id: ItemId, record: &Record) -> ItemSummary {
    let item = record.item();
    ItemSummary {
        vault_id: hex(&vault.0),
        item_id: hex(&id.0),
        kind: item.kind().name().to_owned(),
        title: item.title().to_owned(),
        subtitle: subtitle(item),
        host: item
            .fields()
            .iter()
            .filter(|field| *field.kind() == FieldKind::Url)
            .find_map(Field::as_text)
            .and_then(host),
        updated_unix_seconds: record.updated(),
    }
}

fn subtitle(item: &Item) -> String {
    let visible = |field: &&Field| !field.kind().is_concealed();
    item.field(USERNAME)
        .filter(visible)
        .and_then(Field::as_text)
        .filter(|text| !text.is_empty())
        .or_else(|| {
            item.fields()
                .iter()
                .filter(visible)
                .filter(|field| matches!(field.kind(), FieldKind::Text | FieldKind::Email))
                .find_map(Field::as_text)
        })
        .unwrap_or_default()
        .to_owned()
}

fn visible(field: &Field) -> Option<String> {
    field
        .as_text()
        .map(str::to_owned)
        .or_else(|| field.as_bool().map(|value| value.to_string()))
}

fn host(url: &str) -> Option<String> {
    let rest = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()?;
    let host = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
    let host = match host.strip_prefix('[') {
        Some(inside) => inside.split_once(']').map_or(host, |(address, _)| address),
        None => host.split(':').next().unwrap_or(host),
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_drops_scheme_port_and_path() {
        assert_eq!(
            host("https://Example.COM:8443/login?a=1"),
            Some("example.com".to_owned())
        );
        assert_eq!(
            host("http://user:pw@example.org/"),
            Some("example.org".to_owned())
        );
        assert_eq!(
            host("https://[2001:db8::1]:443/x"),
            Some("2001:db8::1".to_owned())
        );
        assert_eq!(host("https://"), None);
    }
}
