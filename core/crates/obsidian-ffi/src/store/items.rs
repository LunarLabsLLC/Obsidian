use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{ItemId, Record, RecordEdit, VaultId};
use zeroize::Zeroizing;

use super::{ObsidianStore, hex, item, vault};
use crate::{ObsidianError, SecretBytes};

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummaryView {
    pub vault_id: String,
    pub item_id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub host: Option<String>,
    pub favourite: bool,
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
pub struct ItemDetailView {
    pub summary: ItemSummaryView,
    pub fields: Vec<ItemFieldView>,
}

#[derive(uniffi::Record)]
pub struct LoginInput {
    pub vault_id: String,
    pub item_id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: Option<SecretBytes>,
    pub url: String,
    pub note: String,
}

fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    (!host.is_empty()).then(|| host.to_lowercase())
}

fn subtitle(item: &Item) -> String {
    let visible = |field: &&Field| !field.kind().is_concealed();
    item.field("username")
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

fn summary(vault: VaultId, id: ItemId, record: &Record) -> ItemSummaryView {
    let item = record.item();
    ItemSummaryView {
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
        favourite: record.favourite().is_some(),
        updated_unix_seconds: record.updated(),
    }
}

#[uniffi::export]
impl ObsidianStore {
    pub fn items(&self, query: Option<String>) -> Result<Vec<ItemSummaryView>, ObsidianError> {
        let query = query.map(|query| query.trim().to_lowercase());
        self.with(|session| {
            let vaults: Vec<VaultId> = session
                .store
                .vaults()
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            let mut found = Vec::new();
            for id in vaults {
                for (entry, record) in session.store.items(id)? {
                    if query
                        .as_deref()
                        .is_none_or(|query| query.is_empty() || record.matches(query))
                    {
                        found.push(summary(id, entry, record));
                    }
                }
            }
            found.sort_by(|left, right| {
                right
                    .updated_unix_seconds
                    .cmp(&left.updated_unix_seconds)
                    .then_with(|| left.title.cmp(&right.title))
            });
            Ok(found)
        })
    }

    pub fn item(&self, vault_id: String, item_id: String) -> Result<ItemDetailView, ObsidianError> {
        self.with(|session| {
            let target = vault(&vault_id)?;
            let entry = item(&item_id)?;
            let record = session.store.item(target, entry)?;
            let fields = record
                .item()
                .fields()
                .iter()
                .map(|field| {
                    let concealed = field.kind().is_concealed();
                    ItemFieldView {
                        name: field.name().to_owned(),
                        kind: field.kind().name().to_owned(),
                        concealed,
                        value: match concealed {
                            true => None,
                            false => field.as_text().map(str::to_owned),
                        },
                    }
                })
                .collect();
            Ok(ItemDetailView {
                summary: summary(target, entry, record),
                fields,
            })
        })
    }

    pub fn field_value(
        &self,
        vault_id: String,
        item_id: String,
        name: String,
    ) -> Result<SecretBytes, ObsidianError> {
        self.with(|session| {
            session
                .store
                .item(vault(&vault_id)?, item(&item_id)?)?
                .item()
                .field(&name)
                .and_then(Field::as_text)
                .map(|text| SecretBytes::from(text.as_bytes().to_vec()))
                .ok_or(ObsidianError::NotFound)
        })
    }

    pub fn save_login(&self, input: LoginInput) -> Result<String, ObsidianError> {
        let title = input.title.trim();
        if title.is_empty() {
            return Err(ObsidianError::InvalidInput);
        }
        self.with(|session| {
            let target = vault(&input.vault_id)?;
            let entry = input.item_id.as_deref().map(item).transpose()?;
            let kept = match (&input.password, entry) {
                (Some(_), _) | (None, None) => None,
                (None, Some(entry)) => session
                    .store
                    .item(target, entry)?
                    .item()
                    .field("password")
                    .and_then(Field::as_text)
                    .map(|text| Zeroizing::new(text.to_owned())),
            };
            let password = match (&input.password, &kept) {
                (Some(password), _) => Some(password.text()?),
                (None, Some(kept)) => Some(kept.as_str()),
                (None, None) => None,
            };
            let mut login = Item::new(ItemKind::Login, title)?;
            for (name, kind, value) in [
                ("username", FieldKind::Text, Some(input.username.trim())),
                ("password", FieldKind::Hidden, password),
                ("url", FieldKind::Url, Some(input.url.trim())),
                ("note", FieldKind::Multiline, Some(input.note.trim())),
            ] {
                if let Some(value) = value.filter(|value| !value.is_empty()) {
                    login.push(Field::text(name, kind, value)?)?;
                }
            }
            match entry {
                Some(entry) => {
                    session
                        .store
                        .edit_item(target, entry, RecordEdit::Item(login))?;
                    Ok(hex(&entry.0))
                }
                None => Ok(hex(&session.store.add_item(target, login)?.0)),
            }
        })
    }
}
