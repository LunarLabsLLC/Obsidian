use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use obsidian_vault::{ItemId, Record, RecordEdit, VaultId, VaultKind};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Handles, Session, hex, unix_now};
use crate::error::{AppError, AppResult};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    pub id: String,
    pub name: String,
    pub personal: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub handle: u32,
    pub vault: String,
    pub kind: String,
    pub title: String,
    pub sub: String,
    pub host: Option<String>,
    pub favourite: bool,
    pub copyable: Vec<String>,
    pub tags: Vec<String>,
    pub created: u64,
    pub updated: u64,
    pub trashed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub vaults: Vec<VaultView>,
    pub items: Vec<ItemSummary>,
    pub linked: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldView {
    pub name: String,
    pub kind: String,
    pub concealed: bool,
    pub value: Option<String>,
    pub section: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    #[serde(flatten)]
    pub summary: ItemSummary,
    pub fields: Vec<FieldView>,
    pub versions: usize,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Code {
    pub code: String,
    pub remaining: u32,
    pub period: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldInput {
    pub name: String,
    pub kind: String,
    pub value: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemInput {
    pub handle: Option<u32>,
    pub vault: String,
    pub kind: String,
    pub title: String,
    pub fields: Vec<FieldInput>,
}

impl Drop for FieldInput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(value) = self.value.as_mut() {
            value.zeroize();
        }
    }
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
        .unwrap_or("")
        .to_owned()
}

fn summary(handles: &mut Handles, vault: VaultId, id: ItemId, record: &Record) -> ItemSummary {
    let item = record.item();
    let copyable = item
        .fields()
        .iter()
        .filter(|field| field.as_text().is_some_and(|text| !text.is_empty()))
        .map(|field| field.name().to_owned())
        .collect();
    ItemSummary {
        handle: handles.mint(vault, id),
        vault: hex(vault.0),
        kind: item.kind().name().to_owned(),
        title: item.title().to_owned(),
        sub: subtitle(item),
        host: item
            .fields()
            .iter()
            .filter(|field| *field.kind() == FieldKind::Url)
            .find_map(Field::as_text)
            .and_then(host),
        favourite: record.favourite().is_some(),
        copyable,
        tags: record.tags().to_vec(),
        created: record.created(),
        updated: record.updated(),
        trashed: record.trashed().is_some(),
    }
}

pub fn vault_id(text: &str) -> AppResult<VaultId> {
    let bytes = data_encoding::HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(|| AppError::Invalid("unknown vault".to_owned()))?;
    Ok(VaultId(bytes))
}

fn copy_field(field: &Field) -> AppResult<Field> {
    let copied = if let Some(text) = field.as_text() {
        Field::text(field.name(), field.kind().clone(), text)?
    } else if let Some(value) = field.as_bool() {
        Field::boolean(field.name(), value)?
    } else if let Some(id) = field.reference_id() {
        Field::reference(field.name(), id)?
    } else if let Some(id) = field.attachment_id() {
        Field::attachment(field.name(), id)?
    } else {
        return Err(AppError::Invalid(format!(
            "field {} cannot be edited here",
            field.name()
        )));
    };
    match field.section() {
        Some(section) => Ok(copied.with_section(section)?),
        None => Ok(copied),
    }
}

pub fn otp_uri(input: &str, issuer: &str, account: &str) -> AppResult<Zeroizing<String>> {
    let invalid = || AppError::Invalid("not a setup key or otpauth:// link".to_owned());
    let input = input.trim();
    if input.starts_with("otpauth://") {
        return Ok(OtpUri::parse(input).map_err(|_| invalid())?.to_uri());
    }
    let compact = Zeroizing::new(
        input
            .chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-')
            .collect::<String>()
            .to_uppercase(),
    );
    let uri = OtpUri::new(
        OtpKind::Totp {
            period: Period::DEFAULT,
        },
        Secret::from_base32(&compact).map_err(|_| invalid())?,
        Algorithm::Sha1,
        Digits::DEFAULT,
        Some(issuer.to_owned()),
        account.to_owned(),
    )
    .map_err(|_| invalid())?;
    Ok(uri.to_uri())
}

fn code_at(otp: &OtpUri, now: u64) -> AppResult<Code> {
    let OtpKind::Totp { period } = otp.kind() else {
        return Err(AppError::Invalid(
            "counter-based codes are not shown".to_owned(),
        ));
    };
    Ok(Code {
        code: obsidian_otp::totp(otp.secret(), now, period, otp.algorithm(), otp.digits()),
        remaining: obsidian_otp::seconds_remaining(now, period),
        period: period.seconds(),
    })
}

impl Session {
    pub fn snapshot(&self) -> AppResult<Snapshot> {
        self.with(|open| {
            let vaults: Vec<(VaultId, String, bool)> = open
                .store
                .vaults()
                .into_iter()
                .map(|(id, vault)| {
                    (
                        id,
                        vault.name().to_owned(),
                        vault.kind() == VaultKind::Personal,
                    )
                })
                .collect();
            let mut items = Vec::new();
            for (vault, _, _) in &vaults {
                for (id, record) in open.store.items(*vault)? {
                    items.push(summary(&mut open.handles, *vault, id, record));
                }
            }
            for (vault, id) in open.store.trash() {
                let record = open.store.item(vault, id)?;
                items.push(summary(&mut open.handles, vault, id, record));
            }
            Ok(Snapshot {
                vaults: vaults
                    .into_iter()
                    .map(|(id, name, personal)| VaultView {
                        id: hex(id.0),
                        name,
                        personal,
                    })
                    .collect(),
                items,
                linked: open.store.linked_server().is_some(),
            })
        })
    }

    pub fn detail(&self, handle: u32) -> AppResult<Detail> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            let fields = record
                .item()
                .fields()
                .iter()
                .map(|field| {
                    let concealed = field.kind().is_concealed();
                    FieldView {
                        name: field.name().to_owned(),
                        kind: field.kind().name().to_owned(),
                        concealed,
                        value: if concealed {
                            None
                        } else {
                            field
                                .as_text()
                                .map(str::to_owned)
                                .or_else(|| field.as_bool().map(|value| value.to_string()))
                        },
                        section: field.section().map(str::to_owned),
                    }
                })
                .collect();
            Ok(Detail {
                summary: summary(&mut open.handles, vault, id, record),
                fields,
                versions: record.history().len() + 1,
            })
        })
    }

    pub fn field_value(&self, handle: u32, name: &str) -> AppResult<Zeroizing<String>> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            let field = record
                .item()
                .field(name)
                .ok_or_else(|| AppError::Invalid(format!("no field {name}")))?;
            if *field.kind() == FieldKind::Totp {
                let otp = record
                    .otp()
                    .ok_or_else(|| AppError::Invalid("no one-time code".to_owned()))?;
                return Ok(Zeroizing::new(code_at(&otp, unix_now())?.code));
            }
            field
                .as_text()
                .map(|text| Zeroizing::new(text.to_owned()))
                .ok_or_else(|| AppError::Invalid(format!("field {name} has no text")))
        })
    }

    pub fn reveal(&self, handle: u32, name: &str) -> AppResult<Zeroizing<String>> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            open.store
                .item(vault, id)?
                .item()
                .field(name)
                .and_then(Field::as_text)
                .map(|text| Zeroizing::new(text.to_owned()))
                .ok_or_else(|| AppError::Invalid(format!("no field {name}")))
        })
    }

    pub fn totp(&self, handle: u32) -> AppResult<Code> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let otp = open
                .store
                .item(vault, id)?
                .otp()
                .ok_or_else(|| AppError::Invalid("no one-time code".to_owned()))?;
            code_at(&otp, unix_now())
        })
    }

    pub fn save_item(&self, input: &ItemInput) -> AppResult<u32> {
        let title = input.title.trim();
        if title.is_empty() {
            return Err(AppError::Invalid("give this item a title".to_owned()));
        }
        let target = vault_id(&input.vault)?;
        self.with(|open| {
            let existing = input
                .handle
                .map(|handle| open.resolve(handle))
                .transpose()?;
            let previous = existing
                .map(|(vault, id)| open.store.item(vault, id).map(|record| record.item()))
                .transpose()?;
            let kind = previous.as_ref().map_or_else(
                || ItemKind::from_name(&input.kind),
                |item| item.kind().clone(),
            );
            let mut item = Item::new(kind, title)?;
            let account = input
                .fields
                .iter()
                .find(|field| field.name == "username" || field.name == "email")
                .and_then(|field| field.value.clone())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| title.to_owned());
            let mut fields = Vec::new();
            for wanted in &input.fields {
                match &wanted.value {
                    Some(value) if value.trim().is_empty() => {}
                    Some(value) => {
                        let kind = FieldKind::from_name(&wanted.kind);
                        let stored = if kind == FieldKind::Totp {
                            otp_uri(value, title, &account)?
                        } else {
                            Zeroizing::new(value.clone())
                        };
                        fields.push(Field::text(&wanted.name, kind, &stored)?);
                    }
                    None => {
                        if let Some(field) =
                            previous.as_ref().and_then(|item| item.field(&wanted.name))
                        {
                            fields.push(copy_field(field)?);
                        }
                    }
                }
            }
            if let Some(previous) = &previous {
                for field in previous.fields() {
                    let named = input
                        .fields
                        .iter()
                        .any(|wanted| wanted.name == field.name());
                    if !named && field.as_text().is_none() {
                        fields.push(copy_field(field)?);
                    }
                }
            }
            item.set_fields(fields)?;
            let (vault, id) = match existing {
                Some((vault, id)) => {
                    open.store.edit_item(vault, id, RecordEdit::Item(item))?;
                    if vault == target {
                        (vault, id)
                    } else {
                        (
                            target,
                            open.store.move_item_to_vault(vault, id, target, None)?,
                        )
                    }
                }
                None => (target, open.store.add_item(target, item)?),
            };
            Ok(open.handle(vault, id))
        })
    }

    pub fn trash_items(&self, handles: &[u32]) -> AppResult<()> {
        self.with(|open| {
            for handle in handles {
                let (vault, id) = open.resolve(*handle)?;
                open.store.trash_item(vault, id)?;
            }
            Ok(())
        })
    }

    pub fn restore_item(&self, handle: u32) -> AppResult<()> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            Ok(open.store.restore_item(vault, id)?)
        })
    }

    pub fn delete_forever(&self, handle: u32) -> AppResult<()> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            Ok(open.store.delete_forever(vault, id)?)
        })
    }

    pub fn set_favourite(&self, handle: u32, favourite: bool) -> AppResult<()> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            Ok(open.store.set_favourite(vault, id, favourite)?)
        })
    }

    pub fn create_vault(&self, name: &str) -> AppResult<String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::Invalid("give the vault a name".to_owned()));
        }
        self.with(|open| {
            let id = if open.store.linked_server().is_some() {
                let (mut client, http) = crate::sync::server::linked(&open.store)?;
                obsidian_sync::session::Session::new(&http)
                    .create_vault(&mut client, &mut open.store, name)
                    .map_err(|error| AppError::Failed(error.to_string()))?
            } else {
                open.store.create_vault(name)?
            };
            Ok(hex(id.0))
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::{FieldInput, ItemInput};
    use crate::error::AppError;
    use crate::vault::Session;
    use crate::vault::testing::{PASSWORD, Scratch};

    pub fn field(name: &str, kind: &str, value: Option<&str>) -> FieldInput {
        FieldInput {
            name: name.to_owned(),
            kind: kind.to_owned(),
            value: value.map(str::to_owned),
        }
    }

    pub fn add_login(session: &Session, title: &str) -> u32 {
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        session
            .save_item(&ItemInput {
                handle: None,
                vault,
                kind: "login".to_owned(),
                title: title.to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.demo@example.com")),
                    field("password", "hidden", Some("meadow-quartz-otter-ember-41")),
                    field("url", "url", Some("https://travel.example.com/sign-in")),
                    field("totp", "totp", Some("JBSW Y3DP EHPK 3PXP")),
                ],
            })
            .unwrap()
    }

    fn unlocked(name: &str) -> Scratch {
        let scratch = Scratch::new(name);
        scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch
    }

    #[test]
    fn concealed_values_stay_out_of_lists_and_details_until_revealed() {
        let scratch = unlocked("items");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let snapshot = session.snapshot().unwrap();
        let row = snapshot
            .items
            .iter()
            .find(|row| row.handle == handle)
            .unwrap();
        assert_eq!(row.sub, "mara.demo@example.com");
        assert_eq!(row.host.as_deref(), Some("travel.example.com"));
        let listed = serde_json::to_string(&snapshot).unwrap();
        assert!(!listed.contains("meadow-quartz"));
        let detail = session.detail(handle).unwrap();
        let shown = serde_json::to_string(&detail).unwrap();
        assert!(!shown.contains("meadow-quartz"));
        assert!(!shown.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            session.reveal(handle, "password").unwrap().as_str(),
            "meadow-quartz-otter-ember-41"
        );
        let code = session.totp(handle).unwrap();
        assert_eq!(code.code.len(), 6);
        assert_eq!(session.field_value(handle, "totp").unwrap().len(), 6);
        assert!(session.lock());
        assert_eq!(session.detail(handle).err(), Some(AppError::Locked));
        assert_eq!(
            session.reveal(handle, "password").err(),
            Some(AppError::Locked)
        );
    }

    #[test]
    fn editing_keeps_concealed_values_that_were_not_retyped() {
        let scratch = unlocked("edit");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        let edited = session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Example Travel Club".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara@example.com")),
                    field("password", "hidden", None),
                    field("totp", "totp", None),
                ],
            })
            .unwrap();
        assert_eq!(edited, handle);
        let detail = session.detail(handle).unwrap();
        assert_eq!(detail.summary.title, "Example Travel Club");
        assert_eq!(detail.versions, 2);
        assert!(detail.fields.iter().all(|field| field.name != "url"));
        assert_eq!(
            session.reveal(handle, "password").unwrap().as_str(),
            "meadow-quartz-otter-ember-41"
        );
        assert!(session.totp(handle).is_ok());
    }

    #[test]
    fn trash_restore_favourite_and_delete_follow_the_store() {
        let scratch = unlocked("trash");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        session.set_favourite(handle, true).unwrap();
        assert!(session.detail(handle).unwrap().summary.favourite);
        session.trash_items(&[handle]).unwrap();
        assert!(session.detail(handle).unwrap().summary.trashed);
        session.restore_item(handle).unwrap();
        let restored = session
            .snapshot()
            .unwrap()
            .items
            .into_iter()
            .find(|row| row.title == "Example Travel" && !row.trashed)
            .unwrap();
        session.trash_items(&[restored.handle]).unwrap();
        session.delete_forever(restored.handle).unwrap();
        assert!(
            session
                .snapshot()
                .unwrap()
                .items
                .iter()
                .all(|row| row.handle != restored.handle)
        );
        assert!(matches!(session.detail(999), Err(AppError::Invalid(_))));
    }

    #[test]
    fn new_vaults_hold_moved_items() {
        let scratch = unlocked("vaults");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let work = session.create_vault("Work").unwrap();
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault: work.clone(),
                kind: "login".to_owned(),
                title: "Example Travel".to_owned(),
                fields: vec![field("password", "hidden", None)],
            })
            .unwrap();
        let snapshot = session.snapshot().unwrap();
        assert_eq!(snapshot.vaults.len(), 2);
        let moved = snapshot.items.iter().find(|row| !row.trashed).unwrap();
        assert_eq!(moved.vault, work);
        assert_eq!(
            session.reveal(moved.handle, "password").unwrap().as_str(),
            "meadow-quartz-otter-ember-41"
        );
        assert!(matches!(
            session.create_vault("  "),
            Err(AppError::Invalid(_))
        ));
    }

    #[test]
    fn setup_keys_and_links_become_otpauth_uris() {
        let uri = super::otp_uri("jbsw-y3dp ehpk-3pxp", "Example", "mara").unwrap();
        assert!(uri.starts_with("otpauth://totp/"));
        assert!(super::otp_uri("not a key!", "Example", "mara").is_err());
        assert_eq!(
            super::host("https://user@Example.com:8443/a?b"),
            Some("example.com:8443".to_owned())
        );
    }
}
