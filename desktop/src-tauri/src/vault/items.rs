use obsidian_model::{
    Field, FieldKind, Item, ItemKind, WEBSITE_FIELD, edited, is_valid_display_text,
};
use obsidian_otp::{Algorithm, Digits, MAX_TEXT_LEN, OtpKind, OtpUri, Period, Secret};
use obsidian_vault::{ItemId, Record, RecordEdit, VaultError, VaultIcon, VaultId, VaultKind};
use qrcode::{Color, EcLevel, QrCode, types::QrError};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Handles, Session, hex, unix_now};
use crate::error::{AppError, AppResult};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    pub id: String,
    pub name: String,
    pub icon: &'static str,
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
    pub account_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldView {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub concealed: bool,
    pub value: Option<String>,
    pub section: Option<String>,
    pub strength: Option<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    #[serde(flatten)]
    pub summary: ItemSummary,
    pub fields: Vec<FieldView>,
    pub versions: usize,
    pub otp_account: Option<String>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FieldChange {
    pub name: String,
    pub kind: String,
    pub change: &'static str,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    pub saved: Option<u64>,
    pub created: bool,
    pub title: bool,
    pub fields: Vec<FieldChange>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Code {
    pub code: String,
    pub remaining: u32,
    pub period: u32,
}

#[derive(Serialize)]
pub struct SetupQr {
    pub width: usize,
    pub modules: Zeroizing<Vec<bool>>,
    pub hotp: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldInput {
    pub name: String,
    pub kind: String,
    pub value: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub added: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemInput {
    pub handle: Option<u32>,
    pub vault: String,
    pub kind: String,
    pub title: String,
    pub fields: Vec<FieldInput>,
    #[serde(default)]
    pub opened: Option<Opened>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Opened {
    pub title: String,
    pub fields: Vec<OpenedField>,
}

#[derive(Deserialize)]
pub struct OpenedField {
    pub id: String,
    pub name: String,
}

struct Origin<'a> {
    opened: &'a OpenedField,
    field: Option<Field>,
    certain: bool,
}

fn take<T>(from: &mut Vec<T>, matches: impl Fn(&T) -> bool) -> Option<T> {
    from.iter()
        .position(matches)
        .map(|index| from.remove(index))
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
        .map(|field| item.shown_name(field).to_owned())
        .collect();
    ItemSummary {
        handle: handles.mint(vault, id),
        vault: hex(vault.0),
        kind: item.kind().name().to_owned(),
        title: item.title().to_owned(),
        sub: subtitle(item),
        host: item
            .urls()
            .into_iter()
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

fn same(a: &Field, b: &Field) -> bool {
    a.kind() == b.kind()
        && a.as_text() == b.as_text()
        && a.as_bool() == b.as_bool()
        && a.reference_id() == b.reference_id()
        && a.attachment_id() == b.attachment_id()
        && a.section() == b.section()
}

fn changes(before: &Item, after: &Item) -> Vec<FieldChange> {
    let change = |item: &Item, field: &Field, change| FieldChange {
        name: item.shown_name(field).to_owned(),
        kind: field.kind().name().to_owned(),
        change,
    };
    let mut gone: Vec<&Field> = before.fields().iter().collect();
    let mut take = |matches: &dyn Fn(&Field) -> bool| {
        let index = gone.iter().position(|old| matches(old))?;
        Some(gone.remove(index))
    };
    let differing: Vec<&Field> = after
        .fields()
        .iter()
        .filter(|field| take(&|old| old.name() == field.name() && same(old, field)).is_none())
        .collect();
    let mut found: Vec<FieldChange> = differing
        .into_iter()
        .map(|field| match take(&|old| old.name() == field.name()) {
            Some(_) => change(after, field, "changed"),
            None => change(after, field, "added"),
        })
        .collect();
    found.extend(
        gone.into_iter()
            .map(|field| change(before, field, "removed")),
    );
    found
}

const SHELL_UNSAFE: [char; 7] = ['"', '^', '<', '>', '|', '`', '\\'];

pub fn website(text: &str) -> Option<&str> {
    let lower = text.get(..8).unwrap_or(text).to_ascii_lowercase();
    let rest = ["https://", "http://"]
        .into_iter()
        .find_map(|scheme| lower.starts_with(scheme).then(|| &text[scheme.len()..]))?;
    let clean = !rest.is_empty()
        && !text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || SHELL_UNSAFE.contains(&c));
    clean.then_some(text)
}

pub fn vault_id(text: &str) -> AppResult<VaultId> {
    let bytes = data_encoding::HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .ok_or_else(|| AppError::Invalid("unknown vault".to_owned()))?;
    Ok(VaultId(bytes))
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
            let vaults: Vec<(VaultId, VaultView)> = open
                .store
                .vaults()
                .into_iter()
                .map(|(id, vault)| {
                    (
                        id,
                        VaultView {
                            id: hex(id.0),
                            name: vault.name().to_owned(),
                            icon: open.store.vault_icon(id).name(),
                            personal: vault.kind() == VaultKind::Personal,
                        },
                    )
                })
                .collect();
            let mut items = Vec::new();
            for (vault, _) in &vaults {
                for (id, record) in open.store.items(*vault)? {
                    items.push(summary(&mut open.handles, *vault, id, record));
                }
            }
            for (vault, id) in open.store.trash() {
                let record = open.store.item(vault, id)?;
                items.push(summary(&mut open.handles, vault, id, record));
            }
            Ok(Snapshot {
                vaults: vaults.into_iter().map(|(_, view)| view).collect(),
                items,
                linked: open.store.linked_server().is_some(),
                account_name: open.store.account_name().map(str::to_owned),
            })
        })
    }

    pub fn detail(&self, handle: u32) -> AppResult<Detail> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            let inputs = obsidian_security::user_inputs(record.item());
            let fields = record
                .item()
                .fields()
                .iter()
                .map(|field| {
                    let concealed = field.kind().is_concealed();
                    FieldView {
                        id: open.handles.field(field),
                        name: record.item().shown_name(field).to_owned(),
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
                        strength: (field.name() == "password" && concealed)
                            .then(|| field.as_text())
                            .flatten()
                            .filter(|text| !text.is_empty())
                            .map(|text| crate::commands::meter(text, &inputs)),
                    }
                })
                .collect();
            Ok(Detail {
                summary: summary(&mut open.handles, vault, id, record),
                fields,
                versions: record.history().len() + 1,
                otp_account: record
                    .trashed()
                    .is_none()
                    .then(|| record.otp())
                    .flatten()
                    .map(|otp| otp.account().to_owned()),
            })
        })
    }

    pub fn history(&self, handle: u32) -> AppResult<Vec<Version>> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            let older = record
                .history()
                .iter()
                .map(|revision| Ok(revision.item()?))
                .collect::<AppResult<Vec<Item>>>()?;
            let items: Vec<&Item> = older.iter().chain([record.item()]).collect();
            let kept_all = record.history().len() < obsidian_vault::MAX_HISTORY;
            let mut versions: Vec<Version> = items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    let before = index.checked_sub(1).map(|previous| items[previous]);
                    Version {
                        saved: match index {
                            0 => kept_all.then(|| record.created()),
                            _ => Some(record.history()[index - 1].saved()),
                        },
                        created: index == 0 && kept_all,
                        title: before.is_some_and(|before| before.title() != item.title()),
                        fields: before.map_or_else(Vec::new, |before| changes(before, item)),
                    }
                })
                .collect();
            versions.reverse();
            Ok(versions)
        })
    }

    pub fn website_of(&self, handle: u32, name: Option<&str>) -> AppResult<String> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            record
                .item()
                .urls()
                .into_iter()
                .filter(|field| {
                    name.is_none_or(|name| {
                        record.item().shown_name(field) == name || open.handles.field(field) == name
                    })
                })
                .find_map(|field| field.as_text().and_then(website))
                .map(str::to_owned)
                .ok_or_else(|| AppError::Invalid("this item has no website to open".to_owned()))
        })
    }

    pub fn field_value(&self, handle: u32, name: &str) -> AppResult<Zeroizing<String>> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            let field = open
                .field(record.item(), name)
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
            open.field(open.store.item(vault, id)?.item(), name)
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

    pub fn otp_setup_qr(&self, handle: u32) -> AppResult<SetupQr> {
        self.with(|open| {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            if record.trashed().is_some() {
                return Err(AppError::Invalid("this item is in the trash".to_owned()));
            }
            let otp = record
                .otp()
                .ok_or_else(|| AppError::Invalid("no one-time code".to_owned()))?;
            let uri = otp.to_uri();
            let qr = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M)
                .or_else(|error| match error {
                    QrError::DataTooLong => {
                        QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::L)
                    }
                    other => Err(other),
                })
                .map_err(|_| AppError::Invalid("could not encode setup QR code".to_owned()))?;
            Ok(SetupQr {
                width: qr.width(),
                modules: Zeroizing::new(
                    qr.into_colors()
                        .into_iter()
                        .map(|color| color == Color::Dark)
                        .collect(),
                ),
                hotp: matches!(otp.kind(), OtpKind::Hotp { .. }),
            })
        })
    }

    pub fn save_item(&self, input: &ItemInput) -> AppResult<u32> {
        let title = input.title.trim();
        if title.is_empty() {
            return Err(AppError::Invalid("give this item a title".to_owned()));
        }
        let target = vault_id(&input.vault)?;
        self.with(|open| {
            let chosen = open.store.vault(target).ok_or(VaultError::NotFound)?;
            if chosen.kind() != VaultKind::Personal {
                return Err(VaultError::OrganisationVault.into());
            }
            let existing = input
                .handle
                .map(|handle| open.resolve(handle))
                .transpose()?;
            let previous = existing
                .map(|(vault, id)| open.store.item(vault, id).map(|record| record.item()))
                .transpose()?;
            let opened = input.opened.as_ref().map(|opened| opened.title.as_str());
            let title = match previous {
                Some(current) => edited(title, opened).unwrap_or(current.title()),
                None => title,
            };
            let mut item = match previous {
                Some(current) => {
                    let mut copy = Item::from_cbor(&current.to_cbor()?)?;
                    copy.set_title(title)?;
                    copy
                }
                None => Item::new(ItemKind::from_name(&input.kind), title)?,
            };
            let account = input
                .fields
                .iter()
                .find(|field| field.name == "username" || field.name == "email")
                .and_then(|field| {
                    field.value.clone().or_else(|| {
                        previous
                            .as_ref()
                            .and_then(|item| item.field(&field.name))
                            .and_then(Field::as_text)
                            .map(str::to_owned)
                    })
                })
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| title.to_owned());
            let current: Vec<OpenedField> = item
                .fields()
                .iter()
                .map(|field| OpenedField {
                    id: open.handles.field(field),
                    name: item.shown_name(field).to_owned(),
                })
                .collect();
            let names = current.iter().map(|field| field.name.clone());
            let mut stored: Vec<(String, Field)> = names.zip(item.take_fields()).collect();
            let renamed = |field: Field, wanted: &str| {
                if wanted == WEBSITE_FIELD && item.is_website(&field) {
                    Ok(field)
                } else {
                    field.renamed(wanted)
                }
            };
            let shown = input.opened.as_ref().map_or(&current, |form| &form.fields);
            let single = |name: &str| {
                [shown, &current]
                    .iter()
                    .all(|fields| fields.iter().filter(|field| field.name == name).count() <= 1)
            };
            let named = |stored: &mut Vec<(String, Field)>, name: &str| {
                let field = take(stored, |(shown, _)| shown == name).map(|(_, field)| field);
                let website = field.as_ref().is_some_and(|field| item.is_website(field));
                (field, single(name) && !website)
            };
            let mut ids: Vec<&str> = current.iter().map(|field| field.id.as_str()).collect();
            let unchanged: Vec<Option<Field>> = shown
                .iter()
                .map(|origin| {
                    let index = ids.iter().position(|id| *id == origin.id)?;
                    ids.remove(index);
                    Some(stored.remove(index).1)
                })
                .collect();
            let mut origins: Vec<Origin> = shown
                .iter()
                .zip(unchanged)
                .map(|(opened, unchanged)| match unchanged {
                    Some(field) => Origin {
                        opened,
                        field: Some(field),
                        certain: true,
                    },
                    None => {
                        let (field, certain) = named(&mut stored, &opened.name);
                        Origin {
                            opened,
                            field,
                            certain,
                        }
                    }
                })
                .collect();
            let claimed: Vec<Option<Origin>> = input
                .fields
                .iter()
                .map(|wanted| {
                    take(&mut origins, |origin| match &wanted.origin {
                        Some(id) => origin.opened.id == *id,
                        None => !wanted.added && origin.opened.name == wanted.name,
                    })
                })
                .collect();
            let mut fields = Vec::new();
            let mut typed = Vec::new();
            for (wanted, claimed) in input.fields.iter().zip(claimed) {
                let (field, certain) = match claimed {
                    Some(origin) => (origin.field, origin.certain),
                    None if wanted.added => (None, true),
                    None => named(&mut stored, &wanted.name),
                };
                let field = if certain || wanted.value.is_none() {
                    field
                } else {
                    stored.extend(field.map(|field| (field.name().to_owned(), field)));
                    None
                };
                match &wanted.value {
                    Some(value) if value.trim().is_empty() => {}
                    Some(value) => {
                        let kind = FieldKind::from_name(&wanted.kind);
                        let text = if kind == FieldKind::Totp {
                            otp_uri(value, title, &account)?
                        } else {
                            Zeroizing::new(value.clone())
                        };
                        fields.push(match field {
                            Some(field) if *field.kind() == kind && field.as_text().is_some() => {
                                let mut field = renamed(field, &wanted.name)?;
                                field.set_text(&text)?;
                                typed.push((fields.len(), false));
                                field
                            }
                            replaced => {
                                let field = Field::text(&wanted.name, kind, &text)?;
                                typed.push((fields.len(), true));
                                match replaced.as_ref().and_then(Field::section) {
                                    Some(section) => field.with_section(section)?,
                                    None => field,
                                }
                            }
                        });
                    }
                    None => {
                        if let Some(field) = field {
                            fields.push(renamed(field, &wanted.name)?);
                        }
                    }
                }
            }
            fields.extend(
                origins
                    .into_iter()
                    .filter_map(|origin| {
                        origin
                            .field
                            .filter(|field| !origin.certain || field.as_text().is_none())
                    })
                    .chain(stored.into_iter().map(|(_, field)| field)),
            );
            item.set_fields(fields)?;
            item.settle_websites(&typed)?;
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

    pub fn create_vault(&self, name: &str, icon: Option<&str>) -> AppResult<String> {
        let name = vault_name(name)?;
        let icon = icon.map(vault_icon).transpose()?;
        self.with(|open| {
            let id = if open.store.linked_server().is_some() {
                let live = self.live(open);
                let (mut client, http) = crate::sync::server::linked(&open.store)?;
                obsidian_sync::session::Session::new(crate::sync::server::LiveTransport::new(
                    &http, live,
                ))
                .create_vault(&mut client, &mut open.store, name)
                .map_err(|error| AppError::Failed(error.to_string()))?
            } else {
                open.store.create_vault(name).map_err(display_text_error)?
            };
            open.store.edit_vault(id, None, icon)?;
            Ok(hex(id.0))
        })
    }

    pub fn edit_vault(&self, vault: &str, name: Option<&str>, icon: Option<&str>) -> AppResult<()> {
        let name = name.map(vault_name).transpose()?;
        let icon = icon.map(vault_icon).transpose()?;
        self.with(|open| {
            let vault = vault_id(vault)?;
            open.store
                .edit_vault(vault, name, icon)
                .map_err(display_text_error)
        })
    }

    pub fn set_account_name(&self, name: &str) -> AppResult<()> {
        let name = short_name(name.trim())?;
        self.with(|open| {
            open.store
                .set_account_name((!name.is_empty()).then_some(name))
                .map_err(display_text_error)
        })
    }
}

fn vault_name(name: &str) -> AppResult<&str> {
    match name.trim() {
        "" => Err(AppError::Invalid("give the vault a name".to_owned())),
        name if is_valid_display_text(short_name(name)?) => Ok(name),
        _ => Err(display_text_error(VaultError::InvalidField)),
    }
}

fn short_name(name: &str) -> AppResult<&str> {
    if name.len() > MAX_TEXT_LEN {
        return Err(AppError::Invalid(
            "This name is too long. Use a shorter one.".to_owned(),
        ));
    }
    Ok(name)
}

fn vault_icon(name: &str) -> AppResult<VaultIcon> {
    VaultIcon::from_name(name).ok_or_else(|| AppError::Invalid("unknown vault icon".to_owned()))
}

fn display_text_error(error: VaultError) -> AppError {
    match error {
        VaultError::InvalidField => AppError::Invalid(
            "use at most 256 bytes and no hidden or control characters".to_owned(),
        ),
        other => other.into(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::{FieldInput, ItemInput, Opened, OpenedField};
    use crate::error::AppError;
    use crate::vault::Session;
    use crate::vault::testing::{PASSWORD, Scratch};
    use obsidian_model::{Field, FieldKind, Item, ItemKind, Template};
    use obsidian_vault::RecordEdit;

    const NEWER_LICENSE: &str = "a66176016474797065676c6963656e7365657469746c6563436172666669656c647382a4646e616d6565706c617465647479706564746578746576616c7565664f425320314466636f6c6f757264626c7565a3646e616d65686c6f636174696f6e64747970656367656f6576616c7565a2636c61746535322e3532636c6f6e6531332e34306670696e6e6564f5687a2d6675747572658201a161614100";

    pub fn field(name: &str, kind: &str, value: Option<&str>) -> FieldInput {
        FieldInput {
            name: name.to_owned(),
            kind: kind.to_owned(),
            value: value.map(str::to_owned),
            origin: None,
            added: false,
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
                opened: None,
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
    fn saving_in_a_deleted_vault_is_refused_in_plain_words() {
        let scratch = unlocked("deleted-vault");
        let session = &scratch.session;
        let work = session.create_vault("Work", None).unwrap();
        let mut input = ItemInput {
            handle: None,
            vault: work.clone(),
            kind: "login".to_owned(),
            title: "Router".to_owned(),
            fields: vec![field("username", "text", Some("mara.demo@example.com"))],
            opened: None,
        };
        session
            .with(|open| Ok(open.store.delete_vault(super::vault_id(&work)?, false)?))
            .unwrap();
        assert_eq!(
            session.save_item(&input),
            Err(AppError::Failed(
                "Obsidian could not finish that. Try again.".to_owned()
            ))
        );
        input.vault = session.snapshot().unwrap().vaults[0].id.clone();
        session.save_item(&input).unwrap();
    }

    #[test]
    fn a_refused_move_keeps_a_renamed_hidden_field() {
        let scratch = unlocked("refused-move");
        let session = &scratch.session;
        let home = session.snapshot().unwrap().vaults[0].id.clone();
        let work = session.create_vault("Work", None).unwrap();
        let mut input = ItemInput {
            handle: None,
            vault: home.clone(),
            kind: "login".to_owned(),
            title: "Garage".to_owned(),
            fields: vec![field("PIN", "hidden", Some("4821"))],
            opened: None,
        };
        let handle = session.save_item(&input).unwrap();
        session
            .with(|open| Ok(open.store.delete_vault(super::vault_id(&work)?, false)?))
            .unwrap();
        let mut renamed = field("Door code", "hidden", None);
        renamed.origin = origin(session, handle, "PIN");
        input.handle = Some(handle);
        input.fields = vec![renamed];
        input.vault = work;
        assert!(session.save_item(&input).is_err());
        assert_eq!(session.reveal(handle, "PIN").unwrap().as_str(), "4821");
        input.vault = home;
        let saved = session.save_item(&input).unwrap();
        assert_eq!(session.reveal(saved, "Door code").unwrap().as_str(), "4821");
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
        session.unlock(PASSWORD, None).unwrap();
        session.snapshot().unwrap();
        let reopened = session.detail(handle).unwrap();
        assert_eq!(reopened.fields[0].name, detail.fields[0].name);
        assert_ne!(reopened.fields[0].id, detail.fields[0].id);
    }

    #[test]
    fn setup_qr_accepts_the_maximum_serialized_otp_configuration() {
        use obsidian_otp::{Algorithm, Digits, MAX_TEXT_LEN, OtpKind, OtpUri, Secret};
        use qrcode::{Color, EcLevel, QrCode, types::QrError};

        let scratch = unlocked("setup-qr-large");
        let session = &scratch.session;
        let label = "é".repeat(MAX_TEXT_LEN / 2);
        let uri = OtpUri::new(
            OtpKind::Hotp { counter: u64::MAX },
            Secret::from_bytes(vec![8; Secret::MAX_LEN]).unwrap(),
            Algorithm::Sha512,
            Digits::new(Digits::MAX).unwrap(),
            Some(label.clone()),
            label,
        )
        .unwrap()
        .to_uri();
        let handle = session
            .save_item(&ItemInput {
                handle: None,
                vault: session.snapshot().unwrap().vaults.remove(0).id,
                kind: "login".to_owned(),
                title: "Example".to_owned(),
                fields: vec![field("authenticator", "totp", Some(&uri))],
                opened: None,
            })
            .unwrap();

        assert!(matches!(
            QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M),
            Err(QrError::DataTooLong)
        ));
        let expected = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::L).unwrap();
        let qr = session.otp_setup_qr(handle).unwrap();
        assert_eq!(qr.width, expected.width());
        assert!(
            qr.modules.iter().copied().eq(expected
                .into_colors()
                .into_iter()
                .map(|color| color == Color::Dark))
        );
    }

    #[test]
    fn setup_qr_preserves_otp_configuration_and_checks_item_access() {
        let scratch = unlocked("setup-qr");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults.remove(0).id;
        let mut last_handle = 0;
        for (uri, hotp) in [
            ("otpauth://totp/Example:demo?secret=JBSWY3DPEHPK3PXP", false),
            (
                "otpauth://totp/Example:demo?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60",
                false,
            ),
            (
                "otpauth://hotp/Example:demo?secret=JBSWY3DPEHPK3PXP&counter=42",
                true,
            ),
        ] {
            let handle = session
                .save_item(&ItemInput {
                    handle: None,
                    vault: vault.clone(),
                    kind: "login".to_owned(),
                    title: "Example".to_owned(),
                    fields: vec![field("authenticator", "totp", Some(uri))],
                    opened: None,
                })
                .unwrap();
            last_handle = handle;
            assert_eq!(
                session.detail(handle).unwrap().otp_account.as_deref(),
                Some("demo")
            );
            let expected = obsidian_otp::OtpUri::parse(uri).unwrap().to_uri();
            let expected = qrcode::QrCode::with_error_correction_level(
                expected.as_bytes(),
                qrcode::EcLevel::M,
            )
            .unwrap();
            for _ in 0..2 {
                let qr = session.otp_setup_qr(handle).unwrap();
                assert_eq!(qr.hotp, hotp);
                assert_eq!(qr.width, expected.width());
                assert!(
                    qr.modules.iter().copied().eq(expected
                        .to_colors()
                        .into_iter()
                        .map(|color| color == qrcode::Color::Dark))
                );
                let output = serde_json::to_string(&qr).unwrap();
                assert!(!output.contains("otpauth"));
                assert!(!output.contains("JBSWY3DPEHPK3PXP"));
            }
            assert_eq!(session.detail(handle).unwrap().versions, 1);
        }
        let mut missing = ItemInput {
            handle: None,
            vault,
            kind: "login".to_owned(),
            title: "No setup key".to_owned(),
            fields: vec![field("authenticator", "totp", Some("invalid"))],
            opened: None,
        };
        assert!(matches!(
            session.save_item(&missing),
            Err(AppError::Invalid(_))
        ));
        missing.fields.clear();
        let missing = session.save_item(&missing).unwrap();
        assert_eq!(session.detail(missing).unwrap().otp_account, None);
        assert!(matches!(
            session.otp_setup_qr(missing),
            Err(AppError::Invalid(_))
        ));
        session.trash_items(&[last_handle]).unwrap();
        assert_eq!(session.detail(last_handle).unwrap().otp_account, None);
        assert!(matches!(
            session.otp_setup_qr(last_handle),
            Err(AppError::Invalid(_))
        ));
        assert!(session.lock());
        assert_eq!(
            session.otp_setup_qr(last_handle).err(),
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
                opened: None,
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
    fn renaming_an_unrevealed_hidden_custom_field_keeps_its_value() {
        let scratch = unlocked("rename-hidden");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        let handle = session
            .save_item(&ItemInput {
                handle: None,
                vault: vault.clone(),
                kind: "login".to_owned(),
                title: "Example Bank".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.demo@example.com")),
                    field(
                        "backup-code",
                        "hidden",
                        Some("ember-quartz-otter-meadow-41"),
                    ),
                ],
                opened: None,
            })
            .unwrap();
        let mut renamed = field("recovery-code", "hidden", None);
        renamed.origin = origin(session, handle, "backup-code");
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Example Bank".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.demo@example.com")),
                    add("backup-code", "hidden", "new-backup-value"),
                    renamed,
                ],
                opened: None,
            })
            .unwrap();
        assert_eq!(
            session.reveal(handle, "recovery-code").unwrap().as_str(),
            "ember-quartz-otter-meadow-41"
        );
        assert_eq!(
            session.reveal(handle, "backup-code").unwrap().as_str(),
            "new-backup-value"
        );
        assert_eq!(
            session
                .detail(handle)
                .unwrap()
                .fields
                .iter()
                .map(|field| field.name.as_str())
                .collect::<Vec<_>>(),
            ["username", "backup-code", "recovery-code"]
        );
    }

    #[test]
    fn editing_keeps_the_sections_of_visible_fields() {
        let scratch = unlocked("sections");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        let handle = add_login(session, "Example Travel");
        let item = session.with(|open| {
            let (vault_id, id) = open.resolve(handle)?;
            let stored = open.store.item(vault_id, id)?.item().to_cbor()?;
            let mut item = Item::from_cbor(&stored)?;
            let mut fields = Vec::new();
            for field in item.take_fields() {
                fields.push(if field.name() == "url" {
                    field.with_section("Branch details")?
                } else {
                    field
                });
            }
            item.set_fields(fields)?;
            open.store.edit_item(vault_id, id, RecordEdit::Item(item))?;
            Ok(())
        });
        item.unwrap();
        let mut link = field("sign-in", "url", Some("https://travel.example.com/login"));
        link.origin = origin(session, handle, "url");
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Example Travel Club".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.demo@example.com")),
                    link,
                ],
                opened: None,
            })
            .unwrap();
        assert_eq!(text_of(session, handle, "url"), None);
        let sections = session
            .with(|open| {
                let (vault_id, id) = open.resolve(handle)?;
                let item = open.store.item(vault_id, id)?.item();
                Ok(item
                    .field("sign-in")
                    .and_then(|field| field.section().map(str::to_owned)))
            })
            .unwrap();
        assert_eq!(sections.as_deref(), Some("Branch details"));
    }

    #[test]
    fn an_edit_keeps_the_members_a_newer_client_wrote() {
        let scratch = unlocked("newer-client");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        let stored = data_encoding::HEXLOWER
            .decode(NEWER_LICENSE.as_bytes())
            .unwrap();
        let handle = session
            .with(|open| {
                let target = super::vault_id(&vault)?;
                let id = open.store.add_item(target, Item::from_cbor(&stored)?)?;
                Ok(open.handle(target, id))
            })
            .unwrap();
        let opened = opened(session, handle);
        let mut plate = field("registration", "text", Some("OBS 2E"));
        plate.origin = origin(session, handle, "plate");
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "license".to_owned(),
                title: "Family car".to_owned(),
                fields: vec![plate],
                opened: Some(opened),
            })
            .unwrap();
        assert_eq!(text_of(session, handle, "plate"), None);
        assert_eq!(
            text_of(session, handle, "registration").as_deref(),
            Some("OBS 2E")
        );
        let encoded = session
            .with(|open| {
                let (vault, id) = open.resolve(handle)?;
                Ok(open.store.item(vault, id)?.item().to_cbor()?)
            })
            .unwrap();
        for kept in [
            &b"z-future"[..],
            b"pinned",
            b"colour",
            b"blue",
            b"geo",
            b"13.40",
        ] {
            assert!(
                encoded.windows(kept.len()).any(|window| window == kept),
                "{}",
                String::from_utf8_lossy(kept)
            );
        }
    }

    #[test]
    fn history_names_what_changed_per_version_without_values() {
        let scratch = unlocked("history");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Example Travel Club".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.demo@example.com")),
                    field("password", "hidden", Some("ember-otter-quartz-meadow-77")),
                    field("totp", "totp", None),
                ],
                opened: None,
            })
            .unwrap();
        let versions = session.history(handle).unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions[0].title);
        assert!(!versions[0].created);
        assert!(versions[0].saved.is_some());
        let changed: Vec<(&str, &str)> = versions[0]
            .fields
            .iter()
            .map(|change| (change.name.as_str(), change.change))
            .collect();
        assert_eq!(changed, [("password", "changed"), ("url", "removed")]);
        assert!(versions[1].created);
        assert!(versions[1].fields.is_empty());
        let listed = serde_json::to_string(&versions).unwrap();
        assert!(!listed.contains("meadow-quartz") && !listed.contains("ember-otter"));
    }

    #[test]
    fn history_lists_only_real_changes_of_fields_with_one_name() {
        let scratch = unlocked("history-twins");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let site = |host: &str| {
            let address = format!("https://{host}.example.com");
            Field::text("url", FieldKind::Url, &address).unwrap()
        };
        let pin = |value: &str| Field::text("pin", FieldKind::Hidden, value).unwrap();
        let places = |fields: &[Field], name: &str| -> Vec<usize> {
            let found = fields.iter().enumerate();
            let found = found.filter(|(_, field)| field.name() == name);
            found.map(|(place, _)| place).collect()
        };
        let latest = || {
            let versions = session.history(handle).unwrap();
            versions[0]
                .fields
                .iter()
                .map(|field| format!("{} {}", field.name, field.change))
                .collect::<Vec<_>>()
        };
        edit_fields(session, handle, |fields| {
            fields.push(site("second"));
            fields.push(site("third"));
            fields.push(pin("1207"));
            fields.push(pin("8841"));
        });
        assert_eq!(
            latest(),
            ["url added", "url added", "pin added", "pin added"]
        );

        edit_elsewhere(session, handle, "Example Travel Club", &[]);
        assert!(session.history(handle).unwrap()[0].title);
        assert!(latest().is_empty());

        edit_fields(session, handle, |fields| {
            let websites = places(fields, "url");
            fields.swap(websites[0], websites[2]);
        });
        assert!(latest().is_empty());

        edit_fields(session, handle, |fields| {
            let websites = places(fields, "url");
            fields.remove(websites[1]);
        });
        assert_eq!(latest(), ["url removed"]);

        edit_fields(session, handle, |fields| {
            let pins = places(fields, "pin");
            fields[pins[1]] = pin("5530");
        });
        assert_eq!(latest(), ["pin changed"]);

        edit_fields(session, handle, |fields| {
            let websites = places(fields, "url");
            fields[websites[1]] = site("moved");
            fields.insert(websites[0], site("fourth"));
            let pins = places(fields, "pin");
            fields.remove(pins[0]);
        });
        assert_eq!(latest(), ["url changed", "url added", "pin removed"]);
    }

    #[test]
    fn password_strength_is_scored_here_and_only_web_addresses_open() {
        let scratch = unlocked("website");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let detail = session.detail(handle).unwrap();
        let strength = |name: &str| {
            detail
                .fields
                .iter()
                .find(|field| field.name == name)
                .unwrap()
                .strength
        };
        assert!(strength("password").is_some_and(|score| (1..=4).contains(&score)));
        assert_eq!(strength("username"), None);
        assert_eq!(
            session.website_of(handle, None).unwrap(),
            "https://travel.example.com/sign-in"
        );
        assert!(session.website_of(handle, Some("username")).is_err());
        assert_eq!(
            super::website("HTTP://example.com"),
            Some("HTTP://example.com")
        );
        for refused in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://",
            "https://exa mple.com",
            "example.com",
            "ftp://example.com",
        ] {
            assert_eq!(super::website(refused), None, "{refused}");
        }
    }

    #[test]
    fn website_accepts_query_and_percent_encoding_but_not_shell_breakout() {
        for accepted in [
            "https://example.com/path?a=1&b=2",
            "http://example.com/a%20b?q=%22x%22&r=100%25",
        ] {
            assert_eq!(super::website(accepted), Some(accepted), "{accepted}");
        }
        for refused in [
            "https://example.com/\"&calc.exe&\"",
            "https://example.com/^x",
            "https://example.com/<x",
            "https://example.com/>x",
            "https://example.com/|x",
            "https://example.com/`x",
            "https://example.com/\\x",
            "https://example.com/\tx",
        ] {
            assert_eq!(super::website(refused), None, "{refused}");
        }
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
        let work = session.create_vault("Work", None).unwrap();
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault: work.clone(),
                kind: "login".to_owned(),
                title: "Example Travel".to_owned(),
                fields: vec![field("password", "hidden", None)],
                opened: None,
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
            session.create_vault("  ", None),
            Err(AppError::Invalid(_))
        ));
    }

    #[test]
    fn icons_and_the_account_name_reach_the_snapshot() {
        let scratch = unlocked("vault-icons");
        let session = &scratch.session;
        let shown = || {
            let snapshot = session.snapshot().unwrap();
            let icons: Vec<_> = snapshot
                .vaults
                .iter()
                .map(|vault| (vault.name.clone(), vault.icon))
                .collect();
            (icons, snapshot.account_name)
        };
        let home = ("Personal".to_owned(), "home");
        let work = session.create_vault("Work", None).unwrap();
        let lab = session.create_vault("Homelab", Some("server")).unwrap();
        assert_eq!(
            shown(),
            (
                vec![
                    home.clone(),
                    ("Work".to_owned(), "vault"),
                    ("Homelab".to_owned(), "server")
                ],
                None
            )
        );
        session
            .edit_vault(&work, Some(" Example Works "), Some("briefcase"))
            .unwrap();
        session.edit_vault(&lab, Some("Lab"), None).unwrap();
        session.set_account_name(" Mara Demo ").unwrap();
        assert_eq!(
            shown(),
            (
                vec![
                    home,
                    ("Example Works".to_owned(), "briefcase"),
                    ("Lab".to_owned(), "server")
                ],
                Some("Mara Demo".to_owned())
            )
        );
        for refused in [
            session.edit_vault(&lab, Some(" "), None),
            session.edit_vault(&lab, None, Some("rocket")),
            session.edit_vault(&lab, Some("La\u{202e}b"), None),
            session.create_vault("Late", Some("rocket")).map(drop),
            session.create_vault("La\u{202e}te", None).map(drop),
            session.set_account_name("Ma\u{202e}ra"),
        ] {
            assert!(matches!(refused, Err(AppError::Invalid(_))));
        }
        let long = "x".repeat(257);
        for refused in [
            session.edit_vault(&lab, Some(&long), None),
            session.create_vault(&long, None).map(drop),
            session.set_account_name(&long),
        ] {
            assert_eq!(
                refused.err(),
                Some(AppError::Invalid(
                    "This name is too long. Use a shorter one.".to_owned()
                ))
            );
        }
        assert_eq!(session.snapshot().unwrap().vaults.len(), 3);
        session.set_account_name("").unwrap();
        assert_eq!(shown().1, None);
        session.set_account_name("Mara Demo").unwrap();
        assert!(session.lock());
        let status = serde_json::to_string(&session.status()).unwrap();
        assert!(!status.contains("Mara Demo"));
        assert_eq!(
            session.set_account_name("Ines").err(),
            Some(AppError::Locked)
        );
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

    fn opened(session: &Session, handle: u32) -> Opened {
        let detail = session.detail(handle).unwrap();
        Opened {
            title: detail.summary.title,
            fields: detail
                .fields
                .into_iter()
                .map(|field| OpenedField {
                    id: field.id,
                    name: field.name,
                })
                .collect(),
        }
    }

    fn origin(session: &Session, handle: u32, name: &str) -> Option<String> {
        let fields = session.detail(handle).unwrap().fields;
        Some(fields.into_iter().find(|field| field.name == name)?.id)
    }

    fn edit_fields(session: &Session, handle: u32, change: impl FnOnce(&mut Vec<Field>)) {
        session
            .with(|open| {
                let (vault, id) = open.resolve(handle)?;
                let mut item = Item::from_cbor(&open.store.item(vault, id)?.item().to_cbor()?)?;
                let mut fields = item.take_fields();
                change(&mut fields);
                item.set_fields(fields)?;
                open.store.edit_item(vault, id, RecordEdit::Item(item))?;
                Ok(())
            })
            .unwrap();
    }

    fn untouched(session: &Session, handle: u32) -> Vec<FieldInput> {
        let fields = session.detail(handle).unwrap().fields;
        fields
            .into_iter()
            .map(|shown| {
                let mut row = field(&shown.name, &shown.kind, None);
                row.origin = Some(shown.id);
                row
            })
            .collect()
    }

    fn add(name: &str, kind: &str, value: &str) -> FieldInput {
        let mut row = field(name, kind, Some(value));
        row.added = true;
        row
    }

    fn contents(session: &Session, handle: u32) -> Vec<(String, String)> {
        session
            .with(|open| {
                let (vault, id) = open.resolve(handle)?;
                let fields = open.store.item(vault, id)?.item().fields();
                Ok(fields
                    .iter()
                    .map(|field| {
                        let value = field
                            .as_text()
                            .map_or_else(|| field.as_bool().unwrap().to_string(), str::to_owned);
                        (field.name().to_owned(), value)
                    })
                    .collect())
            })
            .unwrap()
    }

    fn edit_elsewhere(session: &Session, handle: u32, title: &str, set: &[(&str, &str)]) {
        session
            .with(|open| {
                let (vault, id) = open.resolve(handle)?;
                let mut item = Item::from_cbor(&open.store.item(vault, id)?.item().to_cbor()?)?;
                item.set_title(title)?;
                for (name, value) in set {
                    match item.field_mut(name) {
                        Some(field) => field.set_text(value)?,
                        None => item.push(Field::text(name, FieldKind::Text, value)?)?,
                    }
                }
                open.store.edit_item(vault, id, RecordEdit::Item(item))?;
                Ok(())
            })
            .unwrap();
    }

    fn text_of(session: &Session, handle: u32, name: &str) -> Option<String> {
        session
            .reveal(handle, name)
            .ok()
            .map(|text| text.as_str().to_owned())
    }

    #[test]
    fn a_stale_form_keeps_fields_changed_and_added_elsewhere() {
        let scratch = unlocked("stale-merge");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        let handle = add_login(session, "Example Travel");
        let opened = opened(session, handle);
        edit_elsewhere(
            session,
            handle,
            "Example Travel",
            &[
                ("username", "mara.rotated@example.com"),
                ("url", "https://travel.example.com/login"),
                ("member-number", "EX-40417"),
            ],
        );
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Example Travel Club".to_owned(),
                fields: vec![
                    field("email", "email", None),
                    field("username", "text", None),
                    field("password", "hidden", None),
                    field("url", "url", None),
                    field("totp", "totp", None),
                    field("note", "multiline", None),
                ],
                opened: Some(opened),
            })
            .unwrap();
        assert_eq!(
            session.detail(handle).unwrap().summary.title,
            "Example Travel Club"
        );
        assert_eq!(
            text_of(session, handle, "username").as_deref(),
            Some("mara.rotated@example.com")
        );
        assert_eq!(
            text_of(session, handle, "url").as_deref(),
            Some("https://travel.example.com/login")
        );
        assert_eq!(
            text_of(session, handle, "member-number").as_deref(),
            Some("EX-40417")
        );
        assert_eq!(
            text_of(session, handle, "password").as_deref(),
            Some("meadow-quartz-otter-ember-41")
        );
        assert!(session.totp(handle).is_ok());
    }

    #[test]
    fn a_field_edited_in_the_form_wins_over_the_same_field_changed_elsewhere() {
        let scratch = unlocked("stale-conflict");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        let handle = add_login(session, "Example Travel");
        let opened = opened(session, handle);
        edit_elsewhere(
            session,
            handle,
            "Example Travel Rewards",
            &[
                ("username", "mara.rotated@example.com"),
                ("member-number", "EX-40417"),
            ],
        );
        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Example Travel".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.typed@example.com")),
                    field("password", "hidden", None),
                    field("totp", "totp", None),
                ],
                opened: Some(opened),
            })
            .unwrap();
        let detail = session.detail(handle).unwrap();
        assert_eq!(detail.summary.title, "Example Travel Rewards");
        assert_eq!(detail.versions, 3);
        assert_eq!(
            text_of(session, handle, "username").as_deref(),
            Some("mara.typed@example.com")
        );
        assert_eq!(text_of(session, handle, "url"), None);
        assert_eq!(
            text_of(session, handle, "member-number").as_deref(),
            Some("EX-40417")
        );
    }

    struct Twins {
        scratch: Scratch,
        handle: u32,
        rows: Vec<FieldInput>,
        opened: Opened,
    }

    impl Twins {
        fn new(name: &str, fields: &[(&str, FieldKind, &str)]) -> Self {
            let scratch = unlocked(name);
            let handle = add_login(&scratch.session, "Example Travel");
            edit_fields(&scratch.session, handle, |stored| {
                stored.clear();
                for (name, kind, value) in fields {
                    stored.push(Field::text(name, kind.clone(), value).unwrap());
                }
            });
            Self {
                rows: untouched(&scratch.session, handle),
                opened: opened(&scratch.session, handle),
                scratch,
                handle,
            }
        }

        fn elsewhere(self, change: impl FnOnce(&mut Vec<Field>)) -> Self {
            edit_fields(&self.scratch.session, self.handle, change);
            self
        }

        fn save(self, change: impl FnOnce(&mut Vec<FieldInput>)) -> Vec<String> {
            let session = &self.scratch.session;
            let mut rows = self.rows;
            change(&mut rows);
            session
                .save_item(&ItemInput {
                    handle: Some(self.handle),
                    vault: session.snapshot().unwrap().vaults[0].id.clone(),
                    kind: "login".to_owned(),
                    title: "Example Travel".to_owned(),
                    fields: rows,
                    opened: Some(self.opened),
                })
                .unwrap();
            contents(session, self.handle)
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect()
        }
    }

    #[test]
    fn a_save_keeps_every_website() {
        let websites = |name: &str| {
            Twins::new(
                name,
                &[
                    ("url", FieldKind::Url, "one"),
                    ("url", FieldKind::Url, "two"),
                ],
            )
        };
        assert_eq!(websites("sites").save(|_| {}), ["url=one", "url=two"]);
        assert_eq!(
            websites("sites-typed").save(|rows| rows[0].value = Some("typed".to_owned())),
            ["url=typed", "url=two"]
        );
        assert_eq!(
            websites("sites-cleared").save(|rows| rows[0].value = Some(String::new())),
            ["url=two"]
        );
        assert_eq!(
            websites("sites-added").save(|rows| rows.insert(1, add("url", "url", "new"))),
            ["url=one", "website-2=new", "url=two"]
        );
        let sites = ["https://one.example.com", "https://two.example.com"];
        let twins = Twins::new(
            "sites-open",
            &sites.map(|site| ("url", FieldKind::Url, site)),
        );
        let second = twins.rows[1].origin.as_deref();
        assert_eq!(
            twins.scratch.session.website_of(twins.handle, second),
            Ok(sites[1].to_owned())
        );
    }

    #[test]
    fn a_website_from_the_command_line_is_shown_and_edited_in_place() {
        let sites = ["https://one.example.com", "https://two.example.com"];
        let login = |name: &str| {
            Twins::new(
                name,
                &[
                    ("website", FieldKind::Url, sites[0]),
                    ("website-2", FieldKind::Url, sites[1]),
                ],
            )
        };
        let twins = login("command-line-shown");
        let session = &twins.scratch.session;
        let detail = session.detail(twins.handle).unwrap();
        let shown = detail.fields.iter().map(|field| {
            let value = field.value.as_deref().unwrap();
            (field.name.as_str(), value)
        });
        assert_eq!(
            shown.collect::<Vec<_>>(),
            [("url", sites[0]), ("website-2", sites[1])]
        );
        assert_eq!(detail.summary.copyable, ["url", "website-2"]);
        assert_eq!(
            session.website_of(twins.handle, Some("url")),
            Ok(sites[0].to_owned())
        );
        assert_eq!(
            text_of(session, twins.handle, "url").as_deref(),
            Some(sites[0])
        );
        assert_eq!(
            twins.save(|_| {}),
            [
                format!("website={}", sites[0]),
                format!("website-2={}", sites[1])
            ]
        );
        assert_eq!(
            login("command-line-typed").save(|rows| rows[0].value = Some("typed".to_owned())),
            [
                "website=typed".to_owned(),
                format!("website-2={}", sites[1])
            ]
        );
        assert_eq!(
            login("command-line-cleared").save(|rows| rows[0].value = Some(String::new())),
            [format!("website-2={}", sites[1])]
        );
        assert_eq!(
            login("command-line-renamed").save(|rows| rows[0].name = "sign-in".to_owned())[0],
            format!("sign-in={}", sites[0])
        );
        let twins = login("command-line-elsewhere").elsewhere(|fields| {
            fields[0].set_text("elsewhere").unwrap();
        });
        assert_eq!(
            twins.save(|_| {}),
            [
                "website=elsewhere".to_owned(),
                format!("website-2={}", sites[1])
            ]
        );
    }

    #[test]
    fn a_login_with_both_website_names_keeps_them() {
        let sites = ["https://shop.example.com", "https://pay.example.com"];
        let login = |name: &str| {
            Twins::new(
                name,
                &[
                    ("website", FieldKind::Url, sites[0]),
                    ("url", FieldKind::Url, sites[1]),
                ],
            )
        };
        let twins = login("both-names");
        let session = &twins.scratch.session;
        let names = twins.rows.iter().map(|row| row.name.as_str());
        assert_eq!(names.collect::<Vec<_>>(), ["website", "url"]);
        let host = session.snapshot().unwrap().items[0].host.clone();
        assert_eq!(host.as_deref(), Some("pay.example.com"));
        assert_eq!(
            session.website_of(twins.handle, None),
            Ok(sites[1].to_owned())
        );
        assert_eq!(
            twins.save(|_| {}),
            [format!("website={}", sites[0]), format!("url={}", sites[1])]
        );
        assert_eq!(
            login("both-names-typed").save(|rows| rows[1].value = Some("typed".to_owned())),
            [format!("website={}", sites[0]), "url=typed".to_owned()]
        );
    }

    #[test]
    fn websites_added_and_removed_keep_the_names_older_desktops_keep() {
        let login = |name: &str| {
            Twins::new(
                name,
                &[
                    ("url", FieldKind::Url, "one"),
                    ("website-2", FieldKind::Url, "two"),
                ],
            )
        };
        assert_eq!(
            login("numbered-typed").save(|rows| rows[1].value = Some("typed".to_owned())),
            ["url=one", "website-2=typed"]
        );
        assert_eq!(
            login("numbered-removed").save(|rows| {
                rows.pop();
            }),
            ["url=one"]
        );
        assert_eq!(
            login("numbered-added").save(|rows| rows.push(add("website-3", "url", "three"))),
            ["url=one", "website-2=two", "website-3=three"]
        );
        let elsewhere = login("numbered-elsewhere").elsewhere(|fields| {
            fields.remove(0);
        });
        assert_eq!(elsewhere.save(|_| {}), ["website-2=two"]);
        let elsewhere = login("numbered-first").elsewhere(|fields| {
            fields.insert(0, Field::text("url", FieldKind::Url, "new").unwrap());
        });
        assert_eq!(
            elsewhere.save(|_| {}),
            ["url=one", "website-2=two", "url=new"]
        );
    }

    #[test]
    fn a_stale_form_changes_only_the_website_its_row_showed() {
        let site = |name, value| Field::text(name, FieldKind::Url, value).unwrap();
        let login = |name: &str| {
            Twins::new(
                name,
                &[
                    ("url", FieldKind::Url, "one"),
                    ("website-2", FieldKind::Url, "two"),
                ],
            )
        };
        let type_first = |rows: &mut Vec<FieldInput>| rows[0].value = Some("typed".to_owned());
        let type_second = |rows: &mut Vec<FieldInput>| rows[1].value = Some("typed".to_owned());
        assert_eq!(
            login("website-edited").save(type_first),
            ["url=typed", "website-2=two"]
        );
        let shifted = |fields: &mut Vec<Field>| {
            fields.remove(0);
            fields[0].set_text("theirs").unwrap();
        };
        assert_eq!(
            login("website-shifted").elsewhere(shifted).save(type_first),
            ["url=typed", "website-2=theirs"]
        );
        assert_eq!(
            login("website-shifted-second")
                .elsewhere(shifted)
                .save(type_second),
            ["website-2=theirs", "website-3=typed"]
        );
        assert_eq!(
            login("website-shifted-removed")
                .elsewhere(shifted)
                .save(|rows| drop(rows.pop())),
            ["website-2=theirs"]
        );
        let changed = |fields: &mut Vec<Field>| fields[0].set_text("theirs").unwrap();
        assert_eq!(
            login("website-changed").elsewhere(changed).save(type_first),
            ["website-3=typed", "website-2=two", "url=theirs"]
        );
        assert_eq!(
            login("website-changed-cleared")
                .elsewhere(changed)
                .save(|rows| rows[0].value = Some(String::new())),
            ["website-2=two", "url=theirs"]
        );
        assert_eq!(
            login("website-both-changed")
                .elsewhere(|fields| {
                    fields[0].set_text("theirs").unwrap();
                    fields[1].set_text("theirs-2").unwrap();
                })
                .save(|rows| {
                    rows[0].value = Some("mine".to_owned());
                    rows[1].value = Some("mine-2".to_owned());
                }),
            [
                "website-3=mine",
                "website-4=mine-2",
                "url=theirs",
                "website-2=theirs-2"
            ]
        );
        assert_eq!(
            Twins::new("website-added", &[("website-2", FieldKind::Url, "two")])
                .elsewhere(|fields| fields.insert(0, site("url", "new")))
                .save(type_first),
            ["website-2=typed", "url=new"]
        );
        assert_eq!(
            Twins::new("website-added-first", &[])
                .elsewhere(|fields| fields.push(site("website", "new")))
                .save(|rows| rows.push(field("url", "url", Some("typed")))),
            ["url=typed", "website=new"]
        );
        assert_eq!(
            Twins::new("website-exact", &[("url", FieldKind::Url, "one")])
                .elsewhere(|fields| fields.clear())
                .save(type_first),
            ["url=typed"]
        );
    }

    #[test]
    fn a_website_typed_and_stored_elsewhere_is_kept_once() {
        let site = |name, value| Field::text(name, FieldKind::Url, value).unwrap();
        let login = |name: &str| {
            Twins::new(
                name,
                &[
                    ("url", FieldKind::Url, "one"),
                    ("website-2", FieldKind::Url, "two"),
                ],
            )
        };
        let type_first = |rows: &mut Vec<FieldInput>| rows[0].value = Some("typed".to_owned());
        let add_third = |rows: &mut Vec<FieldInput>| rows.push(add("website-3", "url", "typed"));
        assert_eq!(
            login("once-changed")
                .elsewhere(|fields| fields[0].set_text("typed").unwrap())
                .save(type_first),
            ["website-2=two", "url=typed"]
        );
        assert_eq!(
            login("once-other-row")
                .elsewhere(|fields| fields[1].set_text("typed").unwrap())
                .save(type_first),
            ["url=typed"]
        );
        assert_eq!(
            login("once-other-name")
                .elsewhere(|fields| fields.push(site("website-3", "typed")))
                .save(type_first),
            ["url=typed", "website-2=two"]
        );
        assert_eq!(
            login("once-added")
                .elsewhere(|fields| fields.push(site("website-3", "typed")))
                .save(add_third),
            ["url=one", "website-2=two", "website-3=typed"]
        );
        assert_eq!(
            login("added-both")
                .elsewhere(|fields| fields.push(site("website-3", "theirs")))
                .save(add_third),
            [
                "url=one",
                "website-2=two",
                "website-4=typed",
                "website-3=theirs"
            ]
        );
    }

    #[test]
    fn a_form_sent_again_adds_no_website() {
        let twins = Twins::new(
            "sent-again",
            &[
                ("url", FieldKind::Url, "one"),
                ("website-2", FieldKind::Url, "two"),
            ],
        );
        let session = &twins.scratch.session;
        let send = || {
            let rows = twins.rows.iter().zip(["mine", "two-mine"]);
            let rows = rows.map(|(row, value)| {
                let mut typed = field(&row.name, &row.kind, Some(value));
                typed.origin = row.origin.clone();
                typed
            });
            let shown = twins.opened.fields.iter().map(|field| OpenedField {
                id: field.id.clone(),
                name: field.name.clone(),
            });
            let input = ItemInput {
                handle: Some(twins.handle),
                vault: session.snapshot().unwrap().vaults[0].id.clone(),
                kind: "login".to_owned(),
                title: "Example Travel".to_owned(),
                fields: rows.chain([add("website-3", "url", "three")]).collect(),
                opened: Some(Opened {
                    title: "Example Travel".to_owned(),
                    fields: shown.collect(),
                }),
            };
            session.save_item(&input).unwrap();
            let mut stored = contents(session, twins.handle);
            stored.sort();
            stored
        };
        let first = send();
        let sites = [
            ("url", "mine"),
            ("website-2", "two-mine"),
            ("website-3", "three"),
        ];
        assert_eq!(
            first,
            sites.map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
        assert_eq!(send(), first);
        assert_eq!(send(), first);
    }

    #[test]
    fn a_changed_website_from_the_command_line_has_its_label_in_the_history() {
        let twins = Twins::new(
            "command-line-history",
            &[("website", FieldKind::Url, "one")],
        );
        edit_fields(&twins.scratch.session, twins.handle, |fields| {
            fields[0].set_text("two").unwrap();
        });
        let versions = twins.scratch.session.history(twins.handle).unwrap();
        assert_eq!(versions[0].fields.len(), 1);
        assert_eq!(versions[0].fields[0].name, "url");
        assert_eq!(versions[0].fields[0].change, "changed");
    }

    #[test]
    fn fields_of_one_name_are_told_apart() {
        let codes = |name: &str| {
            Twins::new(
                name,
                &[
                    ("code", FieldKind::Hidden, "one"),
                    ("code", FieldKind::Hidden, "two"),
                    ("code", FieldKind::Multiline, "long"),
                ],
            )
        };
        let twins = codes("twins-shown");
        for (key, value) in twins.rows.iter().zip(["one", "two", "long"]) {
            let key = key.origin.as_deref().unwrap();
            assert_eq!(
                text_of(&twins.scratch.session, twins.handle, key).as_deref(),
                Some(value)
            );
        }
        assert_eq!(
            codes("twins-first").save(|rows| drop(rows.remove(0))),
            ["code=two", "code=long"]
        );
        assert_eq!(
            codes("twins-renamed").save(|rows| {
                rows[1].name = "pin".to_owned();
                rows.swap(0, 1);
            }),
            ["pin=two", "code=one", "code=long"]
        );
        assert_eq!(
            codes("twins-replaced").save(|rows| {
                rows.drain(..2);
                rows.insert(0, add("code", "text", "new"));
            }),
            ["code=new", "code=long"]
        );
    }

    #[test]
    fn a_stale_form_keeps_a_field_it_cannot_tell_apart() {
        let codes = |name: &str| {
            Twins::new(
                name,
                &[
                    ("code", FieldKind::Hidden, "one"),
                    ("code", FieldKind::Hidden, "two"),
                ],
            )
        };
        let third = || Field::text("code", FieldKind::Hidden, "three").unwrap();
        assert_eq!(
            codes("stale-shifted")
                .elsewhere(|fields| {
                    fields.remove(0);
                    fields.push(third());
                })
                .save(|rows| drop(rows.remove(0))),
            ["code=two", "code=three"]
        );
        assert_eq!(
            codes("stale-one-left")
                .elsewhere(|fields| {
                    fields.remove(0);
                    fields[0].set_text("changed").unwrap();
                })
                .save(|rows| drop(rows.remove(0))),
            ["code=changed"]
        );
        assert_eq!(
            codes("stale-typed")
                .elsewhere(|fields| fields[0].set_text("changed").unwrap())
                .save(|rows| rows[0].value = Some("typed".to_owned())),
            ["code=typed", "code=two", "code=changed"]
        );
        assert_eq!(
            Twins::new("stale-single", &[("password", FieldKind::Hidden, "one")])
                .elsewhere(|fields| fields[0].set_text("theirs").unwrap())
                .save(|rows| rows[0].value = Some("mine".to_owned())),
            ["password=mine"]
        );
        assert_eq!(
            codes("stale-order")
                .elsewhere(|fields| fields[0].set_text("changed").unwrap())
                .save(|_| {}),
            ["code=changed", "code=two"]
        );
        assert_eq!(
            Twins::new("stale-both", &[("url", FieldKind::Url, "one")])
                .elsewhere(|fields| fields.push(third()))
                .save(|rows| rows.push(add("code", "hidden", "mine"))),
            ["url=one", "code=mine", "code=three"]
        );
        let site = |value| Field::text("url", FieldKind::Url, value).unwrap();
        let typed = |rows: &mut Vec<FieldInput>| rows.push(field("url", "url", Some("typed")));
        assert_eq!(
            Twins::new("stale-slot", &[])
                .elsewhere(|fields| fields.push(site("one")))
                .save(typed),
            ["website-2=typed", "url=one"]
        );
        assert_eq!(
            Twins::new("stale-slots", &[])
                .elsewhere(|fields| fields.extend([site("one"), site("two")]))
                .save(typed),
            ["website-2=typed", "url=two", "url=one"]
        );
    }

    #[test]
    fn random_edits_lose_and_bring_back_nothing() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut pick = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % below
        };
        let mut serial = 0;
        let mut fresh = || {
            serial += 1;
            format!("value-{serial}")
        };
        let kinds = [
            FieldKind::Text,
            FieldKind::Hidden,
            FieldKind::Url,
            FieldKind::Multiline,
        ];
        let scratch = unlocked("random-edits");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        for round in 0..6 * ItemKind::KNOWN.len() {
            let kind = &ItemKind::KNOWN[round % ItemKind::KNOWN.len()];
            let template = Template::builtin(kind).unwrap();
            let mut names: Vec<&str> = template.fields().iter().map(|field| field.name()).collect();
            names.extend(["spare", "extra"]);
            let mut item = Item::new(kind.clone(), "Example").unwrap();
            for _ in 0..2 {
                let name = names[pick(names.len())];
                for _ in 0..=pick(3) {
                    let kind = kinds[pick(kinds.len())].clone();
                    item.push(Field::text(name, kind, &fresh()).unwrap())
                        .unwrap();
                }
            }
            let handle = session
                .with(|open| {
                    let target = super::vault_id(&vault)?;
                    let id = open.store.add_item(target, item)?;
                    Ok(open.handle(target, id))
                })
                .unwrap();
            let before = contents(session, handle);
            let opened = opened(session, handle);
            let mut rows: Vec<(usize, FieldInput)> =
                untouched(session, handle).into_iter().enumerate().collect();
            if pick(2) == 0 {
                edit_fields(session, handle, |fields| {
                    for _ in 0..=pick(2) {
                        let index = pick(fields.len().max(1));
                        match pick(4) {
                            0 if !fields.is_empty() => drop(fields.remove(index)),
                            1 if !fields.is_empty() => fields[index].set_text(&fresh()).unwrap(),
                            2 if !fields.is_empty() => fields.rotate_left(index),
                            _ => {
                                let name = names[pick(names.len())];
                                let field = Field::text(name, FieldKind::Text, &fresh()).unwrap();
                                fields.insert(index.min(fields.len()), field);
                            }
                        }
                    }
                });
            }
            let current = contents(session, handle);
            let mut added = Vec::new();
            for _ in 0..pick(4) {
                let index = pick(rows.len().max(1));
                match pick(5) {
                    0 if !rows.is_empty() => drop(rows.remove(index)),
                    1 if !rows.is_empty() => rows[index].1.value = Some(fresh()),
                    2 if !rows.is_empty() => {
                        rows[index].1.name = names[pick(names.len())].to_owned();
                    }
                    3 if !rows.is_empty() => rows.rotate_left(index),
                    _ => added.push(add(names[pick(names.len())], "hidden", &fresh())),
                }
            }
            let mut wanted: Vec<(String, String)> = added
                .iter()
                .chain(rows.iter().map(|(_, row)| row))
                .filter_map(|row| Some((row.name.clone(), row.value.clone()?)))
                .collect();
            let mut unwanted = Vec::new();
            for (index, field) in before.iter().enumerate() {
                let row = rows.iter().find(|(from, _)| *from == index);
                match row {
                    _ if !current.contains(field) => unwanted.push(field.1.clone()),
                    Some((_, row)) if row.value.is_none() => {
                        wanted.push((row.name.clone(), field.1.clone()));
                    }
                    _ => unwanted.push(field.1.clone()),
                }
            }
            let twins = |name: &str| {
                [&before, &current]
                    .iter()
                    .any(|fields| fields.iter().filter(|field| field.0 == name).count() > 1)
            };
            let arrived: Vec<&(String, String)> = current
                .iter()
                .filter(|field| !before.contains(field))
                .filter(|field| twins(&field.0) || !before.iter().any(|old| old.0 == field.0))
                .collect();
            rows.extend(added.into_iter().map(|row| (usize::MAX, row)));
            session
                .save_item(&ItemInput {
                    handle: Some(handle),
                    vault: vault.clone(),
                    kind: kind.name().to_owned(),
                    title: "Example".to_owned(),
                    fields: rows.into_iter().map(|(_, row)| row).collect(),
                    opened: Some(opened),
                })
                .unwrap();
            let after = contents(session, handle);
            let story = format!("round {round}: {before:?} -> {current:?} -> {after:?}");
            assert!(wanted.iter().all(|field| after.contains(field)), "{story}");
            assert!(
                arrived
                    .iter()
                    .all(|field| after.iter().any(|kept| kept.1 == field.1)),
                "{story}"
            );
            assert!(
                after.iter().all(|field| !unwanted.contains(&field.1)),
                "{story}"
            );
            let mut values: Vec<&String> = after.iter().map(|field| &field.1).collect();
            values.sort();
            values.dedup();
            assert_eq!(values.len(), after.len(), "{story}");
        }
    }

    #[test]
    fn a_save_into_a_deleted_vault_writes_nothing() {
        let scratch = unlocked("deleted-target");
        let session = &scratch.session;
        let handle = add_login(session, "Example Travel");
        let away = session.create_vault("Away", None).unwrap();
        session
            .with(|open| Ok(open.store.delete_vault(super::vault_id(&away)?, false)?))
            .unwrap();
        let mut input = ItemInput {
            handle: Some(handle),
            vault: away,
            kind: "login".to_owned(),
            title: "Example Travel".to_owned(),
            fields: vec![field("password", "hidden", Some("typed-here"))],
            opened: None,
        };
        assert!(session.save_item(&input).is_err());
        assert_eq!(
            text_of(session, handle, "password").as_deref(),
            Some("meadow-quartz-otter-ember-41")
        );
        input.vault = session.snapshot().unwrap().vaults[0].id.clone();
        session.save_item(&input).unwrap();
        assert_eq!(
            text_of(session, handle, "password").as_deref(),
            Some("typed-here")
        );
    }

    #[test]
    fn a_form_saved_without_changes_elsewhere_saves_as_before() {
        let saved = |name: &str, opened_with: bool| {
            let scratch = unlocked(name);
            let session = &scratch.session;
            let vault = session.snapshot().unwrap().vaults[0].id.clone();
            let handle = add_login(session, "Example Travel");
            let opened = opened_with.then(|| opened(session, handle));
            session
                .save_item(&ItemInput {
                    handle: Some(handle),
                    vault,
                    kind: "login".to_owned(),
                    title: "Example Travel Club".to_owned(),
                    fields: vec![
                        field("email", "email", Some("")),
                        field("username", "text", Some("mara@example.com")),
                        field("password", "hidden", None),
                        field("url", "url", Some("")),
                        field("totp", "totp", None),
                        field("note", "multiline", Some("Gate code 4417")),
                    ],
                    opened,
                })
                .unwrap();
            let detail = session.detail(handle).unwrap();
            let fields: Vec<(String, String, Option<String>)> = detail
                .fields
                .into_iter()
                .map(|field| (field.name, field.kind, field.value))
                .collect();
            (
                detail.summary.title,
                fields,
                text_of(session, handle, "password"),
            )
        };
        let before = saved("unchanged-plain", false);
        let after = saved("unchanged-opened", true);
        assert_eq!(before, after);
        assert_eq!(before.0, "Example Travel Club");
        assert_eq!(before.2.as_deref(), Some("meadow-quartz-otter-ember-41"));
    }
}
