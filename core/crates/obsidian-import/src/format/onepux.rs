use std::io::{Cursor, Read};

use serde::Deserialize;
use serde::de::IgnoredAny;
use zeroize::Zeroizing;
use zip::ZipArchive;
use zip::result::ZipError;

use obsidian_model::{FieldKind, ItemKind};

use super::lenient::Lenient;
use super::{bounded, json_error, text};
use crate::builder::{Builder, Collector};
use crate::otp::Names;
use crate::text::non_empty;
use crate::{Format, Import, ImportError, Lost, MAX_DATA_LEN, SkipReason};

const EXPORT_DATA: &str = "export.data";
const PLACEHOLDER_ACCOUNT: &str = "1Password";
const USERNAME: &str = "username";
const PASSWORD: &str = "password";
const CONCEALED: &str = "P";

type Secret = Option<Zeroizing<String>>;

#[derive(Deserialize)]
struct Export {
    #[serde(deserialize_with = "bounded::list")]
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    #[serde(default, deserialize_with = "bounded::optional_list")]
    vaults: Vec<Vault>,
}

#[derive(Deserialize)]
struct Vault {
    attrs: Option<VaultAttrs>,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    items: Vec<Entry>,
}

#[derive(Deserialize)]
struct VaultAttrs {
    name: Option<String>,
}

#[derive(Deserialize)]
struct Entry {
    item: Option<Box<Item>>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "categoryUuid")]
    category: Option<String>,
    #[serde(default)]
    trashed: bool,
    #[serde(rename = "favIndex", default)]
    fav_index: i64,
    overview: Option<Overview>,
    details: Option<Details>,
}

#[derive(Deserialize)]
struct Overview {
    title: Option<String>,
    #[serde(default)]
    url: Lenient,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    urls: Vec<Address>,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct Address {
    #[serde(default)]
    url: Lenient,
}

#[derive(Deserialize)]
struct Details {
    #[serde(
        rename = "loginFields",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    login_fields: Vec<LoginField>,
    #[serde(rename = "notesPlain")]
    notes: Secret,
    password: Secret,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    sections: Vec<Section>,
    #[serde(
        rename = "passwordHistory",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    password_history: Vec<IgnoredAny>,
    #[serde(rename = "documentAttributes")]
    document: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct LoginField {
    designation: Option<String>,
    name: Option<String>,
    #[serde(rename = "fieldType")]
    kind: Option<String>,
    #[serde(default)]
    value: Lenient,
}

#[derive(Deserialize)]
struct Section {
    title: Option<String>,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    fields: Vec<SectionField>,
}

#[derive(Deserialize)]
struct SectionField {
    title: Option<String>,
    id: Option<String>,
    #[serde(default)]
    value: Value,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Value {
    string: Lenient,
    concealed: Lenient,
    totp: Lenient,
    url: Lenient,
    phone: Lenient,
    menu: Lenient,
    gender: Lenient,
    date: Lenient,
    month_year: Lenient,
    credit_card_type: Lenient,
    credit_card_number: Lenient,
    reference: Lenient,
    email: Option<Email>,
    address: Option<Place>,
    file: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct Email {
    #[serde(rename = "email_address", default)]
    address: Lenient,
    #[serde(default)]
    provider: Lenient,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Place {
    street: Lenient,
    zip: Lenient,
    city: Lenient,
    state: Lenient,
    country: Lenient,
}

pub(super) fn parse_zip(file: &[u8]) -> Result<Import, ImportError> {
    let mut archive = ZipArchive::new(Cursor::new(file)).map_err(|_| ImportError::Malformed)?;
    let entry = match archive.by_name(EXPORT_DATA) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Err(ImportError::UnknownFormat),
        Err(_) => return Err(ImportError::Malformed),
    };
    let mut data = Zeroizing::new(Vec::new());
    entry
        .take(MAX_DATA_LEN as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| ImportError::Malformed)?;
    collect(text(&data)?)
}

fn collect(text: &str) -> Result<Import, ImportError> {
    let export: Export = serde_json::from_str(text).map_err(json_error)?;
    let mut collector = Collector::default();
    for account in &export.accounts {
        for vault in &account.vaults {
            let vault_name = vault.attrs.as_ref().and_then(|attrs| attrs.name.as_deref());
            for entry in &vault.items {
                let Some(item) = entry.item.as_deref() else {
                    continue;
                };
                let title = item
                    .overview
                    .as_ref()
                    .and_then(|overview| overview.title.as_deref());
                if item.trashed {
                    collector.skip(title, SkipReason::InTrash)?;
                    continue;
                }
                collector.add(build(item, title, vault_name))?;
            }
        }
    }
    Ok(collector.finish(Format::OnePuxZip))
}

fn build(item: &Item, title: Option<&str>, vault: Option<&str>) -> Builder {
    let mut builder = Builder::new(kind(item.category.as_deref()), title);
    builder.place(vault, None);
    let account = item.details.as_ref().and_then(account);
    if let Some(details) = &item.details {
        for field in &details.login_fields {
            add_login_field(&mut builder, field);
        }
        builder.text(PASSWORD, FieldKind::Hidden, secret(&details.password));
    }
    if let Some(overview) = &item.overview {
        if overview.urls.is_empty() {
            builder.text("url", FieldKind::Url, overview.url.get());
        }
        for url in &overview.urls {
            builder.text("url", FieldKind::Url, url.url.get());
        }
        builder.tag(&overview.tags);
    }
    if let Some(details) = &item.details {
        builder.text("note", FieldKind::Multiline, secret(&details.notes));
        for section in &details.sections {
            builder.in_section(section.title.as_deref());
            for field in &section.fields {
                add_section_field(&mut builder, field, account);
            }
        }
        builder.in_section(None);
        if !details.password_history.is_empty() {
            builder.lost(Lost::PasswordHistory);
        }
        if details.document.is_some() {
            builder.lost(Lost::Attachments);
        }
    }
    if item.fav_index != 0 {
        builder.lost(Lost::Favourite);
    }
    builder
}

fn account(details: &Details) -> Option<&str> {
    details
        .login_fields
        .iter()
        .find(|field| field.designation.as_deref() == Some(USERNAME))
        .and_then(|field| non_empty(field.value.get()))
}

fn add_login_field(builder: &mut Builder, field: &LoginField) {
    let concealed = field.kind.as_deref() == Some(CONCEALED);
    let (name, kind) = match field.designation.as_deref() {
        Some(USERNAME) => (USERNAME, FieldKind::Text),
        Some(PASSWORD) => (PASSWORD, FieldKind::Hidden),
        _ => {
            let Some(name) = non_empty(field.name.as_deref())
                .or_else(|| non_empty(field.designation.as_deref()))
            else {
                return;
            };
            (
                name,
                if concealed {
                    FieldKind::Hidden
                } else {
                    FieldKind::Text
                },
            )
        }
    };
    builder.text(name, kind, field.value.get());
}

fn add_section_field(builder: &mut Builder, field: &SectionField, account: Option<&str>) {
    let name = non_empty(field.title.as_deref())
        .or_else(|| non_empty(field.id.as_deref()))
        .unwrap_or("field");
    let value = &field.value;
    if let Some(totp) = value.totp.get() {
        return builder.otp(
            name,
            Some(totp),
            Names {
                account,
                placeholder_account: Some(PLACEHOLDER_ACCOUNT),
                ..Names::default()
            },
        );
    }
    if value.file.is_some() {
        return builder.lost(Lost::Attachments);
    }
    if let Some(place) = &value.address {
        let locality = [place.zip.get(), place.city.get()]
            .into_iter()
            .filter_map(non_empty)
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(" ");
        let joined = [
            place.street.get(),
            Some(locality.as_str()),
            place.state.get(),
            place.country.get(),
        ]
        .into_iter()
        .filter_map(non_empty)
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n");
        return builder.text(name, FieldKind::Multiline, Some(&joined));
    }
    if let Some(email) = &value.email {
        builder.text(name, FieldKind::Email, email.address.get());
        builder.text(
            &format!("{name} provider"),
            FieldKind::Text,
            email.provider.get(),
        );
        return;
    }
    if let Some((kind, text)) = plain(value) {
        builder.text(name, kind, Some(&text));
    }
}

fn plain(value: &Value) -> Option<(FieldKind, Zeroizing<String>)> {
    let owned = |kind: FieldKind, text: &str| Some((kind, Zeroizing::new(text.to_owned())));
    if let Some(text) = value.concealed.get() {
        return owned(FieldKind::Hidden, text);
    }
    if let Some(text) = value.credit_card_number.get() {
        return owned(FieldKind::Hidden, text);
    }
    if let Some(text) = value.url.get() {
        return owned(FieldKind::Url, text);
    }
    if let Some(text) = value.phone.get() {
        return owned(FieldKind::Phone, text);
    }
    if let Some(text) = value.reference.get() {
        return owned(FieldKind::Reference, text);
    }
    if let Some(text) = value.date.get() {
        return match text.trim().parse::<i64>().map(day) {
            Ok(date) => owned(FieldKind::Date, &date),
            Err(_) => owned(FieldKind::Text, text),
        };
    }
    if let Some(text) = value.month_year.get() {
        return owned(FieldKind::Text, &month(text));
    }
    [
        value.string.get(),
        value.menu.get(),
        value.gender.get(),
        value.credit_card_type.get(),
    ]
    .into_iter()
    .flatten()
    .next()
    .and_then(|text| owned(FieldKind::Text, text))
}

fn day(seconds: i64) -> String {
    let z = seconds.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    format!("{:04}-{month:02}-{day:02}", year + i64::from(month <= 2))
}

fn month(text: &str) -> String {
    let trimmed = text.trim();
    match trimmed.len() == 6 && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        true => format!("{}-{}", &trimmed[..4], &trimmed[4..]),
        false => trimmed.to_owned(),
    }
}

fn kind(category: Option<&str>) -> ItemKind {
    match category.unwrap_or_default() {
        "001" => ItemKind::Login,
        "002" => ItemKind::Card,
        "003" => ItemKind::Note,
        "004" | "103" | "106" | "108" => ItemKind::Identity,
        "005" => ItemKind::Password,
        "006" => ItemKind::Document,
        "100" => ItemKind::License,
        "102" => ItemKind::Database,
        "109" => ItemKind::Wifi,
        "110" => ItemKind::Server,
        "112" => ItemKind::ApiCredential,
        "114" => ItemKind::SshKey,
        _ => ItemKind::Custom,
    }
}

fn secret(value: &Secret) -> Option<&str> {
    value.as_deref().map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_seconds_become_calendar_dates() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(951_782_400), "2000-02-29");
        assert_eq!(day(1_893_456_000), "2030-01-01");
        assert_eq!(day(-1), "1969-12-31");
        assert_eq!(month("203001"), "2030-01");
        assert_eq!(month(" 12 "), "12");
    }
}
