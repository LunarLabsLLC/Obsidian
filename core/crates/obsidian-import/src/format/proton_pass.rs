use std::io::{Cursor, Read};

use serde::Deserialize;
use zeroize::Zeroizing;
use zip::ZipArchive;
use zip::result::ZipError;

use obsidian_model::{FieldKind, ItemKind};
use serde::de::IgnoredAny;

use super::lenient::Lenient;
use super::{bounded, json_error, text};
use crate::builder::{Builder, Collector};
use crate::otp::Names;
use crate::text::{non_empty, printable};
use crate::{Format, Import, ImportError, Lost, MAX_DATA_LEN, SkipReason};

const DATA_JSON: &str = "Proton Pass/data.json";
const DATA_PGP: &str = "Proton Pass/data.pgp";
pub(super) const PLACEHOLDER_ACCOUNT: &str = "Proton Pass";
const TOTP_FIELD: &str = "totp";
const HIDDEN_FIELD: &str = "hidden";
const TRASHED: u8 = 2;

type Secret = Option<Zeroizing<String>>;

#[derive(Deserialize)]
struct Export {
    #[serde(deserialize_with = "bounded::map_values")]
    vaults: Vec<Vault>,
}

#[derive(Deserialize)]
struct Vault {
    name: Option<String>,
    #[serde(deserialize_with = "bounded::list")]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    data: Data,
    state: Option<u8>,
    #[serde(default)]
    pinned: bool,
    #[serde(rename = "aliasEmail")]
    alias_email: Option<String>,
    #[serde(default, deserialize_with = "bounded::optional_list")]
    files: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Data {
    #[serde(rename = "type")]
    kind: String,
    metadata: Metadata,
    content: Option<Content>,
    #[serde(
        rename = "extraFields",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    extra_fields: Vec<ExtraField>,
}

#[derive(Deserialize)]
struct Metadata {
    name: Option<String>,
    note: Secret,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Content {
    item_email: Lenient,
    item_username: Lenient,
    password: Lenient,
    #[serde(deserialize_with = "bounded::optional_list")]
    urls: Vec<Lenient>,
    totp_uri: Lenient,
    #[serde(deserialize_with = "bounded::optional_list")]
    passkeys: Vec<IgnoredAny>,
    cardholder_name: Lenient,
    number: Lenient,
    verification_number: Lenient,
    expiration_date: Lenient,
    pin: Lenient,
    full_name: Lenient,
    email: Lenient,
    phone_number: Lenient,
    birthdate: Lenient,
    organization: Lenient,
    company: Lenient,
    job_title: Lenient,
    street_address: Lenient,
    zip_or_postal_code: Lenient,
    city: Lenient,
    state_or_province: Lenient,
    country_or_region: Lenient,
    social_security_number: Lenient,
    passport_number: Lenient,
    license_number: Lenient,
    website: Lenient,
    private_key: Lenient,
    public_key: Lenient,
    ssid: Lenient,
    first_name: Lenient,
    middle_name: Lenient,
    last_name: Lenient,
    gender: Lenient,
    second_phone_number: Lenient,
    work_email: Lenient,
    work_phone_number: Lenient,
    personal_website: Lenient,
    floor: Lenient,
    county: Lenient,
    x_handle: Lenient,
    linkedin: Lenient,
    reddit: Lenient,
    facebook: Lenient,
    yahoo: Lenient,
    instagram: Lenient,
    #[serde(deserialize_with = "bounded::optional_list")]
    sections: Vec<Section>,
    #[serde(deserialize_with = "bounded::optional_list")]
    extra_sections: Vec<Section>,
}

#[derive(Deserialize)]
struct Section {
    #[serde(rename = "sectionName")]
    name: Option<String>,
    #[serde(
        rename = "sectionFields",
        default,
        deserialize_with = "bounded::optional_list"
    )]
    fields: Vec<ExtraField>,
}

#[derive(Deserialize)]
struct ExtraField {
    #[serde(rename = "fieldName")]
    name: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    data: Option<ExtraData>,
}

#[derive(Deserialize)]
struct ExtraData {
    #[serde(rename = "totpUri")]
    totp_uri: Secret,
    content: Secret,
}

pub(super) fn parse_zip(file: &[u8]) -> Result<Import, ImportError> {
    let mut archive = ZipArchive::new(Cursor::new(file)).map_err(|_| ImportError::Malformed)?;
    if archive.index_for_name(DATA_PGP).is_some() {
        return Err(ImportError::EncryptedUnsupported);
    }
    let entry = match archive.by_name(DATA_JSON) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Err(ImportError::UnknownFormat),
        Err(_) => return Err(ImportError::Malformed),
    };
    let mut data = Zeroizing::new(Vec::new());
    entry
        .take(MAX_DATA_LEN as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| ImportError::Malformed)?;
    collect(text(&data)?, Format::ProtonPassZip)
}

pub(super) fn parse_json(text: &str) -> Result<Import, ImportError> {
    collect(text, Format::ProtonPassJson)
}

fn collect(text: &str, format: Format) -> Result<Import, ImportError> {
    let export: Export = serde_json::from_str(text).map_err(json_error)?;
    let mut collector = Collector::default();
    for vault in &export.vaults {
        for item in &vault.items {
            let data = &item.data;
            let name = data.metadata.name.as_deref();
            if item.state == Some(TRASHED) {
                collector.skip(name, SkipReason::InTrash)?;
                continue;
            }
            let Some(kind) = kind(data, item) else {
                collector.skip(name, SkipReason::UnsupportedType(printable(&data.kind)))?;
                continue;
            };
            let mut builder = Builder::new(kind.clone(), name);
            builder.place(vault.name.as_deref(), None);
            if kind == ItemKind::Alias {
                builder.text("alias", FieldKind::Email, item.alias_email.as_deref());
            }
            if let Some(content) = &data.content {
                add_content(&mut builder, &kind, content);
            }
            builder.text("note", FieldKind::Multiline, secret(&data.metadata.note));
            let account = data
                .content
                .as_ref()
                .and_then(|content| non_empty(content.item_username.get()))
                .or_else(|| {
                    data.content
                        .as_ref()
                        .and_then(|content| non_empty(content.item_email.get()))
                });
            for field in &data.extra_fields {
                add_extra_field(&mut builder, field, account);
            }
            if let Some(content) = &data.content {
                for section in content.sections.iter().chain(&content.extra_sections) {
                    builder.in_section(section.name.as_deref());
                    for field in &section.fields {
                        add_extra_field(&mut builder, field, account);
                    }
                    builder.in_section(None);
                }
            }
            if item.pinned {
                builder.lost(Lost::Favourite);
            }
            if !item.files.is_empty() {
                builder.lost(Lost::Attachments);
            }
            if data
                .content
                .as_ref()
                .is_some_and(|content| !content.passkeys.is_empty())
            {
                builder.lost(Lost::Passkeys);
            }
            collector.add(builder)?;
        }
    }
    Ok(collector.finish(format))
}

fn add_extra_field(builder: &mut Builder, field: &ExtraField, account: Option<&str>) {
    let field_name = field.name.as_deref().unwrap_or("field");
    let data = field.data.as_ref();
    match field.kind.as_str() {
        TOTP_FIELD => builder.otp(
            field_name,
            data.and_then(|data| secret(&data.totp_uri)),
            Names {
                account: account.or(field.name.as_deref()),
                placeholder_account: Some(PLACEHOLDER_ACCOUNT),
                ..Names::default()
            },
        ),
        HIDDEN_FIELD => builder.text(
            field_name,
            FieldKind::Hidden,
            data.and_then(|data| secret(&data.content)),
        ),
        _ => builder.text(
            field_name,
            FieldKind::Text,
            data.and_then(|data| secret(&data.content)),
        ),
    }
}

fn kind(data: &Data, item: &Item) -> Option<ItemKind> {
    Some(match data.kind.as_str() {
        "login" => ItemKind::Login,
        "note" => ItemKind::Note,
        "creditCard" => ItemKind::Card,
        "identity" => ItemKind::Identity,
        "alias" if non_empty(item.alias_email.as_deref()).is_some() => ItemKind::Alias,
        "alias" => ItemKind::Note,
        "sshKey" => ItemKind::SshKey,
        "wifi" => ItemKind::Wifi,
        "custom" => ItemKind::Custom,
        _ => return None,
    })
}

fn add_content(builder: &mut Builder, kind: &ItemKind, content: &Content) {
    match kind {
        ItemKind::Login => {
            builder.text("email", FieldKind::Email, content.item_email.get());
            builder.text("username", FieldKind::Text, content.item_username.get());
            builder.text("password", FieldKind::Hidden, content.password.get());
            for url in &content.urls {
                builder.text("url", FieldKind::Url, url.get());
            }
            let account = non_empty(content.item_username.get())
                .or_else(|| non_empty(content.item_email.get()));
            builder.otp(
                "totp",
                content.totp_uri.get(),
                Names {
                    account,
                    placeholder_account: Some(PLACEHOLDER_ACCOUNT),
                    ..Names::default()
                },
            );
        }
        ItemKind::Card => {
            builder.text("cardholder", FieldKind::Text, content.cardholder_name.get());
            builder.text("number", FieldKind::Hidden, content.number.get());
            builder.text("expiry", FieldKind::Text, content.expiration_date.get());
            builder.text(
                "security-code",
                FieldKind::Hidden,
                content.verification_number.get(),
            );
            builder.text("pin", FieldKind::Hidden, content.pin.get());
        }
        ItemKind::Identity => {
            builder.text("full-name", FieldKind::Text, content.full_name.get());
            builder.text("first-name", FieldKind::Text, content.first_name.get());
            builder.text("middle-name", FieldKind::Text, content.middle_name.get());
            builder.text("last-name", FieldKind::Text, content.last_name.get());
            builder.text("gender", FieldKind::Text, content.gender.get());
            builder.text("email", FieldKind::Email, content.email.get());
            builder.text("phone", FieldKind::Phone, content.phone_number.get());
            builder.text(
                "second-phone",
                FieldKind::Phone,
                content.second_phone_number.get(),
            );
            builder.text("work-email", FieldKind::Email, content.work_email.get());
            builder.text(
                "work-phone",
                FieldKind::Phone,
                content.work_phone_number.get(),
            );
            let locality = [content.zip_or_postal_code.get(), content.city.get()]
                .into_iter()
                .filter_map(non_empty)
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(" ");
            let address = [
                content.street_address.get(),
                Some(locality.as_str()),
                content.state_or_province.get(),
                content.country_or_region.get(),
            ]
            .into_iter()
            .filter_map(non_empty)
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n");
            builder.text("address", FieldKind::Multiline, Some(&address));
            builder.text("floor", FieldKind::Text, content.floor.get());
            builder.text("county", FieldKind::Text, content.county.get());
            builder.text("birth-date", FieldKind::Date, content.birthdate.get());
            builder.text(
                "company",
                FieldKind::Text,
                content.company.get().or(content.organization.get()),
            );
            builder.text("job-title", FieldKind::Text, content.job_title.get());
            builder.text("website", FieldKind::Url, content.website.get());
            builder.text(
                "personal-website",
                FieldKind::Url,
                content.personal_website.get(),
            );
            builder.text("x-handle", FieldKind::Text, content.x_handle.get());
            builder.text("linkedin", FieldKind::Text, content.linkedin.get());
            builder.text("reddit", FieldKind::Text, content.reddit.get());
            builder.text("facebook", FieldKind::Text, content.facebook.get());
            builder.text("yahoo", FieldKind::Text, content.yahoo.get());
            builder.text("instagram", FieldKind::Text, content.instagram.get());
            builder.text(
                "ssn",
                FieldKind::Hidden,
                content.social_security_number.get(),
            );
            builder.text(
                "passport-number",
                FieldKind::Hidden,
                content.passport_number.get(),
            );
            builder.text(
                "license-number",
                FieldKind::Hidden,
                content.license_number.get(),
            );
        }
        ItemKind::SshKey => {
            builder.text("private-key", FieldKind::Hidden, content.private_key.get());
            builder.text("public-key", FieldKind::Multiline, content.public_key.get());
        }
        ItemKind::Wifi => {
            builder.text("ssid", FieldKind::Text, content.ssid.get());
            builder.text("password", FieldKind::Hidden, content.password.get());
        }
        _ => {}
    }
}

fn secret(value: &Secret) -> Option<&str> {
    value.as_deref().map(String::as_str)
}
