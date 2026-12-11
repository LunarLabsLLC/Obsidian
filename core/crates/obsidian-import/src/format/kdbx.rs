use std::io::Cursor;

use keepass::db::{Entry, EntryRef, GroupRef, fields};
use keepass::error::DatabaseOpenError;
use keepass::{Database, DatabaseKey, DatabaseVersion};
use obsidian_model::{FieldKind, ItemKind};

use crate::builder::{Builder, Collector};
use crate::otp::Names;
use crate::text::non_empty;
use crate::{Format, Import, ImportError, Lost, SkipReason};

const TOTP_SEED: &str = "TOTP Seed";
const SEPARATOR: &str = "/";

pub(super) fn detects(file: &[u8]) -> bool {
    matches!(
        Database::get_version(&mut Cursor::new(file)),
        Ok(DatabaseVersion::KDB4(_))
    )
}

pub(super) fn parse(file: &[u8], password: Option<&[u8]>) -> Result<Import, ImportError> {
    let Some(password) = password else {
        return Err(ImportError::PasswordRequired);
    };
    if !detects(file) {
        return Err(ImportError::UnknownFormat);
    }
    let password = std::str::from_utf8(password).map_err(|_| ImportError::WrongPassword)?;
    let database =
        Database::parse(file, DatabaseKey::new().with_password(password)).map_err(open_error)?;
    let root = database.root();
    let vault = non_empty(database.meta.database_name.as_deref())
        .or_else(|| non_empty(Some(&root.name)))
        .map(str::to_owned);
    let bin = database
        .meta
        .recyclebin_enabled
        .unwrap_or(true)
        .then_some(database.meta.recyclebin_uuid)
        .flatten()
        .map(|bin| bin.to_string());
    let mut collector = Collector::default();
    walk(&root, vault.as_deref(), &[], bin.as_deref(), &mut collector)?;
    Ok(collector.finish(Format::Kdbx))
}

fn open_error(error: DatabaseOpenError) -> ImportError {
    match error {
        DatabaseOpenError::Key(_) => ImportError::WrongPassword,
        DatabaseOpenError::UnsupportedVersion | DatabaseOpenError::VersionParse(_) => {
            ImportError::UnknownFormat
        }
        _ => ImportError::Malformed,
    }
}

fn walk(
    group: &GroupRef<'_>,
    vault: Option<&str>,
    path: &[String],
    bin: Option<&str>,
    collector: &mut Collector,
) -> Result<(), ImportError> {
    let in_bin = bin.is_some_and(|bin| group.id().uuid().to_string() == bin);
    for entry in group.entries() {
        if in_bin {
            collector.skip(entry.get_title(), SkipReason::InTrash)?;
            continue;
        }
        collector.add(build(&entry, vault, path))?;
    }
    for child in group.groups() {
        let mut nested = path.to_vec();
        if let Some(name) = non_empty(Some(&child.name)) {
            nested.push(name.to_owned());
        }
        walk(&child, vault, &nested, bin, collector)?;
    }
    Ok(())
}

fn build(entry: &EntryRef<'_>, vault: Option<&str>, path: &[String]) -> Builder {
    let folder = path.join(SEPARATOR);
    let mut builder = Builder::new(kind(entry), entry.get_title());
    builder.place(vault, non_empty(Some(&folder)));
    builder.text("username", FieldKind::Text, entry.get_username());
    builder.text("password", FieldKind::Hidden, entry.get_password());
    builder.text("url", FieldKind::Url, entry.get_url());
    builder.text("note", FieldKind::Multiline, entry.get(fields::NOTES));
    add_otp(&mut builder, entry);
    let mut names: Vec<&String> = entry.fields.keys().collect();
    names.sort();
    for name in names {
        if carried(name) {
            continue;
        }
        let value = &entry.fields[name];
        let kind = match value.is_protected() {
            true => FieldKind::Hidden,
            false => FieldKind::Text,
        };
        builder.text(name, kind, Some(value.get()));
    }
    builder.tag(&entry.tags);
    if entry.attachments().next().is_some() {
        builder.lost(Lost::Attachments);
    }
    if entry
        .history
        .as_ref()
        .is_some_and(|history| !history.get_entries().is_empty())
    {
        builder.lost(Lost::PasswordHistory);
    }
    builder
}

fn add_otp(builder: &mut Builder, entry: &EntryRef<'_>) {
    let seed = entry
        .get_raw_otp_value()
        .or_else(|| entry.get(TOTP_SEED))
        .map(str::trim)
        .filter(|seed| !seed.is_empty());
    let Some(seed) = seed else {
        return;
    };
    builder.otp(
        "totp",
        Some(seed),
        Names {
            account: non_empty(entry.get_username()),
            ..Names::default()
        },
    );
}

fn carried(name: &str) -> bool {
    fields::KNOWN_FIELDS.contains(&name) || matches!(name, fields::OTP | TOTP_SEED)
}

fn kind(entry: &Entry) -> ItemKind {
    let has = |name: &str| non_empty(entry.get(name)).is_some();
    match has(fields::PASSWORD) || has(fields::USERNAME) || has(fields::URL) {
        true => ItemKind::Login,
        false => ItemKind::Note,
    }
}
