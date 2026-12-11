use csv::{ReaderBuilder, StringRecord};
use obsidian_model::{FieldKind, ItemKind};

use super::proton_pass::PLACEHOLDER_ACCOUNT;
use crate::builder::{Builder, Collector};
use crate::otp::Names;
use crate::text::printable;
use crate::{Format, Import, ImportError, Lost, MAX_ITEMS, SkipReason};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Kind,
    Title,
    Username,
    Email,
    Password,
    Url,
    Note,
    Totp,
    Folder,
    Vault,
    Fields,
    Favourite,
}

const BITWARDEN: &[(&str, Role)] = &[
    ("type", Role::Kind),
    ("name", Role::Title),
    ("login_username", Role::Username),
    ("login_password", Role::Password),
    ("login_uri", Role::Url),
    ("notes", Role::Note),
    ("login_totp", Role::Totp),
    ("folder", Role::Folder),
    ("collections", Role::Folder),
    ("fields", Role::Fields),
    ("favorite", Role::Favourite),
];

const BITWARDEN_KNOWN: &[&str] = &["reprompt", "archivedDate"];

const PROTON: &[(&str, Role)] = &[
    ("type", Role::Kind),
    ("name", Role::Title),
    ("username", Role::Username),
    ("email", Role::Email),
    ("password", Role::Password),
    ("url", Role::Url),
    ("note", Role::Note),
    ("totp", Role::Totp),
    ("vault", Role::Vault),
];

const PROTON_KNOWN: &[&str] = &["autofillUrls", "createTime", "modifyTime"];

const LASTPASS: &[(&str, Role)] = &[
    ("name", Role::Title),
    ("url", Role::Url),
    ("username", Role::Username),
    ("password", Role::Password),
    ("totp", Role::Totp),
    ("extra", Role::Note),
    ("grouping", Role::Folder),
    ("fav", Role::Favourite),
];

const LASTPASS_SECURE_NOTE: &str = "http://sn";

const CHROMIUM: &[(&str, Role)] = &[
    ("name", Role::Title),
    ("url", Role::Url),
    ("username", Role::Username),
    ("password", Role::Password),
    ("note", Role::Note),
];

const FIREFOX: &[(&str, Role)] = &[
    ("url", Role::Url),
    ("username", Role::Username),
    ("password", Role::Password),
];

const FIREFOX_KNOWN: &[&str] = &[
    "httpRealm",
    "formActionOrigin",
    "guid",
    "timeCreated",
    "timeLastUsed",
    "timePasswordChanged",
];

const APPLE: &[(&str, Role)] = &[
    ("Title", Role::Title),
    ("URL", Role::Url),
    ("Url", Role::Url),
    ("Username", Role::Username),
    ("Password", Role::Password),
    ("Notes", Role::Note),
    ("OTPAuth", Role::Totp),
];

struct Shape {
    format: Format,
    required: &'static [&'static str],
    table: &'static [(&'static str, Role)],
    known: &'static [&'static str],
}

const SHAPES: &[Shape] = &[
    Shape {
        format: Format::LastPassCsv,
        required: &["url", "username", "password", "extra", "name", "grouping"],
        table: LASTPASS,
        known: &[],
    },
    Shape {
        format: Format::ApplePasswordsCsv,
        required: &["Title", "URL", "Username", "Password"],
        table: APPLE,
        known: &[],
    },
    Shape {
        format: Format::ApplePasswordsCsv,
        required: &["Title", "Url", "Username", "Password"],
        table: APPLE,
        known: &[],
    },
    Shape {
        format: Format::FirefoxCsv,
        required: &["url", "username", "password", "guid"],
        table: FIREFOX,
        known: FIREFOX_KNOWN,
    },
    Shape {
        format: Format::ChromiumCsv,
        required: &["name", "url", "username", "password"],
        table: CHROMIUM,
        known: &[],
    },
];

const GENERIC: &[(&str, Role)] = &[
    ("title", Role::Title),
    ("name", Role::Title),
    ("username", Role::Username),
    ("login", Role::Username),
    ("user", Role::Username),
    ("email", Role::Email),
    ("password", Role::Password),
    ("url", Role::Url),
    ("website", Role::Url),
    ("uri", Role::Url),
    ("note", Role::Note),
    ("notes", Role::Note),
    ("comments", Role::Note),
    ("totp", Role::Totp),
    ("otp", Role::Totp),
    ("otpauth", Role::Totp),
    ("folder", Role::Folder),
    ("group", Role::Folder),
    ("vault", Role::Vault),
    ("type", Role::Kind),
];

impl Shape {
    fn covers(&self, name: &str) -> bool {
        name.is_empty()
            || self.known.contains(&name)
            || self.table.iter().any(|(column, _)| *column == name)
    }
}

struct Columns {
    format: Format,
    roles: Vec<(usize, Role)>,
    ignored: Vec<String>,
}

impl Columns {
    fn detect(header: &StringRecord) -> Option<Self> {
        let names: Vec<&str> = header.iter().map(str::trim).collect();
        let has = |wanted: &[&str]| wanted.iter().all(|name| names.contains(name));
        if has(&["type", "name", "login_totp"]) {
            let format = if names.contains(&"login_username") {
                Format::BitwardenCsv
            } else {
                Format::BitwardenAuthenticatorCsv
            };
            return Some(Self::map(format, &names, BITWARDEN, BITWARDEN_KNOWN, false));
        }
        if has(&["type", "name", "totp", "vault"]) {
            return Some(Self::map(
                Format::ProtonPassCsv,
                &names,
                PROTON,
                PROTON_KNOWN,
                false,
            ));
        }
        for shape in SHAPES {
            if shape.required.iter().all(|name| names.contains(name))
                && names.iter().all(|name| shape.covers(name))
            {
                return Some(Self::map(
                    shape.format,
                    &names,
                    shape.table,
                    shape.known,
                    false,
                ));
            }
        }
        let columns = Self::map(Format::GenericCsv, &names, GENERIC, &[], true);
        let useful = columns
            .roles
            .iter()
            .any(|(_, role)| matches!(role, Role::Title | Role::Url | Role::Username));
        useful.then_some(columns)
    }

    fn map(
        format: Format,
        names: &[&str],
        table: &[(&str, Role)],
        known: &[&str],
        ignore_case: bool,
    ) -> Self {
        let mut roles = Vec::new();
        let mut ignored = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let role = table.iter().find(|(column, _)| {
                if ignore_case {
                    column.eq_ignore_ascii_case(name)
                } else {
                    column == name
                }
            });
            match role {
                Some((_, role)) if !roles.iter().any(|(_, taken)| taken == role) => {
                    roles.push((index, *role));
                }
                Some(_) => ignored.push(printable(name)),
                None if known.contains(name) || name.is_empty() => {}
                None => ignored.push(printable(name)),
            }
        }
        Self {
            format,
            roles,
            ignored,
        }
    }

    fn get<'a>(&self, record: &'a StringRecord, wanted: Role) -> Option<&'a str> {
        self.roles
            .iter()
            .find(|(_, role)| *role == wanted)
            .and_then(|(index, _)| record.get(*index))
            .filter(|value| !value.trim().is_empty())
    }
}

pub(super) fn parse(text: &str) -> Result<Import, ImportError> {
    let mut collector = Collector::default();
    let mut ignored = Vec::new();
    let format = add_rows(text, &mut collector, &mut ignored)?;
    collector.ignore_columns(ignored);
    Ok(collector.finish(format))
}

pub(crate) fn add_rows(
    text: &str,
    collector: &mut Collector,
    ignored: &mut Vec<String>,
) -> Result<Format, ImportError> {
    let mut reader = ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header = reader.headers().map_err(|_| ImportError::UnknownFormat)?;
    let columns = Columns::detect(header).ok_or(ImportError::UnknownFormat)?;
    ignored.extend(columns.ignored.iter().cloned());
    let mut record = StringRecord::new();
    for row in 0.. {
        if !reader
            .read_record(&mut record)
            .map_err(|_| ImportError::Malformed)?
        {
            break;
        }
        if row >= MAX_ITEMS {
            return Err(ImportError::TooManyItems);
        }
        add_row(collector, &columns, &record)?;
    }
    Ok(columns.format)
}

fn add_row(
    collector: &mut Collector,
    columns: &Columns,
    record: &StringRecord,
) -> Result<(), ImportError> {
    let get = |role| columns.get(record, role);
    let title = match columns.format {
        Format::FirefoxCsv => get(Role::Url),
        _ => get(Role::Title),
    };
    let secure_note = columns.format == Format::LastPassCsv
        && get(Role::Url).is_some_and(|url| url.trim() == LASTPASS_SECURE_NOTE);
    let kind = match get(Role::Kind).map(str::trim) {
        _ if secure_note => ItemKind::Note,
        Some("login" | "1") => ItemKind::Login,
        Some("note" | "2") => ItemKind::Note,
        Some(other) if columns.format != Format::GenericCsv => {
            return collector.skip(title, SkipReason::UnsupportedType(printable(other)));
        }
        _ if get(Role::Password)
            .or(get(Role::Url))
            .or(get(Role::Username))
            .is_none()
            && get(Role::Note).is_some() =>
        {
            ItemKind::Note
        }
        _ => ItemKind::Login,
    };
    let mut builder = Builder::new(kind, title);
    builder.place(get(Role::Vault), get(Role::Folder));
    builder.text("email", FieldKind::Email, get(Role::Email));
    builder.text("username", FieldKind::Text, get(Role::Username));
    builder.text("password", FieldKind::Hidden, get(Role::Password));
    let urls = if secure_note { None } else { get(Role::Url) };
    for url in urls.into_iter().flat_map(|urls| urls.split(',')) {
        builder.text("url", FieldKind::Url, Some(url));
    }
    let account = get(Role::Username).or(get(Role::Email));
    builder.otp(
        "totp",
        get(Role::Totp),
        Names {
            account,
            placeholder_account: (columns.format == Format::ProtonPassCsv)
                .then_some(PLACEHOLDER_ACCOUNT),
            ..Names::default()
        },
    );
    builder.text("note", FieldKind::Multiline, get(Role::Note));
    for line in get(Role::Fields).into_iter().flat_map(str::lines) {
        match line.split_once(": ") {
            Some((name, value)) => builder.text(name, FieldKind::Text, Some(value)),
            None => builder.text("field", FieldKind::Text, Some(line)),
        }
    }
    if get(Role::Favourite).is_some_and(|value| value.trim() == "1") {
        builder.lost(Lost::Favourite);
    }
    collector.add(builder)
}
