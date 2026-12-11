use std::io::{Cursor, Read};

use csv::{ReaderBuilder, StringRecord};
use obsidian_model::{FieldKind, ItemKind};
use zeroize::Zeroizing;
use zip::ZipArchive;

use super::text;
use crate::builder::{Builder, Collector};
use crate::otp::Names;
use crate::text::{non_empty, printable};
use crate::{Format, Import, ImportError, MAX_DATA_LEN, MAX_ITEMS};

const CREDENTIALS: &str = "credentials.csv";
const SECURE_NOTES: &str = "securenotes.csv";
const PAYMENTS: &str = "payments.csv";
const IDS: &str = "ids.csv";
const PERSONAL_INFO: &str = "personalinfo.csv";

const NOTE: &str = "note";
const FOLDER: &str = "category";
const OTP: &str = "otpSecret";
const ACCOUNT: &[&str] = &["username", "login", "email"];
const CREDIT_CARD: &str = "credit_card";

struct Member {
    file: &'static str,
    title: &'static [&'static str],
    fields: &'static [(&'static str, &'static str, Kind)],
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Hidden,
    Url,
    Email,
    Phone,
    Date,
}

impl Kind {
    fn field(self) -> FieldKind {
        match self {
            Self::Text => FieldKind::Text,
            Self::Hidden => FieldKind::Hidden,
            Self::Url => FieldKind::Url,
            Self::Email => FieldKind::Email,
            Self::Phone => FieldKind::Phone,
            Self::Date => FieldKind::Date,
        }
    }
}

const MEMBERS: &[Member] = &[
    Member {
        file: CREDENTIALS,
        title: &["title"],
        fields: &[
            ("username", "username", Kind::Text),
            ("username2", "username-2", Kind::Text),
            ("username3", "username-3", Kind::Text),
            ("password", "password", Kind::Hidden),
            ("url", "url", Kind::Url),
        ],
    },
    Member {
        file: SECURE_NOTES,
        title: &["title"],
        fields: &[],
    },
    Member {
        file: PAYMENTS,
        title: &["account_name", "name"],
        fields: &[
            ("account_holder", "cardholder", Kind::Text),
            ("cc_number", "number", Kind::Hidden),
            ("code", "security-code", Kind::Hidden),
            ("account_number", "account-number", Kind::Hidden),
            ("routing_number", "routing-number", Kind::Hidden),
            ("issuing_bank", "bank", Kind::Text),
            ("country", "country", Kind::Text),
        ],
    },
    Member {
        file: IDS,
        title: &["name"],
        fields: &[
            ("number", "number", Kind::Hidden),
            ("issue_date", "issue-date", Kind::Date),
            ("expiration_date", "expiry-date", Kind::Date),
            ("place_of_issue", "place-of-issue", Kind::Text),
            ("state", "state", Kind::Text),
        ],
    },
    Member {
        file: PERSONAL_INFO,
        title: &["item_name"],
        fields: &[
            ("title", "salutation", Kind::Text),
            ("first_name", "first-name", Kind::Text),
            ("middle_name", "middle-name", Kind::Text),
            ("last_name", "last-name", Kind::Text),
            ("login", "username", Kind::Text),
            ("date_of_birth", "birth-date", Kind::Date),
            ("email", "email", Kind::Email),
            ("email_type", "email-type", Kind::Text),
            ("phone_number", "phone", Kind::Phone),
            ("job_title", "job-title", Kind::Text),
            ("url", "url", Kind::Url),
        ],
    },
];

const ADDRESS: &[&str] = &[
    "address",
    "address_apartment",
    "address_floor",
    "address_door_code",
    "address_building",
    "address_stairs",
    "address_recipient",
    "city",
    "state",
    "country",
];

const EXPIRY: &[&str] = &["expiration_year", "expiration_month"];

pub(super) fn detects(text: &str) -> bool {
    header(text).is_some_and(|names| member(&names).is_some())
}

pub(super) fn parse_csv(text: &str) -> Result<Import, ImportError> {
    let mut collector = Collector::default();
    let mut ignored = Vec::new();
    add_member(text, &mut collector, &mut ignored)?;
    collector.ignore_columns(ignored);
    Ok(collector.finish(Format::DashlaneCsv))
}

pub(super) fn parse_zip(file: &[u8]) -> Result<Import, ImportError> {
    let mut archive = ZipArchive::new(Cursor::new(file)).map_err(|_| ImportError::Malformed)?;
    let names: Vec<String> = archive
        .file_names()
        .filter_map(Result::ok)
        .map(|name| name.into_owned())
        .collect();
    let wanted: Vec<&String> = names
        .iter()
        .filter(|name| MEMBERS.iter().any(|member| leaf(name) == member.file))
        .collect();
    if wanted.is_empty() {
        return Err(ImportError::UnknownFormat);
    }
    let mut collector = Collector::default();
    let mut ignored = Vec::new();
    for name in wanted {
        let mut entry = archive
            .by_name(name)
            .map_err(|_| ImportError::Malformed)?
            .take(MAX_DATA_LEN as u64 + 1);
        let mut data = Zeroizing::new(Vec::new());
        entry
            .read_to_end(&mut data)
            .map_err(|_| ImportError::Malformed)?;
        add_member(text(&data)?, &mut collector, &mut ignored)?;
    }
    collector.ignore_columns(ignored);
    Ok(collector.finish(Format::DashlaneZip))
}

fn leaf(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

fn header(text: &str) -> Option<Vec<String>> {
    ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes())
        .headers()
        .ok()
        .map(|header| header.iter().map(|name| name.trim().to_owned()).collect())
}

fn member(names: &[String]) -> Option<&'static Member> {
    let has = |wanted: &str| names.iter().any(|name| name == wanted);
    if has(OTP) && has("password") && has("url") {
        return MEMBERS.iter().find(|member| member.file == CREDENTIALS);
    }
    if has("cc_number") && has("expiration_month") {
        return MEMBERS.iter().find(|member| member.file == PAYMENTS);
    }
    if has("place_of_issue") && has("number") {
        return MEMBERS.iter().find(|member| member.file == IDS);
    }
    if has("first_name") && has("date_of_birth") {
        return MEMBERS.iter().find(|member| member.file == PERSONAL_INFO);
    }
    if names.len() == 2 && has("title") && has(NOTE) {
        return MEMBERS.iter().find(|member| member.file == SECURE_NOTES);
    }
    None
}

fn add_member(
    text: &str,
    collector: &mut Collector,
    ignored: &mut Vec<String>,
) -> Result<(), ImportError> {
    let names = header(text).ok_or(ImportError::UnknownFormat)?;
    let member = member(&names).ok_or(ImportError::UnknownFormat)?;
    for name in &names {
        if !carried(member, name) && !name.is_empty() {
            let column = printable(&format!("{}: {name}", member.file));
            if !ignored.contains(&column) {
                ignored.push(column);
            }
        }
    }
    let mut reader = ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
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
        add_row(collector, member, &names, &record)?;
    }
    Ok(())
}

fn item_kind(member: &Member, kind: Option<&str>) -> ItemKind {
    match member.file {
        SECURE_NOTES => ItemKind::Note,
        PAYMENTS if kind.map(str::trim) == Some(CREDIT_CARD) => ItemKind::Card,
        PAYMENTS => ItemKind::Custom,
        IDS | PERSONAL_INFO => ItemKind::Identity,
        _ => ItemKind::Login,
    }
}

fn carried(member: &Member, column: &str) -> bool {
    member.title.contains(&column)
        || column == NOTE
        || column == FOLDER
        || column == OTP
        || column == "type"
        || ADDRESS.contains(&column)
        || EXPIRY.contains(&column)
        || member.fields.iter().any(|(source, _, _)| *source == column)
}

fn add_row(
    collector: &mut Collector,
    member: &Member,
    names: &[String],
    record: &StringRecord,
) -> Result<(), ImportError> {
    let get = |column: &str| {
        names
            .iter()
            .position(|name| name == column)
            .and_then(|index| record.get(index))
            .filter(|value| !value.trim().is_empty())
    };
    let kind = item_kind(member, get("type"));
    let title = member.title.iter().find_map(|column| get(column));
    let mut builder = Builder::new(kind, title);
    builder.place(None, get(FOLDER));
    for (source, name, field) in member.fields {
        builder.text(name, field.field(), get(source));
    }
    let expiry: Vec<&str> = EXPIRY.iter().filter_map(|column| get(column)).collect();
    if expiry.len() == EXPIRY.len() {
        builder.text(
            "expiry",
            FieldKind::Text,
            Some(&format!("{}-{:0>2}", expiry[0].trim(), expiry[1].trim())),
        );
    }
    let address: Vec<&str> = ADDRESS
        .iter()
        .filter(|column| {
            !member
                .fields
                .iter()
                .any(|(source, _, _)| *source == **column)
        })
        .filter_map(|column| get(column))
        .map(str::trim)
        .collect();
    if !address.is_empty() {
        builder.text("address", FieldKind::Multiline, Some(&address.join("\n")));
    }
    let account = ACCOUNT.iter().find_map(|column| non_empty(get(column)));
    builder.otp(
        "totp",
        get(OTP),
        Names {
            account,
            ..Names::default()
        },
    );
    builder.text("note", FieldKind::Multiline, get(NOTE));
    collector.add(builder)
}
