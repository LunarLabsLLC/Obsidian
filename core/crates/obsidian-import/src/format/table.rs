use csv::{ReaderBuilder, StringRecord};
use zeroize::Zeroizing;

use super::proton_pass::PLACEHOLDER_ACCOUNT;
use crate::candidate::{Collector, Names};
use crate::{Format, Import, ImportError, MAX_ITEMS};

struct Columns {
    format: Format,
    kind: usize,
    name: usize,
    totp: usize,
    accounts: Vec<usize>,
}

impl Columns {
    fn detect(header: &StringRecord) -> Option<Self> {
        let find = |name: &str| header.iter().position(|column| column.trim() == name);
        if let (Some(kind), Some(name), Some(totp)) =
            (find("type"), find("name"), find("login_totp"))
        {
            let username = find("login_username");
            let format = if username.is_some() {
                Format::BitwardenCsv
            } else {
                Format::BitwardenAuthenticatorCsv
            };
            return Some(Self {
                format,
                kind,
                name,
                totp,
                accounts: username.into_iter().collect(),
            });
        }
        if let (Some(kind), Some(name), Some(totp), Some(_)) =
            (find("type"), find("name"), find("totp"), find("vault"))
        {
            return Some(Self {
                format: Format::ProtonPassCsv,
                kind,
                name,
                totp,
                accounts: [find("username"), find("email")]
                    .into_iter()
                    .flatten()
                    .collect(),
            });
        }
        None
    }

    fn is_login(&self, record: &StringRecord) -> bool {
        matches!(record.get(self.kind), Some("login" | "1"))
    }
}

pub(super) fn parse(text: &str) -> Result<Import, ImportError> {
    let mut reader = ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());
    let header = reader.headers().map_err(|_| ImportError::UnknownFormat)?;
    let columns = Columns::detect(header).ok_or(ImportError::UnknownFormat)?;
    let mut collector = Collector::default();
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
        if !columns.is_login(&record) {
            collector.note_without_otp();
            continue;
        }
        let totp = Zeroizing::new(record.get(columns.totp).unwrap_or_default().to_owned());
        if totp.trim().is_empty() {
            collector.note_without_otp();
            continue;
        }
        let account = columns
            .accounts
            .iter()
            .filter_map(|&column| record.get(column))
            .find(|value| !value.trim().is_empty());
        collector.add(
            &totp,
            Names {
                issuer: record.get(columns.name),
                account,
                placeholder_account: (columns.format == Format::ProtonPassCsv)
                    .then_some(PLACEHOLDER_ACCOUNT),
            },
        )?;
    }
    Ok(collector.finish(columns.format))
}
