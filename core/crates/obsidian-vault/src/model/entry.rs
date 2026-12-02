use obsidian_otp::{
    Algorithm, Digits, MAX_TEXT_LEN, OtpKind, OtpUri, Period, Secret, is_invisible, is_joiner,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, decode_canonical, encode_secret};
use crate::hlc::{Hlc, WireHlc};
use crate::{ID_LEN, ItemId, VaultError};

pub const MAX_LIST_LEN: usize = 32;
pub const MAX_RECORD_LEN: usize = 64 * 1024;
pub const MAX_VAULT_ENTRIES: usize = 10_000;
pub const MAX_CONFLICTS: usize = 5;

pub struct Entry {
    otp: OtpUri,
    name: Option<String>,
    icon: Option<String>,
    tags: Vec<String>,
    domains: Vec<String>,
    folder: Option<ItemId>,
    favourite: Option<u64>,
    order: u64,
    created: u64,
    updated: u64,
    trashed: Option<u64>,
    conflicts: Vec<Conflict>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum EntryEdit {
    Issuer(Option<String>),
    Account(String),
    Name(Option<String>),
    Icon(Option<String>),
    Tags(Vec<String>),
    Domains(Vec<String>),
    Folder(Option<ItemId>),
}

impl Entry {
    pub fn new(otp: OtpUri, now: u64) -> Self {
        Self {
            otp,
            name: None,
            icon: None,
            tags: Vec::new(),
            domains: Vec::new(),
            folder: None,
            favourite: None,
            order: 0,
            created: now,
            updated: now,
            trashed: None,
            conflicts: Vec::new(),
        }
    }

    pub(crate) fn from_merged(fields: crate::merge::Fields) -> Result<Self, VaultError> {
        let kind = if fields.secret.hotp {
            OtpKind::Hotp {
                counter: fields.counter,
            }
        } else {
            OtpKind::Totp {
                period: Period::new(fields.secret.period).ok_or(VaultError::InvalidField)?,
            }
        };
        let otp = OtpUri::new(
            kind,
            Secret::from_bytes(fields.secret.secret.clone())
                .map_err(|_| VaultError::InvalidField)?,
            fields.secret.algorithm,
            fields.secret.digits,
            fields.issuer,
            fields.account,
        )
        .map_err(|_| VaultError::InvalidField)?;
        let entry = Self {
            otp,
            name: fields.name,
            icon: fields.icon,
            tags: fields.tags,
            domains: fields.domains,
            folder: fields.folder,
            favourite: fields.favourite,
            order: fields.order,
            created: fields.created,
            updated: fields.updated,
            trashed: fields.trashed,
            conflicts: fields
                .conflicts
                .into_iter()
                .map(|conflict| {
                    Conflict::new(
                        conflict.field.into(),
                        conflict.text,
                        conflict.texts,
                        conflict.hlc,
                    )
                })
                .collect::<Result<_, _>>()?,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn kind(&self) -> OtpKind {
        self.otp.kind()
    }

    pub fn algorithm(&self) -> Algorithm {
        self.otp.algorithm()
    }

    pub fn digits(&self) -> Digits {
        self.otp.digits()
    }

    pub fn issuer(&self) -> Option<&str> {
        self.otp.issuer()
    }

    pub fn account(&self) -> &str {
        self.otp.account()
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn icon(&self) -> Option<&str> {
        self.icon.as_deref()
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    pub fn folder(&self) -> Option<ItemId> {
        self.folder
    }

    pub fn favourite(&self) -> Option<u64> {
        self.favourite
    }

    pub fn order(&self) -> u64 {
        self.order
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn updated(&self) -> u64 {
        self.updated
    }

    pub fn trashed(&self) -> Option<u64> {
        self.trashed
    }

    pub(crate) fn conflicts(&self) -> &[Conflict] {
        &self.conflicts
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_conflicts(&mut self, conflicts: Vec<Conflict>) -> Result<(), VaultError> {
        if conflicts.len() > MAX_CONFLICTS {
            return Err(VaultError::InvalidField);
        }
        for conflict in &conflicts {
            conflict.check()?;
        }
        self.conflicts = conflicts;
        Ok(())
    }

    pub fn code(&self, unix_seconds: u64) -> Result<String, VaultError> {
        if self.trashed.is_some() {
            return Err(VaultError::Trashed);
        }
        Ok(match self.otp.kind() {
            OtpKind::Totp { period } => obsidian_otp::totp(
                self.otp.secret(),
                unix_seconds,
                period,
                self.otp.algorithm(),
                self.otp.digits(),
            ),
            OtpKind::Hotp { counter } => obsidian_otp::hotp(
                self.otp.secret(),
                counter,
                self.otp.algorithm(),
                self.otp.digits(),
            ),
        })
    }

    pub fn export_uri(&self) -> Zeroizing<String> {
        self.otp.to_uri()
    }

    pub(crate) fn otp(&self) -> &OtpUri {
        &self.otp
    }

    pub(crate) fn set_order(&mut self, order: u64) {
        self.order = order;
    }

    pub(crate) fn set_favourite(&mut self, favourite: Option<u64>) {
        self.favourite = favourite;
    }

    pub(crate) fn set_trashed(&mut self, trashed: Option<u64>) {
        self.trashed = trashed;
    }

    pub(crate) fn touch(&mut self, now: u64) {
        self.updated = self.updated.max(now);
    }

    pub(crate) fn apply(&mut self, edit: EntryEdit) -> Result<(), VaultError> {
        match edit {
            EntryEdit::Issuer(issuer) => {
                self.otp = self.rebuild(self.kind(), issuer, self.account().to_owned())?
            }
            EntryEdit::Account(account) => {
                self.otp = self.rebuild(self.kind(), self.issuer().map(str::to_owned), account)?
            }
            EntryEdit::Name(name) => self.name = name,
            EntryEdit::Icon(icon) => self.icon = icon,
            EntryEdit::Tags(tags) => self.tags = tags,
            EntryEdit::Domains(domains) => self.domains = domains,
            EntryEdit::Folder(folder) => self.folder = folder,
        }
        self.validate()
    }

    pub(crate) fn duplicate(&self) -> Result<Self, VaultError> {
        Ok(Self {
            otp: self.rebuild(
                self.kind(),
                self.issuer().map(str::to_owned),
                self.account().to_owned(),
            )?,
            name: self.name.clone(),
            icon: self.icon.clone(),
            tags: self.tags.clone(),
            domains: self.domains.clone(),
            folder: self.folder,
            favourite: self.favourite,
            order: self.order,
            created: self.created,
            updated: self.updated,
            trashed: self.trashed,
            conflicts: self.conflicts.clone(),
        })
    }

    pub(crate) fn advance_counter(&mut self) -> Result<(), VaultError> {
        let OtpKind::Hotp { counter } = self.kind() else {
            return Err(VaultError::NotCounterBased);
        };
        let counter = counter.checked_add(1).ok_or(VaultError::InvalidField)?;
        self.otp = self.rebuild(
            OtpKind::Hotp { counter },
            self.issuer().map(str::to_owned),
            self.account().to_owned(),
        )?;
        Ok(())
    }

    fn rebuild(
        &self,
        kind: OtpKind,
        issuer: Option<String>,
        account: String,
    ) -> Result<OtpUri, VaultError> {
        let secret = Secret::from_bytes(self.otp.secret().expose().to_vec())
            .map_err(|_| VaultError::InvalidField)?;
        OtpUri::new(
            kind,
            secret,
            self.otp.algorithm(),
            self.otp.digits(),
            issuer,
            account,
        )
        .map_err(|_| VaultError::InvalidField)
    }

    fn validate(&self) -> Result<(), VaultError> {
        let texts_valid = self.name.iter().all(|text| is_valid_display_text(text))
            && self.icon.iter().all(|text| is_valid_text(text))
            && self.tags.len() <= MAX_LIST_LEN
            && self.tags.iter().all(|text| is_valid_display_text(text))
            && self.domains.len() <= MAX_LIST_LEN
            && self.domains.iter().all(|text| is_valid_text(text));
        if texts_valid && self.created <= self.updated {
            Ok(())
        } else {
            Err(VaultError::InvalidField)
        }
    }

    pub(crate) fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let secret = self.otp.secret().expose();
        let mut copy = Zeroizing::new(Vec::with_capacity(secret.len()));
        copy.extend_from_slice(secret);
        let (kind, period, counter) = match self.otp.kind() {
            OtpKind::Totp { period } => ("totp", Some(period.seconds()), None),
            OtpKind::Hotp { counter } => ("hotp", None, Some(counter)),
        };
        let wire = WireEntry {
            icon: self.icon.clone(),
            name: self.name.clone(),
            tags: self.tags.clone(),
            kind: kind.to_owned(),
            label: self.account().to_owned(),
            order: self.order,
            digits: self.otp.digits().get(),
            folder: self.folder.map(|folder| ByteArray::new(folder.0)),
            issuer: self.issuer().map(str::to_owned),
            period,
            secret: SecretBytes(copy),
            counter,
            created: self.created,
            domains: self.domains.clone(),
            trashed: self.trashed,
            updated: self.updated,
            algorithm: self.otp.algorithm().name().to_owned(),
            conflicts: self.conflicts.iter().map(Conflict::wire).collect(),
            favourite: self.favourite,
        };
        encode_secret(&wire, MAX_RECORD_LEN)
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireEntry = decode_canonical(bytes, MAX_RECORD_LEN)?;
        let kind = match (wire.kind.as_str(), wire.period, wire.counter) {
            ("totp", Some(period), None) => OtpKind::Totp {
                period: Period::new(period).ok_or(VaultError::InvalidField)?,
            },
            ("hotp", None, Some(counter)) => OtpKind::Hotp { counter },
            _ => return Err(VaultError::InvalidField),
        };
        let algorithm = Algorithm::from_name(&wire.algorithm)
            .filter(|algorithm| algorithm.name() == wire.algorithm)
            .ok_or(VaultError::InvalidField)?;
        let secret =
            Secret::from_bytes(wire.secret.0.to_vec()).map_err(|_| VaultError::InvalidField)?;
        let otp = OtpUri::new(
            kind,
            secret,
            algorithm,
            Digits::new(wire.digits).ok_or(VaultError::InvalidField)?,
            wire.issuer.clone(),
            wire.label,
        )
        .map_err(|_| VaultError::InvalidField)?;
        if otp.issuer() != wire.issuer.as_deref() {
            return Err(VaultError::InvalidField);
        }
        let entry = Self {
            otp,
            name: wire.name,
            icon: wire.icon,
            tags: wire.tags,
            domains: wire.domains,
            folder: wire.folder.map(|folder| ItemId(folder.into_array())),
            favourite: wire.favourite,
            order: wire.order,
            created: wire.created,
            updated: wire.updated,
            trashed: wire.trashed,
            conflicts: Conflict::list(wire.conflicts)?,
        };
        entry.validate()?;
        Ok(entry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conflict {
    field: ConflictField,
    text: Option<String>,
    texts: Option<Vec<String>>,
    hlc: Hlc,
}

impl Conflict {
    pub(crate) fn new(
        field: ConflictField,
        text: Option<String>,
        texts: Option<Vec<String>>,
        hlc: Hlc,
    ) -> Result<Self, VaultError> {
        let conflict = Self {
            field,
            text,
            texts,
            hlc,
        };
        conflict.check()?;
        Ok(conflict)
    }

    pub(crate) fn field(&self) -> ConflictField {
        self.field
    }

    pub(crate) fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    pub(crate) fn texts(&self) -> Option<&[String]> {
        self.texts.as_deref()
    }

    pub(crate) fn hlc(&self) -> Hlc {
        self.hlc
    }

    fn check(&self) -> Result<(), VaultError> {
        let text_ok = self.text.as_deref().is_none_or(is_bounded_text);
        let texts_ok = self.texts.as_ref().is_none_or(|texts| {
            texts.len() <= MAX_LIST_LEN && texts.iter().all(|text| is_bounded_text(text))
        });
        let shape_ok = match self.field {
            ConflictField::Account => self.text.is_some() && self.texts.is_none(),
            ConflictField::Issuer | ConflictField::Name | ConflictField::Icon => {
                self.texts.is_none()
            }
            ConflictField::Tags | ConflictField::Domains => {
                self.text.is_none() && self.texts.is_some()
            }
        };
        if text_ok && texts_ok && shape_ok {
            Ok(())
        } else {
            Err(VaultError::InvalidField)
        }
    }

    fn wire(&self) -> WireConflict {
        WireConflict {
            hlc: self.hlc.wire(),
            text: self.text.clone(),
            field: self.field.name().to_owned(),
            texts: self.texts.clone(),
        }
    }

    fn list(wire: Vec<WireConflict>) -> Result<Vec<Self>, VaultError> {
        if wire.len() > MAX_CONFLICTS {
            return Err(VaultError::InvalidField);
        }
        wire.into_iter()
            .map(|conflict| {
                Self::new(
                    ConflictField::from_name(&conflict.field).ok_or(VaultError::InvalidField)?,
                    conflict.text,
                    conflict.texts,
                    Hlc::from_wire(conflict.hlc)?,
                )
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConflictField {
    Issuer,
    Account,
    Name,
    Icon,
    Tags,
    Domains,
}

impl ConflictField {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Issuer => "issuer",
            Self::Account => "account",
            Self::Name => "name",
            Self::Icon => "icon",
            Self::Tags => "tags",
            Self::Domains => "domains",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "issuer" => Self::Issuer,
            "account" => Self::Account,
            "name" => Self::Name,
            "icon" => Self::Icon,
            "tags" => Self::Tags,
            "domains" => Self::Domains,
            _ => return None,
        })
    }
}

pub(crate) fn is_valid_text(text: &str) -> bool {
    is_bounded_text(text) && !text.chars().any(is_invisible)
}

pub(crate) fn is_valid_display_text(text: &str) -> bool {
    let mut previous_joiner = true;
    for character in text.chars() {
        let joiner = is_joiner(character);
        if (joiner && previous_joiner) || (is_invisible(character) && !joiner) {
            return false;
        }
        previous_joiner = joiner;
    }
    is_bounded_text(text) && !previous_joiner
}

fn is_bounded_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TEXT_LEN
        && text.trim() == text
        && !text.chars().any(char::is_control)
}

#[derive(Serialize, Deserialize)]
struct WireEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    tags: Vec<String>,
    #[serde(rename = "type")]
    kind: String,
    label: String,
    order: u64,
    digits: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<ByteArray<ID_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    period: Option<u32>,
    secret: SecretBytes,
    #[serde(skip_serializing_if = "Option::is_none")]
    counter: Option<u64>,
    created: u64,
    domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trashed: Option<u64>,
    updated: u64,
    algorithm: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    conflicts: Vec<WireConflict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    favourite: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct WireConflict {
    hlc: WireHlc,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    texts: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(serde::Deserialize)]
    struct TextVectors {
        cases: Vec<TextCase>,
    }

    #[derive(serde::Deserialize)]
    struct TextCase {
        case: String,
        text: String,
        display: bool,
        strict: bool,
        otp: bool,
    }

    #[test]
    fn display_and_strict_text_follow_the_shared_vectors() {
        let vectors: TextVectors = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/display-text.json"
        ))
        .unwrap();
        assert!(vectors.cases.len() > 30);
        let entry = || {
            Entry::new(
                OtpUri::parse(
                    "otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
                )
                .unwrap(),
                1,
            )
        };
        for case in &vectors.cases {
            let text = || case.text.clone();
            let applied = |edit| entry().apply(edit).is_ok();
            let outcomes = [
                (
                    "vault",
                    crate::Vault::new(crate::VaultKind::Personal, text(), 0).is_ok(),
                    case.display,
                ),
                (
                    "folder",
                    crate::Folder::new(text(), None, 0).is_ok(),
                    case.display,
                ),
                ("name", applied(EntryEdit::Name(Some(text()))), case.display),
                ("tag", applied(EntryEdit::Tags(vec![text()])), case.display),
                ("icon", applied(EntryEdit::Icon(Some(text()))), case.strict),
                (
                    "domain",
                    applied(EntryEdit::Domains(vec![text()])),
                    case.strict,
                ),
                ("issuer", applied(EntryEdit::Issuer(Some(text()))), case.otp),
                ("account", applied(EntryEdit::Account(text())), case.otp),
            ];
            for (field, accepted, expected) in outcomes {
                assert_eq!(accepted, expected, "{} in {field}", case.case);
            }
        }
    }

    #[derive(serde::Deserialize)]
    struct Vectors {
        entries: Vec<Case>,
        decode_failures: Vec<Failure>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        #[serde(rename = "case")]
        title: String,
        #[serde(rename = "type")]
        kind: String,
        secret_hex: String,
        algorithm: String,
        digits: u8,
        period: Option<u32>,
        counter: Option<u64>,
        issuer: Option<String>,
        label: String,
        #[serde(rename = "name")]
        custom_name: Option<String>,
        icon: Option<String>,
        tags: Vec<String>,
        domains: Vec<String>,
        folder_hex: Option<String>,
        favourite: Option<u64>,
        order: u64,
        created: u64,
        updated: u64,
        trashed: Option<u64>,
        payload_hex: String,
    }

    #[derive(serde::Deserialize)]
    struct Failure {
        name: String,
        payload_hex: String,
        error: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/entry-payload.json"
        ))
        .unwrap()
    }

    fn build(case: &Case) -> Entry {
        let kind = match case.kind.as_str() {
            "totp" => OtpKind::Totp {
                period: Period::new(case.period.unwrap()).unwrap(),
            },
            _ => OtpKind::Hotp {
                counter: case.counter.unwrap(),
            },
        };
        let otp = OtpUri::new(
            kind,
            Secret::from_bytes(hex::decode(&case.secret_hex).unwrap()).unwrap(),
            Algorithm::from_name(&case.algorithm).unwrap(),
            Digits::new(case.digits).unwrap(),
            case.issuer.clone(),
            case.label.clone(),
        )
        .unwrap();
        let mut entry = Entry::new(otp, case.created);
        entry.name = case.custom_name.clone();
        entry.icon = case.icon.clone();
        entry.tags = case.tags.clone();
        entry.domains = case.domains.clone();
        entry.folder = case
            .folder_hex
            .as_ref()
            .map(|folder| ItemId(hex::decode(folder).unwrap().try_into().unwrap()));
        entry.favourite = case.favourite;
        entry.order = case.order;
        entry.updated = case.updated;
        entry.trashed = case.trashed;
        entry
    }

    #[test]
    fn payloads_match_the_shared_vectors() {
        let vectors = vectors();
        assert_eq!(vectors.entries.len(), 2);
        for case in &vectors.entries {
            let built = build(case);
            assert_eq!(
                hex::encode(built.to_cbor().as_slice()),
                case.payload_hex,
                "{}",
                case.title
            );
            let decoded = Entry::from_cbor(&hex::decode(&case.payload_hex).unwrap()).unwrap();
            assert_eq!(decoded.to_cbor().as_slice(), built.to_cbor().as_slice());
            assert_eq!(decoded.issuer(), case.issuer.as_deref());
            assert_eq!(decoded.account(), case.label);
            assert_eq!(decoded.name(), case.custom_name.as_deref());
            assert_eq!(decoded.tags(), case.tags.as_slice());
            assert_eq!(decoded.favourite(), case.favourite);
            assert_eq!(decoded.trashed(), case.trashed);
            assert_eq!(decoded.order(), case.order);
            assert!(decoded.conflicts.is_empty());
        }
    }

    #[test]
    fn an_entry_payload_holds_at_most_five_conflicts() {
        use crate::DeviceId;
        use crate::hlc::Hlc;

        let hlc = |logical| Hlc::new(1_700_000_000_000, logical, DeviceId([0x11; ID_LEN]));
        let conflict = |logical| {
            Conflict::new(
                ConflictField::Issuer,
                Some("Old".to_owned()),
                None,
                hlc(logical),
            )
            .unwrap()
        };
        let mut entry = build(&vectors().entries[0]);
        entry.set_conflicts((0..5).map(conflict).collect()).unwrap();
        let decoded = Entry::from_cbor(&entry.to_cbor()).unwrap();
        assert_eq!(decoded.conflicts.len(), 5);
        assert_eq!(decoded.conflicts[4].field, ConflictField::Issuer);
        assert_eq!(decoded.conflicts[4].text.as_deref(), Some("Old"));
        assert_eq!(decoded.conflicts[4].hlc, hlc(4));
        let tags = Conflict::new(
            ConflictField::Tags,
            None,
            Some(vec!["work".to_owned()]),
            hlc(1),
        )
        .unwrap();
        entry.set_conflicts(vec![tags]).unwrap();
        let decoded = Entry::from_cbor(&entry.to_cbor()).unwrap();
        assert_eq!(
            decoded.conflicts[0].texts.as_deref(),
            Some(["work".to_owned()].as_slice())
        );
        assert_eq!(
            entry.set_conflicts((0..6).map(conflict).collect()).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            Conflict::new(ConflictField::Account, None, None, hlc(0)).err(),
            Some(VaultError::InvalidField)
        );
        let mut wire: WireEntry =
            crate::cbor::decode_canonical(&entry.to_cbor(), MAX_RECORD_LEN).unwrap();
        let sample = Conflict::new(ConflictField::Name, Some("Kept".to_owned()), None, hlc(2))
            .unwrap()
            .wire();
        wire.conflicts = vec![sample.clone(); 6];
        let encoded = crate::cbor::encode(&wire);
        assert_eq!(
            Entry::from_cbor(&encoded).err(),
            Some(VaultError::InvalidField)
        );
    }

    #[test]
    fn invalid_payloads_are_rejected_with_the_expected_error() {
        let vectors = vectors();
        assert!(vectors.decode_failures.len() >= 20);
        for case in &vectors.decode_failures {
            let error = Entry::from_cbor(&hex::decode(&case.payload_hex).unwrap())
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.name));
            assert_eq!(crate::tests::error_name(error), case.error, "{}", case.name);
        }
    }

    #[test]
    fn trashed_entries_make_no_codes() {
        let case = &vectors().entries[1];
        let mut entry = build(case);
        assert_eq!(entry.code(59).err(), Some(VaultError::Trashed));
        entry.trashed = None;
        assert_eq!(entry.code(59).unwrap().len(), 6);
    }

    fn text() -> impl Strategy<Value = String> {
        "[A-Za-z0-9@._+ -]{0,40}"
            .prop_map(|text| text.trim().to_owned())
            .prop_filter("non-empty", |text| !text.is_empty())
    }

    #[derive(Debug)]
    struct Parts {
        secret: Vec<u8>,
        hotp: bool,
        period: u32,
        counter: u64,
        algorithm: usize,
        digits: u8,
        issuer: Option<String>,
        label: String,
        name: Option<String>,
        icon: Option<String>,
        tags: Vec<String>,
        domains: Vec<String>,
        folder: Option<[u8; ID_LEN]>,
        favourite: Option<u64>,
        order: u64,
        created: u64,
        age: u32,
        trashed: Option<u64>,
    }

    prop_compose! {
        fn parts()(
            secret in proptest::collection::vec(any::<u8>(), Secret::MIN_LEN..=Secret::MAX_LEN),
            hotp in any::<bool>(),
            period in Period::MIN..=Period::MAX,
            counter in any::<u64>(),
            algorithm in 0usize..3,
            digits in Digits::MIN..=Digits::MAX,
            issuer in proptest::option::of(text()),
            label in text(),
            name in proptest::option::of(text()),
            icon in proptest::option::of(text()),
            tags in proptest::collection::vec(text(), 0..=MAX_LIST_LEN),
            domains in proptest::collection::vec(text(), 0..=4),
            folder in proptest::option::of(any::<[u8; ID_LEN]>()),
            favourite in proptest::option::of(any::<u64>()),
            order in any::<u64>(),
            created in any::<u64>(),
            age in any::<u32>(),
            trashed in proptest::option::of(any::<u64>()),
        ) -> Parts {
            Parts { secret, hotp, period, counter, algorithm, digits, issuer, label, name, icon, tags, domains, folder, favourite, order, created, age, trashed }
        }
    }

    proptest! {
        #[test]
        fn payloads_round_trip_through_deterministic_cbor(parts in parts()) {
            let Parts { secret, hotp, period, counter, algorithm, digits, issuer, label, name, icon, tags, domains, folder, favourite, order, created, age, trashed } = parts;
            let kind = if hotp {
                OtpKind::Hotp { counter }
            } else {
                OtpKind::Totp { period: Period::new(period).unwrap() }
            };
            let otp = OtpUri::new(
                kind,
                Secret::from_bytes(secret).unwrap(),
                [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512][algorithm],
                Digits::new(digits).unwrap(),
                issuer,
                label,
            ).unwrap();
            let mut entry = Entry::new(otp, created);
            entry.name = name;
            entry.icon = icon;
            entry.tags = tags;
            entry.domains = domains;
            entry.folder = folder.map(ItemId);
            entry.favourite = favourite;
            entry.order = order;
            entry.updated = created.saturating_add(u64::from(age));
            entry.trashed = trashed;
            let encoded = entry.to_cbor();
            let decoded = Entry::from_cbor(&encoded).unwrap();
            let reencoded = decoded.to_cbor();
            prop_assert_eq!(reencoded.as_slice(), encoded.as_slice());
            prop_assert!(decoded.otp() == entry.otp());
            prop_assert_eq!(decoded.name(), entry.name());
            prop_assert_eq!(decoded.icon(), entry.icon());
            prop_assert_eq!(decoded.tags(), entry.tags());
            prop_assert_eq!(decoded.domains(), entry.domains());
            prop_assert_eq!(decoded.folder(), entry.folder());
            prop_assert_eq!(decoded.favourite(), entry.favourite());
            prop_assert_eq!((decoded.order(), decoded.created(), decoded.updated(), decoded.trashed()), (entry.order(), entry.created(), entry.updated(), entry.trashed()));
        }

        #[test]
        fn arbitrary_bytes_never_panic_the_payload_decoder(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = Entry::from_cbor(&bytes);
            let _ = crate::model::folder::record_kind(&bytes);
        }
    }
}
