use zeroize::Zeroizing;

use crate::codec::{self, MapWriter, Reader, Unknown};
use crate::{AttachmentId, FieldKind, ID_LEN, ItemId, ModelError, is_valid_display_text};

pub const MAX_LINE_LEN: usize = 4096;
pub const MAX_MULTILINE_LEN: usize = 32 * 1024;
const MAX_NUMBER_LEN: usize = 64;
pub const WEBSITE_FIELD: &str = "url";

enum Value {
    Text(Zeroizing<String>),
    Flag(bool),
    Id([u8; ID_LEN]),
    Raw(Zeroizing<Vec<u8>>),
}

pub struct Field {
    name: String,
    kind: FieldKind,
    value: Value,
    section: Option<String>,
    unknown: Unknown,
}

impl Field {
    pub fn text(name: &str, kind: FieldKind, value: &str) -> Result<Self, ModelError> {
        Self::new(name, kind, Value::Text(Zeroizing::new(value.to_owned())))
    }

    pub fn boolean(name: &str, value: bool) -> Result<Self, ModelError> {
        Self::new(name, FieldKind::Boolean, Value::Flag(value))
    }

    pub fn attachment(name: &str, id: AttachmentId) -> Result<Self, ModelError> {
        Self::new(name, FieldKind::Attachment, Value::Id(id.0))
    }

    pub fn reference(name: &str, id: ItemId) -> Result<Self, ModelError> {
        Self::new(name, FieldKind::Reference, Value::Id(id.0))
    }

    fn new(name: &str, kind: FieldKind, value: Value) -> Result<Self, ModelError> {
        let field = Self {
            name: name.to_owned(),
            kind,
            value,
            section: None,
            unknown: Unknown::new(),
        };
        field.check()?;
        Ok(field)
    }

    pub fn with_section(mut self, section: &str) -> Result<Self, ModelError> {
        self.section = Some(section.to_owned());
        self.check()?;
        Ok(self)
    }

    pub fn renamed(mut self, name: &str) -> Result<Self, ModelError> {
        self.name = name.to_owned();
        self.check()?;
        Ok(self)
    }

    pub fn set_text(&mut self, value: &str) -> Result<(), ModelError> {
        let previous = std::mem::replace(
            &mut self.value,
            Value::Text(Zeroizing::new(value.to_owned())),
        );
        let checked = self.check();
        if checked.is_err() {
            self.value = previous;
        }
        checked
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kind(&self) -> &FieldKind {
        &self.kind
    }

    pub(super) fn website_number(&self) -> Option<u32> {
        website_number(&self.name).filter(|_| self.kind == FieldKind::Url)
    }

    pub fn section(&self) -> Option<&str> {
        self.section.as_deref()
    }

    pub fn as_text(&self) -> Option<&str> {
        match &self.value {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self.value {
            Value::Flag(flag) => Some(flag),
            _ => None,
        }
    }

    pub fn attachment_id(&self) -> Option<AttachmentId> {
        match (&self.kind, &self.value) {
            (FieldKind::Attachment, Value::Id(id)) => Some(AttachmentId(*id)),
            _ => None,
        }
    }

    pub fn reference_id(&self) -> Option<ItemId> {
        match (&self.kind, &self.value) {
            (FieldKind::Reference, Value::Id(id)) => Some(ItemId(*id)),
            _ => None,
        }
    }

    fn check(&self) -> Result<(), ModelError> {
        let labels = is_valid_display_text(&self.name)
            && self.section.as_deref().is_none_or(is_valid_display_text);
        if labels && value_fits(&self.kind, &self.value) {
            Ok(())
        } else {
            Err(ModelError::InvalidField)
        }
    }

    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut map = MapWriter::default();
        map.entry("name", codec::text(&self.name));
        map.entry("type", codec::text(self.kind.name()));
        map.entry(
            "value",
            match &self.value {
                Value::Text(text) => codec::text(text),
                Value::Flag(flag) => codec::boolean(*flag),
                Value::Id(id) => codec::bytes(id),
                Value::Raw(raw) => raw.clone(),
            },
        );
        if let Some(section) = &self.section {
            map.entry("section", codec::text(section));
        }
        map.unknown(&self.unknown);
        map.finish()
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, ModelError> {
        let (mut name, mut kind, mut value, mut section) = (None, None, None, None);
        let mut unknown = Unknown::new();
        for (key, span) in reader.map()? {
            match key {
                "name" => name = Some(codec::whole(span, Reader::text)?.to_owned()),
                "type" => kind = Some(FieldKind::from_name(codec::whole(span, Reader::text)?)),
                "value" => value = Some(span),
                "section" => section = Some(codec::whole(span, Reader::text)?.to_owned()),
                _ => codec::keep_unknown(&mut unknown, key, span)?,
            }
        }
        let kind = kind.ok_or(ModelError::Malformed)?;
        let value = decode_value(&kind, value.ok_or(ModelError::Malformed)?)?;
        let field = Self {
            name: name.ok_or(ModelError::Malformed)?,
            kind,
            value,
            section,
            unknown,
        };
        field.check()?;
        Ok(field)
    }
}

pub(super) fn website_number(name: &str) -> Option<u32> {
    if name == WEBSITE_FIELD {
        return Some(0);
    }
    match name.strip_prefix("website")? {
        "" => Some(1),
        rest => rest
            .strip_prefix('-')?
            .parse()
            .ok()
            .filter(|number| *number > 0),
    }
}

fn decode_value(kind: &FieldKind, span: &[u8]) -> Result<Value, ModelError> {
    Ok(match kind {
        FieldKind::Boolean => Value::Flag(codec::whole(span, Reader::boolean)?),
        FieldKind::Attachment | FieldKind::Reference => Value::Id(
            codec::whole(span, Reader::bytes)?
                .try_into()
                .map_err(|_| ModelError::InvalidField)?,
        ),
        FieldKind::Unknown(_) => Value::Raw(Zeroizing::new(span.to_vec())),
        _ => Value::Text(Zeroizing::new(codec::whole(span, Reader::text)?.to_owned())),
    })
}

fn value_fits(kind: &FieldKind, value: &Value) -> bool {
    match (kind, value) {
        (FieldKind::Boolean, Value::Flag(_)) => true,
        (FieldKind::Attachment | FieldKind::Reference, Value::Id(_)) => true,
        (FieldKind::Unknown(_), Value::Raw(_)) => true,
        (FieldKind::Hidden | FieldKind::Multiline, Value::Text(text)) => is_multiline(text),
        (FieldKind::Text, Value::Text(text)) => is_line(text),
        (FieldKind::Url, Value::Text(text)) => is_line(text) && !has_whitespace(text),
        (FieldKind::Email, Value::Text(text)) => is_line(text) && is_email(text),
        (FieldKind::Phone, Value::Text(text)) => is_line(text) && is_phone(text),
        (FieldKind::Date, Value::Text(text)) => is_date(text),
        (FieldKind::Number, Value::Text(text)) => is_number(text),
        (FieldKind::Totp, Value::Text(text)) => obsidian_otp::OtpUri::parse(text).is_ok(),
        _ => false,
    }
}

fn is_line(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_LINE_LEN && !text.chars().any(char::is_control)
}

fn is_multiline(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_MULTILINE_LEN
        && !text
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
}

fn has_whitespace(text: &str) -> bool {
    text.chars().any(char::is_whitespace)
}

fn is_email(text: &str) -> bool {
    !has_whitespace(text)
        && text.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
}

fn is_phone(text: &str) -> bool {
    text.chars().any(|character| character.is_ascii_digit())
        && text
            .chars()
            .all(|character| character.is_ascii_digit() || "+-(). /#*x".contains(character))
}

fn is_number(text: &str) -> bool {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, "1"));
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    text.len() <= MAX_NUMBER_LEN && digits(whole) && digits(fraction)
}

pub fn date_of(seconds: i64) -> String {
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

pub fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let number = |range: std::ops::Range<usize>| {
        bytes[range.clone()]
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| text[range].parse::<u32>().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1 && (1..=days).contains(&day)
}
