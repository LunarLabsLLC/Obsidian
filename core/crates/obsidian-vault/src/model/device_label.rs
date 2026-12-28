use data_encoding::HEXLOWER;
use obsidian_model::{cleaned_display_text, is_date};
use obsidian_otp::is_invisible;

use crate::{DeviceId, VaultError};

pub(crate) const MAX_DEVICE_NAME_LEN: usize = 64;

pub(crate) const KEY_PREFIX: &str = "device.";
const NO_DATE: &str = "-";
const PADDED_STEP: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceLabel {
    pub name: Option<String>,
    pub added_on: Option<String>,
}

pub(crate) fn key(device: DeviceId) -> String {
    format!("{KEY_PREFIX}{}", HEXLOWER.encode(&device.0))
}

pub(crate) fn device_of(key: &str) -> Option<DeviceId> {
    let device = HEXLOWER.decode(key.strip_prefix(KEY_PREFIX)?.as_bytes());
    Some(DeviceId(device.ok()?.try_into().ok()?))
}

fn cleaned_name(name: &str) -> Option<String> {
    let visible: String = name
        .chars()
        .filter(|symbol| {
            !matches!(
                symbol,
                '\u{206A}'..='\u{206F}'
                    | '\u{2800}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            )
        })
        .collect();
    cleaned_display_text(&visible, MAX_DEVICE_NAME_LEN)
        .filter(|name| !name.chars().all(looks_blank))
}

fn looks_blank(symbol: char) -> bool {
    symbol.is_whitespace()
        || is_invisible(symbol)
        || matches!(
            symbol,
            '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D159}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0080}'..='\u{E0FFF}'
        )
}

impl DeviceLabel {
    pub(super) fn from_text(text: &str) -> Self {
        let (date, name) = text.split_once(' ').unwrap_or((text, ""));
        Self {
            name: cleaned_name(name),
            added_on: is_date(date).then(|| date.to_owned()),
        }
    }

    pub(crate) fn to_text(&self) -> Result<Option<String>, VaultError> {
        if self.added_on.as_deref().is_some_and(|date| !is_date(date)) {
            return Err(VaultError::InvalidField);
        }
        let name = match &self.name {
            Some(name) => cleaned_name(name).ok_or(VaultError::InvalidField)?,
            None if self.added_on.is_none() => return Ok(None),
            None => String::new(),
        };
        let mut text = format!("{} {name}", self.added_on.as_deref().unwrap_or(NO_DATE));
        let padded = text.len().next_multiple_of(PADDED_STEP);
        text.extend(std::iter::repeat_n(' ', padded - text.len()));
        Ok(Some(text))
    }
}
