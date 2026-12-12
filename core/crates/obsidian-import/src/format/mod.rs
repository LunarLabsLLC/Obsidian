mod bitwarden;
pub(crate) mod bounded;
mod dashlane;
mod kdbx;
mod lenient;
mod onepux;
mod proton_authenticator;
mod proton_pass;
mod table;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::{Import, ImportError, MAX_DATA_LEN, MAX_FOREIGN_LEN, export};

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const PGP_ARMOR: &str = "-----BEGIN PGP MESSAGE-----";
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
const CBOR_MAPS: std::ops::RangeInclusive<u8> = 0xA0..=0xBF;

#[derive(Deserialize)]
struct Probe {
    #[serde(rename = "passwordProtected")]
    password_protected: Option<bool>,
    encrypted: Option<IgnoredAny>,
    items: Option<IgnoredAny>,
    vaults: Option<IgnoredAny>,
    entries: Option<IgnoredAny>,
    salt: Option<IgnoredAny>,
    content: Option<IgnoredAny>,
}

pub fn parse(file: &[u8], password: Option<&[u8]>) -> Result<Import, ImportError> {
    if file.first().is_some_and(|byte| CBOR_MAPS.contains(byte)) {
        return export::open(file, password);
    }
    if file.len() > MAX_FOREIGN_LEN {
        return Err(ImportError::TooLarge);
    }
    if kdbx::detects(file) {
        return kdbx::parse(file, password);
    }
    if file.starts_with(ZIP_MAGIC) {
        return match proton_pass::parse_zip(file) {
            Err(ImportError::UnknownFormat) => match onepux::parse_zip(file) {
                Err(ImportError::UnknownFormat) => dashlane::parse_zip(file),
                parsed => parsed,
            },
            parsed => parsed,
        };
    }
    let text = text(file)?;
    let start = text.trim_start();
    if start.starts_with(PGP_ARMOR) {
        return Err(ImportError::EncryptedUnsupported);
    }
    if start.starts_with('{') {
        return parse_json(text, password);
    }
    if dashlane::detects(text) {
        return dashlane::parse_csv(text);
    }
    table::parse(text)
}

pub fn needs_password(file: &[u8]) -> bool {
    if file.first().is_some_and(|byte| CBOR_MAPS.contains(byte)) {
        return export::decode_envelope(file).is_ok();
    }
    if file.len() > MAX_FOREIGN_LEN {
        return false;
    }
    if kdbx::detects(file) {
        return true;
    }
    let Ok(text) = text(file) else {
        return false;
    };
    if !text.trim_start().starts_with('{') {
        return false;
    }
    matches!(
        serde_json::from_str::<Probe>(text),
        Ok(Probe {
            password_protected: Some(true),
            ..
        }) | Ok(Probe {
            vaults: None,
            items: None,
            entries: None,
            salt: Some(_),
            content: Some(_),
            ..
        })
    )
}

pub(crate) fn text(data: &[u8]) -> Result<&str, ImportError> {
    if data.len() > MAX_DATA_LEN {
        return Err(ImportError::TooLarge);
    }
    let data = data.strip_prefix(UTF8_BOM).unwrap_or(data);
    std::str::from_utf8(data).map_err(|_| ImportError::UnknownFormat)
}

fn parse_json(text: &str, password: Option<&[u8]>) -> Result<Import, ImportError> {
    let probe: Probe = serde_json::from_str(text).map_err(json_error)?;
    match probe {
        Probe {
            vaults: Some(_), ..
        } => proton_pass::parse_json(text),
        Probe {
            encrypted: Some(_), ..
        }
        | Probe { items: Some(_), .. } => bitwarden::parse_json(text, password),
        Probe {
            entries: Some(_), ..
        } => proton_authenticator::parse_json(text),
        Probe {
            salt: Some(_),
            content: Some(_),
            ..
        } => proton_authenticator::parse_encrypted(text, password),
        _ => Err(ImportError::UnknownFormat),
    }
}

fn json_error(error: serde_json::Error) -> ImportError {
    if error.to_string().starts_with(bounded::TOO_MANY) {
        ImportError::TooManyItems
    } else {
        ImportError::Malformed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_hostile_inputs_fail_closed() {
        assert_eq!(parse(b"", None).err(), Some(ImportError::UnknownFormat));
        assert_eq!(parse(b"\xA1", None).err(), Some(ImportError::Malformed));
        assert_eq!(parse(b"{}", None).err(), Some(ImportError::UnknownFormat));
        assert_eq!(parse(b"{", None).err(), Some(ImportError::Malformed));
        assert_eq!(
            parse(b"\xFF\xFE", None).err(),
            Some(ImportError::UnknownFormat)
        );
        assert_eq!(
            parse(&vec![b' '; MAX_FOREIGN_LEN + 1], None).err(),
            Some(ImportError::TooLarge)
        );
        assert_eq!(
            parse(&vec![b' '; MAX_DATA_LEN + 1], None).err(),
            Some(ImportError::TooLarge)
        );
        let deep = format!(
            "{{\"items\":{}{}}}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert_eq!(
            parse(deep.as_bytes(), None).err(),
            Some(ImportError::Malformed)
        );
        assert_eq!(
            parse(b"-----BEGIN PGP MESSAGE-----\n\nwy4E\n", None).err(),
            Some(ImportError::EncryptedUnsupported)
        );
    }

    #[test]
    fn item_lists_are_capped_while_parsing() {
        let items = vec![r#"{"type":2}"#; crate::MAX_ITEMS + 1].join(",");
        let file = format!("{{\"encrypted\":false,\"items\":[{items}]}}");
        assert_eq!(
            parse(file.as_bytes(), None).err(),
            Some(ImportError::TooManyItems)
        );
    }
}
