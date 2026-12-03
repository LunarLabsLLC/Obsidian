use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::{Algorithm, Digits, Period, Secret};

pub const MAX_URI_LEN: usize = 4096;
pub const MAX_TEXT_LEN: usize = 256;

const SCHEME: &str = "otpauth://";
const KNOWN_PARAMETERS: [&str; 6] = [
    "secret",
    "issuer",
    "algorithm",
    "digits",
    "period",
    "counter",
];
const MAX_SERIALIZED_LEN: usize = SCHEME.len()
    + "hotp/".len()
    + 3 * 3 * MAX_TEXT_LEN
    + ":?secret=&issuer=&algorithm=SHA512&digits=10&counter=".len()
    + Secret::MAX_LEN.div_ceil(5) * 8
    + u64::MAX.ilog10() as usize
    + 1;
const _: () = assert!(MAX_SERIALIZED_LEN <= MAX_URI_LEN);
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    #[error("URI exceeds the length limit")]
    TooLong,
    #[error("URI contains characters outside printable ASCII")]
    InvalidCharacter,
    #[error("URI scheme is not otpauth")]
    InvalidScheme,
    #[error("OTP type is not totp or hotp")]
    InvalidType,
    #[error("URI has no parameters")]
    MissingQuery,
    #[error("URI contains invalid percent-encoding or UTF-8")]
    InvalidEncoding,
    #[error("account name is missing")]
    MissingAccount,
    #[error("issuer or account name is invalid")]
    InvalidText,
    #[error("issuer parameter and label prefix differ")]
    IssuerMismatch,
    #[error("a parameter appears more than once")]
    DuplicateParameter,
    #[error("a parameter name differs from a known name only by case or encoding")]
    AmbiguousParameter,
    #[error("a parameter does not apply to this OTP type")]
    ParameterNotAllowed,
    #[error("secret parameter is missing")]
    MissingSecret,
    #[error("secret is invalid")]
    InvalidSecret,
    #[error("algorithm is not supported")]
    InvalidAlgorithm,
    #[error("digits value is outside the accepted range")]
    InvalidDigits,
    #[error("period value is outside the accepted range")]
    InvalidPeriod,
    #[error("counter parameter is missing")]
    MissingCounter,
    #[error("counter value is invalid")]
    InvalidCounter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpKind {
    Totp { period: Period },
    Hotp { counter: u64 },
}

#[derive(PartialEq, Eq)]
pub struct OtpUri {
    kind: OtpKind,
    secret: Secret,
    algorithm: Algorithm,
    digits: Digits,
    issuer: Option<String>,
    account: String,
}

impl OtpUri {
    pub fn new(
        kind: OtpKind,
        secret: Secret,
        algorithm: Algorithm,
        digits: Digits,
        issuer: Option<String>,
        account: String,
    ) -> Result<Self, UriError> {
        if account.is_empty() {
            return Err(UriError::MissingAccount);
        }
        if !is_valid_text(&account) || !issuer.as_deref().is_none_or(is_valid_text) {
            return Err(UriError::InvalidText);
        }
        Ok(Self {
            kind,
            secret,
            algorithm,
            digits,
            issuer: issuer.filter(|issuer| !issuer.is_empty()),
            account,
        })
    }

    pub fn parse(input: &str) -> Result<Self, UriError> {
        if input.len() > MAX_URI_LEN {
            return Err(UriError::TooLong);
        }
        if !input.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(UriError::InvalidCharacter);
        }
        let rest = input
            .get(..SCHEME.len())
            .filter(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
            .map(|_| &input[SCHEME.len()..])
            .ok_or(UriError::InvalidScheme)?;
        if rest.contains('#') {
            return Err(UriError::InvalidCharacter);
        }
        let (path, query) = rest.split_once('?').ok_or(UriError::MissingQuery)?;
        let (kind_name, label) = path.split_once('/').ok_or(UriError::InvalidType)?;
        let is_totp = if kind_name.eq_ignore_ascii_case("totp") {
            true
        } else if kind_name.eq_ignore_ascii_case("hotp") {
            false
        } else {
            return Err(UriError::InvalidType);
        };

        let label = decode(label)?;
        let (prefix, account) = match label.split_once(':') {
            Some((prefix, account)) => (Some(prefix.trim().to_owned()), account.trim()),
            None => (None, label.trim()),
        };

        let parameters = Parameters::parse(query)?;
        let issuer = match (parameters.issuer, prefix) {
            (Some(issuer), Some(prefix)) if !same_issuer(&issuer, &prefix) => {
                return Err(UriError::IssuerMismatch);
            }
            (Some(issuer), _) => Some(issuer),
            (None, prefix) => prefix,
        };
        let secret = Secret::from_base32(&parameters.secret.ok_or(UriError::MissingSecret)?)
            .map_err(|_| UriError::InvalidSecret)?;
        let algorithm = match parameters.algorithm {
            Some(name) => Algorithm::from_name(&name).ok_or(UriError::InvalidAlgorithm)?,
            None => Algorithm::default(),
        };
        let digits = match parameters.digits {
            Some(value) => number::<u8>(&value, 2)
                .and_then(Digits::new)
                .ok_or(UriError::InvalidDigits)?,
            None => Digits::default(),
        };
        let kind = if is_totp {
            if parameters.counter.is_some() {
                return Err(UriError::ParameterNotAllowed);
            }
            let period = match parameters.period {
                Some(value) => number::<u32>(&value, 10)
                    .and_then(Period::new)
                    .ok_or(UriError::InvalidPeriod)?,
                None => Period::default(),
            };
            OtpKind::Totp { period }
        } else {
            if parameters.period.is_some() {
                return Err(UriError::ParameterNotAllowed);
            }
            let counter = parameters.counter.ok_or(UriError::MissingCounter)?;
            OtpKind::Hotp {
                counter: number::<u64>(&counter, 20).ok_or(UriError::InvalidCounter)?,
            }
        };
        Self::new(kind, secret, algorithm, digits, issuer, account.to_owned())
    }

    pub fn to_uri(&self) -> Zeroizing<String> {
        let mut uri = Zeroizing::new(String::with_capacity(MAX_SERIALIZED_LEN));
        let capacity = uri.capacity();
        uri.push_str(SCHEME);
        uri.push_str(match self.kind {
            OtpKind::Totp { .. } => "totp/",
            OtpKind::Hotp { .. } => "hotp/",
        });
        if let Some(issuer) = &self.issuer {
            uri.push_str(&encode(issuer));
            uri.push(':');
        }
        uri.push_str(&encode(&self.account));
        uri.push_str("?secret=");
        uri.push_str(&self.secret.to_base32());
        if let Some(issuer) = &self.issuer {
            uri.push_str("&issuer=");
            uri.push_str(&encode(issuer));
        }
        uri.push_str("&algorithm=");
        uri.push_str(self.algorithm.name());
        uri.push_str("&digits=");
        uri.push_str(&self.digits.get().to_string());
        match self.kind {
            OtpKind::Totp { period } => {
                uri.push_str("&period=");
                uri.push_str(&period.seconds().to_string());
            }
            OtpKind::Hotp { counter } => {
                uri.push_str("&counter=");
                uri.push_str(&counter.to_string());
            }
        }
        debug_assert_eq!(uri.capacity(), capacity);
        uri
    }

    pub fn kind(&self) -> OtpKind {
        self.kind
    }

    pub fn secret(&self) -> &Secret {
        &self.secret
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn digits(&self) -> Digits {
        self.digits
    }

    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    pub fn account(&self) -> &str {
        &self.account
    }
}

#[derive(Default)]
struct Parameters {
    secret: Option<Zeroizing<String>>,
    issuer: Option<String>,
    algorithm: Option<String>,
    digits: Option<String>,
    period: Option<String>,
    counter: Option<String>,
}

impl Parameters {
    fn parse(query: &str) -> Result<Self, UriError> {
        let mut parameters = Self::default();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let slot = match name {
                "issuer" => &mut parameters.issuer,
                "algorithm" => &mut parameters.algorithm,
                "digits" => &mut parameters.digits,
                "period" => &mut parameters.period,
                "counter" => &mut parameters.counter,
                "secret" => {
                    if parameters.secret.is_some() {
                        return Err(UriError::DuplicateParameter);
                    }
                    parameters.secret = Some(Zeroizing::new(decode(value)?));
                    continue;
                }
                _ => {
                    if KNOWN_PARAMETERS.contains(&decode(name)?.to_lowercase().as_str()) {
                        return Err(UriError::AmbiguousParameter);
                    }
                    decode(value)?;
                    continue;
                }
            };
            if slot.is_some() {
                return Err(UriError::DuplicateParameter);
            }
            *slot = Some(decode(value)?.trim().to_owned());
        }
        Ok(parameters)
    }
}

fn decode(text: &str) -> Result<String, UriError> {
    let bytes = text.as_bytes();
    let well_formed = bytes.iter().enumerate().all(|(index, &byte)| {
        byte != b'%'
            || (bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit))
    });
    if !well_formed {
        return Err(UriError::InvalidEncoding);
    }
    String::from_utf8(percent_decoded(text)).map_err(|error| {
        drop(Zeroizing::new(error.into_bytes()));
        UriError::InvalidEncoding
    })
}

fn percent_decoded(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    bytes.extend(percent_decode_str(text));
    bytes
}

fn same_issuer(parameter: &str, prefix: &str) -> bool {
    let normalized = |text: &str| text.trim().to_lowercase();
    let prefix = normalized(prefix);
    normalized(parameter) == prefix || normalized(&parameter.replace('+', " ")) == prefix
}

fn encode(text: &str) -> String {
    utf8_percent_encode(text, UNRESERVED).to_string()
}

fn number<T: std::str::FromStr>(text: &str, max_len: usize) -> Option<T> {
    (!text.is_empty() && text.len() <= max_len && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn is_valid_text(text: &str) -> bool {
    text.len() <= MAX_TEXT_LEN
        && text.trim() == text
        && !text.contains(':')
        && !text
            .chars()
            .any(|character| character.is_control() || is_invisible(character))
}

pub fn is_invisible(character: char) -> bool {
    is_joiner(character)
        || matches!(
            character,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{180E}'
                | '\u{200B}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
        )
}

pub fn is_joiner(character: char) -> bool {
    matches!(character, '\u{200C}' | '\u{200D}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_fills_a_buffer_sized_for_the_input_without_reallocating() {
        for text in [
            "",
            "abc",
            "%41%42",
            "a%C3%BCb",
            "%FF%FE",
            "%E6%97%A5%E6%9C%AC",
        ] {
            let bytes = percent_decoded(text);
            assert_eq!(bytes.capacity(), text.len(), "{text}");
            assert!(bytes.len() <= text.len());
        }
        assert_eq!(percent_decoded("a%C3%BCb"), "a\u{fc}b".as_bytes());
    }

    #[test]
    fn invalid_utf8_after_decoding_is_an_encoding_error() {
        assert_eq!(decode("%FF").err(), Some(UriError::InvalidEncoding));
        assert_eq!(decode("%C3").err(), Some(UriError::InvalidEncoding));
        assert_eq!(decode("ok%20").unwrap(), "ok ");
    }
}
