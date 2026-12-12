use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::sha256;

use crate::PasskeyError;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const MAX_CHALLENGE_LEN: usize = 4096;
const LOCALHOST: &str = "localhost";

#[derive(Clone, Copy)]
pub enum ClientData<'a> {
    Web {
        challenge: &'a [u8],
        origin: &'a str,
        registrable_domain: Option<&'a str>,
        top_origin: Option<&'a str>,
    },
    AndroidApp {
        challenge: &'a [u8],
        certificate_sha256: &'a [u8; 32],
    },
    Hash(&'a [u8; 32]),
}

#[derive(Clone, Copy)]
pub(crate) enum Ceremony {
    Create,
    Get,
}

pub(crate) struct Collected {
    pub(crate) json: Option<String>,
    pub(crate) hash: [u8; 32],
}

impl ClientData<'_> {
    pub(crate) fn collect(
        &self,
        ceremony: Ceremony,
        rp_id: &str,
    ) -> Result<Collected, PasskeyError> {
        if !is_rp_id(rp_id) {
            return Err(PasskeyError::InvalidRequest);
        }
        let (challenge, origin, top_origin) = match *self {
            Self::Hash(hash) => {
                return Ok(Collected {
                    json: None,
                    hash: *hash,
                });
            }
            Self::Web {
                challenge,
                origin,
                registrable_domain,
                top_origin,
            } => {
                let host = web_host(origin).ok_or(PasskeyError::OriginNotAllowed)?;
                if !covers(rp_id, host, registrable_domain)
                    || top_origin.is_some_and(|top| web_host(top).is_none())
                {
                    return Err(PasskeyError::OriginNotAllowed);
                }
                (challenge, origin.to_owned(), top_origin)
            }
            Self::AndroidApp {
                challenge,
                certificate_sha256,
            } => {
                let hash = BASE64URL_NOPAD.encode(certificate_sha256);
                (challenge, format!("android:apk-key-hash:{hash}"), None)
            }
        };
        if challenge.is_empty() || challenge.len() > MAX_CHALLENGE_LEN {
            return Err(PasskeyError::InvalidRequest);
        }
        let kind = match ceremony {
            Ceremony::Create => "webauthn.create",
            Ceremony::Get => "webauthn.get",
        };
        let challenge = BASE64URL_NOPAD.encode(challenge);
        let cross_origin = top_origin.is_some();
        let top = top_origin.map_or_else(String::new, |top| format!(r#","topOrigin":"{top}""#));
        let json = format!(
            r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":{cross_origin}{top}}}"#
        );
        let hash = sha256(json.as_bytes());
        Ok(Collected {
            json: Some(json),
            hash,
        })
    }
}

pub fn is_rp_id(text: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && label
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
    };
    text.len() <= MAX_DOMAIN_LEN && text.split('.').all(label) && !ends_in_number(text)
}

fn ends_in_number(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn web_host(origin: &str) -> Option<&str> {
    let (scheme, rest) = origin.split_once("://")?;
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    let canonical = |port: &str| {
        port.parse::<u16>()
            .is_ok_and(|number| number.to_string() == port)
    };
    let secure = match scheme {
        "https" => true,
        "http" => is_within(host, LOCALHOST),
        _ => false,
    };
    (secure && is_rp_id(host) && port.is_none_or(canonical)).then_some(host)
}

fn covers(rp_id: &str, host: &str, registrable_domain: Option<&str>) -> bool {
    rp_id == host
        || registrable_domain.is_some_and(|registrable| {
            is_rp_id(registrable) && is_within(host, rp_id) && is_within(rp_id, registrable)
        })
}

fn is_within(name: &str, parent: &str) -> bool {
    name.strip_suffix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}
