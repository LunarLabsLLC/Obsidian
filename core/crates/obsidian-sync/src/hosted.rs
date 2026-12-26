use data_encoding::BASE64URL_NOPAD;
use obsidian_crypto::{CryptoError, random_bytes, sha256};
use percent_encoding::utf8_percent_encode;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::pairing_session::QUERY_VALUE;
use crate::{AccountIdentity, ServerInfo};

pub const HOSTED_SERVER: &str = "https://vault.lunarlabs.dev";
pub const HOSTED_RETURN_URL: &str = "https://portal.lunarlabs.dev/connect/obsidian/done";
pub const HOSTED_TOKEN_URL: &str = "https://gateway.lunarlabs.dev/v1/connect/obsidian/token";
const HOSTED_BROWSER_URL: &str = "https://portal.lunarlabs.dev/connect/obsidian";

const MAX_CODE_LEN: usize = 256;
const MAX_ERROR_LEN: usize = 64;
const MAX_TOKEN_LEN: usize = 2048;
const MAX_TOKEN_RESPONSE_LEN: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandoffError {
    #[error("the return address does not belong to this sign-in")]
    ForeignReturn,
    #[error("the sign-in was cancelled in the browser")]
    Cancelled,
    #[error("the account service refused the sign-in")]
    Refused,
    #[error("the account service is not available")]
    Unavailable,
}

pub struct Handoff {
    act: &'static str,
    verifier: Zeroizing<String>,
}

impl Handoff {
    pub fn start() -> Result<Self, CryptoError> {
        Self::acting("enter")
    }

    pub fn confirm() -> Result<Self, CryptoError> {
        Self::acting("confirm")
    }

    fn acting(act: &'static str) -> Result<Self, CryptoError> {
        let secret = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self {
            act,
            verifier: Zeroizing::new(BASE64URL_NOPAD.encode(&*secret)),
        })
    }

    pub fn browser_url(&self) -> String {
        format!(
            "{HOSTED_BROWSER_URL}?act={}&challenge={}&return={}",
            self.act,
            BASE64URL_NOPAD.encode(&sha256(self.verifier.as_bytes())),
            utf8_percent_encode(HOSTED_RETURN_URL, QUERY_VALUE)
        )
    }

    pub fn exchange(&self, returned: &str) -> Result<Zeroizing<Vec<u8>>, HandoffError> {
        let query = returned
            .strip_prefix(HOSTED_RETURN_URL)
            .and_then(|rest| rest.strip_prefix('?'))
            .ok_or(HandoffError::ForeignReturn)?;
        if let Some(error) = query.strip_prefix("error=") {
            return Err(match error {
                "access_denied" => HandoffError::Cancelled,
                _ if is_word(error, MAX_ERROR_LEN) => HandoffError::Refused,
                _ => HandoffError::ForeignReturn,
            });
        }
        let code = query
            .strip_prefix("code=")
            .filter(|code| is_word(code, MAX_CODE_LEN))
            .ok_or(HandoffError::ForeignReturn)?;
        let mut body = Zeroizing::new(Vec::with_capacity(MAX_CODE_LEN + 128));
        for part in [
            r#"{"code":""#,
            code,
            r#"","verifier":""#,
            &self.verifier,
            r#""}"#,
        ] {
            body.extend_from_slice(part.as_bytes());
        }
        Ok(body)
    }
}

pub fn accept_hosted_token(status: u16, body: &[u8]) -> Result<Zeroizing<String>, HandoffError> {
    #[derive(Deserialize)]
    struct Minted {
        token: String,
    }

    match status {
        200 => {}
        400 | 401 | 403 => return Err(HandoffError::Refused),
        _ => return Err(HandoffError::Unavailable),
    }
    if body.len() > MAX_TOKEN_RESPONSE_LEN {
        return Err(HandoffError::Unavailable);
    }
    serde_json::from_slice::<Minted>(body)
        .ok()
        .map(|minted| Zeroizing::new(minted.token))
        .filter(|token| {
            token.len() <= MAX_TOKEN_LEN
                && token.split_once('.').is_some_and(|(body, signature)| {
                    is_word(body, MAX_TOKEN_LEN) && is_word(signature, MAX_TOKEN_LEN)
                })
        })
        .ok_or(HandoffError::Unavailable)
}

pub fn is_foreign_hosted(server: &str, info: &ServerInfo) -> bool {
    info.identity == AccountIdentity::Hosted && server.trim_end_matches('/') != HOSTED_SERVER
}

fn is_word(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use static_assertions::assert_not_impl_any;

    use super::*;
    use crate::auth::{HostedSignInRequest, HostedSignInResponse, RegisterFinishResponse};

    assert_not_impl_any!(Handoff: std::fmt::Debug, Clone);
    assert_not_impl_any!(HostedSignInRequest: std::fmt::Debug);
    assert_not_impl_any!(HostedSignInResponse: std::fmt::Debug);
    assert_not_impl_any!(RegisterFinishResponse: std::fmt::Debug);

    fn returned(query: &str) -> String {
        format!("{HOSTED_RETURN_URL}?{query}")
    }

    #[test]
    fn the_browser_address_carries_only_the_challenge_of_a_fresh_verifier() {
        let handoff = Handoff::start().unwrap();
        let challenge = BASE64URL_NOPAD.encode(&sha256(handoff.verifier.as_bytes()));
        assert_eq!(
            handoff.browser_url(),
            format!(
                "https://portal.lunarlabs.dev/connect/obsidian?act=enter&challenge={challenge}\
                 &return=https%3A%2F%2Fportal.lunarlabs.dev%2Fconnect%2Fobsidian%2Fdone"
            )
        );
        assert!(
            Handoff::confirm().unwrap().browser_url().starts_with(
                "https://portal.lunarlabs.dev/connect/obsidian?act=confirm&challenge="
            )
        );
        assert_eq!(handoff.verifier.len(), 43);
        assert!(!handoff.browser_url().contains(handoff.verifier.as_str()));
        assert_ne!(
            handoff.browser_url(),
            Handoff::start().unwrap().browser_url()
        );
    }

    #[test]
    fn the_exchange_sends_the_code_with_the_verifier_of_the_same_attempt() {
        let handoff = Handoff::start().unwrap();
        let body = handoff.exchange(&returned("code=abc_DEF-123")).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "code": "abc_DEF-123", "verifier": handoff.verifier.as_str() })
        );
    }

    #[test]
    fn only_the_exact_return_address_is_read() {
        let handoff = Handoff::start().unwrap();
        let long = "a".repeat(MAX_CODE_LEN + 1);
        for address in [
            String::new(),
            HOSTED_RETURN_URL.to_owned(),
            returned(""),
            returned("code="),
            returned(&format!("code={long}")),
            returned("code=a&code=b"),
            returned("code=a&next=b"),
            returned("next=b&code=a"),
            returned("code=a#fragment"),
            returned("code=a%22"),
            returned("code=a\""),
            returned("error="),
            returned("error=access_denied&code=a"),
            format!("{HOSTED_RETURN_URL}/?code=a"),
            "http://portal.lunarlabs.dev/connect/obsidian/done?code=a".to_owned(),
            "https://portal.lunarlabs.dev.evil.example/connect/obsidian/done?code=a".to_owned(),
            "https://a@portal.lunarlabs.dev/connect/obsidian/done?code=a".to_owned(),
            "https://portal.lunarlabs.dev:443/connect/obsidian/done?code=a".to_owned(),
            "https://portal.lunarlabs.dev/connect/astra/done?code=a".to_owned(),
            "https://portal.scala.gg/connect/obsidian/done?code=a".to_owned(),
            "obsidian://connect/obsidian/done?code=a".to_owned(),
        ] {
            assert_eq!(
                handoff.exchange(&address).err(),
                Some(HandoffError::ForeignReturn),
                "{address}"
            );
        }
        assert_eq!(
            handoff.exchange(&returned("error=access_denied")).err(),
            Some(HandoffError::Cancelled)
        );
        assert_eq!(
            handoff.exchange(&returned("error=server_error")).err(),
            Some(HandoffError::Refused)
        );
    }

    #[test]
    fn token_answers_map_to_what_the_person_can_do() {
        let minted =
            br#"{"token":"Ym9keQ.c2ln","expiresAt":"2026-12-25T00:00:00.000Z","expiresIn":300}"#;
        assert_eq!(
            accept_hosted_token(200, minted).unwrap().as_str(),
            "Ym9keQ.c2ln"
        );
        for (status, body, error) in [
            (
                400,
                &br#"{"error":"invalid_grant"}"#[..],
                HandoffError::Refused,
            ),
            (
                403,
                br#"{"error":"account_deleting"}"#,
                HandoffError::Refused,
            ),
            (
                404,
                br#"{"error":"obsidian_disabled"}"#,
                HandoffError::Unavailable,
            ),
            (
                429,
                br#"{"error":"rate_limited"}"#,
                HandoffError::Unavailable,
            ),
            (502, b"", HandoffError::Unavailable),
            (200, b"<html>", HandoffError::Unavailable),
            (200, br#"{"token":"one-part"}"#, HandoffError::Unavailable),
            (200, br#"{"token":"a.b.c"}"#, HandoffError::Unavailable),
            (200, br#"{"token":"a. "}"#, HandoffError::Unavailable),
        ] {
            assert_eq!(
                accept_hosted_token(status, body).err(),
                Some(error),
                "{status}"
            );
        }
        let oversized = [b" ".repeat(MAX_TOKEN_RESPONSE_LEN), minted.to_vec()].concat();
        assert_eq!(
            accept_hosted_token(200, &oversized).err(),
            Some(HandoffError::Unavailable)
        );
    }
}
