use std::time::Duration;

use obsidian_sync::HttpMethod;
use obsidian_sync::auth::ErrorBody;
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{HttpRequest, HttpResponse, SessionError, Transport};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::CliError;

const MAX_PRINTED_CODE_LEN: usize = 32;

const MAX_RESPONSE_LEN: u64 = 8 * 1024 * 1024;
const MAX_AUTH_RESPONSE_LEN: usize = 64 * 1024;
const CBOR: &str = "application/cbor";

pub const CLI_USER_AGENT: &str = "obsidian-cli";

pub struct Http {
    agent: ureq::Agent,
    pub server: String,
}

impl Http {
    pub fn new(server: &str) -> Result<Self, CliError> {
        Self::named(server, CLI_USER_AGENT)
    }

    pub fn named(server: &str, user_agent: &str) -> Result<Self, CliError> {
        let server = server.trim_end_matches('/').to_owned();
        obsidian_sync::validate_server_url(&server).map_err(|_| {
            CliError::Invalid(
                "the server address must start with https:// (http:// only for 127.0.0.1 or localhost)"
                    .to_owned(),
            )
        })?;
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent(user_agent)
            .build()
            .into();
        Ok(Self { agent, server })
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server)
    }

    pub fn post_raw<B: Serialize>(&self, path: &str, body: &B) -> Result<HttpResponse, CliError> {
        self.exchange(HttpRequest {
            method: HttpMethod::Post,
            url: self.url(path),
            headers: vec![("content-type", CBOR.to_owned())],
            body: encode(body),
        })
    }

    pub fn decode<R: Serialize + DeserializeOwned>(
        &self,
        response: &HttpResponse,
    ) -> Result<R, CliError> {
        if !(200..300).contains(&response.status) {
            return Err(refusal(response));
        }
        decode_canonical(&response.body, MAX_AUTH_RESPONSE_LEN)
            .map_err(|_| CliError::Server("the server sent a malformed reply".to_owned()))
    }

    pub fn post<B: Serialize, R: Serialize + DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, CliError> {
        self.decode(&self.post_raw(path, body)?)
    }

    pub fn post_empty<B: Serialize>(&self, path: &str, body: &B) -> Result<(), CliError> {
        let response = self.post_raw(path, body)?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(refusal(&response))
        }
    }

    pub fn get(&self, path: &str) -> Result<HttpResponse, CliError> {
        self.exchange(HttpRequest {
            method: HttpMethod::Get,
            url: self.url(path),
            headers: Vec::new(),
            body: Vec::new(),
        })
    }

    pub fn exchange(&self, request: HttpRequest) -> Result<HttpResponse, CliError> {
        let unreachable = |error: ureq::Error| {
            CliError::Unreachable(format!("cannot reach {}: {error}", self.server))
        };
        let response = match request.method {
            HttpMethod::Get => {
                let mut call = self.agent.get(&request.url);
                for (name, value) in &request.headers {
                    call = call.header(*name, value);
                }
                call.call()
            }
            method => {
                let mut call = match method {
                    HttpMethod::Delete => self.agent.delete(&request.url).force_send_body(),
                    HttpMethod::Put => self.agent.put(&request.url),
                    _ => self.agent.post(&request.url),
                };
                for (name, value) in &request.headers {
                    call = call.header(*name, value);
                }
                call.send(&request.body[..])
            }
        }
        .map_err(unreachable)?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .with_config()
            .limit(MAX_RESPONSE_LEN)
            .read_to_vec()
            .map_err(unreachable)?;
        Ok(HttpResponse { status, body })
    }
}

impl Transport for &Http {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        self.exchange(request)
            .map_err(|_| SessionError::Unreachable)
    }
}

pub fn refusal(response: &HttpResponse) -> CliError {
    let code = decode_canonical::<ErrorBody>(&response.body, MAX_AUTH_RESPONSE_LEN)
        .map(|body| body.error)
        .or_else(|_| {
            obsidian_sync::SyncErrorBody::from_cbor(&response.body)
                .map(|body| body.error.as_str().to_owned())
        })
        .unwrap_or_default();
    let why = match code.as_str() {
        "unauthorized" => return CliError::WrongCredentials,
        "conflict" => "the request conflicts with what the server already has",
        "signup-closed" => "it does not accept new accounts",
        "rate-limited" => "too many attempts; wait a minute and try again",
        "quota-exceeded" => "the account storage quota is used up",
        "too-large" => "the file is larger than this server accepts",
        _ => "",
    };
    if why.is_empty() {
        let printable = !code.is_empty()
            && code.len() <= MAX_PRINTED_CODE_LEN
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if printable {
            CliError::Server(format!(
                "the server refused the request ({} {code})",
                response.status
            ))
        } else {
            CliError::Server(format!(
                "the server refused the request ({})",
                response.status
            ))
        }
    } else {
        CliError::Server(format!("the server refused: {why}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused_with(error: &str) -> String {
        let body = encode(&ErrorBody {
            error: error.to_owned(),
        });
        refusal(&HttpResponse { status: 400, body }).to_string()
    }

    #[test]
    fn a_server_error_text_with_control_characters_is_not_printed() {
        let message = refused_with("x\u{1b}]0;PWNED\u{7}\u{1b}[2K\robsidian: signed in");
        assert!(message.chars().all(|character| !character.is_control()));
        assert!(!message.contains("PWNED"));
        assert!(message.contains("400"));
    }

    #[test]
    fn a_short_server_error_code_is_still_printed() {
        assert!(refused_with("bad-request-7").contains("400 bad-request-7"));
    }
}
