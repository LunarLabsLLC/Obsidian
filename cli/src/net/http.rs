use obsidian_http::{HttpClient, HttpError, ProxyMode};
use obsidian_sync::HttpMethod;
use obsidian_sync::auth::ErrorBody;
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{HttpRequest, HttpResponse, SessionError, Transport};
use obsidian_vault::VaultStore;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::CliError;

const MAX_PRINTED_CODE_LEN: usize = 32;

const MAX_AUTH_RESPONSE_LEN: usize = 64 * 1024;
const CBOR: &str = "application/cbor";

pub const CLI_USER_AGENT: &str = "obsidian-cli";

pub struct VaultLink<'a>(Option<&'a str>);

impl<'a> VaultLink<'a> {
    pub fn of(store: &'a VaultStore) -> Self {
        Self(store.linked_server())
    }
}

pub struct Http {
    client: HttpClient,
    pub server: String,
}

impl Http {
    pub fn new(server: &str) -> Result<Self, CliError> {
        Self::named(server, CLI_USER_AGENT)
    }

    pub fn named(server: &str, user_agent: &str) -> Result<Self, CliError> {
        Ok(Self {
            client: HttpClient::new(user_agent),
            server: checked_server(server)?,
        })
    }

    pub fn breach(server: &str, user_agent: &str, link: VaultLink<'_>) -> Result<Self, CliError> {
        let server = checked_server(server)?;
        Ok(Self {
            client: HttpClient::breach(&server, user_agent, link.0, ProxyMode::Environment),
            server,
        })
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
        self.client.exchange(request).map_err(|error| match error {
            HttpError::Refused => CliError::AddressHere(self.server.clone()),
            HttpError::Transport(error) => {
                CliError::Unreachable(format!("cannot reach {}: {error}", self.server))
            }
        })
    }
}

fn checked_server(server: &str) -> Result<String, CliError> {
    let server = server.trim_end_matches('/').to_owned();
    obsidian_sync::validate_server_url(&server).map_err(|_| {
        CliError::Invalid(
            "the server address must start with https:// (http:// only for 127.0.0.1 or localhost)"
                .to_owned(),
        )
    })?;
    Ok(server)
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
        "maintenance" => "it is in maintenance and accepts changes again when it ends",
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
    use std::io::{Read, Write};
    use std::net::{TcpListener, ToSocketAddrs};
    use std::time::Duration;

    use obsidian_security::MAX_RANGE_RESPONSE_LEN;

    use super::*;

    fn streaming(length: usize) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let serving = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut sink = [0; 1024];
            let _ = stream.read(&mut sink);
            let _ = stream.write_all(
                format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n").as_bytes(),
            );
            let chunk = vec![b'0'; 64 * 1024];
            let mut sent = 0;
            while sent < length {
                let want = chunk.len().min(length - sent);
                if stream.write_all(&chunk[..want]).is_err() {
                    break;
                }
                sent += want;
            }
        });
        (url, serving)
    }

    fn read_from(http: &Http, url: &str) -> Result<HttpResponse, CliError> {
        http.exchange(HttpRequest {
            method: HttpMethod::Get,
            url: format!("{url}/range/5BAA6"),
            headers: Vec::new(),
            body: Vec::new(),
        })
    }

    fn breach_to(url: &str, link: VaultLink<'_>) -> Result<HttpResponse, CliError> {
        read_from(&Http::breach(url, CLI_USER_AGENT, link).unwrap(), url)
    }

    fn named_localhost() -> (String, TcpListener) {
        let first = "localhost:0".to_socket_addrs().unwrap().next().unwrap();
        let listener = TcpListener::bind(first).unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        (url, listener)
    }

    #[test]
    fn a_range_lookup_stops_reading_at_the_range_limit() {
        let oversized = MAX_RANGE_RESPONSE_LEN + 1;
        let (url, sent) = streaming(oversized);
        let refused = read_from(
            &Http::breach(&url, CLI_USER_AGENT, VaultLink(None)).unwrap(),
            &url,
        )
        .unwrap_err();
        assert!(
            refused.to_string().contains("larger than request limit"),
            "{refused}"
        );
        sent.join().unwrap();

        let (url, sent) = streaming(oversized);
        let allowed = read_from(&Http::new(&url).unwrap(), &url).unwrap();
        assert_eq!(allowed.body.len(), oversized);
        sent.join().unwrap();
    }

    #[test]
    fn a_range_source_whose_name_points_here_is_refused_and_no_request_is_sent() {
        let (url, listener) = named_localhost();
        listener.set_nonblocking(true).unwrap();
        let refused = breach_to(&url, VaultLink(Some("https://vault.example"))).unwrap_err();
        assert_eq!(
            refused.to_string(),
            format!("{url} resolves to an address on this computer; no request was sent to it")
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn a_range_source_whose_name_points_here_is_reached_when_the_server_is_here_too() {
        for linked in [None, Some("http://127.0.0.1:9"), Some("http://localhost:9")] {
            let link = VaultLink(linked);
            let (url, listener) = named_localhost();
            let serving = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut sink = [0; 1024];
                let _ = stream.read(&mut sink);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi")
                    .unwrap();
            });
            let answer = breach_to(&url, link).unwrap();
            assert_eq!(answer.status, 200);
            assert_eq!(answer.body, b"hi");
            serving.join().unwrap();
        }
    }

    const PROXY_CHILD: &str = "OBSIDIAN_TEST_PROXY_CHILD";
    const PROXY_TEST: &str =
        "net::http::tests::a_lookup_goes_through_the_environment_proxy_on_this_computer";

    #[test]
    fn a_lookup_goes_through_the_environment_proxy_on_this_computer() {
        if std::env::var_os(PROXY_CHILD).is_some() {
            let http = Http::breach(
                "https://breach.example",
                CLI_USER_AGENT,
                VaultLink(Some("https://vault.example")),
            )
            .unwrap();
            let error = read_from(&http, "https://breach.example").unwrap_err();
            assert!(
                !error
                    .to_string()
                    .contains("resolves to an address on this computer"),
                "{error}"
            );
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let reached = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            while std::time::Instant::now() < deadline {
                if listener.accept().is_ok() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        });
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([PROXY_TEST, "--exact", "--nocapture"])
            .env(PROXY_CHILD, "1")
            .env("ALL_PROXY", &proxy)
            .env("NO_PROXY", "")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(reached.join().unwrap());
    }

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
