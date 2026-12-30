use std::time::Duration;

use obsidian_http::{HttpClient, HttpError, ProxyMode};
use obsidian_sync::auth::ErrorBody;
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{HttpRequest, HttpResponse, Session, SessionError, Transport};
use obsidian_sync::{HttpMethod, SyncErrorCode};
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

    pub fn within(server: &str, timeout: Duration) -> Result<Self, CliError> {
        Ok(Self {
            client: HttpClient::within(CLI_USER_AGENT, timeout),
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

    pub fn proxy_refused(&self) -> bool {
        self.client.proxy_refused()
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

    pub fn require_current_server(&self) -> Result<(), CliError> {
        if outdated(&self.get("/v1/account/deletion")?) {
            return Err(CliError::ServerOutdated);
        }
        Ok(())
    }

    pub fn exchange(&self, request: HttpRequest) -> Result<HttpResponse, CliError> {
        self.client.exchange(request).map_err(|error| match error {
            HttpError::Refused => CliError::AddressHere(self.server.clone()),
            HttpError::ProxyRefused => CliError::ProxyRefused(self.server.clone()),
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

pub struct Wire<'a> {
    http: &'a Http,
    live: &'a dyn Fn() -> bool,
    failure: Option<CliError>,
}

impl Transport for Wire<'_> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        let sent = if (self.live)() {
            self.http.exchange(request)
        } else {
            Err(CliError::Invalid("the vault is locked".to_owned()))
        };
        sent.map_err(|error| {
            self.failure = Some(error);
            SessionError::Unreachable
        })
    }
}

pub fn over(http: &Http) -> Session<Wire<'_>> {
    over_while(http, &|| true)
}

pub fn over_while<'a>(http: &'a Http, live: &'a dyn Fn() -> bool) -> Session<Wire<'a>> {
    Session::new(Wire {
        http,
        live,
        failure: None,
    })
}

pub fn failed(session: &mut Session<Wire<'_>>, error: SessionError) -> CliError {
    match error {
        SessionError::Unreachable => session
            .transport
            .failure
            .take()
            .unwrap_or_else(|| error.into()),
        SessionError::Refused { status: 401, .. }
        | SessionError::Refused {
            code: Some(SyncErrorCode::AccountGone),
            ..
        } => error.into(),
        SessionError::Refused { status, code } => {
            refused(status, code.as_ref().map_or("", SyncErrorCode::as_str))
        }
        error => error.into(),
    }
}

impl Transport for &Http {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        self.exchange(request)
            .map_err(|_| SessionError::Unreachable)
    }
}

fn refusal_code(response: &HttpResponse) -> String {
    decode_canonical::<ErrorBody>(&response.body, MAX_AUTH_RESPONSE_LEN)
        .map(|body| body.error)
        .or_else(|_| {
            obsidian_sync::SyncErrorBody::from_cbor(&response.body)
                .map(|body| body.error.as_str().to_owned())
        })
        .unwrap_or_default()
}

pub fn outdated(response: &HttpResponse) -> bool {
    response.status == 404 && refusal_code(response) == "not-found"
}

pub fn refusal(response: &HttpResponse) -> CliError {
    refused(response.status, &refusal_code(response))
}

pub fn refused(status: u16, code: &str) -> CliError {
    let why = match code {
        "unauthorized" => return CliError::WrongCredentials,
        "account-blocked" if status == 403 => return CliError::AccountBlocked,
        "conflict" => "the request conflicts with what the server already has",
        "signup-closed" => "it does not accept new accounts",
        "rate-limited" => "too many attempts; wait a minute and try again",
        "quota-exceeded" => "the account storage quota is used up",
        "too-large" => "the file is larger than this server accepts",
        "busy" => "it is busy; try again in a moment",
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
            CliError::Server(format!("the server refused the request ({status} {code})"))
        } else {
            CliError::Server(format!("the server refused the request ({status})"))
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
    const SYNTHETIC_SOURCE: &str = "https://breach.invalid";

    fn proxy_connections(test: &str, no_proxy: &str) -> usize {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watching = std::sync::Arc::clone(&done);
        let connections = std::thread::spawn(move || {
            let mut accepted = 0;
            loop {
                let finished = watching.load(std::sync::atomic::Ordering::SeqCst);
                if listener.accept().is_ok() {
                    accepted += 1;
                } else if finished {
                    return accepted;
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                &format!("net::http::tests::{test}"),
                "--exact",
                "--nocapture",
            ])
            .env(PROXY_CHILD, "1")
            .env("ALL_PROXY", &proxy)
            .env("NO_PROXY", no_proxy)
            .output()
            .unwrap();
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            child.status.success(),
            "{}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        connections.join().unwrap()
    }

    #[test]
    fn a_proxy_that_would_resolve_the_source_stops_a_remote_linked_lookup_before_any_request() {
        if std::env::var_os(PROXY_CHILD).is_some() {
            let http = Http::breach(
                SYNTHETIC_SOURCE,
                CLI_USER_AGENT,
                VaultLink(Some("https://vault.example")),
            )
            .unwrap();
            assert!(http.proxy_refused());
            let refused = read_from(&http, SYNTHETIC_SOURCE).unwrap_err();
            assert!(matches!(refused, CliError::ProxyRefused(_)), "{refused}");
            assert_eq!(
                refused.to_string(),
                format!(
                    "server: cannot reach {SYNTHETIC_SOURCE}: other: the configured proxy would look up its address, so it cannot be checked that it is not on this computer; no request was sent"
                )
            );
            return;
        }
        assert_eq!(
            proxy_connections(
                "a_proxy_that_would_resolve_the_source_stops_a_remote_linked_lookup_before_any_request",
                ""
            ),
            0
        );
    }

    #[test]
    fn an_unlinked_or_loopback_linked_lookup_still_goes_through_the_proxy() {
        if std::env::var_os(PROXY_CHILD).is_some() {
            for linked in [None, Some("http://localhost:9")] {
                assert!(
                    !Http::breach(SYNTHETIC_SOURCE, CLI_USER_AGENT, VaultLink(linked))
                        .unwrap()
                        .proxy_refused()
                );
                let error = breach_to(SYNTHETIC_SOURCE, VaultLink(linked)).unwrap_err();
                assert!(
                    !error.to_string().contains("proxy would look up"),
                    "{error}"
                );
            }
            return;
        }
        assert_eq!(
            proxy_connections(
                "an_unlinked_or_loopback_linked_lookup_still_goes_through_the_proxy",
                ""
            ),
            2
        );
    }

    #[test]
    fn a_source_the_proxy_skips_is_still_checked_for_an_address_here() {
        if std::env::var_os(PROXY_CHILD).is_some() {
            let (url, listener) = named_localhost();
            listener.set_nonblocking(true).unwrap();
            let refused = breach_to(&url, VaultLink(Some("https://vault.example"))).unwrap_err();
            assert!(matches!(refused, CliError::AddressHere(_)), "{refused}");
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            return;
        }
        assert_eq!(
            proxy_connections(
                "a_source_the_proxy_skips_is_still_checked_for_an_address_here",
                "localhost"
            ),
            0
        );
    }

    #[test]
    fn a_direct_breach_client_ignores_the_proxy_and_keeps_the_address_check() {
        if std::env::var_os(PROXY_CHILD).is_some() {
            let (url, listener) = named_localhost();
            listener.set_nonblocking(true).unwrap();
            let remote = HttpClient::breach(
                &url,
                CLI_USER_AGENT,
                Some("https://vault.example"),
                ProxyMode::Direct,
            );
            assert!(matches!(
                remote.get(&format!("{url}/range/5BAA6"), []),
                Err(HttpError::Refused)
            ));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            listener.set_nonblocking(false).unwrap();
            let serving = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut sink = [0; 1024];
                let _ = stream.read(&mut sink);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi")
                    .unwrap();
            });
            let unlinked = HttpClient::breach(&url, CLI_USER_AGENT, None, ProxyMode::Direct);
            let answer = unlinked.get(&format!("{url}/range/5BAA6"), []).unwrap();
            assert_eq!(answer.body, b"hi");
            serving.join().unwrap();
            return;
        }
        assert_eq!(
            proxy_connections(
                "a_direct_breach_client_ignores_the_proxy_and_keeps_the_address_check",
                ""
            ),
            0
        );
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

    #[test]
    fn a_refused_session_request_says_why() {
        let http = Http::new("http://localhost:9").unwrap();
        for (status, code, reason) in [
            (429, SyncErrorCode::RateLimited, "too many attempts"),
            (
                507,
                SyncErrorCode::QuotaExceeded,
                "storage quota is used up",
            ),
            (
                413,
                SyncErrorCode::TooLarge,
                "larger than this server accepts",
            ),
            (
                503,
                SyncErrorCode::Other("busy".to_owned()),
                "it is busy; try again in a moment",
            ),
        ] {
            let code = Some(code);
            let error = failed(&mut over(&http), SessionError::Refused { status, code });
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[test]
    fn account_blocked_refusal_maps_to_distinct_error() {
        let api_body = encode(&ErrorBody {
            error: "account-blocked".to_owned(),
        });
        assert!(matches!(
            refusal(&HttpResponse {
                status: 403,
                body: api_body,
            }),
            CliError::AccountBlocked
        ));
        let sync_body = obsidian_sync::SyncErrorBody {
            error: obsidian_sync::SyncErrorCode::AccountBlocked,
            head: None,
            retry_after: None,
        }
        .to_cbor()
        .unwrap();
        assert!(matches!(
            refusal(&HttpResponse {
                status: 403,
                body: sync_body,
            }),
            CliError::AccountBlocked
        ));
        assert!(!matches!(
            refusal(&HttpResponse {
                status: 400,
                body: encode(&ErrorBody {
                    error: "account-blocked".to_owned(),
                }),
            }),
            CliError::AccountBlocked
        ));
    }
}
