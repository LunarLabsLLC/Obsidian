use std::error::Error as StdError;
use std::fmt;
use std::time::Duration;

use obsidian_security::MAX_RANGE_RESPONSE_LEN;
use obsidian_sync::session::{HttpRequest, HttpResponse};
use obsidian_sync::url::is_loopback_or_unspecified;
use obsidian_sync::{HttpMethod, loopback_breach_source_allowed};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::http::uri::Authority;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

const MAX_RESPONSE_LEN: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum ProxyMode {
    Environment,
    Direct,
}

#[derive(Debug)]
pub enum HttpError {
    Refused,
    Transport(ureq::Error),
}

impl From<ureq::Error> for HttpError {
    fn from(error: ureq::Error) -> Self {
        match &error {
            ureq::Error::Other(cause) if cause.is::<ResolvedHere>() => Self::Refused,
            _ => Self::Transport(error),
        }
    }
}

pub struct HttpClient {
    agent: ureq::Agent,
    max_response_len: u64,
    proxy_hides_source: bool,
}

impl HttpClient {
    pub fn new(user_agent: &str) -> Self {
        Self {
            agent: ureq::Agent::new_with_config(config(user_agent, ProxyMode::Environment)),
            max_response_len: MAX_RESPONSE_LEN,
            proxy_hides_source: false,
        }
    }

    pub fn breach(
        source: &str,
        user_agent: &str,
        linked_server: Option<&str>,
        proxy: ProxyMode,
    ) -> Self {
        let config = config(user_agent, proxy);
        let allowed = loopback_breach_source_allowed(linked_server);
        let proxy_hides_source = !allowed
            && config.proxy().is_some_and(|proxy| {
                !proxy.resolve_target()
                    && !source
                        .parse::<Uri>()
                        .is_ok_and(|uri| proxy.is_no_proxy(&uri))
            });
        let agent = if allowed {
            ureq::Agent::new_with_config(config)
        } else {
            ureq::Agent::with_parts(
                config,
                DefaultConnector::default(),
                RefuseHere::aimed_at(source),
            )
        };
        Self {
            agent,
            max_response_len: MAX_RANGE_RESPONSE_LEN as u64,
            proxy_hides_source,
        }
    }

    pub fn get<'a>(
        &self,
        url: &str,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<HttpResponse, HttpError> {
        let mut call = self.agent()?.get(url);
        for (name, value) in headers {
            call = call.header(name, value);
        }
        self.read_response(call.call()?)
    }

    pub fn exchange(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut call = match request.method {
            HttpMethod::Get => {
                return self.get(
                    &request.url,
                    request
                        .headers
                        .iter()
                        .map(|(name, value)| (*name, value.as_str())),
                );
            }
            HttpMethod::Delete => self.agent()?.delete(&request.url).force_send_body(),
            HttpMethod::Put => self.agent()?.put(&request.url),
            HttpMethod::Post => self.agent()?.post(&request.url),
        };
        for (name, value) in &request.headers {
            call = call.header(*name, value);
        }
        self.read_response(call.send(&request.body[..])?)
    }

    fn agent(&self) -> Result<&ureq::Agent, HttpError> {
        if self.proxy_hides_source {
            return Err(HttpError::Transport(ureq::Error::Other(Box::new(
                ProxyResolvesSource,
            ))));
        }
        Ok(&self.agent)
    }

    fn read_response(
        &self,
        response: ureq::http::Response<ureq::Body>,
    ) -> Result<HttpResponse, HttpError> {
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .with_config()
            .limit(self.max_response_len)
            .read_to_vec()?;
        Ok(HttpResponse { status, body })
    }
}

fn config(user_agent: &str, proxy: ProxyMode) -> Config {
    let mut builder = ureq::Agent::config_builder();
    if matches!(proxy, ProxyMode::Direct) {
        builder = builder.proxy(None);
    }
    builder
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(user_agent)
        .build()
}

#[derive(Debug)]
struct ResolvedHere;

impl fmt::Display for ResolvedHere {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("it resolves to an address on this computer")
    }
}

impl StdError for ResolvedHere {}

#[derive(Debug)]
struct ProxyResolvesSource;

impl fmt::Display for ProxyResolvesSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "the configured proxy would look up its address, so it cannot be checked that it is not on this computer; no request was sent",
        )
    }
}

impl StdError for ProxyResolvesSource {}

#[derive(Debug)]
struct RefuseHere {
    resolver: DefaultResolver,
    source: Option<Authority>,
}

impl RefuseHere {
    fn aimed_at(server: &str) -> Self {
        Self {
            resolver: DefaultResolver::default(),
            source: server
                .parse::<Uri>()
                .ok()
                .and_then(|uri| uri.authority().cloned()),
        }
    }
}

impl Resolver for RefuseHere {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolved = self.resolver.resolve(uri, config, timeout)?;
        let is_source = self
            .source
            .as_ref()
            .is_none_or(|source| uri.authority() == Some(source));
        if is_source
            && resolved
                .iter()
                .any(|address| is_loopback_or_unspecified(address.ip()))
        {
            return Err(ureq::Error::Other(Box::new(ResolvedHere)));
        }
        Ok(resolved)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, ToSocketAddrs};

    use super::*;

    fn named_localhost() -> (String, TcpListener) {
        let first = "localhost:0".to_socket_addrs().unwrap().next().unwrap();
        let listener = TcpListener::bind(first).unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        (url, listener)
    }

    #[test]
    fn breach_client_refuses_loopback_peer_for_remote_linked_server() {
        let (url, listener) = named_localhost();
        listener.set_nonblocking(true).unwrap();
        let client = HttpClient::breach(
            &url,
            "obsidian-http-test",
            Some("https://vault.example"),
            ProxyMode::Direct,
        );
        assert!(matches!(
            client.get(&format!("{url}/range/5BAA6"), []),
            Err(HttpError::Refused)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn breach_client_allows_loopback_peer_when_unlinked_or_loopback_linked() {
        for linked in [None, Some("http://127.0.0.1:9"), Some("http://localhost:9")] {
            let (url, listener) = named_localhost();
            let serving = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut sink = [0; 1024];
                let _ = stream.read(&mut sink);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .unwrap();
            });
            let client = HttpClient::breach(&url, "obsidian-http-test", linked, ProxyMode::Direct);
            let response = client.get(&format!("{url}/range/5BAA6"), []).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body, b"ok");
            serving.join().unwrap();
        }
    }

    #[test]
    fn breach_client_caps_range_response_length() {
        let oversized = MAX_RANGE_RESPONSE_LEN + 1;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let serving = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut sink = [0; 1024];
            let _ = stream.read(&mut sink);
            let _ = stream.write_all(
                format!("HTTP/1.1 200 OK\r\ncontent-length: {oversized}\r\n\r\n").as_bytes(),
            );
            let chunk = vec![b'0'; 64 * 1024];
            let mut sent = 0;
            while sent < oversized {
                let want = chunk.len().min(oversized - sent);
                if stream.write_all(&chunk[..want]).is_err() {
                    break;
                }
                sent += want;
            }
        });
        let client = HttpClient::breach(&url, "obsidian-http-test", None, ProxyMode::Direct);
        let error = client.get(&format!("{url}/range/5BAA6"), []).unwrap_err();
        assert!(matches!(error, HttpError::Transport(_)));
        serving.join().unwrap();
    }
}
