use obsidian_cli::net::http::{Http, VaultLink};

use crate::error::AppResult;

pub const USER_AGENT: &str = concat!("obsidian-desktop/", env!("CARGO_PKG_VERSION"));
pub const BREACH_USER_AGENT: &str = "obsidian-desktop";

pub fn http(url: &str) -> AppResult<Http> {
    Ok(Http::named(url, USER_AGENT)?)
}

pub fn breach_http(url: &str, link: VaultLink<'_>) -> AppResult<Http> {
    Ok(Http::breach(url, BREACH_USER_AGENT, link)?)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use obsidian_cli::net::http::{Http, VaultLink};
    use obsidian_crypto::Argon2Profile;
    use obsidian_security::PADDING_HEADER;
    use obsidian_sync::HttpMethod;
    use obsidian_sync::session::HttpRequest;
    use obsidian_vault::{Protection, VaultStore};

    use super::{BREACH_USER_AGENT, USER_AGENT, breach_http, http};
    use crate::error::AppResult;

    struct Unlinked {
        dir: std::path::PathBuf,
        store: VaultStore,
    }

    impl Drop for Unlinked {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn unlinked() -> Unlinked {
        let dir = std::env::temp_dir().join(format!(
            "obsidian-net-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = VaultStore::create(
            &dir.join("vault.obsidian"),
            Protection::Password(b"net-test-only-password-29", Argon2Profile::Constrained),
        )
        .unwrap();
        Unlinked { dir, store }
    }

    fn breach_here(url: &str) -> AppResult<Http> {
        let vault = unlinked();
        breach_http(url, VaultLink::of(&vault.store))
    }

    fn headers_seen(make: fn(&str) -> AppResult<Http>) -> Vec<(String, String)> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let reading = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut headers = Vec::new();
            let mut first = true;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if first {
                    first = false;
                    continue;
                }
                let line = line.trim_end().to_ascii_lowercase();
                if let Some((name, value)) = line.split_once(':') {
                    headers.push((name.trim().to_owned(), value.trim().to_owned()));
                }
            }
            reader
                .into_inner()
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            headers
        });
        let http = make(&url).unwrap();
        http.exchange(HttpRequest {
            method: HttpMethod::Get,
            url: format!("{url}/range/5BAA6"),
            headers: vec![(PADDING_HEADER.0, PADDING_HEADER.1.to_owned())],
            body: Vec::new(),
        })
        .unwrap();
        let mut headers = reading.join().unwrap();
        headers.sort();
        headers
    }

    fn agent_seen(make: fn(&str) -> AppResult<Http>) -> String {
        headers_seen(make)
            .into_iter()
            .find(|(name, _)| name == "user-agent")
            .map(|(_, value)| value)
            .unwrap_or_default()
    }

    #[test]
    fn the_breach_source_is_told_the_app_name_and_nothing_else() {
        let agent = agent_seen(breach_here);
        assert_eq!(agent, BREACH_USER_AGENT);
        assert_eq!(agent, "obsidian-desktop");
    }

    #[test]
    fn a_lookup_carries_no_header_that_says_anything_about_this_computer() {
        let headers = headers_seen(breach_here);
        let names: Vec<&str> = headers.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["accept", "add-padding", "host", "user-agent"]);
        for (name, value) in &headers {
            assert!(!value.contains(std::env::consts::OS), "{name} says {value}");
        }
        assert_eq!(
            headers
                .iter()
                .find(|(name, _)| name == "user-agent")
                .map(|(_, value)| value.as_str()),
            Some("obsidian-desktop")
        );
    }

    #[test]
    fn the_account_server_is_told_the_app_name_and_version() {
        let agent = agent_seen(http);
        assert_eq!(agent, USER_AGENT.to_ascii_lowercase());
        assert!(agent.starts_with("obsidian-desktop/"));
    }

    #[test]
    fn a_breach_client_for_an_unlinked_vault_reaches_a_source_on_this_computer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let serving = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut sink = [0; 1024];
            let _ = std::io::Read::read(&mut stream, &mut sink);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
        });
        let vault = unlinked();
        let answer = breach_http(&url, VaultLink::of(&vault.store))
            .unwrap()
            .exchange(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{url}/range/5BAA6"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(answer.status, 200);
        serving.join().unwrap();
    }
}
