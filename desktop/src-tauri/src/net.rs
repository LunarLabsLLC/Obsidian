use obsidian_cli::net::http::Http;

use crate::error::AppResult;

pub const USER_AGENT: &str = concat!("obsidian-desktop/", env!("CARGO_PKG_VERSION"));
pub const BREACH_USER_AGENT: &str = "obsidian-desktop";

pub fn http(url: &str) -> AppResult<Http> {
    Ok(Http::named(url, USER_AGENT)?)
}

pub fn breach_http(url: &str) -> AppResult<Http> {
    Ok(Http::named(url, BREACH_USER_AGENT)?)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use super::{BREACH_USER_AGENT, USER_AGENT, breach_http, http};
    use crate::error::AppResult;
    use obsidian_cli::net::http::Http;

    fn agent_seen(make: fn(&str) -> AppResult<Http>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let reading = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut agent = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("user-agent:") {
                    agent = value.trim().to_owned();
                }
            }
            reader
                .into_inner()
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            agent
        });
        make(&url).unwrap().get("/range/5BAA6").unwrap();
        reading.join().unwrap()
    }

    #[test]
    fn the_breach_source_is_told_the_app_name_and_nothing_else() {
        let agent = agent_seen(breach_http);
        assert_eq!(agent, BREACH_USER_AGENT);
        assert_eq!(agent, "obsidian-desktop");
    }

    #[test]
    fn the_account_server_is_told_the_app_name_and_version() {
        let agent = agent_seen(http);
        assert_eq!(agent, USER_AGENT.to_ascii_lowercase());
        assert!(agent.starts_with("obsidian-desktop/"));
    }
}
