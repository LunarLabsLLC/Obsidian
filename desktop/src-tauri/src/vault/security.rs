use obsidian_cli::error::CliError;
use obsidian_security::{HIBP_RANGE_SOURCE, PADDING_HEADER};
use obsidian_sync::session::HttpRequest;
use obsidian_sync::{BreachSource, HttpMethod, ServerInfo, breach_source_matches_server};
use obsidian_vault::{Check, VaultStore};
use serde::{Deserialize, Serialize};

use super::{Session, hex};
use crate::error::{AppError, AppResult};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckName {
    Breached,
    Reused,
    Weak,
}

impl CheckName {
    fn check(self) -> Check {
        match self {
            Self::Breached => Check::Breached,
            Self::Reused => Check::Reused,
            Self::Weak => Check::Weak,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingView {
    pub check: String,
    pub score: Option<u8>,
    pub dismissed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    pub handle: u32,
    pub vault: String,
    pub vault_name: String,
    pub title: String,
    pub sub: String,
    pub host: Option<String>,
    pub editable: bool,
    pub findings: Vec<FindingView>,
    pub shares_password_with: Vec<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityReport {
    pub checked: usize,
    pub entries: Vec<EntryView>,
    pub breached: Vec<u32>,
    pub unchecked: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachPlan {
    pub source: Option<String>,
    pub pinned: Option<String>,
    pub unknown: bool,
    pub passwords: usize,
    pub lookups: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachFindingView {
    pub handle: u32,
    pub dismissed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachResult {
    pub source: Option<String>,
    pub pinned: Option<String>,
    pub lookups: usize,
    pub answered: usize,
    pub finished: bool,
    pub refused: bool,
    pub findings: Vec<BreachFindingView>,
}

fn pinned_source(store: &VaultStore, sending: bool) -> AppResult<Pinned> {
    let Some(server) = store.linked_server() else {
        return Ok(Pinned::Read(None));
    };
    let read = || -> AppResult<Option<BreachSource>> {
        let http = crate::net::http(server)?;
        let response = http.get("/v1/info")?;
        if !(200..300).contains(&response.status) {
            return Err(AppError::Refused);
        }
        Ok(ServerInfo::from_cbor(&response.body)
            .map_err(|error| AppError::Invalid(error.to_string()))?
            .breach_source)
    };
    match read() {
        Ok(pinned) => Ok(Pinned::Read(pinned)),
        Err(error) if sending => Err(error),
        Err(_) => Ok(Pinned::Unknown),
    }
}

enum Pinned {
    Read(Option<BreachSource>),
    Unknown,
}

fn source_of(
    store: &VaultStore,
    asked: Option<String>,
    sending: bool,
) -> AppResult<(Option<String>, Option<String>, bool)> {
    let pinned = match pinned_source(store, sending)? {
        Pinned::Read(pinned) => pinned,
        Pinned::Unknown => return Ok((None, None, true)),
    };
    let asked = asked.filter(|asked| !asked.is_empty());
    let source = BreachSource::resolve(pinned.as_ref(), asked.as_deref(), HIBP_RANGE_SOURCE)
        .map_err(|_| {
            AppError::Invalid(format!(
                "this server pins the breach source to {}; it cannot be changed",
                pinned
                    .as_ref()
                    .map(BreachSource::as_str)
                    .unwrap_or_default()
            ))
        })?;
    if let Some(source) = &source
        && !breach_source_matches_server(source, store.linked_server())
    {
        return Ok((None, None, true));
    }
    Ok((
        source,
        pinned.as_ref().map(|pinned| pinned.as_str().to_owned()),
        false,
    ))
}

impl Session {
    pub fn security_report(&self) -> AppResult<SecurityReport> {
        self.with(|open| {
            let report = open.store.security_report()?;
            let mut breached = Vec::new();
            let kept = open.breach.clone();
            open.breach.clear();
            for (prefix, body) in kept {
                let Ok(found) = open.store.security_breach_answer(&prefix, &body) else {
                    continue;
                };
                if found.is_empty() {
                    continue;
                }
                for finding in found {
                    let handle = open.handles.mint(finding.vault, finding.item);
                    if !breached.contains(&handle) {
                        breached.push(handle);
                    }
                }
                open.breach.push((prefix, body));
            }
            let entries = report
                .entries
                .into_iter()
                .map(|entry| EntryView {
                    handle: open.handles.mint(entry.vault, entry.item),
                    vault: hex(entry.vault.0),
                    vault_name: entry.vault_name,
                    title: entry.title,
                    sub: entry.subtitle,
                    host: entry.host,
                    editable: entry.editable,
                    findings: entry
                        .findings
                        .into_iter()
                        .map(|finding| FindingView {
                            check: finding.check.as_str().to_owned(),
                            score: finding.score,
                            dismissed: finding.dismissed,
                        })
                        .collect(),
                    shares_password_with: entry
                        .shares_password_with
                        .into_iter()
                        .map(|peer| open.handles.mint(entry.vault, peer))
                        .collect(),
                })
                .collect();
            let live: Vec<String> = open
                .store
                .security_breach_requests(HIBP_RANGE_SOURCE)?
                .into_iter()
                .map(|request| request.prefix)
                .collect();
            open.answered.retain(|prefix| live.contains(prefix));
            let unchecked = live
                .iter()
                .filter(|prefix| !open.answered.contains(prefix))
                .count();
            Ok(SecurityReport {
                checked: report.checked,
                entries,
                breached,
                unchecked,
            })
        })
    }

    pub fn breach_plan(&self, asked: Option<String>) -> AppResult<BreachPlan> {
        let (source, pinned, unknown) = self.with(|open| source_of(&open.store, asked, false))?;
        self.with(|open| {
            Ok(BreachPlan {
                passwords: open.store.security_breach_passwords()?,
                lookups: match &source {
                    Some(source) => open.store.security_breach_requests(source)?.len(),
                    None => 0,
                },
                source,
                pinned,
                unknown,
            })
        })
    }

    pub fn breach_check(&self, asked: Option<String>) -> AppResult<BreachResult> {
        let (source, pinned, _) = self.with(|open| source_of(&open.store, asked, true))?;
        let Some(source) = source else {
            return Ok(BreachResult {
                source: None,
                pinned,
                lookups: 0,
                answered: 0,
                finished: true,
                refused: false,
                findings: Vec::new(),
            });
        };
        let (requests, live, linked) = self.with(|open| {
            Ok((
                open.store.security_breach_requests(&source)?,
                self.live(open),
                open.store.linked_server().map(str::to_owned),
            ))
        })?;
        let http = crate::net::breach_http(&source, linked.as_deref())?;
        let mut answers = Vec::new();
        let mut finished = true;
        let mut refused = false;
        for request in &requests {
            live.check()?;
            let response = http.exchange(HttpRequest {
                method: HttpMethod::Get,
                url: request.url.clone(),
                headers: vec![(PADDING_HEADER.0, PADDING_HEADER.1.to_owned())],
                body: Vec::new(),
            });
            match response {
                Ok(response) if response.status == 200 => {
                    answers.push((request.prefix.clone(), response.body));
                }
                Err(CliError::AddressHere(_)) => {
                    finished = false;
                    refused = true;
                    break;
                }
                _ => {
                    finished = false;
                    break;
                }
            }
        }
        self.with(|open| {
            let mut findings = Vec::new();
            let mut answered = 0;
            for (prefix, body) in &answers {
                let Ok(found) = open.store.security_breach_answer(prefix, body) else {
                    finished = false;
                    continue;
                };
                answered += 1;
                open.breach.retain(|(kept, _)| kept != prefix);
                if !open.answered.contains(prefix) {
                    open.answered.push(prefix.clone());
                }
                if !found.is_empty() {
                    open.breach.push((prefix.clone(), body.clone()));
                }
                for finding in found {
                    findings.push(BreachFindingView {
                        handle: open.handles.mint(finding.vault, finding.item),
                        dismissed: finding.dismissed,
                    });
                }
            }
            Ok(BreachResult {
                source: Some(source.clone()),
                pinned: pinned.clone(),
                lookups: requests.len(),
                answered,
                finished,
                refused,
                findings,
            })
        })
    }

    pub fn dismiss_finding(&self, handle: u32, check: CheckName) -> AppResult<()> {
        self.with(|open| {
            let (vault, item) = open.resolve(handle)?;
            Ok(open.store.dismiss_finding(vault, item, check.check())?)
        })
    }

    pub fn show_finding(&self, handle: u32, check: CheckName) -> AppResult<()> {
        self.with(|open| {
            let (vault, item) = open.resolve(handle)?;
            Ok(open.store.show_finding(vault, item, check.check())?)
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::error::AppError;
    use crate::sync::server::tests::server_with;
    use crate::vault::items::ItemInput;
    use crate::vault::items::tests::{add_login, field};
    use crate::vault::testing::{PASSWORD, Scratch};

    const ADDED_PASSWORD_SHA1: &str = "22480B9BC1D7D24711256C2C5EB4543B1C26DAC4";

    fn range_body(hash: &str) -> (String, Vec<u8>) {
        (
            hash[..5].to_owned(),
            format!("{}:271\r\n{}:0\r\n", &hash[5..], "0".repeat(35)).into_bytes(),
        )
    }

    fn range_server(bodies: Vec<&'static str>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for (index, stream) in listener.incoming().enumerate() {
                let mut stream = stream.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0; 1024];
                while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => raw.extend_from_slice(&chunk[..read]),
                    }
                }
                let body = bodies[index.min(bodies.len() - 1)];
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        url
    }

    fn one_login(name: &str) -> (Scratch, u32) {
        let scratch = Scratch::new(name);
        scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch.session.confirm_kit(true).unwrap();
        let handle = add_login(&scratch.session, "Shop");
        (scratch, handle)
    }

    const GOOD_RANGE: &str =
        "B9BC1D7D24711256C2C5EB4543B1C26DAC4:271\r\n00000000000000000000000000000000000:0\r\n";

    #[test]
    fn a_malformed_answer_leaves_the_run_unfinished_and_keeps_what_was_found() {
        let (scratch, handle) = one_login("breach-malformed");
        let session = &scratch.session;
        let good = session
            .breach_check(Some(range_server(vec![GOOD_RANGE])))
            .unwrap();
        assert!(good.finished);
        assert_eq!(good.answered, 1);
        assert_eq!(
            good.findings
                .iter()
                .map(|one| one.handle)
                .collect::<Vec<_>>(),
            [handle]
        );
        assert_eq!(session.security_report().unwrap().breached, [handle]);

        let spoiled = session
            .breach_check(Some(range_server(vec!["not a range answer\r\n"])))
            .unwrap();
        assert!(!spoiled.finished);
        assert_eq!(spoiled.answered, 0);
        assert!(spoiled.findings.is_empty());
        assert_eq!(session.security_report().unwrap().breached, [handle]);
    }

    #[test]
    fn the_report_counts_the_passwords_no_answer_covers() {
        let (scratch, _) = one_login("breach-coverage");
        let session = &scratch.session;
        assert_eq!(session.security_report().unwrap().unchecked, 1);
        session
            .breach_check(Some(range_server(vec![GOOD_RANGE])))
            .unwrap();
        assert_eq!(session.security_report().unwrap().unchecked, 0);

        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        session
            .save_item(&ItemInput {
                handle: None,
                vault,
                kind: "login".to_owned(),
                title: "Mail".to_owned(),
                fields: vec![field(
                    "password",
                    "hidden",
                    Some("tidal-gravel-orbit-ember-52"),
                )],
                opened: None,
            })
            .unwrap();
        assert_eq!(session.security_report().unwrap().unchecked, 1);
    }

    #[test]
    fn a_pin_that_cannot_be_read_is_reported_as_unknown_instead_of_the_default() {
        let Some(server) = server_with(&[("OBSIDIAN_BREACH_SOURCE", "https://breach.example.com")])
        else {
            return;
        };
        let scratch = Scratch::new("breach-unknown");
        let session = &scratch.session;
        session
            .create_account(
                PASSWORD,
                Some(&server.url),
                Some("unknown.breach@example.com"),
            )
            .unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Shop");
        assert!(!session.breach_plan(None).unwrap().unknown);

        drop(server);
        let plan = session.breach_plan(None).unwrap();
        assert!(plan.unknown);
        assert_eq!(plan.source, None);
        assert_eq!(plan.pinned, None);
        assert_eq!(plan.lookups, 0);
        assert!(session.breach_check(None).is_err());
    }

    #[test]
    fn a_breach_finding_lasts_until_that_password_changes() {
        let scratch = Scratch::new("breach-kept");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(true).unwrap();
        let handle = add_login(session, "Shop");
        let vault = session.snapshot().unwrap().vaults[0].id.clone();

        let (prefix, body) = range_body(ADDED_PASSWORD_SHA1);
        session
            .with(|open| {
                open.breach.push((prefix, body));
                Ok(())
            })
            .unwrap();

        let breached = |session: &crate::vault::Session| {
            session.security_report().unwrap().breached == [handle]
        };
        assert!(breached(session));

        session
            .save_item(&ItemInput {
                handle: Some(handle),
                vault,
                kind: "login".to_owned(),
                title: "Shop".to_owned(),
                fields: vec![
                    field("username", "text", Some("mara.demo@example.com")),
                    field("password", "hidden", Some("tidal-gravel-orbit-ember-52")),
                ],
                opened: None,
            })
            .unwrap();
        assert!(!breached(session));
    }

    #[test]
    fn the_breach_check_uses_the_source_the_server_pins_and_refuses_another() {
        let Some(server) = server_with(&[("OBSIDIAN_BREACH_SOURCE", "https://breach.example.com")])
        else {
            return;
        };
        let scratch = Scratch::new("breach-pin");
        let session = &scratch.session;
        session
            .create_account(PASSWORD, Some(&server.url), Some("pin.breach@example.com"))
            .unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Shop");

        let plan = session.breach_plan(None).unwrap();
        assert_eq!(plan.pinned.as_deref(), Some("https://breach.example.com"));
        assert_eq!(plan.source.as_deref(), Some("https://breach.example.com"));
        assert!(plan.lookups > 0);
        assert_eq!(
            session
                .breach_plan(Some("https://elsewhere.example".to_owned()))
                .err(),
            Some(AppError::Invalid(
                "this server pins the breach source to https://breach.example.com; it cannot be changed"
                    .to_owned()
            ))
        );
        assert_eq!(
            session
                .breach_check(Some("https://elsewhere.example".to_owned()))
                .err(),
            Some(AppError::Invalid(
                "this server pins the breach source to https://breach.example.com; it cannot be changed"
                    .to_owned()
            ))
        );
    }

    #[test]
    fn a_server_on_this_machine_may_pin_a_mirror_on_this_machine() {
        let range = range_server(vec![GOOD_RANGE]);
        let Some(server) = server_with(&[("OBSIDIAN_BREACH_SOURCE", range.as_str())]) else {
            return;
        };
        let scratch = Scratch::new("breach-local-mirror");
        let session = &scratch.session;
        session
            .create_account(
                PASSWORD,
                Some(&server.url),
                Some("local.breach@example.com"),
            )
            .unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Shop");

        let plan = session.breach_plan(None).unwrap();
        assert!(!plan.unknown);
        assert_eq!(plan.source.as_deref(), Some(range.as_str()));
        assert!(plan.lookups > 0);

        let checked = session.breach_check(None).unwrap();
        assert_eq!(checked.source.as_deref(), Some(range.as_str()));
        assert_eq!(checked.answered, checked.lookups);
        assert!(checked.finished);
    }

    #[test]
    fn a_server_that_pins_the_breach_check_off_sends_nothing() {
        let Some(server) = server_with(&[("OBSIDIAN_BREACH_SOURCE", "off")]) else {
            return;
        };
        let scratch = Scratch::new("breach-off");
        let session = &scratch.session;
        session
            .create_account(PASSWORD, Some(&server.url), Some("off.breach@example.com"))
            .unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Shop");

        let plan = session.breach_plan(None).unwrap();
        assert_eq!(plan.pinned.as_deref(), Some("off"));
        assert_eq!(plan.source, None);
        assert_eq!(plan.lookups, 0);

        let checked = session
            .breach_check(Some("https://elsewhere.example".to_owned()))
            .unwrap();
        assert_eq!(checked.source, None);
        assert_eq!(checked.pinned.as_deref(), Some("off"));
        assert_eq!(checked.lookups, 0);
        assert_eq!(checked.answered, 0);
        assert!(checked.finished);
        assert!(checked.findings.is_empty());
    }
}
