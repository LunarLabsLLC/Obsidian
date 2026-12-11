use obsidian_security::{HIBP_RANGE_SOURCE, PADDING_HEADER};
use obsidian_sync::session::HttpRequest;
use obsidian_sync::{BreachSource, HttpMethod, ServerInfo};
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
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachPlan {
    pub source: Option<String>,
    pub pinned: Option<String>,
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
    pub findings: Vec<BreachFindingView>,
}

fn pinned_source(store: &VaultStore, sending: bool) -> AppResult<Option<BreachSource>> {
    let Some(server) = store.linked_server() else {
        return Ok(None);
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
        Ok(pinned) => Ok(pinned),
        Err(error) if sending => Err(error),
        Err(_) => Ok(None),
    }
}

fn source_of(
    store: &VaultStore,
    asked: Option<String>,
    sending: bool,
) -> AppResult<(Option<String>, Option<String>)> {
    let pinned = pinned_source(store, sending)?;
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
    Ok((
        source,
        pinned.as_ref().map(|pinned| pinned.as_str().to_owned()),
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
            Ok(SecurityReport {
                checked: report.checked,
                entries,
                breached,
            })
        })
    }

    pub fn breach_plan(&self, asked: Option<String>) -> AppResult<BreachPlan> {
        let (source, pinned) = self.with(|open| source_of(&open.store, asked, false))?;
        self.with(|open| {
            Ok(BreachPlan {
                passwords: open.store.security_breach_passwords()?,
                lookups: match &source {
                    Some(source) => open.store.security_breach_requests(source)?.len(),
                    None => 0,
                },
                source,
                pinned,
            })
        })
    }

    pub fn breach_check(&self, asked: Option<String>) -> AppResult<BreachResult> {
        let (source, pinned) = self.with(|open| source_of(&open.store, asked, true))?;
        let Some(source) = source else {
            return Ok(BreachResult {
                source: None,
                pinned,
                lookups: 0,
                answered: 0,
                finished: true,
                findings: Vec::new(),
            });
        };
        let (requests, live) = self.with(|open| {
            Ok((
                open.store.security_breach_requests(&source)?,
                self.live(open),
            ))
        })?;
        let http = crate::net::breach_http(&source)?;
        let mut answers = Vec::new();
        let mut finished = true;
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
                _ => {
                    finished = false;
                    break;
                }
            }
        }
        let answered = answers.len();
        self.with(|open| {
            let mut findings = Vec::new();
            open.breach
                .retain(|(prefix, _)| !answers.iter().any(|(asked, _)| asked == prefix));
            for (prefix, body) in &answers {
                let found = open.store.security_breach_answer(prefix, body)?;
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
