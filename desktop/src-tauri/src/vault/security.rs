use obsidian_cli::net::http::Http;
use obsidian_security::{HIBP_RANGE_SOURCE, PADDING_HEADER};
use obsidian_sync::HttpMethod;
use obsidian_sync::session::HttpRequest;
use obsidian_vault::Check;
use serde::{Deserialize, Serialize};

use super::{Session, hex};
use crate::error::AppResult;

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
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachPlan {
    pub source: String,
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
    pub source: String,
    pub lookups: usize,
    pub answered: usize,
    pub finished: bool,
    pub findings: Vec<BreachFindingView>,
}

fn source_of(source: Option<String>) -> String {
    source
        .filter(|source| !source.is_empty())
        .unwrap_or_else(|| HIBP_RANGE_SOURCE.to_owned())
}

impl Session {
    pub fn security_report(&self) -> AppResult<SecurityReport> {
        self.with(|open| {
            let report = open.store.security_report()?;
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
            })
        })
    }

    pub fn breach_plan(&self, source: Option<String>) -> AppResult<BreachPlan> {
        let source = source_of(source);
        self.with(|open| {
            Ok(BreachPlan {
                passwords: open.store.security_breach_passwords()?,
                lookups: open.store.security_breach_requests(&source)?.len(),
                source,
            })
        })
    }

    pub fn breach_check(&self, source: Option<String>) -> AppResult<BreachResult> {
        let source = source_of(source);
        let (requests, live) = self.with(|open| {
            Ok((
                open.store.security_breach_requests(&source)?,
                self.live(open),
            ))
        })?;
        let http = Http::new(&source)?;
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
            for (prefix, body) in &answers {
                for finding in open.store.security_breach_answer(prefix, body)? {
                    findings.push(BreachFindingView {
                        handle: open.handles.mint(finding.vault, finding.item),
                        dismissed: finding.dismissed,
                    });
                }
            }
            Ok(BreachResult {
                source: source.clone(),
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
