use obsidian_http::{HttpClient, HttpError, ProxyMode};
use obsidian_sync::breach_source_matches_server;
use obsidian_vault::{BreachFinding, Check};

use super::{ObsidianStore, count, hex, item, vault};
use crate::ObsidianError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SecurityCheck {
    Breached,
    Reused,
    Weak,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityFindingView {
    pub check: SecurityCheck,
    pub score: Option<u8>,
    pub dismissed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityEntryView {
    pub vault_id: String,
    pub vault_name: String,
    pub item_id: String,
    pub title: String,
    pub subtitle: String,
    pub host: Option<String>,
    pub editable: bool,
    pub findings: Vec<SecurityFindingView>,
    pub shares_password_with: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityReportView {
    pub checked: u32,
    pub entries: Vec<SecurityEntryView>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachRequestView {
    pub prefix: String,
    pub url: String,
    pub headers: Vec<BreachHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachFindingView {
    pub vault_id: String,
    pub item_id: String,
    pub dismissed: bool,
}

impl From<BreachFinding> for BreachFindingView {
    fn from(finding: BreachFinding) -> Self {
        Self {
            vault_id: hex(&finding.vault.0),
            item_id: hex(&finding.item.0),
            dismissed: finding.dismissed,
        }
    }
}

impl SecurityCheck {
    fn check(self) -> Check {
        match self {
            Self::Breached => Check::Breached,
            Self::Reused => Check::Reused,
            Self::Weak => Check::Weak,
        }
    }

    fn of(check: Check) -> Self {
        match check {
            Check::Breached => Self::Breached,
            Check::Reused => Self::Reused,
            Check::Weak => Self::Weak,
        }
    }
}

#[uniffi::export]
impl ObsidianStore {
    pub fn security_report(&self) -> Result<SecurityReportView, ObsidianError> {
        self.with(|session| {
            let report = session.store.security_report()?;
            Ok(SecurityReportView {
                checked: count(report.checked),
                entries: report
                    .entries
                    .into_iter()
                    .map(|entry| SecurityEntryView {
                        vault_id: hex(&entry.vault.0),
                        vault_name: entry.vault_name,
                        item_id: hex(&entry.item.0),
                        title: entry.title,
                        subtitle: entry.subtitle,
                        host: entry.host,
                        editable: entry.editable,
                        findings: entry
                            .findings
                            .into_iter()
                            .map(|finding| SecurityFindingView {
                                check: SecurityCheck::of(finding.check),
                                score: finding.score,
                                dismissed: finding.dismissed,
                            })
                            .collect(),
                        shares_password_with: entry
                            .shares_password_with
                            .iter()
                            .map(|peer| hex(&peer.0))
                            .collect(),
                    })
                    .collect(),
            })
        })
    }

    pub fn breach_lookups(&self, source: String) -> Result<Vec<BreachRequestView>, ObsidianError> {
        self.with(|session| {
            obsidian_sync::validate_server_url(&source).map_err(|_| ObsidianError::InvalidInput)?;
            if !breach_source_matches_server(&source, session.store.linked_server()) {
                return Err(ObsidianError::InvalidInput);
            }
            Ok(session
                .store
                .security_breach_requests(&source)?
                .into_iter()
                .map(|request| BreachRequestView {
                    prefix: request.prefix,
                    url: request.url,
                    headers: request
                        .headers
                        .into_iter()
                        .map(|(name, value)| BreachHeader { name, value })
                        .collect(),
                })
                .collect())
        })
    }

    pub fn breach_answer(
        &self,
        prefix: String,
        body: Vec<u8>,
    ) -> Result<Vec<BreachFindingView>, ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .security_breach_answer(&prefix, &body)?
                .into_iter()
                .map(BreachFindingView::from)
                .collect())
        })
    }

    pub fn breach_check(&self, source: String) -> Result<Vec<BreachFindingView>, ObsidianError> {
        self.with_released(|session| {
            obsidian_sync::validate_server_url(&source).map_err(|_| ObsidianError::InvalidInput)?;
            let linked_server = session.store.linked_server();
            if !breach_source_matches_server(&source, linked_server) {
                return Err(ObsidianError::BreachSourceRefused);
            }
            let requests = session.store.security_breach_requests(&source)?;
            let http =
                HttpClient::breach(&source, "obsidian-native", linked_server, ProxyMode::Direct);
            let mut findings = Vec::new();
            for request in requests {
                if self.is_locked() {
                    return Err(ObsidianError::Locked);
                }
                let response = http
                    .get(
                        &request.url,
                        request
                            .headers
                            .iter()
                            .map(|(name, value)| (name.as_str(), value.as_str())),
                    )
                    .map_err(|error| match error {
                        HttpError::Refused => ObsidianError::BreachSourceRefused,
                        HttpError::Transport(_) => ObsidianError::BreachTransport,
                    })?;
                if response.status != 200 {
                    return Err(ObsidianError::BreachTransport);
                }
                findings.extend(
                    session
                        .store
                        .security_breach_answer(&request.prefix, &response.body)?
                        .into_iter()
                        .map(BreachFindingView::from),
                );
            }
            Ok(findings)
        })
    }

    pub fn dismiss_finding(
        &self,
        vault_id: String,
        item_id: String,
        check: SecurityCheck,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .dismiss_finding(vault(&vault_id)?, item(&item_id)?, check.check())?)
        })
    }

    pub fn show_finding(
        &self,
        vault_id: String,
        item_id: String,
        check: SecurityCheck,
    ) -> Result<(), ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .show_finding(vault(&vault_id)?, item(&item_id)?, check.check())?)
        })
    }
}
