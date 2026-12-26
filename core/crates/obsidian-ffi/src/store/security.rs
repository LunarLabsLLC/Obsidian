use std::sync::Arc;

use obsidian_http::{HttpClient, HttpError, ProxyMode};
use obsidian_security::HIBP_RANGE_SOURCE;
use obsidian_sync::{BreachSource, breach_source_matches_server};
use obsidian_vault::{
    BreachConsent, BreachFinding, BreachRequest, BreachScan, Check, SecurityReport, VaultStore,
};

use super::sync::{fetch_server_info, now_ms};
use super::{ObsidianStore, Session, SyncTransport, count, hex, item, vault};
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
pub struct BreachCoverageView {
    pub source: String,
    pub unchecked: u32,
    pub last_finished: Option<u64>,
    pub incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityReportWithBreachView {
    pub report: SecurityReportView,
    pub breach: Option<BreachCoverageView>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FlaggedItemView {
    pub vault_id: String,
    pub item_id: String,
    pub check: SecurityCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachFindingView {
    pub vault_id: String,
    pub item_id: String,
    pub dismissed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BreachConsentState {
    Pending,
    On,
    Paused,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachPlanView {
    pub source: Option<String>,
    pub pinned: Option<String>,
    pub policy_unknown: bool,
    pub refused: bool,
    pub consent: BreachConsentState,
    pub passwords: u32,
    pub lookups: u32,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BreachOutcome {
    Completed,
    Partial,
    Refused,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BreachRunView {
    pub outcome: BreachOutcome,
    pub source: Option<String>,
    pub lookups: u32,
    pub answered: u32,
    pub findings: Vec<BreachFindingView>,
}

enum Pinned {
    Read(Option<BreachSource>),
    Unknown,
}

struct Policy {
    server: Option<String>,
    generation: u64,
    pinned: Pinned,
}

struct Chosen {
    source: Option<String>,
    pinned: Option<String>,
    unknown: bool,
    refused: bool,
}

enum Start {
    Done(BreachRunView),
    Send {
        source: String,
        approval: [u8; obsidian_crypto::NONCE_LEN],
        requests: Vec<BreachRequest>,
        scan: BreachScan,
    },
}

impl Policy {
    fn choose(&self, session: &Session, asked: Option<&str>) -> Result<Chosen, ObsidianError> {
        if session.generation != self.generation {
            return Err(ObsidianError::Locked);
        }
        if session.store.linked_server() != self.server.as_deref() {
            return Err(ObsidianError::Busy);
        }
        let Pinned::Read(pinned) = &self.pinned else {
            return Ok(Chosen {
                source: None,
                pinned: None,
                unknown: true,
                refused: false,
            });
        };
        let source = BreachSource::resolve(pinned.as_ref(), asked, HIBP_RANGE_SOURCE)
            .map_err(|_| ObsidianError::InvalidInput)?;
        Ok(Chosen {
            refused: source.as_deref().is_some_and(|source| {
                !breach_source_matches_server(source, self.server.as_deref())
            }),
            source,
            pinned: pinned.as_ref().map(|pinned| pinned.as_str().to_owned()),
            unknown: false,
        })
    }
}

fn asked_source(asked: Option<String>) -> Result<Option<String>, ObsidianError> {
    let asked = asked.filter(|asked| !asked.is_empty());
    if let Some(asked) = &asked {
        obsidian_sync::validate_server_url(asked).map_err(|_| ObsidianError::InvalidInput)?;
    }
    Ok(asked)
}

fn consent_for(store: &VaultStore, chosen: &Chosen) -> Result<BreachConsentState, ObsidianError> {
    Ok(match store.breach_consent()? {
        BreachConsent::Pending => BreachConsentState::Pending,
        BreachConsent::Off => BreachConsentState::Off,
        BreachConsent::On(source) if chosen.source.as_ref() == Some(&source) => {
            BreachConsentState::On
        }
        BreachConsent::On(_) => {
            if !chosen.unknown {
                store.set_breach_consent(&BreachConsent::Paused)?;
            }
            BreachConsentState::Paused
        }
        BreachConsent::Paused => BreachConsentState::Paused,
    })
}

fn plan_view(
    session: &Session,
    chosen: Chosen,
    consent: BreachConsentState,
) -> Result<BreachPlanView, ObsidianError> {
    let store = &session.store;
    Ok(BreachPlanView {
        lookups: match &chosen.source {
            Some(source) => count(store.security_breach_requests(source)?.len()),
            None => 0,
        },
        passwords: count(store.security_breach_passwords()?),
        source: chosen.source,
        pinned: chosen.pinned,
        policy_unknown: chosen.unknown,
        refused: chosen.refused,
        consent,
        generation: session.generation,
    })
}

fn still_approved(
    session: &Session,
    generation: u64,
    source: &str,
    approval: [u8; obsidian_crypto::NONCE_LEN],
) -> Result<(), ObsidianError> {
    if session.generation != generation {
        return Err(ObsidianError::Locked);
    }
    if session.store.breach_approval(source)? != Some(approval) {
        return Err(ObsidianError::NotAllowed);
    }
    Ok(())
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

impl From<SecurityReport> for SecurityReportView {
    fn from(report: SecurityReport) -> Self {
        Self {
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
        }
    }
}

#[uniffi::export]
impl ObsidianStore {
    pub fn security_report(&self) -> Result<SecurityReportView, ObsidianError> {
        self.with(|session| Ok(session.store.security_report()?.into()))
    }

    pub fn security_report_with_breach_coverage(
        &self,
    ) -> Result<SecurityReportWithBreachView, ObsidianError> {
        self.with(|session| {
            let (report, breach) = session.store.security_report_with_breach_coverage()?;
            Ok(SecurityReportWithBreachView {
                report: report.into(),
                breach: breach.map(|coverage| BreachCoverageView {
                    source: coverage.source,
                    unchecked: count(coverage.unchecked),
                    last_finished: coverage.last_finished,
                    incomplete: coverage.incomplete,
                }),
            })
        })
    }

    pub fn flagged_items(&self) -> Result<Vec<FlaggedItemView>, ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .flagged_items()?
                .into_iter()
                .map(|flagged| FlaggedItemView {
                    vault_id: hex(&flagged.vault.0),
                    item_id: hex(&flagged.item.0),
                    check: SecurityCheck::of(flagged.check),
                })
                .collect())
        })
    }

    pub fn breach_plan(
        &self,
        asked: Option<String>,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<BreachPlanView, ObsidianError> {
        let asked = asked_source(asked)?;
        let policy = self.breach_policy(transport.as_ref(), false)?;
        self.with(|session| {
            let chosen = policy.choose(session, asked.as_deref())?;
            let consent = consent_for(&session.store, &chosen)?;
            plan_view(session, chosen, consent)
        })
    }

    pub fn set_breach_consent(
        &self,
        asked: Option<String>,
        approved: Option<String>,
        generation: u64,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<BreachPlanView, ObsidianError> {
        let asked = asked_source(asked)?;
        if approved.is_none() {
            self.with(|session| {
                if session.generation != generation {
                    return Err(ObsidianError::Locked);
                }
                session.store.set_breach_consent(&BreachConsent::Off)?;
                Ok(())
            })?;
        }
        let policy = self.breach_policy(transport.as_ref(), false)?;
        self.with(|session| {
            if session.generation != generation {
                return Err(ObsidianError::Locked);
            }
            let chosen = policy.choose(session, asked.as_deref())?;
            let mut consent = consent_for(&session.store, &chosen)?;
            if let Some(approved) = approved
                && !chosen.refused
                && chosen.source.as_ref() == Some(&approved)
            {
                session
                    .store
                    .set_breach_consent(&BreachConsent::On(approved))?;
                consent = BreachConsentState::On;
            }
            plan_view(session, chosen, consent)
        })
    }

    pub fn run_breach_check(
        &self,
        asked: Option<String>,
        expected: String,
        generation: u64,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<BreachRunView, ObsidianError> {
        let _run = match self.breach_run.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Err(ObsidianError::Busy),
        };
        let asked = asked_source(asked)?;
        let policy = self.breach_policy(transport.as_ref(), true)?;
        let start = self.with(|session| {
            if session.generation != generation {
                return Err(ObsidianError::Locked);
            }
            let chosen = policy.choose(session, asked.as_deref())?;
            let consent = consent_for(&session.store, &chosen)?;
            let Some(source) = chosen.source else {
                return Ok(Start::Done(BreachRunView {
                    outcome: BreachOutcome::Off,
                    source: None,
                    lookups: 0,
                    answered: 0,
                    findings: Vec::new(),
                }));
            };
            if chosen.refused {
                return Ok(Start::Done(BreachRunView {
                    lookups: count(session.store.security_breach_requests(&source)?.len()),
                    outcome: BreachOutcome::Refused,
                    source: Some(source),
                    answered: 0,
                    findings: Vec::new(),
                }));
            }
            if consent != BreachConsentState::On || source != expected {
                return Err(ObsidianError::NotAllowed);
            }
            let approval = session
                .store
                .breach_approval(&source)?
                .ok_or(ObsidianError::NotAllowed)?;
            let (requests, scan) = session.store.security_breach_scan(&source)?;
            Ok(Start::Send {
                source,
                approval,
                requests,
                scan,
            })
        })?;
        let (source, approval, requests, scan) = match start {
            Start::Done(view) => return Ok(view),
            Start::Send {
                source,
                approval,
                requests,
                scan,
            } => (source, approval, requests, scan),
        };
        let http = HttpClient::breach(
            &source,
            "obsidian-native",
            policy.server.as_deref(),
            ProxyMode::Direct,
        );
        let mut answers = Vec::new();
        let mut refused = false;
        for request in &requests {
            self.with(|session| still_approved(session, generation, &source, approval))?;
            match http.get(
                &request.url,
                request
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            ) {
                Ok(response) if response.status == 200 => {
                    answers.push((request.prefix.clone(), response.body));
                }
                Err(HttpError::Refused) => {
                    refused = answers.is_empty();
                    break;
                }
                _ => break,
            }
        }
        let now = now_ms()? / 1000;
        self.with(|session| {
            still_approved(session, generation, &source, approval)?;
            if refused {
                return Ok(BreachRunView {
                    outcome: BreachOutcome::Refused,
                    source: Some(source),
                    lookups: count(requests.len()),
                    answered: 0,
                    findings: Vec::new(),
                });
            }
            let (answered, found) =
                session
                    .store
                    .cache_breach_answers(scan, &answers, None, || true)?;
            let outcome = if answered == requests.len() {
                BreachOutcome::Completed
            } else {
                BreachOutcome::Partial
            };
            session
                .store
                .update_breach_schedule(&source, Some(approval), |schedule| {
                    if schedule.source != source {
                        schedule.source = source.clone();
                        schedule.next_due = None;
                        schedule.last_finished = None;
                    }
                    schedule.incomplete = outcome != BreachOutcome::Completed;
                    if outcome == BreachOutcome::Completed {
                        schedule.last_finished = Some(now);
                    }
                    true
                })?
                .ok_or(ObsidianError::NotAllowed)?;
            Ok(BreachRunView {
                outcome,
                source: Some(source.clone()),
                lookups: count(requests.len()),
                answered: count(answered),
                findings: found.into_iter().map(BreachFindingView::from).collect(),
            })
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

impl ObsidianStore {
    fn breach_policy(
        &self,
        transport: &dyn SyncTransport,
        sending: bool,
    ) -> Result<Policy, ObsidianError> {
        let (generation, server) = self.with(|session| {
            Ok((
                session.generation,
                session.store.linked_server().map(str::to_owned),
            ))
        })?;
        let pinned = match &server {
            None => Pinned::Read(None),
            Some(server) => {
                match fetch_server_info(server, |request| self.send_sync(transport, request)) {
                    Ok(info) => Pinned::Read(info.breach_source),
                    Err(error) if sending || error == ObsidianError::Locked => return Err(error),
                    Err(_) => Pinned::Unknown,
                }
            }
        };
        Ok(Policy {
            server,
            generation,
            pinned,
        })
    }
}
