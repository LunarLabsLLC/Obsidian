use obsidian_cli::error::CliError;
use obsidian_cli::net::http::VaultLink;
use obsidian_security::{HIBP_RANGE_SOURCE, PADDING_HEADER, validate_range};
use obsidian_sync::session::{HttpRequest, HttpResponse};
use obsidian_sync::{BreachSource, HttpMethod, ServerInfo, breach_source_matches_server};
use obsidian_vault::{BreachConsent, BreachRequest, Check, VaultStore};
use serde::{Deserialize, Serialize};

use super::{Session, hex, unix_now};
use crate::error::{AppError, AppResult};

const WEEK: u64 = 7 * 24 * 60 * 60;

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
    pub editable: bool,
    pub entries: Vec<EntryView>,
    pub breached: Vec<u32>,
    pub unchecked: usize,
    pub last_breach: Option<BreachRunStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachRunStatus {
    source: String,
    last_finished: Option<u64>,
    incomplete: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachPlan {
    pub source: Option<String>,
    pub consent: ConsentState,
    pub generation: u64,
    pub pinned: Option<String>,
    pub unknown: bool,
    pub refused: bool,
    pub proxy_refused: bool,
    pub passwords: usize,
    pub lookups: usize,
    pub weekly: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ConsentState {
    Pending,
    On,
    Off,
    Paused,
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
    pub proxy_refused: bool,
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

struct Chosen {
    source: Option<String>,
    pinned: Option<String>,
    unknown: bool,
    refused: bool,
    proxy_refused: bool,
}

impl Chosen {
    fn unreadable() -> Self {
        Self {
            source: None,
            pinned: None,
            unknown: true,
            refused: false,
            proxy_refused: false,
        }
    }
}

fn source_of(store: &VaultStore, asked: Option<String>, sending: bool) -> AppResult<Chosen> {
    let pinned = match pinned_source(store, sending)? {
        Pinned::Read(pinned) => pinned,
        Pinned::Unknown => return Ok(Chosen::unreadable()),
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
    let mut chosen = chosen(
        source,
        pinned.as_ref().map(|pinned| pinned.as_str().to_owned()),
        store.linked_server(),
    );
    chosen.proxy_refused = !chosen.refused
        && chosen.source.as_deref().is_some_and(|source| {
            crate::net::breach_http(source, VaultLink::of(store))
                .is_ok_and(|http| http.proxy_refused())
        });
    Ok(chosen)
}

fn chosen(source: Option<String>, pinned: Option<String>, server: Option<&str>) -> Chosen {
    let refused = source
        .as_deref()
        .is_some_and(|source| !breach_source_matches_server(source, server));
    Chosen {
        source,
        pinned,
        unknown: false,
        refused,
        proxy_refused: false,
    }
}

fn consent_for(store: &VaultStore, chosen: &Chosen) -> AppResult<ConsentState> {
    Ok(match store.breach_consent()? {
        BreachConsent::Pending => ConsentState::Pending,
        BreachConsent::Off => ConsentState::Off,
        BreachConsent::On(source) if chosen.source.as_ref() == Some(&source) => ConsentState::On,
        BreachConsent::On(_) => {
            if !chosen.unknown {
                store.set_breach_consent(&BreachConsent::Paused)?;
            }
            ConsentState::Paused
        }
        BreachConsent::Paused => ConsentState::Paused,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct BreachProgress {
    answered: usize,
    lookups: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    AddressHere,
    Proxy,
}

type Answers = (Vec<(String, Vec<u8>)>, bool, Option<Refusal>);

fn collect(
    requests: &[BreachRequest],
    mut progress: impl FnMut(BreachProgress) -> AppResult<()>,
    mut send: impl FnMut(&BreachRequest) -> AppResult<Result<HttpResponse, CliError>>,
) -> AppResult<Answers> {
    let mut answers = Vec::new();
    let mut counts = BreachProgress {
        answered: 0,
        lookups: requests.len(),
    };
    progress(counts)?;
    for request in requests {
        match send(request)? {
            Ok(response) if response.status == 200 => {
                if validate_range(&response.body).is_ok() {
                    counts.answered += 1;
                    progress(counts)?;
                }
                answers.push((request.prefix.clone(), response.body));
            }
            Err(CliError::AddressHere(_)) => {
                let refusal = answers.is_empty().then_some(Refusal::AddressHere);
                return Ok((answers, false, refusal));
            }
            Err(CliError::ProxyRefused(_)) => {
                let refusal = answers.is_empty().then_some(Refusal::Proxy);
                return Ok((answers, false, refusal));
            }
            _ => return Ok((answers, false, None)),
        }
    }
    Ok((answers, true, None))
}

impl Session {
    pub fn security_report(&self) -> AppResult<SecurityReport> {
        self.with(|open| {
            let report = open.store.security_report()?;
            let (findings, unchecked) = open.store.security_breach_cache()?;
            let schedule = open.store.breach_schedule()?;
            let has_breach_run = (schedule.last_finished.is_some() || schedule.incomplete)
                && matches!(open.store.breach_consent()?,
                        BreachConsent::On(source) if source == schedule.source);
            let breached = findings
                .into_iter()
                .map(|(vault, item)| open.handles.mint(vault, item))
                .collect();
            let entries = report
                .entries
                .into_iter()
                .filter_map(|mut entry| {
                    if !has_breach_run {
                        entry
                            .findings
                            .retain(|finding| finding.check != Check::Breached);
                    }
                    (!entry.findings.is_empty()).then_some(entry)
                })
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
                editable: !open.store.is_read_only(),
                entries,
                breached,
                unchecked,
                last_breach: has_breach_run.then_some(BreachRunStatus {
                    source: schedule.source,
                    last_finished: schedule.last_finished,
                    incomplete: schedule.incomplete,
                }),
            })
        })
    }

    fn breach_gate(&self) -> std::sync::MutexGuard<'_, ()> {
        self.breach_send
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn plan(
        &self,
        asked: Option<String>,
        approval: Option<(Option<String>, u64)>,
    ) -> AppResult<BreachPlan> {
        self.update_breach_plan(asked, approval, None)
    }

    fn update_breach_plan(
        &self,
        asked: Option<String>,
        approval: Option<(Option<String>, u64)>,
        weekly: Option<(&str, u64, bool, u64)>,
    ) -> AppResult<BreachPlan> {
        let _gate = self.breach_gate();
        self.with(|open| {
            let store = &open.store;
            if approval
                .as_ref()
                .is_some_and(|(_, generation)| *generation != open.generation)
                || weekly.is_some_and(|(_, generation, _, _)| generation != open.generation)
            {
                return Err(AppError::Locked);
            }
            if matches!(approval, Some((None, _))) {
                store.set_breach_consent(&BreachConsent::Off)?;
            }
            let chosen = source_of(store, asked, false)?;
            let mut consent = consent_for(store, &chosen)?;
            if let Some((Some(expected), _)) = approval
                && !chosen.refused
                && chosen.source.as_ref() == Some(&expected)
            {
                self.live(open).check()?;
                store.set_breach_consent(&BreachConsent::On(expected))?;
                consent = ConsentState::On;
            }
            let mut schedule = store.breach_schedule()?;
            if let Some((source, _, enabled, now)) = weekly {
                if chosen.unknown
                    || chosen.refused
                    || consent != ConsentState::On
                    || chosen.source.as_deref() != Some(source)
                {
                    return Err(AppError::Refused);
                }
                self.live(open).check()?;
                schedule = store
                    .update_breach_schedule(source, None, |schedule| {
                        if schedule.source != source {
                            schedule.source = source.to_owned();
                            schedule.last_finished = None;
                            schedule.incomplete = false;
                        }
                        if enabled != schedule.next_due.is_some() {
                            schedule.revision = schedule.revision.wrapping_add(1);
                            schedule.next_due = enabled.then_some(now.saturating_add(WEEK));
                        }
                        true
                    })?
                    .ok_or(AppError::Refused)?;
            }
            Ok(BreachPlan {
                weekly: consent == ConsentState::On
                    && !chosen.refused
                    && chosen.source.as_deref() == Some(schedule.source.as_str())
                    && schedule.next_due.is_some(),
                proxy_refused: chosen.proxy_refused,
                passwords: store.security_breach_passwords()?,
                lookups: match &chosen.source {
                    Some(source) => store.security_breach_requests(source)?.len(),
                    None => 0,
                },
                source: chosen.source,
                pinned: chosen.pinned,
                unknown: chosen.unknown,
                refused: chosen.refused,
                consent,
                generation: open.generation,
            })
        })
    }

    pub fn breach_plan(&self, asked: Option<String>) -> AppResult<BreachPlan> {
        self.plan(asked, None)
    }

    pub fn set_breach_consent(
        &self,
        source: Option<String>,
        generation: u64,
    ) -> AppResult<BreachPlan> {
        self.plan(None, Some((source, generation)))
    }

    pub fn set_weekly_breach(
        &self,
        source: &str,
        generation: u64,
        enabled: bool,
    ) -> AppResult<BreachPlan> {
        self.update_breach_plan(None, None, Some((source, generation, enabled, unix_now())))
    }

    pub fn weekly_breach_check(&self) -> AppResult<bool> {
        Ok(self.run_weekly_breach(None, unix_now)?.is_some())
    }

    fn run_weekly_breach(
        &self,
        asked: Option<String>,
        clock: impl Fn() -> u64,
    ) -> AppResult<Option<BreachResult>> {
        let Ok(_running) = self.weekly_breach.try_lock() else {
            return Ok(None);
        };
        self.run_breach(asked, None, clock, |_| {})
    }

    pub fn breach_check(
        &self,
        asked: Option<String>,
        expected: &str,
        generation: u64,
        progress: impl FnMut(BreachProgress),
    ) -> AppResult<BreachResult> {
        self.run_breach(asked, Some((expected, generation)), unix_now, progress)?
            .ok_or(AppError::Refused)
    }

    fn run_breach(
        &self,
        asked: Option<String>,
        manual: Option<(&str, u64)>,
        clock: impl Fn() -> u64,
        mut progress: impl FnMut(BreachProgress),
    ) -> AppResult<Option<BreachResult>> {
        let start = {
            let _gate = self.breach_gate();
            self.with(|open| {
                let store = &open.store;
                let schedule = store.breach_schedule()?;
                let now = clock();
                if let Some((_, generation)) = manual {
                    if open.generation != generation {
                        return Err(AppError::Locked);
                    }
                } else if !schedule.next_due.is_some_and(|due| now >= due)
                    || store.breach_consent()? != BreachConsent::On(schedule.source.clone())
                {
                    return Ok(None);
                }
                let chosen = source_of(store, asked, manual.is_some())?;
                let consent = consent_for(store, &chosen)?;
                if manual.is_none()
                    && (consent != ConsentState::On
                        || chosen.refused
                        || chosen.proxy_refused
                        || chosen.source.as_deref() != Some(schedule.source.as_str()))
                {
                    return Ok(None);
                }
                let approval = match chosen.source.as_deref() {
                    Some(source) => store.breach_approval(source)?,
                    None => None,
                };
                let live = self.live(open);
                if consent == ConsentState::On
                    && !chosen.refused
                    && !chosen.proxy_refused
                    && chosen.source.as_deref() == Some(schedule.source.as_str())
                    && manual.is_none_or(|(expected, _)| expected == schedule.source)
                    && schedule.next_due.is_some()
                {
                    live.check()?;
                    let updated =
                        store.update_breach_schedule(&schedule.source, approval, |current| {
                            if current.source != schedule.source
                                || current.revision != schedule.revision
                                || current.next_due.is_none()
                                || (manual.is_none() && current.next_due != schedule.next_due)
                            {
                                return false;
                            }
                            current.next_due = Some(now.saturating_add(WEEK));
                            true
                        })?;
                    if manual.is_none() && updated.is_none() {
                        return Ok(None);
                    }
                }
                Ok(Some((
                    chosen,
                    consent,
                    approval,
                    live,
                    manual.is_none().then_some(schedule.revision),
                )))
            })?
        };
        let Some((chosen, consent, approval, live, weekly_revision)) = start else {
            return Ok(None);
        };
        let Some(source) = chosen.source else {
            return Ok(Some(BreachResult {
                source: None,
                pinned: chosen.pinned,
                lookups: 0,
                answered: 0,
                finished: true,
                refused: false,
                proxy_refused: false,
                findings: Vec::new(),
            }));
        };
        if chosen.refused || chosen.proxy_refused {
            let lookups = self.with(|open| {
                live.check()?;
                Ok(open.store.security_breach_requests(&source)?.len())
            })?;
            return Ok(Some(BreachResult {
                source: Some(source),
                pinned: chosen.pinned,
                lookups,
                answered: 0,
                finished: false,
                refused: chosen.refused,
                proxy_refused: chosen.proxy_refused,
                findings: Vec::new(),
            }));
        }
        if consent != ConsentState::On || manual.is_some_and(|(expected, _)| source != expected) {
            return Err(AppError::Refused);
        }
        let approval = approval.ok_or(AppError::Refused)?;
        let still_approved = |store: &VaultStore| -> AppResult<()> {
            live.check()?;
            if store.breach_approval(&source)? != Some(approval) {
                return Err(AppError::Refused);
            }
            if let Some(revision) = weekly_revision {
                let schedule = store.breach_schedule()?;
                if schedule.source != source
                    || schedule.next_due.is_none()
                    || schedule.revision != revision
                {
                    return Err(AppError::Refused);
                }
            }
            Ok(())
        };
        let ((requests, scan), http) = self.with(|open| {
            still_approved(&open.store)?;
            Ok((
                open.store.security_breach_scan(&source)?,
                crate::net::breach_http(&source, VaultLink::of(&open.store))?,
            ))
        })?;
        if weekly_revision.is_some() && requests.is_empty() {
            return Ok(None);
        }
        let mut answered = 0;
        let (answers, finished, refusal) = collect(
            &requests,
            |counts| {
                live.check()?;
                answered = counts.answered;
                progress(counts);
                Ok(())
            },
            |request| {
                let _gate = self.breach_gate();
                self.with(|open| still_approved(&open.store))?;
                live.check()?;
                Ok(http.exchange(HttpRequest {
                    method: HttpMethod::Get,
                    url: request.url.clone(),
                    headers: vec![(PADDING_HEADER.0, PADDING_HEADER.1.to_owned())],
                    body: Vec::new(),
                }))
            },
        )?;
        if refusal == Some(Refusal::Proxy) {
            live.check()?;
            return Ok(weekly_revision.is_none().then(|| BreachResult {
                source: Some(source),
                pinned: chosen.pinned,
                lookups: requests.len(),
                answered: 0,
                finished: false,
                refused: false,
                proxy_refused: true,
                findings: Vec::new(),
            }));
        }
        let _gate = self.breach_gate();
        self.with(|open| {
            still_approved(&open.store)?;
            let (_, found) =
                open.store
                    .cache_breach_answers(scan, &answers, weekly_revision, || live.holds())?;
            let findings = found
                .into_iter()
                .map(|finding| BreachFindingView {
                    handle: open.handles.mint(finding.vault, finding.item),
                    dismissed: finding.dismissed,
                })
                .collect();
            let finished = finished && answered == answers.len();
            live.check()?;
            open.store
                .update_breach_schedule(&source, Some(approval), |schedule| {
                    if weekly_revision.is_some_and(|revision| revision != schedule.revision) {
                        return false;
                    }
                    if schedule.source != source {
                        schedule.source = source.clone();
                        schedule.next_due = None;
                        schedule.last_finished = None;
                    }
                    schedule.incomplete = !finished;
                    let time = clock();
                    if finished {
                        schedule.last_finished = Some(time);
                    }
                    if let Some(due) = schedule.next_due {
                        schedule.next_due = Some(due.max(time.saturating_add(WEEK)));
                    }
                    true
                })?
                .ok_or(AppError::Refused)?;
            Ok(Some(BreachResult {
                source: Some(source.clone()),
                pinned: chosen.pinned.clone(),
                lookups: requests.len(),
                answered,
                finished,
                refused: refusal == Some(Refusal::AddressHere),
                proxy_refused: false,
                findings,
            }))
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
    use super::*;
    use crate::error::AppError;
    use crate::sync::server::tests::server_with;
    use crate::vault::items::ItemInput;
    use crate::vault::items::tests::{add_login, field};
    use crate::vault::testing::{PASSWORD, Scratch};

    fn range_server(bodies: Vec<&'static str>) -> String {
        range_server_with(move |index| bodies[index.min(bodies.len() - 1)])
    }

    fn range_server_with(
        mut body_for: impl FnMut(usize) -> &'static str + Send + 'static,
    ) -> String {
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
                let body = body_for(index);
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

    fn approve(session: &Session, asked: Option<String>) -> BreachPlan {
        let plan = session.breach_plan(asked.clone()).unwrap();
        let approved = session
            .plan(asked, Some((plan.source, plan.generation)))
            .unwrap();
        assert_eq!(approved.consent, ConsentState::On);
        approved
    }

    fn approved_check(session: &Session, source: String) -> BreachResult {
        let plan = approve(session, Some(source.clone()));
        session
            .breach_check(Some(source.clone()), &source, plan.generation, |_| {})
            .unwrap()
    }

    const GOOD_RANGE: &str =
        "B9BC1D7D24711256C2C5EB4543B1C26DAC4:271\r\n00000000000000000000000000000000000:0\r\n";

    fn answer(status: u16, body: &str) -> AppResult<Result<HttpResponse, CliError>> {
        Ok(Ok(HttpResponse {
            status,
            body: body.as_bytes().to_vec(),
        }))
    }

    fn asking(count: usize) -> Vec<BreachRequest> {
        (0..count)
            .map(|index| BreachRequest {
                prefix: format!("ABCD{index}"),
                url: format!("https://breach.example/range/ABCD{index}"),
                headers: Vec::new(),
            })
            .collect()
    }

    #[test]
    fn a_refusal_on_the_first_lookup_is_a_run_that_never_started() {
        let requests = asking(2);
        let (answers, finished, refusal) = collect(
            &requests,
            |_| Ok(()),
            |request| {
                assert_eq!(request.prefix, "ABCD0");
                Ok(Err(CliError::AddressHere(
                    "https://breach.example".to_owned(),
                )))
            },
        )
        .unwrap();
        assert!(answers.is_empty());
        assert!(!finished);
        assert_eq!(refusal, Some(Refusal::AddressHere));
    }

    #[test]
    fn a_proxy_refusal_on_the_first_lookup_is_its_own_run_that_never_started() {
        let requests = asking(3);
        let mut sent = 0;
        let mut updates = Vec::new();
        let (answers, finished, refusal) = collect(
            &requests,
            |counts| {
                updates.push(counts);
                Ok(())
            },
            |_| {
                sent += 1;
                Ok(Err(CliError::ProxyRefused(
                    "https://breach.example".to_owned(),
                )))
            },
        )
        .unwrap();
        assert_eq!(sent, 1);
        assert_eq!(
            updates,
            [BreachProgress {
                answered: 0,
                lookups: 3
            }]
        );
        assert!(answers.is_empty());
        assert!(!finished);
        assert_eq!(refusal, Some(Refusal::Proxy));

        let mut asked = 0;
        let (answers, finished, refusal) = collect(
            &requests,
            |_| Ok(()),
            |_| {
                asked += 1;
                if asked == 1 {
                    answer(200, GOOD_RANGE)
                } else {
                    Ok(Err(CliError::ProxyRefused(
                        "https://breach.example".to_owned(),
                    )))
                }
            },
        )
        .unwrap();
        assert_eq!(answers.len(), 1);
        assert!(!finished);
        assert_eq!(refusal, None);

        let (_, finished, refusal) = collect(
            &requests,
            |_| Ok(()),
            |_| {
                Ok(Err(CliError::Unreachable(
                    "cannot reach https://breach.example".to_owned(),
                )))
            },
        )
        .unwrap();
        assert!(!finished);
        assert_eq!(refusal, None);
    }

    #[test]
    fn a_refusal_after_a_lookup_went_out_is_an_ordinary_unfinished_run() {
        let requests = asking(3);
        let mut asked = 0;
        let (answers, finished, refusal) = collect(
            &requests,
            |_| Ok(()),
            |_| {
                asked += 1;
                if asked == 1 {
                    answer(200, GOOD_RANGE)
                } else {
                    Ok(Err(CliError::AddressHere(
                        "https://breach.example".to_owned(),
                    )))
                }
            },
        )
        .unwrap();
        assert_eq!(answers.len(), 1);
        assert!(!finished);
        assert_eq!(refusal, None);
    }

    #[test]
    fn a_refusal_after_an_answer_that_will_not_parse_is_not_a_refused_run() {
        let requests = asking(2);
        let mut asked = 0;
        let mut updates = Vec::new();
        let (answers, finished, refusal) = collect(
            &requests,
            |counts| {
                updates.push(counts);
                Ok(())
            },
            |_| {
                asked += 1;
                if asked == 1 {
                    answer(200, "not a range answer\r\n")
                } else {
                    Ok(Err(CliError::AddressHere(
                        "https://breach.example".to_owned(),
                    )))
                }
            },
        )
        .unwrap();
        assert_eq!(
            updates,
            [BreachProgress {
                answered: 0,
                lookups: 2
            }]
        );
        assert_eq!(answers.len(), 1);
        assert!(!finished);
        assert_eq!(refusal, None);
    }

    #[test]
    fn only_an_address_on_this_computer_refuses_and_it_keeps_the_mirror_it_names() {
        let mirror = "http://127.0.0.1:9";
        let here = chosen(
            Some(mirror.to_owned()),
            Some(mirror.to_owned()),
            Some("https://vault.example"),
        );
        assert!(here.refused);
        assert!(!here.unknown);
        assert_eq!(here.source.as_deref(), Some(mirror));
        assert_eq!(here.pinned.as_deref(), Some(mirror));

        let server_here = chosen(
            Some(mirror.to_owned()),
            Some(mirror.to_owned()),
            Some("http://127.0.0.1:8808"),
        );
        assert!(!server_here.refused);

        let away = chosen(
            Some("https://breach.example".to_owned()),
            None,
            Some("https://vault.example"),
        );
        assert!(!away.refused);
        assert_eq!(away.source.as_deref(), Some("https://breach.example"));
    }

    #[test]
    fn consent_is_durable_and_a_different_source_requires_a_new_approval() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (scratch, _) = one_login("breach-consent");
        let hits = Arc::new(AtomicUsize::new(0));
        let sources = [0, 1].map(|_| {
            let hits = Arc::clone(&hits);
            range_server_with(move |_| {
                hits.fetch_add(1, Ordering::SeqCst);
                GOOD_RANGE
            })
        });
        let [first, next] = &sources;
        let plan =
            |session: &Session, source: &String| session.breach_plan(Some(source.clone())).unwrap();
        let check = |session: &Session, source: &String, expected: &str, generation| {
            session.breach_check(Some(source.clone()), expected, generation, |_| {})
        };
        let session = &scratch.session;
        let initial = plan(session, first);
        assert_eq!(initial.consent, ConsentState::Pending);
        assert!(matches!(
            check(session, first, first, initial.generation),
            Err(AppError::Refused)
        ));
        let stale = session
            .plan(
                Some(next.clone()),
                Some((initial.source, initial.generation)),
            )
            .unwrap();
        assert_eq!(stale.consent, ConsentState::Pending);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        approve(session, Some(first.clone()));
        assert!(session.lock());
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(plan(session, first).consent, ConsentState::On);
        session.lock_and_close();
        let session = Session::new(session.dir.clone(), super::super::Keeping::None);
        session.unlock(PASSWORD, None).unwrap();

        let reopened = plan(&session, first);
        assert_eq!(reopened.consent, ConsentState::On);
        assert!(matches!(
            check(&session, next, first, reopened.generation),
            Err(AppError::Refused)
        ));
        assert_eq!(plan(&session, next).consent, ConsentState::Paused);
        assert_eq!(plan(&session, first).consent, ConsentState::Paused);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let approved = approve(&session, Some(next.clone()));
        assert!(
            check(&session, next, next, approved.generation)
                .unwrap()
                .finished
        );
        session
            .set_breach_consent(None, approved.generation)
            .unwrap();
        session.lock_and_close();
        let session = Session::new(session.dir.clone(), super::super::Keeping::None);
        session.unlock(PASSWORD, None).unwrap();
        let off = plan(&session, first);
        assert_eq!(off.consent, ConsentState::Off);
        assert!(matches!(
            check(&session, first, first, off.generation),
            Err(AppError::Refused)
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let approved_again = approve(&session, Some(first.clone()));
        assert!(
            check(&session, first, first, approved_again.generation)
                .unwrap()
                .finished
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn weekly_checks_require_separate_consent_and_retry_on_the_next_due_date() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let (scratch, _) = one_login("breach-weekly");
        let hits = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&hits);
        let source = range_server_with(move |_| match observed.fetch_add(1, Ordering::SeqCst) {
            2 => "invalid range",
            _ => GOOD_RANGE,
        });
        let session = &scratch.session;
        let manual = approve(session, Some(source.clone()));
        let tick = |session: &Session, now| session.run_weekly_breach(Some(source.clone()), || now);
        let enable = |session: &Session, generation, now| {
            session
                .update_breach_plan(
                    Some(source.clone()),
                    None,
                    Some((&source, generation, true, now)),
                )
                .unwrap()
        };
        let now = 1_000_000;
        assert!(!manual.weekly);
        assert!(tick(session, now).unwrap().is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let manual_result = session
            .run_breach(
                Some(source.clone()),
                Some((&source, manual.generation)),
                || now,
                |_| {},
            )
            .unwrap()
            .unwrap();
        assert!(manual_result.finished);
        assert!(enable(session, manual.generation, now).weekly);
        session
            .save_item(&ItemInput {
                handle: None,
                vault: session.snapshot().unwrap().vaults[0].id.clone(),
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
        assert!(tick(session, now + WEEK - 1).unwrap().is_none());
        assert!(session.lock());
        assert!(matches!(tick(session, now + WEEK), Err(AppError::Locked)));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        session.lock_and_close();

        let reopened = Session::new(session.dir.clone(), super::super::Keeping::None);
        reopened.unlock(PASSWORD, None).unwrap();
        let attempt = tick(&reopened, now + WEEK).unwrap().unwrap();
        assert!(!attempt.finished);
        assert_eq!((attempt.answered, attempt.lookups), (1, 2));
        let status = reopened.security_report().unwrap().last_breach.unwrap();
        assert_eq!(status.last_finished, Some(now));
        assert!(status.incomplete);
        assert!(tick(&reopened, now + WEEK).unwrap().is_none());
        assert!(tick(&reopened, now + 2 * WEEK - 1).unwrap().is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        let running = reopened.weekly_breach.lock().unwrap();
        assert!(tick(&reopened, now + 2 * WEEK).unwrap().is_none());
        drop(running);
        assert!(tick(&reopened, now + 2 * WEEK).unwrap().unwrap().finished);
        assert!(tick(&reopened, now + 2 * WEEK).unwrap().is_none());
        let status = reopened.security_report().unwrap().last_breach.unwrap();
        assert_eq!(status.last_finished, Some(now + 2 * WEEK));
        assert!(!status.incomplete);

        let other = range_server_with(|_| panic!("unapproved source received a lookup"));
        assert!(
            reopened
                .run_weekly_breach(Some(other), || now + 3 * WEEK)
                .unwrap()
                .is_none()
        );
        assert!(!approve(&reopened, Some(source.clone())).weekly);
        assert!(tick(&reopened, now + 4 * WEEK).unwrap().is_none());
        let plan = reopened.breach_plan(Some(source.clone())).unwrap();
        assert!(enable(&reopened, plan.generation, now + 4 * WEEK).weekly);
        reopened.set_breach_consent(None, plan.generation).unwrap();
        assert!(tick(&reopened, now + 5 * WEEK).unwrap().is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn a_breach_response_cannot_update_a_reopened_vault() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (scratch, _) = one_login("breach-reopened");
        let session = &scratch.session;
        let (arrived, request) = mpsc::channel();
        let (release, reply) = mpsc::channel();
        let source = range_server_with(move |_| {
            arrived.send(()).unwrap();
            reply.recv_timeout(Duration::from_secs(30)).unwrap();
            GOOD_RANGE
        });

        let approved = approve(session, Some(source.clone()));
        let (publish, updates) = mpsc::channel();
        std::thread::scope(|scope| {
            let checking = scope.spawn(|| {
                session.breach_check(
                    Some(source.clone()),
                    &source,
                    approved.generation,
                    |counts| {
                        publish.send(counts).unwrap();
                    },
                )
            });
            request.recv_timeout(Duration::from_secs(30)).unwrap();
            assert!(session.lock());
            session.unlock(PASSWORD, None).unwrap();
            release.send(()).unwrap();
            assert!(matches!(checking.join().unwrap(), Err(AppError::Locked)));
        });
        assert_eq!(
            updates.try_iter().collect::<Vec<_>>(),
            [BreachProgress {
                answered: 0,
                lookups: 1
            }]
        );
        let report = session.security_report().unwrap();
        assert_eq!(report.unchecked, 1);
        assert!(report.breached.is_empty());
        assert!(session.lock());
        session.unlock(PASSWORD, None).unwrap();
        let report = session.security_report().unwrap();
        assert_eq!(report.unchecked, 1);
        assert!(report.breached.is_empty());
    }

    #[test]
    fn final_response_cannot_commit_after_source_consent_changes() {
        for (weekly, revoke_source, reapprove) in [
            (false, true, false),
            (false, true, true),
            (true, true, true),
            (true, false, true),
        ] {
            let (scratch, _) = one_login("breach-final-consent");
            let session = &scratch.session;
            let source = range_server(vec![GOOD_RANGE]);
            let plan = approve(session, Some(source.clone()));
            let set_weekly = |enabled, now| {
                session
                    .update_breach_plan(
                        Some(source.clone()),
                        None,
                        Some((&source, plan.generation, enabled, now)),
                    )
                    .unwrap()
            };
            if weekly {
                assert!(set_weekly(true, 0).weekly);
            }
            let mut changed = false;
            let result = session.run_breach(
                Some(source.clone()),
                (!weekly).then_some((source.as_str(), plan.generation)),
                || WEEK,
                |counts| {
                    if counts.answered == counts.lookups && counts.lookups != 0 {
                        changed = true;
                        if revoke_source {
                            session.set_breach_consent(None, plan.generation).unwrap();
                            if reapprove {
                                approve(session, Some(source.clone()));
                            }
                        } else {
                            assert!(!set_weekly(false, WEEK).weekly);
                        }
                        if weekly && reapprove {
                            assert!(set_weekly(true, WEEK).weekly);
                        }
                    }
                },
            );
            assert!(changed);
            assert!(matches!(result, Err(AppError::Refused)));
            let report = session.security_report().unwrap();
            assert!(report.breached.is_empty());
            assert_eq!(report.unchecked, 1);
            assert!(report.last_breach.is_none());
        }
    }

    #[test]
    fn changing_source_or_turning_off_clears_cached_results_across_reopen() {
        let (scratch, handle) = one_login("breach-cache-consent");
        let session = &scratch.session;
        let first = range_server(vec![GOOD_RANGE]);
        let next = range_server(vec![GOOD_RANGE]);
        assert!(approved_check(session, first).finished);
        let report = session.security_report().unwrap();
        assert!(report.editable);
        assert_eq!(report.breached, [handle]);
        assert_eq!(report.unchecked, 0);
        session
            .dismiss_finding(handle, CheckName::Breached)
            .unwrap();
        assert!(
            session
                .security_report()
                .unwrap()
                .entries
                .iter()
                .any(|entry| {
                    entry
                        .findings
                        .iter()
                        .any(|finding| finding.check == "breached")
                })
        );

        let assert_cleared = |session: &Session| {
            let report = session.security_report().unwrap();
            assert!(report.breached.is_empty());
            assert_eq!(report.unchecked, 1);
            assert!(report.last_breach.is_none());
            assert!(report.entries.iter().all(|entry| {
                entry
                    .findings
                    .iter()
                    .all(|finding| finding.check != "breached")
            }));
        };
        let reopen = |session: &Session| {
            session.lock_and_close();
            let reopened = Session::new(session.dir.clone(), super::super::Keeping::None);
            reopened.unlock(PASSWORD, None).unwrap();
            reopened
        };
        approve(session, Some(next.clone()));
        assert_cleared(session);
        let session = reopen(session);
        assert_cleared(&session);

        assert!(approved_check(&session, next.clone()).finished);
        let report = session.security_report().unwrap();
        assert_eq!(report.breached.len(), 1);
        assert_eq!(report.unchecked, 0);
        let plan = session.breach_plan(Some(next)).unwrap();
        session.set_breach_consent(None, plan.generation).unwrap();
        assert_cleared(&session);
        assert_cleared(&reopen(&session));
    }

    #[test]
    fn a_same_source_partial_run_keeps_previously_checked_results() {
        let (scratch, handle) = one_login("breach-malformed");
        let session = &scratch.session;
        session
            .save_item(&ItemInput {
                handle: None,
                vault: session.snapshot().unwrap().vaults[0].id.clone(),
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
        let source = range_server(vec![GOOD_RANGE, "", "not a range answer\r\n", ""]);
        let good = approved_check(session, source.clone());
        assert!(good.finished);
        assert_eq!(good.answered, 2);
        assert_eq!(session.security_report().unwrap().breached, [handle]);

        let partial = approved_check(session, source);
        assert!(!partial.finished);
        assert_eq!((partial.answered, partial.lookups), (1, 2));
        assert!(partial.findings.is_empty());
        let report = session.security_report().unwrap();
        assert_eq!(report.breached, [handle]);
        assert_eq!(report.unchecked, 0);
    }

    #[test]
    fn the_report_counts_the_passwords_no_answer_covers() {
        let (scratch, _) = one_login("breach-coverage");
        let session = &scratch.session;
        assert_eq!(session.security_report().unwrap().unchecked, 1);
        approved_check(session, range_server(vec![GOOD_RANGE]));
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
        let approved = approve(session, None);
        let source = approved.source.as_deref().unwrap();
        let now = 1_000_000;
        assert!(
            session
                .update_breach_plan(None, None, Some((source, approved.generation, true, now)))
                .unwrap()
                .weekly
        );

        drop(server);
        assert!(
            session
                .run_weekly_breach(None, || now + WEEK)
                .unwrap()
                .is_none()
        );
        let plan = session.breach_plan(None).unwrap();
        assert!(plan.unknown);
        assert_eq!(plan.source, None);
        assert_eq!(plan.pinned, None);
        assert_eq!(plan.lookups, 0);
        assert!(
            session
                .breach_check(None, "", plan.generation, |_| {})
                .is_err()
        );
    }

    #[test]
    fn breach_results_survive_reopen_until_credentials_change_or_are_deleted() {
        let (scratch, _) = one_login("breach-kept");
        let session = &scratch.session;
        let vault = session.snapshot().unwrap().vaults[0].id.clone();
        add_login(session, "Other");
        session
            .save_item(&ItemInput {
                handle: None,
                vault: vault.clone(),
                kind: "login".to_owned(),
                title: "Clean".to_owned(),
                fields: vec![field(
                    "password",
                    "hidden",
                    Some("tidal-gravel-orbit-ember-52"),
                )],
                opened: None,
            })
            .unwrap();
        let checked = approved_check(session, range_server(vec![GOOD_RANGE, ""]));
        assert!(checked.finished);
        assert_eq!(checked.answered, 2);

        assert!(session.lock());
        session.unlock(PASSWORD, None).unwrap();
        let report = session.security_report().unwrap();
        assert_eq!(report.unchecked, 0);
        let [changed, deleted] = report.breached.as_slice() else {
            panic!("both original credentials must have cached findings");
        };

        session
            .save_item(&ItemInput {
                handle: Some(*changed),
                vault,
                kind: "login".to_owned(),
                title: "Shop".to_owned(),
                fields: vec![field(
                    "password",
                    "hidden",
                    Some("tidal-gravel-orbit-ember-52"),
                )],
                opened: None,
            })
            .unwrap();
        let report = session.security_report().unwrap();
        assert_eq!(report.unchecked, 1);
        assert_eq!(report.breached, [*deleted]);

        session.trash_items(&[*deleted]).unwrap();
        session.delete_forever(*deleted).unwrap();
        assert!(session.lock());
        session.unlock(PASSWORD, None).unwrap();
        let report = session.security_report().unwrap();
        assert_eq!(report.unchecked, 1);
        assert!(report.breached.is_empty());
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
                .breach_check(Some("https://elsewhere.example".to_owned()), "", plan.generation, |_| {})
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

        let approved = approve(session, None);
        let checked = session
            .breach_check(None, &range, approved.generation, |_| {})
            .unwrap();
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
            .breach_check(
                Some("https://elsewhere.example".to_owned()),
                "",
                plan.generation,
                |_| {},
            )
            .unwrap();
        assert_eq!(checked.source, None);
        assert_eq!(checked.pinned.as_deref(), Some("off"));
        assert_eq!(checked.lookups, 0);
        assert_eq!(checked.answered, 0);
        assert!(checked.finished);
        assert!(checked.findings.is_empty());
    }
}
