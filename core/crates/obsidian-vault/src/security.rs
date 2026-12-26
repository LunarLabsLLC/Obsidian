use std::collections::{BTreeMap, BTreeSet};

use obsidian_model::FieldKind;
use obsidian_security::dismiss::{dismiss, dismissed, show};
use obsidian_security::{
    BreachCheck, Breached, Check, PADDING_HEADER, SecurityError, audit_with, password, range_url,
    reused,
};

use crate::store::VaultStore;
use crate::{BreachConsent, ItemId, Record, VaultError, VaultId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityFinding {
    pub check: Check,
    pub score: Option<u8>,
    pub dismissed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEntry {
    pub vault: VaultId,
    pub vault_name: String,
    pub item: ItemId,
    pub title: String,
    pub subtitle: String,
    pub host: Option<String>,
    pub editable: bool,
    pub findings: Vec<SecurityFinding>,
    pub shares_password_with: Vec<ItemId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityReport {
    pub checked: usize,
    pub entries: Vec<SecurityEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachCoverage {
    pub source: String,
    pub unchecked: usize,
    pub last_finished: Option<u64>,
    pub incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachRequest {
    pub prefix: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

impl BreachRequest {
    pub(crate) fn for_prefix(source: &str, prefix: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
            url: range_url(source, prefix),
            headers: vec![(PADDING_HEADER.0.to_owned(), PADDING_HEADER.1.to_owned())],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachFinding {
    pub vault: VaultId,
    pub item: ItemId,
    pub count: u64,
    pub dismissed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlaggedItem {
    pub vault: VaultId,
    pub item: ItemId,
    pub check: Check,
}

type Key = (VaultId, ItemId);

fn hidden(record: &Record, check: Check) -> bool {
    password(record.item()).is_some_and(|password| dismissed(record.dismissed(), check, password))
}

fn security_error(error: SecurityError) -> VaultError {
    match error {
        SecurityError::Random => VaultError::Security,
        SecurityError::MalformedRange => VaultError::InvalidField,
        SecurityError::UnknownPrefix => VaultError::NotFound,
    }
}

fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, it)| it);
    let host = host.split_once(':').map_or(host, |(it, _)| it);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

impl VaultStore {
    pub fn security_report(&self) -> Result<SecurityReport, VaultError> {
        self.security_report_for(&BTreeSet::new(), true)
    }

    pub fn security_report_with_breach_coverage(
        &self,
    ) -> Result<(SecurityReport, Option<BreachCoverage>), VaultError> {
        self.with_breach_coverage(|breached, include| self.security_report_for(breached, include))
    }

    pub fn flagged_items(&self) -> Result<Vec<FlaggedItem>, VaultError> {
        Ok(self
            .with_breach_coverage(|breached, include| self.flagged_items_for(breached, include))?
            .0)
    }

    fn with_breach_coverage<T>(
        &self,
        read: impl FnOnce(&BTreeSet<Key>, bool) -> Result<T, VaultError>,
    ) -> Result<(T, Option<BreachCoverage>), VaultError> {
        let BreachConsent::On(source) = self.breach_consent()? else {
            return Ok((read(&BTreeSet::new(), false)?, None));
        };
        let approval = self.breach_approval(&source)?.ok_or(VaultError::Stale)?;
        let schedule = self.breach_schedule()?;
        let (hits, unchecked) = self.security_breach_cache()?;
        let (last_finished, incomplete) = if source == schedule.source {
            (schedule.last_finished, schedule.incomplete)
        } else {
            (None, false)
        };
        let show_breaches = !hits.is_empty() || last_finished.is_some() || incomplete;
        let result = read(&hits.into_iter().collect(), show_breaches)?;
        if self.breach_approval(&source)? != Some(approval) {
            return Err(VaultError::Stale);
        }
        Ok((
            result,
            Some(BreachCoverage {
                source,
                unchecked,
                last_finished,
                incomplete,
            }),
        ))
    }

    fn flagged_items_for(
        &self,
        breached: &BTreeSet<Key>,
        include_breaches: bool,
    ) -> Result<Vec<FlaggedItem>, VaultError> {
        let checked = self.checked_items()?;
        let mut flagged = BTreeMap::new();
        let shared = reused(
            checked
                .iter()
                .filter_map(|entry| Some((entry, password(entry.1.item())?))),
        )
        .map_err(security_error)?;
        for (key, record) in shared.into_iter().flatten() {
            if !hidden(record, Check::Reused) {
                flagged.insert(*key, Check::Reused);
            }
        }
        if include_breaches {
            for (key, record) in &checked {
                if breached.contains(key) && !hidden(record, Check::Breached) {
                    flagged.insert(*key, Check::Breached);
                }
            }
        }
        Ok(flagged
            .into_iter()
            .map(|((vault, item), check)| FlaggedItem { vault, item, check })
            .collect())
    }

    fn security_report_for(
        &self,
        breached: &BTreeSet<Key>,
        include_breaches: bool,
    ) -> Result<SecurityReport, VaultError> {
        let checked = self.checked_items()?;
        let audit = audit_with(
            checked.iter().map(|(key, record)| (*key, record.item())),
            &mut self.scores.borrow_mut(),
        )
        .map_err(security_error)?;
        let mut entries: Vec<SecurityEntry> = Vec::new();
        let mut add = |key: Key, finding: SecurityFinding, peers: &[ItemId]| {
            let Some((_, record)) = checked.iter().find(|(kept, _)| *kept == key) else {
                return;
            };
            let entry = match entries
                .iter_mut()
                .find(|entry| (entry.vault, entry.item) == key)
            {
                Some(entry) => entry,
                None => {
                    let item = record.item();
                    entries.push(SecurityEntry {
                        vault: key.0,
                        vault_name: self
                            .vault(key.0)
                            .map(|vault| vault.name().to_owned())
                            .unwrap_or_default(),
                        item: key.1,
                        title: item.title().to_owned(),
                        subtitle: item
                            .field("username")
                            .filter(|field| !field.kind().is_concealed())
                            .and_then(|field| field.as_text())
                            .unwrap_or("")
                            .to_owned(),
                        host: item
                            .fields()
                            .iter()
                            .filter(|field| *field.kind() == FieldKind::Url)
                            .find_map(|field| field.as_text().and_then(host)),
                        editable: !self.is_read_only(),
                        findings: Vec::new(),
                        shares_password_with: Vec::new(),
                    });
                    entries.last_mut().expect("the entry was just pushed")
                }
            };
            entry.findings.push(finding);
            entry.findings.sort_unstable_by_key(|finding| finding.check);
            for peer in peers {
                if !entry.shares_password_with.contains(peer) {
                    entry.shares_password_with.push(*peer);
                }
            }
        };
        for group in &audit.reused {
            for key in group {
                let peers: Vec<ItemId> = group
                    .iter()
                    .filter(|other| *other != key)
                    .map(|(_, item)| *item)
                    .collect();
                add(
                    *key,
                    self.finding(&checked, *key, Check::Reused, None)?,
                    &peers,
                );
            }
        }
        for weak in &audit.weak {
            add(
                weak.key,
                self.finding(&checked, weak.key, Check::Weak, Some(weak.score))?,
                &[],
            );
        }
        if include_breaches {
            for (key, record) in &checked {
                let hidden = hidden(record, Check::Breached);
                if hidden || breached.contains(key) {
                    add(
                        *key,
                        SecurityFinding {
                            check: Check::Breached,
                            score: None,
                            dismissed: hidden,
                        },
                        &[],
                    );
                }
            }
        }
        let worst = |entry: &SecurityEntry| entry.findings.first().map(|finding| finding.check);
        entries.sort_unstable_by(|left, right| {
            worst(left)
                .cmp(&worst(right))
                .then_with(|| left.title.cmp(&right.title))
                .then_with(|| left.item.0.cmp(&right.item.0))
        });
        Ok(SecurityReport {
            checked: audit.checked,
            entries,
        })
    }

    pub fn security_breach_requests(&self, source: &str) -> Result<Vec<BreachRequest>, VaultError> {
        Ok(self
            .breach_check()?
            .prefixes()
            .map(|prefix| BreachRequest::for_prefix(source, prefix))
            .collect())
    }

    pub fn security_breach_passwords(&self) -> Result<usize, VaultError> {
        Ok(self.breach_check()?.passwords())
    }

    pub fn security_breach_answer(
        &self,
        prefix: &str,
        body: &[u8],
    ) -> Result<Vec<BreachFinding>, VaultError> {
        let found = self
            .breach_check()?
            .answer(prefix, body)
            .map_err(security_error)?;
        found
            .into_iter()
            .map(|Breached { key, count }| {
                let record = self.item(key.0, key.1)?;
                Ok(BreachFinding {
                    vault: key.0,
                    item: key.1,
                    count,
                    dismissed: hidden(record, Check::Breached),
                })
            })
            .collect()
    }

    pub fn dismiss_finding(
        &mut self,
        vault: VaultId,
        item: ItemId,
        check: Check,
    ) -> Result<(), VaultError> {
        let now = self.unix_now();
        let record = self.live_item(vault, item)?;
        let password = password(record.item())
            .ok_or(VaultError::NotFound)?
            .to_owned();
        let dismissals = dismiss(record.dismissed(), check, &password, now);
        self.update_item(vault, item, |record| record.set_dismissed(dismissals))
    }

    pub fn show_finding(
        &mut self,
        vault: VaultId,
        item: ItemId,
        check: Check,
    ) -> Result<(), VaultError> {
        let now = self.unix_now();
        let dismissals = show(self.live_item(vault, item)?.dismissed(), check, now);
        self.update_item(vault, item, |record| record.set_dismissed(dismissals))
    }

    pub fn finding_dismissed(
        &self,
        vault: VaultId,
        item: ItemId,
        check: Check,
    ) -> Result<bool, VaultError> {
        Ok(hidden(self.item(vault, item)?, check))
    }

    fn breach_check(&self) -> Result<BreachCheck<Key>, VaultError> {
        Ok(BreachCheck::new(
            self.checked_items()?
                .iter()
                .map(|(key, record)| (*key, record.item()))
                .collect::<Vec<_>>(),
        ))
    }

    pub(crate) fn checked_items(&self) -> Result<Vec<(Key, &Record)>, VaultError> {
        let mut items = Vec::new();
        for (vault, _) in self.vaults() {
            for (item, record) in self.items(vault)? {
                if record.trashed().is_none() && password(record.item()).is_some() {
                    items.push(((vault, item), record));
                }
            }
        }
        Ok(items)
    }

    fn finding(
        &self,
        checked: &[(Key, &Record)],
        key: Key,
        check: Check,
        score: Option<u8>,
    ) -> Result<SecurityFinding, VaultError> {
        let record = checked
            .iter()
            .find(|(kept, _)| *kept == key)
            .map(|(_, record)| *record)
            .ok_or(VaultError::NotFound)?;
        Ok(SecurityFinding {
            check,
            score,
            dismissed: hidden(record, check),
        })
    }
}
