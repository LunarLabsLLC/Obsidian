use std::io::Write;

use data_encoding::HEXLOWER;
use obsidian_sync::org::{
    OrgAuditEntry, OrgAuditPage, OrgAuditReportPage, OrgId, audit_report_request, audit_request,
};
use obsidian_sync::session::{HttpRequest, stamp};
use obsidian_vault::VaultStore;
use serde::Serialize;

use super::{expect_ok, linked};
use crate::error::CliError;

#[derive(Serialize)]
struct AuditLine<'a> {
    seq: i64,
    at: i64,
    event: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
}

impl<'a> From<&'a OrgAuditEntry> for AuditLine<'a> {
    fn from(entry: &'a OrgAuditEntry) -> Self {
        Self {
            seq: entry.seq,
            at: entry.at,
            event: &entry.event,
            account: entry.account.as_ref().map(|id| HEXLOWER.encode(id)),
            device: entry.device.as_ref().map(|id| HEXLOWER.encode(id)),
            subject: entry.subject.as_ref().map(|id| HEXLOWER.encode(id)),
        }
    }
}

pub(super) fn parse_org(org: &str) -> Result<OrgId, CliError> {
    HEXLOWER
        .decode(org.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(OrgId)
        .ok_or_else(|| {
            CliError::Invalid("expected a 32-digit lowercase hex organization ID".into())
        })
}

fn checked_after(after: i64) -> Result<i64, CliError> {
    if after < 0 {
        return Err(CliError::Invalid(
            "--after must be a non-negative sequence number".to_owned(),
        ));
    }
    Ok(after)
}

fn checked_limit(limit: Option<usize>) -> Result<Option<usize>, CliError> {
    if limit == Some(0) {
        return Err(CliError::Invalid(
            "--limit must be a positive count".to_owned(),
        ));
    }
    Ok(limit)
}

fn write_bounded_lines(
    body: &[u8],
    max_lines: usize,
    out: &mut dyn Write,
) -> std::io::Result<usize> {
    let mut written = 0;
    for chunk in body.split_inclusive(|&byte| byte == b'\n') {
        if written >= max_lines {
            break;
        }
        out.write_all(chunk)?;
        written += 1;
    }
    Ok(written)
}

pub fn audit_export(
    store: &VaultStore,
    org: &str,
    after: i64,
    limit: Option<usize>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let org = parse_org(org)?;
    let mut after = checked_after(after)?;
    let mut remaining = checked_limit(limit)?;
    let (client, http) = linked(store)?;
    loop {
        if remaining == Some(0) {
            return Ok(());
        }
        let request = audit_request(&client, store, org, after, stamp()?)?;
        let body = expect_ok(http.exchange(HttpRequest::from_client(&request))?)?;
        let page = OrgAuditPage::from_cbor(&body, after)?;
        let Some(last) = page.entries.last() else {
            return Ok(());
        };
        let take = remaining.map_or(page.entries.len(), |left| left.min(page.entries.len()));
        for entry in &page.entries[..take] {
            serde_json::to_writer(&mut *out, &AuditLine::from(entry))
                .map_err(std::io::Error::other)?;
            out.write_all(b"\n")?;
        }
        if let Some(left) = remaining.as_mut() {
            *left -= take;
            if *left == 0 {
                return Ok(());
            }
        }
        after = last.seq;
    }
}

pub fn audit_report(
    store: &VaultStore,
    org: &str,
    after: i64,
    limit: Option<usize>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let org = parse_org(org)?;
    let mut after = checked_after(after)?;
    let mut remaining = checked_limit(limit)?;
    let (client, http) = linked(store)?;
    loop {
        if remaining == Some(0) {
            return Ok(());
        }
        let request = audit_report_request(&client, store, org, after, stamp()?)?;
        let body = expect_ok(http.exchange(HttpRequest::from_client(&request))?)?;
        let page = OrgAuditReportPage::from_json_lines(&body, org, after)?;
        if page.entries == 0 {
            return Ok(());
        }
        match remaining.as_mut() {
            Some(left) => {
                let written = write_bounded_lines(&body, *left, out)?;
                *left -= written;
                if *left == 0 {
                    return Ok(());
                }
            }
            None => out.write_all(&body)?,
        }
        after = page.last_seq;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_after_rejects_negative_sequence() {
        assert_eq!(checked_after(0).unwrap(), 0);
        assert_eq!(checked_after(42).unwrap(), 42);
        assert!(checked_after(-1).is_err());
    }

    #[test]
    fn checked_limit_rejects_zero() {
        assert_eq!(checked_limit(None).unwrap(), None);
        assert_eq!(checked_limit(Some(10)).unwrap(), Some(10));
        assert!(checked_limit(Some(0)).is_err());
    }

    #[test]
    fn write_bounded_lines_slices_jsonl_cleanly() {
        let body = b"{\"seq\":1}\n{\"seq\":2}\n{\"seq\":3}\n";
        let mut out = Vec::new();
        let written = write_bounded_lines(body, 2, &mut out).unwrap();
        assert_eq!(written, 2);
        assert_eq!(out, b"{\"seq\":1}\n{\"seq\":2}\n");

        let mut all = Vec::new();
        let written_all = write_bounded_lines(body, 10, &mut all).unwrap();
        assert_eq!(written_all, 3);
        assert_eq!(all, body);
    }

    #[test]
    fn audit_export_line_contains_only_event_metadata() {
        let entry = OrgAuditEntry {
            seq: 7,
            at: 42,
            event: "org.admin.granted".to_owned(),
            account: Some(vec![0xab; 16].into()),
            device: None,
            subject: Some(vec![0xcd; 16].into()),
        };
        assert_eq!(
            serde_json::to_value(AuditLine::from(&entry)).unwrap(),
            serde_json::json!({
                "seq": 7,
                "at": 42,
                "event": "org.admin.granted",
                "account": "ab".repeat(16),
                "subject": "cd".repeat(16),
            })
        );
    }
}
