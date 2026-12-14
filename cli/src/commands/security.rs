use obsidian_model::Item;
use obsidian_security::{BreachCheck, Check, HIBP_RANGE_SOURCE, PADDING_HEADER, audit, range_url};
use obsidian_sync::session::HttpRequest;
use obsidian_sync::{BreachSource, HttpMethod, ServerInfo, breach_source_matches_server};
use obsidian_vault::{ItemId, VaultId, VaultStore};
use serde_json::{Value, json};

use super::server::expect_ok;
use super::{Reply, count, find_item, hex};
use crate::args::CheckName;
use crate::error::CliError;
use crate::net::http::{CLI_USER_AGENT, Http, VaultLink};

type Key = (VaultId, ItemId);

pub fn report(store: &VaultStore) -> Result<Reply, CliError> {
    let items = items(store)?;
    let report = audit(items.iter().map(|(key, item)| (*key, *item)))
        .map_err(|error| CliError::Invalid(error.to_string()))?;
    let mut text = format!(
        "Checked {} on this device.\n",
        count(report.checked, "password")
    );
    let mut hidden = 0;
    let mut weak = Vec::new();
    let mut weak_text = String::new();
    for finding in &report.weak {
        if store.finding_dismissed(finding.key.0, finding.key.1, Check::Weak)? {
            hidden += 1;
            continue;
        }
        let (line, mut row) = row(store, finding.key)?;
        weak_text.push_str(&format!("  {line}  score {} of 4\n", finding.score));
        row["score"] = json!(finding.score);
        weak.push(row);
    }
    text.push_str(&format!("\nWeak ({})\n", weak.len()));
    text.push_str(&weak_text);
    let mut reused = Vec::new();
    let mut reused_text = String::new();
    for group in &report.reused {
        let mut rows = Vec::new();
        let mut lines = String::new();
        for key in group {
            if store.finding_dismissed(key.0, key.1, Check::Reused)? {
                hidden += 1;
                continue;
            }
            let (line, row) = row(store, *key)?;
            lines.push_str(if rows.is_empty() { "  - " } else { "    " });
            lines.push_str(&line);
            lines.push('\n');
            rows.push(row);
        }
        if rows.len() < 2 {
            continue;
        }
        reused_text.push_str(&lines);
        reused.push(Value::Array(rows));
    }
    text.push_str(&format!("\nReused ({})\n", count(reused.len(), "group")));
    text.push_str(&reused_text);
    if hidden > 0 {
        text.push_str(&format!("\n{} dismissed.\n", count(hidden, "finding")));
    }
    Ok(Reply::new(
        text,
        json!({"checked": report.checked, "weak": weak, "reused": reused, "dismissed": hidden}),
    ))
}

pub fn breaches(store: &VaultStore, check: bool, source: Option<&str>) -> Result<Reply, CliError> {
    let pinned = pinned_source(store, check)?;
    let pinned_name = pinned.as_ref().map(BreachSource::as_str);
    let source = match BreachSource::resolve(pinned.as_ref(), source, HIBP_RANGE_SOURCE) {
        Ok(Some(source)) => source,
        Ok(None) => {
            return Ok(Reply::new(
                "Nothing was sent. This server turns the breach check off for every account on it.\n"
                    .to_owned(),
                json!({"sent": false, "pinned": "off"}),
            ));
        }
        Err(_) => {
            return Err(CliError::Invalid(format!(
                "this server pins the breach source to {}; --source cannot change it",
                pinned_name.unwrap_or_default()
            )));
        }
    };
    let source = source.as_str();
    if !breach_source_matches_server(source, store.linked_server()) {
        return Err(CliError::Invalid(format!(
            "{source} is on this machine, but this vault is linked to {}; nothing was sent",
            store.linked_server().unwrap_or_default()
        )));
    }
    let items = items(store)?;
    let breach = BreachCheck::new(items.iter().map(|(key, item)| (*key, *item)));
    let prefixes = breach.prefixes().count();
    if !check {
        return Ok(Reply::new(
            format!(
                "Nothing was sent. With --check, {} to {source} carry only the first 5 characters of the SHA-1 hash of {}.\n",
                count(prefixes, "request"),
                count(breach.passwords(), "password"),
            ),
            json!({"sent": false, "source": source, "pinned": pinned_name, "passwords": breach.passwords(), "prefixes": prefixes}),
        ));
    }
    let http = Http::breach(source, CLI_USER_AGENT, VaultLink::of(store))?;
    let mut found = Vec::new();
    let mut answered = 0;
    let mut covered = 0;
    let mut stopped = None;
    for prefix in breach.prefixes() {
        let outcome = http
            .exchange(HttpRequest {
                method: HttpMethod::Get,
                url: range_url(&http.server, prefix),
                headers: vec![(PADDING_HEADER.0, PADDING_HEADER.1.to_owned())],
                body: Vec::new(),
            })
            .and_then(|response| {
                if response.status != 200 {
                    return Err(CliError::Server(format!(
                        "the breach source answered {}",
                        response.status
                    )));
                }
                breach
                    .answer(prefix, &response.body)
                    .map_err(|error| CliError::Server(error.to_string()))
            });
        match outcome {
            Ok(matches) => {
                found.extend(matches);
                answered += 1;
                covered += breach.keys_for_prefix(prefix).count();
            }
            Err(error @ CliError::AddressHere(_)) => return Err(error),
            Err(error) if answered == 0 => return Err(error),
            Err(error) => {
                stopped = Some(error);
                break;
            }
        }
    }
    let checked = if stopped.is_some() {
        format!("{covered} of {}", count(breach.passwords(), "password"))
    } else {
        count(breach.passwords(), "password")
    };
    let mut text = format!(
        "Checked {checked} with {source}{}: {} in a breach list.\n",
        if pinned_name.is_some() {
            ", the source your server pins"
        } else {
            ""
        },
        found.len()
    );
    if let Some(error) = &stopped {
        text.push_str(&format!(
            "Did not finish: {answered} of {} answered, then {error}. Not checked: {}.\n",
            count(prefixes, "lookup"),
            count(breach.passwords() - covered, "password"),
        ));
    }
    let mut rows = Vec::new();
    let mut hidden = 0;
    for finding in &found {
        if store.finding_dismissed(finding.key.0, finding.key.1, Check::Breached)? {
            hidden += 1;
            continue;
        }
        let (line, mut row) = row(store, finding.key)?;
        text.push_str(&format!("  {line}  seen {} times\n", finding.count));
        row["count"] = json!(finding.count);
        rows.push(row);
    }
    if hidden > 0 {
        text.push_str(&format!("{} dismissed.\n", count(hidden, "finding")));
    }
    Ok(Reply::new(
        text,
        json!({"sent": true, "source": source, "pinned": pinned_name, "passwords": breach.passwords(), "prefixes": prefixes, "answered": answered, "finished": stopped.is_none(), "breached": rows, "dismissed": hidden}),
    ))
}

fn check_of(name: CheckName) -> Check {
    match name {
        CheckName::Breached => Check::Breached,
        CheckName::Reused => Check::Reused,
        CheckName::Weak => Check::Weak,
    }
}

pub fn dismiss(store: &mut VaultStore, wanted: &str, name: CheckName) -> Result<Reply, CliError> {
    let check = check_of(name);
    let (vault, id) = find_item(store, wanted)?;
    store.dismiss_finding(vault, id, check)?;
    let (line, row) = row(store, (vault, id))?;
    Ok(Reply::new(
        format!(
            "Dismissed {} on {line}. It comes back when this item's password changes.\n",
            check.as_str()
        ),
        json!({"dismissed": check.as_str(), "item": row}),
    ))
}

pub fn show(store: &mut VaultStore, wanted: &str, name: CheckName) -> Result<Reply, CliError> {
    let check = check_of(name);
    let (vault, id) = find_item(store, wanted)?;
    store.show_finding(vault, id, check)?;
    let (line, row) = row(store, (vault, id))?;
    Ok(Reply::new(
        format!("Showing {} again on {line}.\n", check.as_str()),
        json!({"shown": check.as_str(), "item": row}),
    ))
}

fn pinned_source(store: &VaultStore, check: bool) -> Result<Option<BreachSource>, CliError> {
    let Some(server) = store.linked_server() else {
        return Ok(None);
    };
    let read = || -> Result<Option<BreachSource>, CliError> {
        let http = Http::new(server)?;
        Ok(ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?)?.breach_source)
    };
    match read() {
        Ok(pinned) => Ok(pinned),
        Err(error) if check => Err(error),
        Err(_) => Ok(None),
    }
}

fn items(store: &VaultStore) -> Result<Vec<(Key, &Item)>, CliError> {
    let mut items = Vec::new();
    for (vault, _) in store.vaults() {
        for (id, record) in store.items(vault)? {
            if record.trashed().is_none() {
                items.push(((vault, id), record.item()));
            }
        }
    }
    Ok(items)
}

fn row(store: &VaultStore, (vault, id): Key) -> Result<(String, Value), CliError> {
    let title = store.item(vault, id)?.item().title();
    let vault_name = store.vault(vault).map(|vault| vault.name()).unwrap_or("");
    Ok((
        format!("{}  {vault_name}  {title}", &hex(id.0)[..8]),
        json!({"id": hex(id.0), "vault": vault_name, "title": title}),
    ))
}
