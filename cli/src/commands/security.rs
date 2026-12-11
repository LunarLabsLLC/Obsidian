use obsidian_model::Item;
use obsidian_security::{BreachCheck, HIBP_RANGE_SOURCE, PADDING_HEADER, audit, range_url};
use obsidian_sync::session::HttpRequest;
use obsidian_sync::{BreachSource, HttpMethod, ServerInfo};
use obsidian_vault::{ItemId, VaultId, VaultStore};
use serde_json::{Value, json};

use super::server::expect_ok;
use super::{Reply, count, hex};
use crate::error::CliError;
use crate::net::http::Http;

type Key = (VaultId, ItemId);

pub fn report(store: &VaultStore) -> Result<Reply, CliError> {
    let items = items(store)?;
    let report = audit(items.iter().map(|(key, item)| (*key, *item)))
        .map_err(|error| CliError::Invalid(error.to_string()))?;
    let mut text = format!(
        "Checked {} on this device.\n",
        count(report.checked, "password")
    );
    text.push_str(&format!("\nWeak ({})\n", report.weak.len()));
    let mut weak = Vec::new();
    for finding in &report.weak {
        let (line, mut row) = row(store, finding.key)?;
        text.push_str(&format!("  {line}  score {} of 4\n", finding.score));
        row["score"] = json!(finding.score);
        weak.push(row);
    }
    text.push_str(&format!(
        "\nReused ({})\n",
        count(report.reused.len(), "group")
    ));
    let mut reused = Vec::new();
    for group in &report.reused {
        let mut rows = Vec::new();
        for (index, key) in group.iter().enumerate() {
            let (line, row) = row(store, *key)?;
            text.push_str(if index == 0 { "  - " } else { "    " });
            text.push_str(&line);
            text.push('\n');
            rows.push(row);
        }
        reused.push(Value::Array(rows));
    }
    Ok(Reply::new(
        text,
        json!({"checked": report.checked, "weak": weak, "reused": reused}),
    ))
}

pub fn breaches(store: &VaultStore, check: bool, source: Option<&str>) -> Result<Reply, CliError> {
    let pinned = pinned_source(store, check)?;
    let source = match (&pinned, source) {
        (Some(BreachSource::Off), _) => {
            return Ok(Reply::new(
                "Nothing was sent. This server turns the breach check off for every account on it.\n"
                    .to_owned(),
                json!({"sent": false, "pinned": "off"}),
            ));
        }
        (Some(pinned), Some(asked)) if asked.trim_end_matches('/') != pinned.as_str() => {
            return Err(CliError::Invalid(format!(
                "this server pins the breach source to {}; --source cannot change it",
                pinned.as_str()
            )));
        }
        (Some(BreachSource::HaveIBeenPwned), _) => HIBP_RANGE_SOURCE,
        (Some(BreachSource::Mirror(mirror)), _) => mirror.as_str(),
        (None, asked) => asked.unwrap_or(HIBP_RANGE_SOURCE),
    };
    let pinned_name = pinned.as_ref().map(BreachSource::as_str);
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
    let http = Http::new(source)?;
    let mut found = Vec::new();
    for prefix in breach.prefixes() {
        let response = http.exchange(HttpRequest {
            method: HttpMethod::Get,
            url: range_url(&http.server, prefix),
            headers: vec![(PADDING_HEADER.0, PADDING_HEADER.1.to_owned())],
            body: Vec::new(),
        })?;
        if response.status != 200 {
            return Err(CliError::Server(format!(
                "the breach source answered {}",
                response.status
            )));
        }
        found.extend(
            breach
                .answer(prefix, &response.body)
                .map_err(|error| CliError::Server(error.to_string()))?,
        );
    }
    let mut text = format!(
        "Checked {} with {source}{}: {} in a breach list.\n",
        count(breach.passwords(), "password"),
        if pinned_name.is_some() {
            ", the source your server pins"
        } else {
            ""
        },
        found.len()
    );
    let mut rows = Vec::new();
    for finding in &found {
        let (line, mut row) = row(store, finding.key)?;
        text.push_str(&format!("  {line}  seen {} times\n", finding.count));
        row["count"] = json!(finding.count);
        rows.push(row);
    }
    Ok(Reply::new(
        text,
        json!({"sent": true, "source": source, "pinned": pinned_name, "passwords": breach.passwords(), "prefixes": prefixes, "breached": rows}),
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
            items.push(((vault, id), record.item()));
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
