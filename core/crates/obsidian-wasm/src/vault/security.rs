use obsidian_vault::{Check, VaultStore};
use serde_json::{Value, json};
use wasm_bindgen::JsError;

use super::item::hex;
use crate::platform::js_error;

pub(super) fn check(name: &str) -> Result<Check, JsError> {
    Check::parse(name).ok_or_else(|| JsError::new("unknown security check"))
}

pub(super) fn report(store: &VaultStore) -> Result<Value, JsError> {
    let report = store.security_report().map_err(js_error)?;
    let entries: Vec<Value> = report
        .entries
        .iter()
        .map(|entry| {
            json!({
                "vault": hex(&entry.vault.0),
                "vaultName": entry.vault_name,
                "id": hex(&entry.item.0),
                "title": entry.title,
                "subtitle": entry.subtitle,
                "host": entry.host,
                "editable": entry.editable,
                "findings": entry
                    .findings
                    .iter()
                    .map(|finding| json!({
                        "check": finding.check.as_str(),
                        "score": finding.score,
                        "dismissed": finding.dismissed,
                    }))
                    .collect::<Vec<Value>>(),
                "sharesPasswordWith": entry
                    .shares_password_with
                    .iter()
                    .map(|peer| hex(&peer.0))
                    .collect::<Vec<String>>(),
            })
        })
        .collect();
    Ok(json!({ "checked": report.checked, "entries": entries }))
}

pub(super) fn lookups(store: &VaultStore, source: &str) -> Result<Value, JsError> {
    let requests = store
        .security_breach_requests(source)
        .map_err(js_error)?
        .into_iter()
        .map(|request| {
            json!({
                "prefix": request.prefix,
                "url": request.url,
                "headers": request
                    .headers
                    .into_iter()
                    .map(|(name, value)| json!({ "name": name, "value": value }))
                    .collect::<Vec<Value>>(),
            })
        })
        .collect::<Vec<Value>>();
    Ok(Value::Array(requests))
}

pub(super) fn answer(store: &VaultStore, prefix: &str, body: &[u8]) -> Result<Value, JsError> {
    let found = store
        .security_breach_answer(prefix, body)
        .map_err(js_error)?
        .into_iter()
        .map(|finding| {
            json!({
                "vault": hex(&finding.vault.0),
                "id": hex(&finding.item.0),
                "dismissed": finding.dismissed,
            })
        })
        .collect::<Vec<Value>>();
    Ok(Value::Array(found))
}
