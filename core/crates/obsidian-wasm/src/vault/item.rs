use data_encoding::HEXLOWER;
use obsidian_model::{Field, FieldKind, Item, ItemKind, WEBSITE_FIELD};
use obsidian_vault::{ID_LEN, ItemId, Record, VaultId};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen::JsError;

use crate::platform::js_error;

#[derive(Deserialize)]
struct ItemInput {
    #[serde(rename = "type")]
    kind: String,
    title: String,
    #[serde(default)]
    fields: Vec<FieldInput>,
}

#[derive(Deserialize)]
struct FieldInput {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

pub(super) fn parse(json: &str) -> Result<Item, JsError> {
    let input: ItemInput = serde_json::from_str(json).map_err(|_| JsError::new("invalid item"))?;
    let mut item = Item::new(ItemKind::from_name(&input.kind), &input.title).map_err(js_error)?;
    for field in &input.fields {
        item.push(
            Field::text(&field.name, FieldKind::from_name(&field.kind), &field.value)
                .map_err(js_error)?,
        )
        .map_err(js_error)?;
    }
    Ok(item)
}

pub(super) fn summary(vault: VaultId, id: ItemId, record: &Record) -> Value {
    let item = record.item();
    let username = item
        .field("username")
        .filter(|field| !field.kind().is_concealed())
        .and_then(Field::as_text);
    json!({
        "id": hex(&id.0),
        "vault": hex(&vault.0),
        "title": item.title(),
        "type": item.kind().name(),
        "username": username,
        "tags": record.tags(),
    })
}

pub(super) fn detail(vault: VaultId, id: ItemId, record: &Record) -> Value {
    let item = record.item();
    let mut websites = item.websites();
    let fields: Vec<Value> = record
        .display_fields()
        .map(|field| {
            let website = item.is_website(field).then(|| websites.next()).flatten();
            let field = website.unwrap_or(field);
            let concealed = field.kind().is_concealed();
            json!({
                "name": website.map_or(field.name(), |_| WEBSITE_FIELD),
                "type": field.kind().name(),
                "concealed": concealed,
                "value": if concealed { None } else { value(field) },
            })
        })
        .collect();
    json!({
        "id": hex(&id.0),
        "vault": hex(&vault.0),
        "title": item.title(),
        "type": item.kind().name(),
        "fields": fields,
        "tags": record.tags(),
        "created": record.created(),
        "updated": record.updated(),
        "trashed": record.trashed(),
    })
}

pub(super) fn value(field: &Field) -> Option<String> {
    field.as_text().map(str::to_owned).or_else(|| {
        field
            .as_bool()
            .map(|value| value.to_string())
            .or_else(|| field.reference_id().map(|id| hex(&id.0)))
    })
}

pub(super) fn id(text: &str) -> Result<[u8; ID_LEN], JsError> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| JsError::new("invalid id"))
}

pub(super) fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}
