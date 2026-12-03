#![cfg(all(target_arch = "wasm32", feature = "setup"))]

use obsidian_wasm::{
    Storage, Vault, create_vault, generate_passphrase, generate_password, passphrase_entropy,
    password_entropy, password_strength,
};
use serde_json::Value;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::wasm_bindgen_test;

const PASSWORD: &str = "correct horse battery staple";

#[wasm_bindgen(inline_js = "
class MemoryStorage {
    load() { return this.bytes; }
    replace(bytes) { this.bytes = bytes; }
}
export function memoryStorage() { return new MemoryStorage(); }
export function storedLength(storage) { return storage.bytes ? storage.bytes.length : 0; }
")]
extern "C" {
    #[wasm_bindgen(js_name = memoryStorage)]
    fn memory_storage() -> Storage;

    #[wasm_bindgen(js_name = storedLength)]
    fn stored_length(storage: &Storage) -> usize;
}

fn login() -> String {
    serde_json::json!({
        "type": "login",
        "title": "Example",
        "fields": [
            {"name": "username", "type": "text", "value": "mira"},
            {"name": "password", "type": "hidden", "value": "hunter2-hunter2"},
            {"name": "one-time code", "type": "totp", "value": "otpauth://totp/Example:mira?secret=JBSWY3DPEHPK3PXP&issuer=Example"},
        ],
    })
    .to_string()
}

fn parse(json: Result<String, JsError>) -> Value {
    serde_json::from_str(&json.ok().unwrap()).unwrap()
}

#[wasm_bindgen_test]
fn a_vault_keeps_an_item_across_lock_and_unlock() {
    let storage = memory_storage();
    assert!(create_vault(&storage, "weak", "constrained").is_err());
    assert_eq!(stored_length(&storage), 0);
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let created = stored_length(&storage);
    assert!(created > 0);

    let mut vault = Vault::unlock(storage.clone(), PASSWORD).ok().unwrap();
    let personal = vault.personal_vault();
    let id = vault.add_item(&personal, &login()).ok().unwrap();
    vault.lock();

    assert!(Vault::unlock(storage.clone(), "the wrong password entirely").is_err());
    let mut vault = Vault::unlock(storage, PASSWORD).ok().unwrap();
    let item = parse(vault.item(&personal, &id));
    assert_eq!(item["title"], "Example");
    assert_eq!(item["fields"][0]["value"], "mira");
    assert_eq!(item["fields"][1]["concealed"], true);
    assert!(item["fields"][1]["value"].is_null());
    assert!(item["fields"][2]["value"].is_null());
    assert_eq!(
        vault.reveal(&personal, &id, "password").ok().unwrap(),
        "hunter2-hunter2"
    );
    let vaults = parse(Ok(vault.vaults()));
    assert_eq!(vaults[0]["id"], personal.as_str());
    assert!(
        vault
            .set_field(&personal, &id, "password", "changed-hunter3")
            .is_ok()
    );
    assert!(vault.set_field(&personal, &id, "missing", "value").is_err());
    assert!(vault.set_flag(&personal, &id, "url-exact", true).is_ok());
    assert!(vault.set_flag(&personal, &id, "url-exact", false).is_ok());
    let flags: Vec<Value> = parse(vault.item(&personal, &id))["fields"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|field| field["name"] == "url-exact")
        .cloned()
        .collect();
    assert_eq!(flags.len(), 1);
    assert_eq!(flags[0]["type"], "boolean");
    assert_eq!(flags[0]["value"], "false");
    assert_eq!(
        vault.reveal(&personal, &id, "password").ok().unwrap(),
        "changed-hunter3"
    );
    assert_eq!(
        parse(vault.item(&personal, &id))["fields"][0]["value"],
        "mira"
    );
    let found = parse(vault.search("examp"));
    assert_eq!(found[0]["id"], id.as_str());
    let code = parse(vault.totp_code(&personal, &id));
    assert_eq!(code["code"].as_str().unwrap().len(), 6);
}

#[wasm_bindgen_test]
fn edits_and_deletes_reach_the_storage() {
    let storage = memory_storage();
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let mut vault = Vault::unlock(storage.clone(), PASSWORD).ok().unwrap();
    let personal = vault.personal_vault();
    let id = vault.add_item(&personal, &login()).ok().unwrap();
    let edited = r#"{"type":"note","title":"Renamed","fields":[]}"#;
    assert!(vault.update_item(&personal, &id, edited).is_ok());
    assert!(vault.trash_item(&personal, &id).is_ok());
    let gone = vault.add_item(&personal, &login()).ok().unwrap();
    assert!(vault.trash_item(&personal, &gone).is_ok());
    assert!(vault.delete_item(&personal, &gone).is_ok());
    vault.lock();

    let mut vault = Vault::unlock(storage.clone(), PASSWORD).ok().unwrap();
    let item = parse(vault.item(&personal, &id));
    assert_eq!(item["title"], "Renamed");
    assert!(item["trashed"].is_u64());
    assert!(vault.item(&personal, &gone).is_err());
    assert_eq!(parse(vault.items(&personal)), serde_json::json!([]));
    assert!(vault.restore_item(&personal, &id).is_ok());
    vault.lock();

    let vault = Vault::unlock(storage, PASSWORD).ok().unwrap();
    let items = parse(vault.items(&personal));
    assert_eq!(items[0]["id"], id.as_str());
    assert_eq!(items[0]["type"], "note");
}

#[wasm_bindgen_test]
fn generators_and_strength_run() {
    assert_eq!(
        generate_password(24, true, true, true, false)
            .ok()
            .unwrap()
            .len(),
        24
    );
    assert_eq!(
        generate_passphrase(5, "-", false, false)
            .ok()
            .unwrap()
            .split('-')
            .count(),
        5
    );
    let bits = password_entropy(20, true, true, true, false).ok().unwrap();
    assert!(bits > 120.0 && bits < 20.0 * 90f64.log2());
    let bits = passphrase_entropy(5, "-", false, false).ok().unwrap();
    assert!((bits - 5.0 * 7776f64.log2()).abs() < 0.01);
    assert!(password_entropy(0, true, true, true, false).is_err());
    assert_eq!(password_strength("password1234"), "weak");
    assert_eq!(password_strength(PASSWORD), "very-strong");
}
