#![cfg(all(target_arch = "wasm32", feature = "setup"))]

use obsidian_wasm::{
    Storage, Vault, check_secret_key, create_account_vault, create_vault, generate_passphrase,
    generate_password, passphrase_entropy, password_entropy, password_strength,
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
export function putBytes(storage, bytes) { storage.bytes = bytes; }
export function errorMessage(error) { return String(error && error.message); }
")]
extern "C" {
    #[wasm_bindgen(js_name = memoryStorage)]
    fn memory_storage() -> Storage;

    #[wasm_bindgen(js_name = storedLength)]
    fn stored_length(storage: &Storage) -> usize;

    #[wasm_bindgen(js_name = putBytes)]
    fn put_bytes(storage: &Storage, bytes: &[u8]);

    #[wasm_bindgen(js_name = errorMessage)]
    fn error_message(error: JsValue) -> String;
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

fn weak_login(title: &str, password: &str) -> String {
    serde_json::json!({
        "type": "login",
        "title": title,
        "fields": [
            {"name": "username", "type": "text", "value": "mira"},
            {"name": "password", "type": "hidden", "value": password},
            {"name": "website", "type": "url", "value": "https://Shop.Example.net/in"},
        ],
    })
    .to_string()
}

#[wasm_bindgen_test]
fn the_security_report_and_dismissals_cross_the_wasm_boundary() {
    let storage = memory_storage();
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let mut vault = Vault::unlock(storage, PASSWORD).ok().unwrap();
    let personal = vault.personal_vault();
    let weak = vault
        .add_item(&personal, &weak_login("Shop", "1234"))
        .ok()
        .unwrap();

    let report = parse(vault.security_report());
    assert_eq!(report["checked"], 1);
    let entry = &report["entries"][0];
    assert_eq!(entry["id"], weak.as_str());
    assert_eq!(entry["title"], "Shop");
    assert_eq!(entry["subtitle"], "mira");
    assert_eq!(entry["host"], "shop.example.net");
    assert_eq!(entry["findings"][0]["check"], "weak");
    assert_eq!(entry["findings"][0]["score"], 0);
    assert_eq!(entry["findings"][0]["dismissed"], false);

    let lookups = parse(vault.breach_lookups("https://breach.example.com"));
    assert_eq!(lookups.as_array().unwrap().len(), 1);
    assert_eq!(lookups[0]["prefix"], "7110E");
    assert_eq!(lookups[0]["url"], "https://breach.example.com/range/7110E");
    assert_eq!(lookups[0]["headers"][0]["name"], "add-padding");
    let found = parse(vault.breach_answer("7110E", b"DA4D09E062AA5E4A390B0A572AC0D2C0220:5\r\n"));
    assert_eq!(found[0]["id"], weak.as_str());

    assert!(vault.dismiss_finding(&personal, &weak, "nonsense").is_err());
    vault
        .dismiss_finding(&personal, &weak, "weak")
        .ok()
        .unwrap();
    let dismissed = parse(vault.security_report());
    assert_eq!(dismissed["entries"][0]["findings"][0]["dismissed"], true);
    vault.show_finding(&personal, &weak, "weak").ok().unwrap();
    let shown = parse(vault.security_report());
    assert_eq!(shown["entries"][0]["findings"][0]["dismissed"], false);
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

fn described(storage: &Storage) -> Value {
    parse(Vault::describe(storage.clone()))
}

fn refusal(error: JsError) -> String {
    error_message(error.into())
}

#[wasm_bindgen_test]
fn a_password_vault_needs_no_secret_key_and_refuses_the_wrong_password() {
    let storage = memory_storage();
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let described = described(&storage);
    assert_eq!(described["needsSecretKey"], false);
    assert!(described["account"].is_null());
    assert_eq!(
        refusal(
            Vault::unlock(storage.clone(), "the wrong password entirely")
                .err()
                .unwrap()
        ),
        "refused"
    );
    assert!(Vault::unlock(storage, PASSWORD).is_ok());
}

#[wasm_bindgen_test]
fn an_unreadable_store_is_told_apart_from_a_refused_unlock() {
    let storage = memory_storage();
    put_bytes(&storage, b"not a vault file at all");
    assert_eq!(
        refusal(Vault::describe(storage.clone()).err().unwrap()),
        "unreadable"
    );
    assert_eq!(
        refusal(Vault::unlock(storage.clone(), PASSWORD).err().unwrap()),
        "unreadable"
    );
    assert_eq!(
        refusal(
            Vault::unlock_with_secret_key(
                storage,
                PASSWORD,
                "S1-7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZA-1ES0"
            )
            .err()
            .unwrap()
        ),
        "unreadable"
    );
}

#[wasm_bindgen_test]
fn an_account_vault_unlocks_with_the_master_password_and_the_secret_key() {
    let storage = memory_storage();
    let secret_key = create_account_vault(&storage, PASSWORD, "constrained")
        .ok()
        .unwrap();
    assert!(secret_key.starts_with("S1-"));

    let described = described(&storage);
    assert_eq!(described["needsSecretKey"], true);
    let account = described["account"].as_str().unwrap().to_owned();
    assert_eq!(account.len(), 32);

    assert_eq!(check_secret_key(&secret_key, &account).ok().unwrap(), "ok");
    assert_eq!(
        check_secret_key(&secret_key.to_lowercase().replace('-', " "), &account)
            .ok()
            .unwrap(),
        "ok"
    );
    assert_eq!(
        check_secret_key("S1-7K3M-9QWX", &account).ok().unwrap(),
        "malformed"
    );
    assert_eq!(
        check_secret_key(&secret_key.replace("S1-", "S1-?"), &account)
            .ok()
            .unwrap(),
        "malformed"
    );
    assert_eq!(
        check_secret_key(&secret_key.replacen("S1", "S2", 1), &account)
            .ok()
            .unwrap(),
        "unsupported-version"
    );
    let mistyped = flip_last(&secret_key);
    assert_eq!(
        check_secret_key(&mistyped, &account).ok().unwrap(),
        "failed-check"
    );
    assert!(check_secret_key(&secret_key, "not an account id").is_err());

    assert_eq!(
        refusal(Vault::unlock(storage.clone(), PASSWORD).err().unwrap()),
        "unreadable"
    );
    assert_eq!(
        refusal(
            Vault::unlock_with_secret_key(
                storage.clone(),
                "the wrong password entirely",
                &secret_key
            )
            .err()
            .unwrap()
        ),
        "refused"
    );
    assert_eq!(
        refusal(
            Vault::unlock_with_secret_key(storage.clone(), PASSWORD, &mistyped)
                .err()
                .unwrap()
        ),
        "refused"
    );

    let mut vault = Vault::unlock_with_secret_key(storage.clone(), PASSWORD, &secret_key)
        .ok()
        .unwrap();
    let personal = vault.personal_vault();
    let id = vault.add_item(&personal, &login()).ok().unwrap();
    vault.lock();

    let vault = Vault::unlock_with_secret_key(storage, PASSWORD, &secret_key)
        .ok()
        .unwrap();
    assert_eq!(parse(vault.item(&personal, &id))["title"], "Example");
}

fn flip_last(encoded: &str) -> String {
    let mut characters: Vec<char> = encoded.chars().collect();
    let last = characters.len() - 1;
    characters[last] = match characters[last] {
        '0' => '1',
        _ => '0',
    };
    characters.into_iter().collect()
}
