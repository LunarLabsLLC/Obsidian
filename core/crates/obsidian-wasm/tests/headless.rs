#![cfg(all(target_arch = "wasm32", feature = "setup"))]

use std::sync::Arc;
use std::time::Duration;

use obsidian_account::SecretKey;
use obsidian_crypto::RecoveryKey;
use obsidian_vault::{
    AccountCredential, BackupOpenError, Clock, Monotonic, Unlock, VaultStore, open_backup,
};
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
export function exercisePasskey(vault, storage, password) {
    const assert = process.getBuiltinModule('node:assert/strict');
    const { createHash, createPublicKey, verify } = process.getBuiltinModule('node:crypto');
    const decode = (value) => Buffer.from(value, 'base64url');
    const hash = (value) => createHash('sha256').update(value).digest();
    const encode = (value) => JSON.stringify(value);
    const Vault = vault.constructor;
    const personal = vault.personalVault();
    const create = {
        rpId: 'login.example.com', origin: 'https://login.example.com', challenge: 'Y3JlYXRl',
        username: 'mara', userHandle: 'aGFuZGxl', algorithms: [-7],
    };
    const register = (changes = {}) => JSON.parse(vault.registerPasskey(personal, encode({ ...create, ...changes })));
    assert.throws(() => register({ origin: 'https://other.example.com' }), /this origin cannot use/);
    const parent = { rpId: 'example.com', username: 'parent', userHandle: 'cGFyZW50' };
    assert.throws(() => register(parent), /this origin cannot use/);
    assert.throws(() => register({ ...parent, rpId: 'com', registrableDomain: 'example.com' }), /this origin cannot use/);
    assert.throws(() => register({ challenge: '' }), /request is invalid/);
    assert.throws(() => register({ challenge: '+' }), /request is invalid/);
    assert.throws(() => register({ verificationRequired: true }), /requires user verification/);
    assert.deepEqual(JSON.parse(vault.items(personal)), []);

    const registration = register();
    assert.deepEqual(Object.keys(registration).sort(), [
        'attestationObject', 'authenticatorData', 'clientDataJSON', 'credentialId', 'itemId', 'publicKeyDer',
    ]);
    assert.deepEqual(JSON.parse(registration.clientDataJSON), {
        type: 'webauthn.create', challenge: create.challenge, origin: create.origin, crossOrigin: false,
    });
    assert.throws(() => register({ exclude: [registration.credentialId] }), /already exists/);

    const shared = register({ ...parent, registrableDomain: 'example.com' });
    assert.equal(JSON.parse(shared.clientDataJSON).origin, create.origin);
    const other = register({ username: 'other', userHandle: 'b3RoZXI' });
    const get = {
        rpId: create.rpId, origin: create.origin, challenge: 'Z2V0', credentialId: registration.credentialId,
    };
    const request = (changes = {}, id = registration.itemId, target = personal) =>
        JSON.parse(vault.assertPasskey(target, id, encode({ ...get, ...changes })));
    vault.lock();
    assert.throws(() => request());
    assert.throws(() => register());
    assert.throws(() => Vault.unlock(storage, 'wrong password'));
    vault = Vault.unlock(storage, password);

    const assertion = request();
    assert.deepEqual(Object.keys(assertion).sort(), [
        'authenticatorData', 'clientDataJSON', 'credentialId', 'signature', 'userHandle',
    ]);
    assert.equal(assertion.credentialId, registration.credentialId);
    assert.equal(assertion.userHandle, create.userHandle);
    assert.deepEqual(JSON.parse(assertion.clientDataJSON), {
        type: 'webauthn.get', challenge: get.challenge, origin: get.origin, crossOrigin: false,
    });
    const authData = decode(assertion.authenticatorData);
    assert.deepEqual(authData.subarray(0, 32), hash(get.rpId));
    assert.equal(authData[32] & 5, 1);
    const publicKey = createPublicKey({ key: decode(registration.publicKeyDer), format: 'der', type: 'spki' });
    const signature = decode(assertion.signature);
    const verifyClientData = (clientData) =>
        verify('sha256', Buffer.concat([authData, hash(clientData)]), publicKey, signature);
    assert(verifyClientData(assertion.clientDataJSON));
    const tampered = { ...JSON.parse(assertion.clientDataJSON), challenge: create.challenge };
    assert(!verifyClientData(encode(tampered)));

    assert.throws(() => request({ rpId: 'other.example.com', origin: 'https://other.example.com' }), /does not match/);
    assert.throws(() => request({ credentialId: other.credentialId }), /does not match/);
    assert.throws(() => request({}, other.itemId), /does not match/);
    assert.throws(() => request({ credentialId: undefined }), /request is invalid/);
    assert.throws(() => request({ challenge: '' }), /request is invalid/);
    assert.throws(() => request({ verificationRequired: true }), /requires user verification/);
    assert.throws(() => request({}, '00'.repeat(16)));
    assert.throws(() => request({}, registration.itemId, '00'.repeat(16)));
    assert(!JSON.parse(vault.item(personal, registration.itemId)).fields.some((field) => field.name === 'private-key'));
    assert.throws(() => vault.reveal(personal, registration.itemId, 'private-key'));
    vault.trashItem(personal, registration.itemId);
    assert.throws(() => request());
    vault.lock();
}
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

    #[wasm_bindgen(js_name = exercisePasskey)]
    fn exercise_passkey(vault: JsValue, storage: &Storage, password: &str);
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
fn trusted_passkey_ceremonies_cross_the_wasm_boundary() {
    let storage = memory_storage();
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let vault = Vault::unlock(storage.clone(), PASSWORD).ok().unwrap();
    exercise_passkey(vault.into(), &storage, PASSWORD);
}

#[wasm_bindgen_test]
fn passkey_signing_material_is_omitted_from_item_bindings() {
    let storage = memory_storage();
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let mut vault = Vault::unlock(storage, PASSWORD).ok().unwrap();
    let personal = vault.personal_vault();
    let passkey = serde_json::json!({
        "type": "passkey",
        "title": "Example",
        "fields": [
            {"name": "private-key", "type": "text", "value": "fixture signing material"},
            {"name": "username", "type": "text", "value": "mara"},
        ],
    });
    let item = vault
        .add_item(&personal, &passkey.to_string())
        .ok()
        .unwrap();
    let detail = parse(vault.item(&personal, &item));
    assert_eq!(detail["fields"].as_array().unwrap().len(), 1);
    assert_eq!(detail["fields"][0]["name"], "username");
    assert!(vault.reveal(&personal, &item, "private-key").is_err());

    let ssh_key = serde_json::json!({
        "type": "ssh-key",
        "title": "Build Host",
        "fields": [
            {"name": "private-key", "type": "hidden", "value": "fixture ssh key"},
        ],
    });
    let ssh_item = vault
        .add_item(&personal, &ssh_key.to_string())
        .ok()
        .unwrap();
    let ssh_detail = parse(vault.item(&personal, &ssh_item));
    assert_eq!(ssh_detail["fields"].as_array().unwrap().len(), 1);
    assert_eq!(ssh_detail["fields"][0]["name"], "private-key");
    assert_eq!(
        vault
            .reveal(&personal, &ssh_item, "private-key")
            .ok()
            .unwrap(),
        "fixture ssh key"
    );
}

#[wasm_bindgen_test]
fn every_website_of_a_login_is_read_with_the_first_one_first() {
    let storage = memory_storage();
    assert!(create_vault(&storage, PASSWORD, "constrained").is_ok());
    let mut vault = Vault::unlock(storage, PASSWORD).ok().unwrap();
    let personal = vault.personal_vault();
    let (shop, pay) = ("https://shop.example", "https://pay.example");
    for (names, websites) in [
        (["website", "url"], [pay, shop]),
        (["url", "website-2"], [shop, pay]),
        (["website", "website-2"], [shop, pay]),
    ] {
        let login = serde_json::json!({
            "type": "login",
            "title": "Shop",
            "fields": [
                {"name": names[0], "type": "url", "value": shop},
                {"name": "username", "type": "text", "value": "mira"},
                {"name": names[1], "type": "url", "value": pay},
            ],
        });
        let id = vault.add_item(&personal, &login.to_string()).ok().unwrap();
        let detail = parse(vault.item(&personal, &id));
        let read: Vec<_> = detail["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|field| field["name"] == "url")
            .map(|field| field["value"].as_str().unwrap())
            .collect();
        assert_eq!(read, websites);
        assert_eq!(detail["fields"][1]["name"], "username");
        assert_eq!(
            vault.reveal(&personal, &id, "url").ok().unwrap(),
            websites[0]
        );
    }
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

    let detail = parse(vault.item(&personal, &weak));
    assert_eq!(detail["fields"][2]["name"], "url");
    assert_eq!(
        vault.reveal(&personal, &weak, "url").ok().unwrap(),
        "https://Shop.Example.net/in"
    );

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
    assert_eq!(code["period"], 30);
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
        generate_passphrase(5, ".", false, false)
            .ok()
            .unwrap()
            .split('.')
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

struct BackupClock;

impl Clock for BackupClock {
    fn unix_millis(&self) -> Option<u64> {
        Some(1_780_000_000_000)
    }

    fn monotonic(&self) -> Monotonic {
        Duration::ZERO
    }
}

#[wasm_bindgen_test]
fn backup_requires_a_confirmed_recovery_key_and_a_fresh_password() {
    let storage = memory_storage();
    create_vault(&storage, PASSWORD, "constrained").unwrap();
    let mut vault = Vault::unlock(storage.clone(), PASSWORD).unwrap();
    assert_eq!(
        refusal(vault.create_backup(PASSWORD, None).unwrap_err()),
        "no-recovery-key"
    );
    vault.add_item(&vault.personal_vault(), &login()).unwrap();
    vault.lock();

    let recovery = RecoveryKey::generate().unwrap();
    let mut store = VaultStore::unlock_in(
        &storage,
        Arc::new(BackupClock),
        Unlock::Password(PASSWORD.as_bytes()),
    )
    .unwrap();
    store.install_pending_recovery_key(&recovery).unwrap();
    store.persist(&storage).unwrap();
    let vault = Vault::unlock(storage.clone(), PASSWORD).unwrap();
    assert_eq!(
        refusal(vault.create_backup(PASSWORD, None).unwrap_err()),
        "recovery-key-unconfirmed"
    );
    vault.lock();

    store.confirm_recovery_key().unwrap();
    store.persist(&storage).unwrap();
    let vault = Vault::unlock(storage, PASSWORD).unwrap();
    assert_eq!(
        refusal(vault.create_backup("wrong password", None).unwrap_err()),
        "refused"
    );
    let backup = vault.create_backup(PASSWORD, None).unwrap();
    let (contents, _) = open_backup(&backup, &recovery).unwrap();
    let [personal] = contents.vaults() else {
        panic!("expected the personal vault")
    };
    let [(_, record)] = personal.items() else {
        panic!("expected the fixture login")
    };
    assert_eq!(record.item().title(), "Example");
    assert!(matches!(
        open_backup(&backup, &RecoveryKey::generate().unwrap()),
        Err(BackupOpenError::Unopened)
    ));
}

#[wasm_bindgen_test]
fn account_backup_requires_both_current_credentials() {
    let storage = memory_storage();
    let typed = create_account_vault(&storage, PASSWORD, "constrained").unwrap();
    let account = VaultStore::account_id_in(&storage).unwrap().unwrap();
    let secret_key = SecretKey::parse(&typed, account).unwrap();
    let mut store = VaultStore::unlock_in(
        &storage,
        Arc::new(BackupClock),
        Unlock::Account(AccountCredential {
            secret_key: &secret_key,
            password: PASSWORD,
        }),
    )
    .unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    store.install_pending_recovery_key(&recovery).unwrap();
    store.confirm_recovery_key().unwrap();
    store.persist(&storage).unwrap();
    drop(store);
    let vault = Vault::unlock_with_secret_key(storage, PASSWORD, &typed).unwrap();

    assert!(vault.create_backup(PASSWORD, None).is_err());
    assert_eq!(
        refusal(
            vault
                .create_backup("wrong password", Some(typed.clone()))
                .unwrap_err()
        ),
        "refused"
    );
    assert_eq!(
        refusal(
            vault
                .create_backup(PASSWORD, Some("mistyped key".to_owned()))
                .unwrap_err()
        ),
        "refused"
    );
    let backup = vault.create_backup(PASSWORD, Some(typed)).unwrap();
    assert!(open_backup(&backup, &recovery).is_ok());
}
