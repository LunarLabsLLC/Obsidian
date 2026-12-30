mod deletion;
mod item;
mod passkey;
mod secret;
mod security;

pub use deletion::{
    classify_deletion_execute, classify_deletion_issue, classify_deletion_lookup,
    classify_legacy_deletion_cancel, classify_legacy_deletion_schedule, decode_deletion_status,
    random_deletion_id,
};
pub use secret::check_secret_key;

use obsidian_model::{Field, Item};
use obsidian_otp::OtpKind;
use obsidian_vault::{
    AccountCredential, BackupProtection, ItemId, RecordEdit, Unlock, VaultError, VaultId,
    VaultStore,
};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

use crate::platform::{Storage, clock, js_error, unix_seconds};

#[wasm_bindgen]
pub struct Vault {
    pub(super) store: VaultStore,
    storage: Storage,
    pub(super) login: deletion::LoginHold,
}

#[wasm_bindgen]
impl Vault {
    pub fn unlock(storage: Storage, password: &str) -> Result<Vault, JsError> {
        let store = VaultStore::unlock_in(&storage, clock(), Unlock::Password(password.as_bytes()))
            .map_err(secret::unlock_error)?;
        Ok(Self {
            store,
            storage,
            login: deletion::LoginHold::default(),
        })
    }

    #[wasm_bindgen(js_name = unlockWithSecretKey)]
    pub fn unlock_with_secret_key(
        storage: Storage,
        password: &str,
        secret_key: &str,
    ) -> Result<Vault, JsError> {
        let secret_key = secret::account_key(&storage, secret_key)?;
        let credential = AccountCredential {
            secret_key: &secret_key,
            password,
        };
        let store = VaultStore::unlock_in(&storage, clock(), Unlock::Account(credential))
            .map_err(secret::unlock_error)?;
        Ok(Self {
            store,
            storage,
            login: deletion::LoginHold::default(),
        })
    }

    pub fn describe(storage: Storage) -> Result<String, JsError> {
        secret::describe(&storage)
    }

    pub fn lock(self) {
        drop(self);
    }

    #[wasm_bindgen(js_name = createBackup)]
    pub fn create_backup(
        &self,
        password: &str,
        secret_key: Option<String>,
    ) -> Result<Vec<u8>, JsError> {
        let secret_key = secret_key
            .map(|typed| secret::account_key(&self.storage, &typed))
            .transpose()?;
        let credential = match &secret_key {
            Some(secret_key) => Unlock::Account(AccountCredential {
                secret_key,
                password,
            }),
            None => Unlock::Password(password.as_bytes()),
        };
        self.store
            .create_backup(BackupProtection::RecoveryKey, Some(credential))
            .map_err(secret::backup_error)
    }

    #[wasm_bindgen(js_name = personalVault)]
    pub fn personal_vault(&self) -> String {
        item::hex(&self.store.personal_vault().0)
    }

    pub fn vaults(&self) -> String {
        let rows: Vec<Value> = self
            .store
            .vaults()
            .into_iter()
            .map(|(id, vault)| json!({ "id": item::hex(&id.0), "name": vault.name() }))
            .collect();
        Value::Array(rows).to_string()
    }

    pub fn items(&self, vault: &str) -> Result<String, JsError> {
        let vault = VaultId(item::id(vault)?);
        let rows: Vec<Value> = self
            .store
            .items(vault)
            .map_err(js_error)?
            .into_iter()
            .map(|(id, record)| item::summary(vault, id, record))
            .collect();
        Ok(Value::Array(rows).to_string())
    }

    pub fn search(&self, query: &str) -> Result<String, JsError> {
        let rows = self
            .store
            .search(query)
            .into_iter()
            .map(|(vault, id)| {
                self.store
                    .item(vault, id)
                    .map(|record| item::summary(vault, id, record))
            })
            .collect::<Result<Vec<Value>, VaultError>>()
            .map_err(js_error)?;
        Ok(Value::Array(rows).to_string())
    }

    #[wasm_bindgen(js_name = extensionRecent)]
    pub fn extension_recent(&self) -> Vec<String> {
        self.store
            .extension_recent()
            .into_iter()
            .map(|(vault, item)| format!("{}:{}", item::hex(&vault.0), item::hex(&item.0)))
            .collect()
    }

    #[wasm_bindgen(js_name = recordExtensionUse)]
    pub fn record_extension_use(&mut self, vault: &str, id: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        self.write(|store| store.record_extension_use(vault, id))
    }

    pub fn item(&self, vault: &str, id: &str) -> Result<String, JsError> {
        let (vault, id) = ids(vault, id)?;
        let record = self.store.item(vault, id).map_err(js_error)?;
        Ok(item::detail(vault, id, record).to_string())
    }

    pub fn reveal(&self, vault: &str, id: &str, field: &str) -> Result<String, JsError> {
        let (vault, id) = ids(vault, id)?;
        let record = self.store.item(vault, id).map_err(js_error)?;
        record
            .display_fields()
            .find(|candidate| record.item().shown_name(candidate) == field)
            .and_then(item::value)
            .ok_or_else(|| js_error(VaultError::NotFound))
    }

    #[wasm_bindgen(js_name = totpCode)]
    pub fn totp_code(&self, vault: &str, id: &str) -> Result<String, JsError> {
        let (vault, id) = ids(vault, id)?;
        let otp = self
            .store
            .item(vault, id)
            .map_err(js_error)?
            .otp()
            .ok_or_else(|| js_error(VaultError::NotFound))?;
        let OtpKind::Totp { period } = otp.kind() else {
            return Err(JsError::new("counter-based codes are not supported"));
        };
        let now = unix_seconds();
        let code = obsidian_otp::totp(otp.secret(), now, period, otp.algorithm(), otp.digits());
        Ok(json!({
            "code": code,
            "secondsRemaining": obsidian_otp::seconds_remaining(now, period),
            "period": period.seconds(),
        })
        .to_string())
    }

    #[wasm_bindgen(js_name = addItem)]
    pub fn add_item(&mut self, vault: &str, json: &str) -> Result<String, JsError> {
        let vault = VaultId(item::id(vault)?);
        let new = item::parse(json)?;
        let id = self.write(|store| store.add_item(vault, new))?;
        Ok(item::hex(&id.0))
    }

    #[wasm_bindgen(js_name = updateItem)]
    pub fn update_item(&mut self, vault: &str, id: &str, json: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        let edited = item::parse(json)?;
        self.write(|store| store.edit_item(vault, id, RecordEdit::Item(edited)))
    }

    #[wasm_bindgen(js_name = setField)]
    pub fn set_field(
        &mut self,
        vault: &str,
        id: &str,
        name: &str,
        value: &str,
    ) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        let current = self.store.item(vault, id).map_err(js_error)?.item();
        let mut edited =
            Item::from_cbor(&current.to_cbor().map_err(js_error)?).map_err(js_error)?;
        edited
            .field_mut(name)
            .ok_or_else(|| js_error(VaultError::NotFound))?
            .set_text(value)
            .map_err(js_error)?;
        self.write(|store| store.edit_item(vault, id, RecordEdit::Item(edited)))
    }

    #[wasm_bindgen(js_name = setFlag)]
    pub fn set_flag(
        &mut self,
        vault: &str,
        id: &str,
        name: &str,
        value: bool,
    ) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        let current = self.store.item(vault, id).map_err(js_error)?.item();
        let mut edited =
            Item::from_cbor(&current.to_cbor().map_err(js_error)?).map_err(js_error)?;
        let flag = Field::boolean(name, value).map_err(js_error)?;
        match edited.field_mut(name) {
            Some(field) => *field = flag,
            None => edited.push(flag).map_err(js_error)?,
        }
        self.write(|store| store.edit_item(vault, id, RecordEdit::Item(edited)))
    }

    #[wasm_bindgen(js_name = securityReport)]
    pub fn security_report(&self) -> Result<String, JsError> {
        Ok(security::report(&self.store)?.to_string())
    }

    #[wasm_bindgen(js_name = breachLookups)]
    pub fn breach_lookups(&self, source: &str) -> Result<String, JsError> {
        Ok(security::lookups(&self.store, source)?.to_string())
    }

    #[wasm_bindgen(js_name = breachAnswer)]
    pub fn breach_answer(&self, prefix: &str, body: &[u8]) -> Result<String, JsError> {
        Ok(security::answer(&self.store, prefix, body)?.to_string())
    }

    #[wasm_bindgen(js_name = dismissFinding)]
    pub fn dismiss_finding(&mut self, vault: &str, id: &str, check: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        let check = security::check(check)?;
        self.write(|store| store.dismiss_finding(vault, id, check))
    }

    #[wasm_bindgen(js_name = showFinding)]
    pub fn show_finding(&mut self, vault: &str, id: &str, check: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        let check = security::check(check)?;
        self.write(|store| store.show_finding(vault, id, check))
    }

    #[wasm_bindgen(js_name = trashItem)]
    pub fn trash_item(&mut self, vault: &str, id: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        self.write(|store| store.trash_item(vault, id))
    }

    #[wasm_bindgen(js_name = restoreItem)]
    pub fn restore_item(&mut self, vault: &str, id: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        self.write(|store| store.restore_item(vault, id))
    }

    #[wasm_bindgen(js_name = deleteItem)]
    pub fn delete_item(&mut self, vault: &str, id: &str) -> Result<(), JsError> {
        let (vault, id) = ids(vault, id)?;
        self.write(|store| store.delete_forever(vault, id))
    }
}

impl Vault {
    fn write<T>(
        &mut self,
        change: impl FnOnce(&mut VaultStore) -> Result<T, VaultError>,
    ) -> Result<T, JsError> {
        let result = change(&mut self.store);
        self.store.persist(&self.storage).map_err(js_error)?;
        result.map_err(js_error)
    }
}

fn ids(vault: &str, id: &str) -> Result<(VaultId, ItemId), JsError> {
    Ok((VaultId(item::id(vault)?), ItemId(item::id(id)?)))
}
