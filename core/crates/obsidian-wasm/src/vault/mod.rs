mod item;

use obsidian_crypto::Argon2Profile;
use obsidian_otp::OtpKind;
use obsidian_vault::{
    ItemId, PasswordStrength, Protection, RecordEdit, Unlock, VaultError, VaultId, VaultStore,
};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

use crate::platform::{Storage, clock, js_error, unix_seconds};

#[wasm_bindgen(js_name = createVault)]
pub fn create_vault(storage: &Storage, password: &str, profile: &str) -> Result<(), JsError> {
    let profile =
        Argon2Profile::from_name(profile).ok_or_else(|| JsError::new("unknown Argon2 profile"))?;
    VaultStore::create_in(
        storage,
        clock(),
        Protection::Password(password.as_bytes(), profile),
    )
    .map(drop)
    .map_err(js_error)
}

#[wasm_bindgen(js_name = passwordStrength)]
pub fn password_strength(password: &str) -> String {
    match obsidian_vault::password_strength(password.as_bytes()) {
        PasswordStrength::Weak => "weak",
        PasswordStrength::Fair => "fair",
        PasswordStrength::Strong => "strong",
        PasswordStrength::VeryStrong => "very-strong",
    }
    .to_owned()
}

#[wasm_bindgen]
pub struct Vault {
    store: VaultStore,
    storage: Storage,
}

#[wasm_bindgen]
impl Vault {
    pub fn unlock(storage: Storage, password: &str) -> Result<Vault, JsError> {
        let store = VaultStore::unlock_in(&storage, clock(), Unlock::Password(password.as_bytes()))
            .map_err(js_error)?;
        Ok(Self { store, storage })
    }

    pub fn lock(self) {
        drop(self);
    }

    #[wasm_bindgen(js_name = personalVault)]
    pub fn personal_vault(&self) -> String {
        item::hex(&self.store.personal_vault().0)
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

    pub fn item(&self, vault: &str, id: &str) -> Result<String, JsError> {
        let (vault, id) = ids(vault, id)?;
        let record = self.store.item(vault, id).map_err(js_error)?;
        Ok(item::detail(vault, id, record).to_string())
    }

    pub fn reveal(&self, vault: &str, id: &str, field: &str) -> Result<String, JsError> {
        let (vault, id) = ids(vault, id)?;
        let record = self.store.item(vault, id).map_err(js_error)?;
        record
            .item()
            .field(field)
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
