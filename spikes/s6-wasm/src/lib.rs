use obsidian_account::{RegistrationClient, SecretKey};
use obsidian_crypto::{Argon2Profile, SALT_LEN, derive_password_key, random_bytes, sha256};
use obsidian_keys::ItemKey;
use obsidian_model::{Item, ItemId, ItemKind, VaultId};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn error(message: &str);
}

#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|info| error(&info.to_string())));
}

fn js(error: impl std::fmt::Debug) -> JsError {
    JsError::new(&format!("{error:?}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[wasm_bindgen]
pub fn argon2_fingerprint(password: &str, salt: &[u8], profile: &str) -> Result<String, JsError> {
    let profile = Argon2Profile::from_name(profile).ok_or_else(|| js("unknown profile"))?;
    let salt: [u8; SALT_LEN] = salt.try_into().map_err(js)?;
    let key = derive_password_key(password.as_bytes(), &salt, profile).map_err(js)?;
    Ok(hex(&sha256(key.into_zeroizing().as_slice())))
}

#[wasm_bindgen]
pub fn random_hex() -> Result<String, JsError> {
    Ok(hex(&random_bytes::<32>().map_err(js)?))
}

#[wasm_bindgen]
pub fn opaque_request_len(password: &str) -> Result<usize, JsError> {
    let secret_key = SecretKey::generate().map_err(js)?;
    let (_, request) = RegistrationClient::start(&secret_key, password).map_err(js)?;
    Ok(request.len())
}

#[cfg(feature = "generator")]
#[wasm_bindgen]
pub fn generate_password(length: usize) -> Result<String, JsError> {
    use obsidian_generator::{PasswordOptions, password};
    let options = PasswordOptions {
        length,
        ..PasswordOptions::default()
    };
    Ok(password(&options).map_err(js)?.to_string())
}

#[cfg(feature = "generator")]
#[wasm_bindgen]
pub fn strength(candidate: &str) -> u8 {
    obsidian_generator::score(candidate, &[])
}

#[wasm_bindgen]
pub fn seal_and_open_item(title: &str) -> Result<String, JsError> {
    let vault = VaultId(random_bytes().map_err(js)?);
    let id = ItemId(random_bytes().map_err(js)?);
    let item = Item::new(ItemKind::Login, title).map_err(js)?;
    let key = ItemKey::generate().map_err(js)?;
    let record = key.seal_item(vault, id, 1, &item).map_err(js)?;
    let opened = key.open_item(&record, vault, id, 1).map_err(js)?;
    Ok(opened.title().to_owned())
}

#[cfg(feature = "vault")]
#[wasm_bindgen]
pub fn vault_create_in_memory(password: &str) -> Result<String, JsError> {
    use obsidian_vault::{Protection, VaultStore};
    let mut store = VaultStore::create(
        std::path::Path::new(":memory:"),
        Protection::Password(password.as_bytes(), Argon2Profile::Constrained),
    )
    .map_err(js)?;
    let vault = store.create_vault("spike").map_err(js)?;
    Ok(format!("{vault:?}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_argon2_fingerprints() {
        let salt = [7u8; obsidian_crypto::SALT_LEN];
        for profile in ["standard", "constrained"] {
            let mut times = Vec::new();
            let mut fingerprint = String::new();
            for _ in 0..5 {
                let started = std::time::Instant::now();
                fingerprint =
                    super::argon2_fingerprint("correct horse battery staple", &salt, profile)
                        .unwrap();
                times.push(started.elapsed().as_millis());
            }
            println!("{profile} {fingerprint} {times:?}");
        }
    }
}
