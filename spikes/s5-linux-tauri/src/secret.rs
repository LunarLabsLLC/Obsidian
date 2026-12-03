use std::collections::HashMap;
use std::path::Path;

use obsidian_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, KEY_LEN, NONCE_LEN, Nonce, Purpose, SubKey,
    SymmetricKey, decrypt, encrypt, random_bytes,
};
use obsidian_vault::{Protection, Unlock, VaultStore};
use zeroize::Zeroizing;

use crate::{log, vault};

type BoxError = Box<dyn std::error::Error>;

const ATTRIBUTES: [(&str, &str); 2] = [
    ("application", "gg.scala.obsidian.spike"),
    ("purpose", "device-wrapping-key"),
];

struct DeviceKey(SubKey);

impl DeviceKey {
    fn from_secret(secret: &[u8]) -> Result<Self, BoxError> {
        let bytes: [u8; KEY_LEN] = secret.try_into()?;
        Ok(Self(
            SymmetricKey::from_bytes(bytes).derive(Purpose::KeyWrap),
        ))
    }
}

impl DeviceWrappingKey for DeviceKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::generate()?;
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(encrypt(&self.0, &nonce, aad, key)?);
        Ok(wrapped)
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::DeviceKey)?;
        let plaintext = decrypt(&self.0, &Nonce::from_bytes(*nonce), aad, ciphertext)?;
        Ok(Zeroizing::new(plaintext.as_bytes().to_vec()))
    }
}

pub fn cli(args: &[&str]) {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    if let Err(e) = rt.block_on(run(args)) {
        log("secret-error", e);
        std::process::exit(1);
    }
}

async fn keyring() -> Result<oo7::Keyring, BoxError> {
    let keyring = oo7::Keyring::new().await?;
    let backend = match &keyring {
        oo7::Keyring::DBus(_) => "dbus-secret-service",
        oo7::Keyring::File(..) => "file-keyring-with-portal-secret",
    };
    log("secret-backend", backend);
    keyring.unlock().await?;
    Ok(keyring)
}

async fn run(args: &[&str]) -> Result<(), BoxError> {
    let attributes = HashMap::from(ATTRIBUTES);
    let keyring = keyring().await?;
    match args {
        ["seed", path, count] => {
            let secret = Zeroizing::new(random_bytes::<KEY_LEN>()?);
            keyring
                .create_item(
                    "Obsidian spike device key",
                    &attributes,
                    secret.to_vec(),
                    true,
                )
                .await?;
            log("secret-stored", format!("len={}", secret.len()));
            let key = DeviceKey::from_secret(secret.as_slice())?;
            let store = VaultStore::create(Path::new(path), Protection::Device(&key))?;
            vault::fill(store, count.parse()?);
            log("secret-seeded", format!("items={count}"));
        }
        ["unlock", path] => {
            let items = keyring.search_items(&attributes).await?;
            let item = items.first().ok_or("no device key in the keyring")?;
            let secret = item.secret().await?;
            log(
                "secret-read",
                format!("items={} len={}", items.len(), secret.len()),
            );
            let key = DeviceKey::from_secret(secret.as_ref())?;
            let store = VaultStore::unlock(Path::new(path), Unlock::Device(&key))?;
            let summary = vault::summarize(&store)?;
            log("secret-unlocked", format!("items={}", summary.count));
        }
        ["cleanup"] => {
            keyring.delete(&attributes).await?;
            let left = keyring.search_items(&attributes).await?.len();
            log("secret-cleanup", format!("remaining={left}"));
        }
        _ => return Err("usage: secret seed <db> <n> | unlock <db> | cleanup".into()),
    }
    Ok(())
}
