use obsidian_account::SecretKey;
use obsidian_crypto::Argon2Profile;
use obsidian_vault::{AccountCredential, Unlock, VaultStore};
use serde_json::json;
use zeroize::Zeroizing;

use super::Reply;
use super::init::{kit, read_secret_key};
use crate::error::CliError;
use crate::paths::{Paths, write_private};

fn open(paths: &Paths, secret_key: &SecretKey, password: &str) -> Result<VaultStore, CliError> {
    let store = VaultStore::unlock(
        &paths.store(),
        Unlock::Account(AccountCredential {
            secret_key,
            password,
        }),
    )?;
    if let Some(server) = store.linked_server() {
        return Err(CliError::Invalid(format!(
            "this vault syncs with {server}; changing the password or Secret Key of a synced vault is not supported yet"
        )));
    }
    Ok(store)
}

pub fn change_password(paths: &Paths, current: &str, new: &str) -> Result<Reply, CliError> {
    let secret_key = read_secret_key(paths)?;
    let mut store = open(paths, &secret_key, current)?;
    store.change_account_credential(
        AccountCredential {
            secret_key: &secret_key,
            password: current,
        },
        AccountCredential {
            secret_key: &secret_key,
            password: new,
        },
        Argon2Profile::Standard,
        None,
    )?;
    Ok(Reply::new(
        "Changed the password. Unlock with the new one from now on.\n".to_owned(),
        json!({"changed": "password"}),
    ))
}

pub fn rotate_secret_key(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
) -> Result<Reply, CliError> {
    if let Some(kit_file) = kit_file
        && kit_file.exists()
    {
        return Err(CliError::Invalid(format!(
            "{} already exists",
            kit_file.display()
        )));
    }
    let current = read_secret_key(paths)?;
    let mut store = open(paths, &current, password)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let new = SecretKey::generate().map_err(|_| CliError::Invalid("no randomness".to_owned()))?;
    let encoded = new.encode(account);
    let mut file = Zeroizing::new(encoded.as_bytes().to_vec());
    file.push(b'\n');
    let staged = paths.secret_key().with_extension("new");
    let _ = std::fs::remove_file(&staged);
    write_private(&staged, &file)?;
    if let Err(error) = store.change_account_credential(
        AccountCredential {
            secret_key: &current,
            password,
        },
        AccountCredential {
            secret_key: &new,
            password,
        },
        Argon2Profile::Standard,
        None,
    ) {
        let _ = std::fs::remove_file(&staged);
        return Err(error.into());
    }
    std::fs::rename(&staged, paths.secret_key())?;
    kit("Replaced the Secret Key", account, &encoded, None, kit_file)
}
