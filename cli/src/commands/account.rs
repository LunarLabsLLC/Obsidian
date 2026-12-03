use obsidian_account::{AccountId, SecretKey};
use obsidian_sync::session::Session;
use obsidian_vault::{AccountCredential, Unlock, VaultError, VaultStore};
use serde_json::json;
use zeroize::Zeroizing;

use super::Reply;
use super::init::{kit, read_secret_key};
use crate::error::CliError;
use crate::net::auth::{self, PROFILE};
use crate::paths::{Paths, write_private};

fn unlock(paths: &Paths, credential: AccountCredential<'_>) -> Result<VaultStore, VaultError> {
    VaultStore::unlock(&paths.store(), Unlock::Account(credential))
}

fn change_on_server(
    store: &mut VaultStore,
    account: AccountId,
    current: AccountCredential<'_>,
    new: AccountCredential<'_>,
) -> Result<(), CliError> {
    let (mut client, http) = super::server::linked(store)?;
    Session::new(&http).rotate_identity(&mut client, store, current, None)?;
    match auth::login(&http, account, current.secret_key, current.password) {
        Ok(login) => {
            let (root_key, epoch) = store.account_root_key(current)?;
            auth::change_credential(
                &http,
                &login,
                epoch,
                &root_key,
                new.secret_key,
                new.password,
            )
        }
        Err(CliError::WrongCredentials) => {
            auth::login(&http, account, new.secret_key, new.password).map(drop)
        }
        Err(error) => Err(error),
    }
}

fn change(
    store: &mut VaultStore,
    account: AccountId,
    current: AccountCredential<'_>,
    new: AccountCredential<'_>,
) -> Result<bool, CliError> {
    store.check_account_credential(new, PROFILE)?;
    let linked = store.linked_server().is_some();
    if linked {
        change_on_server(store, account, current, new)?;
    }
    store.change_account_credential(current, new, PROFILE, None)?;
    Ok(linked && super::server::sync(store).is_ok())
}

fn unsynced(linked: bool, synced: bool) -> bool {
    linked && !synced
}

const SYNC_LATER: &str = "run `obsidian sync` to send the change to your other devices";

pub fn change_password(paths: &Paths, current: &str, new: &str) -> Result<Reply, CliError> {
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let current = AccountCredential {
        secret_key: &secret_key,
        password: current,
    };
    let mut store = unlock(paths, current)?;
    let linked = store.linked_server().is_some();
    let synced = change(
        &mut store,
        account,
        current,
        AccountCredential {
            secret_key: &secret_key,
            password: new,
        },
    )?;
    Ok(Reply::new(
        if unsynced(linked, synced) {
            format!("Changed the password; {SYNC_LATER}. Unlock with the new one from now on.\n")
        } else {
            "Changed the password. Unlock with the new one from now on.\n".to_owned()
        },
        json!({"changed": "password", "synced": synced}),
    ))
}

fn staged_secret_key(path: &std::path::Path, account: AccountId) -> Option<SecretKey> {
    let text = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    SecretKey::parse(text.trim(), account).ok()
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
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let staged = paths.secret_key().with_extension("new");
    let staged_key = staged_secret_key(&staged, account);
    let resumed = staged_key.is_some();
    let new = match staged_key {
        Some(new) => new,
        None => {
            let new =
                SecretKey::generate().map_err(|_| CliError::Invalid("no randomness".to_owned()))?;
            let mut file = Zeroizing::new(new.encode(account).as_bytes().to_vec());
            file.push(b'\n');
            let _ = std::fs::remove_file(&staged);
            write_private(&staged, &file)?;
            new
        }
    };
    let encoded = new.encode(account);
    let current = AccountCredential {
        secret_key: &current,
        password,
    };
    let next = AccountCredential {
        secret_key: &new,
        password,
    };
    let (linked, synced) = match unlock(paths, current) {
        Ok(mut store) => {
            let linked = store.linked_server().is_some();
            match change(&mut store, account, current, next) {
                Ok(synced) => (linked, synced),
                Err(error) => {
                    if !linked && !resumed {
                        let _ = std::fs::remove_file(&staged);
                    }
                    return Err(error);
                }
            }
        }
        Err(VaultError::Crypto(_)) if resumed => {
            let store = unlock(paths, next)?;
            (store.linked_server().is_some(), false)
        }
        Err(error) => return Err(error.into()),
    };
    std::fs::rename(&staged, paths.secret_key())?;
    let done = if unsynced(linked, synced) {
        format!("Replaced the Secret Key; {SYNC_LATER}")
    } else {
        "Replaced the Secret Key".to_owned()
    };
    kit(&done, account, &encoded, None, kit_file)
}
