use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::RecoveryKey;
use obsidian_sync::session::Session;
use obsidian_vault::{
    AccountCredential, DeviceId, Rotation, RotationPassword, RotationRecovery, Unlock, VaultError,
    VaultStore, sign_in_identity_device,
};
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
    let staged_key = staged_secret_key(&staged, account)
        .filter(|staged| staged.encode(account) != current.encode(account));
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
    paths.secret_keys().save(&encoded)?;
    std::fs::remove_file(&staged)?;
    let done = if unsynced(linked, synced) {
        format!("Replaced the Secret Key; {SYNC_LATER}")
    } else {
        "Replaced the Secret Key".to_owned()
    };
    kit(&done, account, &encoded, None, kit_file).map(|reply| {
        reply.with_secret_key_storage(paths.secret_keys().location(), &paths.secret_key())
    })
}

pub fn rotate_keys(
    paths: &Paths,
    password: &str,
    recovery: Option<&str>,
    revoke: Option<&str>,
) -> Result<Reply, CliError> {
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let entered = recovery
        .map(|typed| {
            RecoveryKey::parse(typed.trim())
                .map_err(|_| CliError::Invalid("that is not a Recovery Key".to_owned()))
        })
        .transpose()?;
    let replacement = revoke.map(|_| RecoveryKey::generate()).transpose()?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = unlock(paths, credential)?;
    let recovery = match (&replacement, &entered) {
        (Some(replacement), _) => RotationRecovery::Replace(replacement),
        (None, Some(entered)) => RotationRecovery::Entered(entered),
        (None, None) => RotationRecovery::None,
    };
    let rotation = Rotation {
        recovery,
        device_key: None,
        password: Some(RotationPassword::Account(credential)),
    };
    let linked = store.linked_server().is_some();
    let revoke = revoke
        .map(|wanted| super::device::resolve(&store, wanted))
        .transpose()?;
    if revoke == Some(store.device_id()) {
        return Err(CliError::Invalid(
            "this is the device you are using; revoke it from another device".to_owned(),
        ));
    }
    if linked {
        rotate_on_server(&mut store, account, credential, rotation, revoke)?;
    } else if revoke.is_some() {
        return Err(CliError::NotLinked);
    } else {
        store.rotate_keys(rotation)?;
    }
    let epoch = store.epoch();
    if let Some(device) = revoke {
        let resealed = super::attachment::reseal_linked(&mut store);
        let note = resealed.note(false);
        let new_recovery_key = replacement.as_ref().map(|key| key.encode().to_string());
        return Ok(Reply::new(
            format!(
                "Revoked device {} and replaced the account keys. The server refuses it from now on and your other devices stop trusting it on their next sync.\n{note}Revocation cannot erase what that device already holds: items it synced and attachments it downloaded before stay readable on it. Change any password you think it exposed.\nThe Recovery Key was replaced too; the old one no longer opens this account. Save the new one now, it is not shown again: {}\n",
                super::hex(device.0),
                new_recovery_key.as_deref().unwrap_or_default()
            ),
            json!({"revoked": super::hex(device.0), "epoch": epoch, "copies_erased": false, "recovery_key": new_recovery_key, "attachments": resealed.json()}),
        ));
    }
    Ok(Reply::new(
        if linked {
            "Replaced the account keys. Your other devices switch to them on their next sync.\n"
                .to_owned()
        } else {
            "Replaced the account keys.\n".to_owned()
        },
        json!({"rotated": true, "epoch": epoch, "synced": linked}),
    ))
}

fn rotate_on_server(
    store: &mut VaultStore,
    account: AccountId,
    credential: AccountCredential<'_>,
    rotation: Rotation<'_>,
    revoke: Option<DeviceId>,
) -> Result<(), CliError> {
    let (mut client, http) = super::server::linked(store)?;
    let login = auth::login(&http, account, credential.secret_key, credential.password)?;
    let on_server = login.root_key()?.user_key_id();
    let sign_in = login
        .finished
        .identity
        .as_ref()
        .map(|identity| sign_in_identity_device(identity))
        .transpose()?
        .map(|(_, device)| device);
    if revoke.is_some() && revoke == sign_in {
        return Err(CliError::Invalid(
            "that is the server sign-in identity; it is replaced at every key rotation".to_owned(),
        ));
    }
    if store.pending_linked_epoch()?.is_some()
        || store.account_root_key(credential)?.0.user_key_id() == on_server
    {
        Session::new(&http).rotate_keys(&mut client, store, rotation, sign_in, revoke)?;
    }
    let (root_key, epoch) = store.account_root_key(credential)?;
    if root_key.user_key_id() != on_server {
        auth::change_credential(
            &http,
            &login,
            epoch,
            &root_key,
            credential.secret_key,
            credential.password,
        )?;
    }
    Ok(())
}

pub fn recovery_kit(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
    typed: Option<&str>,
) -> Result<Reply, CliError> {
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let mut store = unlock(
        paths,
        AccountCredential {
            secret_key: &secret_key,
            password,
        },
    )?;
    let pending = store.pending_recovery_key()?.ok_or_else(|| {
        CliError::Invalid(
            "the recovery kit is already confirmed and is never shown again; run `obsidian account replace-recovery-key` for a new one"
                .to_owned(),
        )
    })?;
    let Some(typed) = typed else {
        return kit(
            "Saved the recovery kit",
            account,
            &secret_key.encode(account),
            Some(&pending.encode()),
            kit_file,
        )
        .map(|reply| reply.with_hint(super::init::CONFIRM_HINT));
    };
    let entered = RecoveryKey::parse(typed.trim())
        .map_err(|_| CliError::Invalid("that is not a Recovery Key".to_owned()))?;
    if entered.recovery_id() != pending.recovery_id() {
        return Err(CliError::Invalid(
            "that is not the Recovery Key in your kit; run `obsidian account recovery-kit` to see it again"
                .to_owned(),
        ));
    }
    store.confirm_recovery_key()?;
    Ok(Reply::new(
        "Confirmed the recovery kit. It is not shown again.\n".to_owned(),
        json!({"confirmed": true}),
    ))
}

pub fn replace_recovery_key(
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
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = unlock(paths, credential)?;
    let recovery_key = RecoveryKey::generate()?;
    let rotation = Rotation {
        recovery: RotationRecovery::Replace(&recovery_key),
        device_key: None,
        password: Some(RotationPassword::Account(credential)),
    };
    if store.linked_server().is_some() {
        rotate_on_server(&mut store, account, credential, rotation, None)?;
    } else {
        store.rotate_keys(rotation)?;
    }
    kit(
        "Replaced the Recovery Key on every device; the old one no longer opens this account",
        account,
        &secret_key.encode(account),
        Some(&recovery_key.encode()),
        kit_file,
    )
}
