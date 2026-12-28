use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::{RecoveryId, RecoveryKey};
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionState, DELETION_BLOCKED,
    DELETION_EXPIRED, DELETION_SUPERSEDED, account_deletion_request,
    cancel_account_deletion_request, decode_account_deletion_status,
    execute_cancel_account_deletion_operation_request,
    execute_schedule_account_deletion_operation_request, issue_account_deletion_operation_request,
    lookup_account_deletion_operation_request, schedule_account_deletion_request,
};
use obsidian_sync::session::{HttpRequest, Session, SessionError, stamp};
use obsidian_sync::{Client, KeyChange, SyncError};
use obsidian_vault::{
    AccountCredential, DeviceId, Rotation, RotationPassword, RotationRecovery, Unlock, VaultError,
    VaultStore,
};
use serde_json::json;

use super::init::{kit, read_secret_key};
use super::server::org_owner::{Report, after_failure, after_rotation};
use super::{Reply, date_time, hex};
use crate::error::CliError;
use crate::net::auth::{self, PROFILE};
use crate::net::deletion::{
    ExecuteOutcome, IssueOutcome, LegacyCancelOutcome, LegacyScheduleOutcome, LookupOutcome,
    PendingOperation, PendingStore, action_name, classify_execute, classify_issue,
    classify_legacy_cancel, classify_legacy_schedule, classify_lookup, is_account_gone,
};
use crate::net::http::{Http, failed, outdated, over};
use crate::paths::{Paths, create_private, private_dir};
use crate::secret::prompt;

pub(super) fn unlock(
    paths: &Paths,
    credential: AccountCredential<'_>,
) -> Result<VaultStore, VaultError> {
    VaultStore::unlock(&paths.store(), Unlock::Account(credential))
}

fn change_on_server(
    store: &mut VaultStore,
    account: AccountId,
    current: AccountCredential<'_>,
    new: AccountCredential<'_>,
) -> Result<(), CliError> {
    let (mut client, http) = match store.pending_identity_rotation()? {
        Some(_) => super::server::connect(store)?,
        None => super::server::linked(store)?,
    };
    Session::new(&http).rotate_identity(&mut client, store, current, None)?;
    let (root_key, epoch) = store.account_root_key(current)?;
    let (login, outdated) = match auth::login(&http, account, current.secret_key, current.password)
    {
        Err(CliError::WrongCredentials) => {
            let login = auth::login(&http, account, new.secret_key, new.password)?;
            let outdated = login.root_epoch()? < epoch;
            (login, outdated)
        }
        login => (login?, true),
    };
    if outdated {
        auth::change_credential(
            &http,
            (account, login.login, &login.session_key),
            (&root_key, epoch),
            new,
        )?;
    }
    Ok(store.set_sign_in_behind(None)?)
}

enum Synced {
    NotLinked,
    Done,
    Failed(String),
}

impl Synced {
    fn reason(&self) -> Option<&str> {
        match self {
            Self::Failed(reason) => Some(reason),
            Self::NotLinked | Self::Done => None,
        }
    }

    fn json(&self) -> bool {
        matches!(self, Self::Done)
    }
}

fn change(
    store: &mut VaultStore,
    account: AccountId,
    current: AccountCredential<'_>,
    new: AccountCredential<'_>,
) -> Result<Synced, CliError> {
    store.check_account_credential(new, PROFILE)?;
    let linked = store.linked_server().is_some();
    if linked {
        change_on_server(store, account, current, new)?;
    }
    store.change_account_credential(current, new, PROFILE, None)?;
    if !linked {
        return Ok(Synced::NotLinked);
    }
    Ok(match super::server::sync(store) {
        Ok(_) => Synced::Done,
        Err(error) => Synced::Failed(error.to_string()),
    })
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
        match synced.reason() {
            Some(reason) => format!(
                "Changed the password, but the sync after it failed: {reason}; {SYNC_LATER}. Unlock with the new one from now on.\n"
            ),
            None => "Changed the password. Unlock with the new one from now on.\n".to_owned(),
        },
        json!({"changed": "password", "synced": synced.json(), "sync_error": synced.reason()}),
    ))
}

pub fn rotate_secret_key(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
    json: bool,
) -> Result<Reply, CliError> {
    if let Some(kit_file) = kit_file
        && kit_file.exists()
    {
        return Err(CliError::Invalid(format!(
            "{} already exists",
            kit_file.display()
        )));
    }
    super::init::require_terminal_or_kit_file(kit_file, json)?;
    let current = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let rotating = paths.rotating_secret_keys();
    let staged_key = rotating
        .load()
        .and_then(|(text, _)| SecretKey::parse(text.trim(), account).ok())
        .filter(|staged| staged.encode(account) != current.encode(account));
    let resumed = staged_key.is_some();
    let new = match staged_key {
        Some(new) => new,
        None => SecretKey::generate().map_err(|_| CliError::Invalid("no randomness".to_owned()))?,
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
    let synced = match unlock(paths, current) {
        Ok(mut store) => {
            if !resumed {
                private_dir(&paths.rotation_dir())?;
                rotating.save(&encoded)?;
            }
            let linked = store.linked_server().is_some();
            match change(&mut store, account, current, next) {
                Ok(synced) => synced,
                Err(error) => {
                    if !linked && !resumed {
                        let _ = rotating.forget();
                        let _ = std::fs::remove_dir(paths.rotation_dir());
                    }
                    return Err(error);
                }
            }
        }
        Err(VaultError::Crypto(_)) if resumed => {
            let store = unlock(paths, next)?;
            match store.linked_server() {
                Some(_) => Synced::Failed("it was not tried on this device".to_owned()),
                None => Synced::NotLinked,
            }
        }
        Err(error) => return Err(error.into()),
    };
    paths.secret_keys().save(&encoded)?;
    rotating.forget()?;
    let _ = std::fs::remove_dir(paths.rotation_dir());
    let done = match synced.reason() {
        Some(reason) => {
            format!("Replaced the Secret Key, but the sync after it failed: {reason}; {SYNC_LATER}")
        }
        None => "Replaced the Secret Key".to_owned(),
    };
    kit(
        &done,
        account,
        &encoded,
        None,
        kit_file,
        Some("obsidian account rotate-secret-key"),
    )
    .map(|reply| {
        reply
            .with_secret_key_storage(paths.secret_keys().location(), &paths.secret_key())
            .with_hint("The key that protects the vault data stays the same.\n")
    })
}

const OLD_BACKUPS: &str = "Backups made before this revocation still open only with the old Recovery Key; the revoked device could have written such a file too, so restore one only if you know where it came from.";

const REPLACED_ELSEWHERE: &str = "Another device replaced the account keys after that, so the new Recovery Key is not on this device. If that was not you, run `obsidian account replace-recovery-key` now.";

const KEY_REPLACED_ELSEWHERE: &str = " Another device replaced the Recovery Key, and the old one no longer opens this account. If that was not you, run `obsidian account replace-recovery-key` now.";

const KEY_NEVER_SHOWN: &str = " The Recovery Key was replaced too, and the old one no longer opens this account. The new one was never shown: run `obsidian account replace-recovery-key` to get one you can save.";

const NEW_KEY_HINT: &str = "Save the new Recovery Key, then confirm it with `obsidian account recovery-kit --confirm`; until then `obsidian account recovery-kit` shows it again.\n";

const FINISHED_EARLIER: &str = "This finished a key change that was prepared earlier, so an older copy of this vault file may hold the current keys. If someone may have such a copy, run `obsidian account replace-recovery-key` once more to make its keys out of date.\n";

pub const ROTATE_KEYS: &str = "obsidian account rotate-keys";
const REPLACE_RECOVERY_KEY: &str = "obsidian account replace-recovery-key";
const RECOVERY_KIT: &str = "obsidian account recovery-kit";

pub struct Replaced {
    store: VaultStore,
    revoked: Option<DeviceId>,
    linked: bool,
    recovery_key: Option<&'static str>,
    orgs: Report,
}

impl Replaced {
    pub fn into_orgs(self) -> Report {
        self.orgs
    }
}

pub fn replace_keys(
    paths: &Paths,
    password: &str,
    recovery: Option<&str>,
    revoke: Option<&str>,
) -> Result<Replaced, CliError> {
    let secret_key = read_secret_key(paths)?;
    VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let entered = recovery
        .map(|typed| {
            RecoveryKey::parse(typed.trim())
                .map_err(|_| CliError::Invalid("that is not a Recovery Key".to_owned()))
        })
        .transpose()?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = unlock(paths, credential)?;
    let rotation = Rotation {
        recovery: match &entered {
            Some(entered) => RotationRecovery::Entered(entered),
            None => RotationRecovery::None,
        },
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
    let before = recovery_id(&store);
    let orgs = if linked {
        rotate_on_server(&mut store, credential, rotation.recovery, revoke)?
    } else if revoke.is_some() {
        return Err(CliError::NotLinked);
    } else {
        store.rotate_keys(rotation)?;
        Report::default()
    };
    let recovery_key = match recovery_id(&store) == before {
        true => None,
        false => Some(replaced_recovery_key(&store, before)?),
    };
    Ok(Replaced {
        store,
        revoked: revoke,
        linked,
        recovery_key,
        orgs,
    })
}

pub fn rotate_keys(
    paths: &Paths,
    password: &str,
    recovery: Option<&str>,
    revoke: Option<&str>,
    json: bool,
) -> Result<Reply, CliError> {
    let Replaced {
        mut store,
        revoked: revoke,
        linked,
        recovery_key,
        orgs,
    } = replace_keys(paths, password, recovery, revoke)?;
    let epoch = store.epoch();
    if let Some(device) = revoke {
        let resealed = super::attachment::reseal_linked(&mut store);
        let note = format!("{}{}", resealed.note(false), orgs.text);
        let mut details = json!({"revoked": super::hex(device.0), "epoch": epoch, "copies_erased": false, "attachments": resealed.json(), "organizations": orgs.json(), "sign_in_replaced": orgs.sign_in_json()});
        let done = format!(
            "Revoked device {} and replaced the account keys. The server refuses it from now on and your other devices stop trusting it on their next sync.\n{note}Revocation cannot erase what that device already holds: items it synced and attachments it downloaded before stay readable on it. Change any password you think it exposed.\n",
            super::hex(device.0)
        );
        let Some(recovery_key) = store.pending_recovery_key()? else {
            details["recovery_key_replaced_elsewhere"] = json!(true);
            return Ok(Reply::new(
                format!("{done}\n{REPLACED_ELSEWHERE}\n"),
                details,
            ));
        };
        if !super::init::on_terminal(json) {
            return Err(CliError::Undelivered(
                format!(
                    "revoked device {} and replaced the Recovery Key, but the new key is printed only to a terminal, never as JSON; run `obsidian account recovery-kit` on a terminal, or with `--kit-file <path>`, to see it. {OLD_BACKUPS}\n{note}",
                    super::hex(device.0)
                )
                .trim_end()
                .to_owned(),
                details,
            ));
        }
        return Ok(Reply::new(
            format!(
                "{done}\nThe Recovery Key was replaced too; the old one no longer opens this account.\nNew Recovery Key  {}\n\n{OLD_BACKUPS}\n",
                recovery_key.encode().as_str()
            ),
            details,
        )
        .with_hint(NEW_KEY_HINT));
    }
    let done = match linked {
        true => "Replaced the account keys. Your other devices switch to them on their next sync.",
        false => "Replaced the account keys.",
    };
    Ok(Reply::new(
        format!("{done}{}\n", recovery_key.unwrap_or_default()),
        json!({"rotated": true, "epoch": epoch, "synced": linked, "recovery_key_replaced": recovery_key.is_some()}),
    )
    .with_orgs(&orgs))
}

fn rotate_on_server(
    store: &mut VaultStore,
    credential: AccountCredential<'_>,
    recovery: RotationRecovery<'_>,
    revoke: Option<DeviceId>,
) -> Result<Report, CliError> {
    let (mut client, http) = match store.pending_linked_epoch()? {
        Some(_) => super::server::connect(store)?,
        None => super::server::linked(store)?,
    };
    let before = recovery_id(store);
    let prepared = store
        .pending_linked_epoch()?
        .map(|pending| pending.device());
    let mut session = over(&http);
    let change = KeyChange {
        credential,
        recovery,
        device_key: None,
        revoke,
        ticket: None,
    };
    let why = match session.change_account_keys(&mut client, store, &change) {
        Ok(()) => {
            let mut report = after_rotation(store)?;
            if prepared == Some(store.device_id()) {
                report.text.push_str(FINISHED_EARLIER);
            }
            return Ok(report);
        }
        Err(SessionError::Sync(SyncError::AlreadyRemoved)) => {
            let why = "that device was already removed from this account";
            CliError::Invalid(match store.recovery_key_set_elsewhere() {
                true => format!("{why}.{KEY_REPLACED_ELSEWHERE}"),
                false => why.to_owned(),
            })
        }
        Err(SessionError::Sync(SyncError::PasswordChangedElsewhere)) => {
            let why = password_changed_elsewhere(store, recovery, before)?;
            return Err(after_rotation(store)?.with_failure(why));
        }
        Err(SessionError::Sync(SyncError::PasswordOutdated)) => {
            password_outdated(store, recovery, (revoke, before))?
        }
        Err(error) => failed(&mut session, error),
    };
    Err(after_failure(store, why)?)
}

fn password_outdated(
    store: &VaultStore,
    recovery: RotationRecovery<'_>,
    (revoke, before): (Option<DeviceId>, Option<RecoveryId>),
) -> Result<CliError, CliError> {
    let revoke = revoke.map(|device| hex(device.0));
    let (undone, repeat) = match &revoke {
        Some(device) => (
            format!("device {device} was not revoked"),
            format!("obsidian device revoke {device}"),
        ),
        None => (
            "nothing was replaced".to_owned(),
            replacement(store, recovery, before)?,
        ),
    };
    let recovery_key = match store.sign_in_behind()? {
        Some(_) => replaced_recovery_key(store, before)?,
        None => "",
    };
    Ok(CliError::Undelivered(
        format!(
            "the password of this account was changed on another device, so {undone}; run `{repeat}` on the device with the new password.{recovery_key}"
        ),
        json!({"password_outdated": true, "not_revoked": revoke}),
    ))
}

fn recovery_id(store: &VaultStore) -> Option<RecoveryId> {
    store.recovery_target().map(|(_, active)| active)
}

fn replaced_recovery_key(
    store: &VaultStore,
    before: Option<RecoveryId>,
) -> Result<&'static str, CliError> {
    Ok(match store.pending_recovery_key()? {
        Some(_) => {
            " The Recovery Key was replaced too, and the old one no longer opens this account; run `obsidian account recovery-kit` here to see the new one."
        }
        None if recovery_id(store) == before => "",
        None if store.recovery_key_set_elsewhere() => KEY_REPLACED_ELSEWHERE,
        None => KEY_NEVER_SHOWN,
    })
}

fn replacement(
    store: &VaultStore,
    recovery: RotationRecovery<'_>,
    before: Option<RecoveryId>,
) -> Result<String, CliError> {
    Ok(match recovery {
        RotationRecovery::New if !store.new_recovery_key_waits(before)? => REPLACE_RECOVERY_KEY,
        _ => ROTATE_KEYS,
    }
    .to_owned())
}

pub fn finishing(store: &VaultStore) -> Result<String, CliError> {
    if store.pending_identity_rotation()?.is_some() {
        return Ok(
            "obsidian account change-password` or `obsidian account rotate-secret-key".to_owned(),
        );
    }
    if let Some(device) = store.pending_revocation()? {
        return Ok(format!("obsidian device revoke {}", hex(device.0)));
    }
    Ok(match store.pending_epoch_replaces_recovery_key()? {
        true => REPLACE_RECOVERY_KEY,
        false => ROTATE_KEYS,
    }
    .to_owned())
}

fn password_changed_elsewhere(
    store: &VaultStore,
    recovery: RotationRecovery<'_>,
    before: Option<RecoveryId>,
) -> Result<CliError, CliError> {
    let recovery_key = match recovery {
        RotationRecovery::New if store.new_recovery_key_waits(before)? => "",
        _ => replaced_recovery_key(store, before)?,
    };
    let removed = store
        .sign_in_behind()?
        .and_then(|behind| behind.removed)
        .map(|device| hex(device.0));
    let (done, repeat) = match &removed {
        Some(device) => (
            format!("revoked device {device} and replaced the account keys"),
            format!("obsidian device revoke {device}"),
        ),
        None => (
            "replaced the account keys".to_owned(),
            match recovery_key {
                "" => replacement(store, recovery, before)?,
                _ => REPLACE_RECOVERY_KEY.to_owned(),
            },
        ),
    };
    Ok(CliError::Undelivered(
        format!(
            "{done}, but the password of this account was changed on another device; run `{repeat}` on the device with the new password, or new devices may be unable to sign in.{recovery_key}"
        ),
        json!({"password_changed_elsewhere": true, "revoked": removed, "epoch": store.epoch()}),
    ))
}

const KIT_OUT_OF_DATE: &str = "another device set the current Recovery Key, so a kit saved before that no longer opens this account; use the kit from that device, or run `obsidian account replace-recovery-key` for a new one";

const KIT_DEVICE_REFUSED: &str = "not confirmed: the server does not accept this device. Check that its clock is right and try again; if the device was removed from the account, the Recovery Key was replaced too and this kit is out of date";

fn unchecked_kit(store: &mut VaultStore, confirming: bool) -> Result<Option<String>, CliError> {
    if store.linked_server().is_none() {
        return Ok(None);
    }
    let why = match super::server::linked(store) {
        Ok((mut client, http)) => {
            let mut session = over(&http);
            match session.pull(&mut client, store) {
                Ok(()) => return Ok(None),
                Err(SessionError::Refused { status: 401, .. }) if confirming => {
                    return Err(CliError::Invalid(KIT_DEVICE_REFUSED.to_owned()));
                }
                Err(why) => failed(&mut session, why),
            }
        }
        Err(why @ CliError::KeysWaiting(_)) => return Err(why),
        Err(why) => why,
    };
    Ok(Some(format!(
        "Could not check whether another device has replaced this Recovery Key ({why}); if one has, this kit is out of date."
    )))
}

pub fn recovery_kit(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
    typed: Option<&str>,
    json: bool,
) -> Result<Reply, CliError> {
    if typed.is_none() {
        super::init::require_terminal_or_kit_file(kit_file, json)?;
    }
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let mut store = unlock(
        paths,
        AccountCredential {
            secret_key: &secret_key,
            password,
        },
    )?;
    let linked = store.linked_server().is_some();
    let unchecked = unchecked_kit(&mut store, typed.is_some())?;
    let checked = |mut reply: Reply| {
        if let (true, Some(fields)) = (linked, reply.json.0.as_object_mut()) {
            fields.insert("checked".to_owned(), unchecked.is_none().into());
        }
        reply
    };
    let Some(pending) = store.pending_recovery_key()? else {
        let why = match (store.recovery_key_set_elsewhere(), typed) {
            (true, Some(_)) => format!("not confirmed: {KIT_OUT_OF_DATE}"),
            (true, None) => KIT_OUT_OF_DATE.to_owned(),
            (false, _) => "the recovery kit is already confirmed and is never shown again; run `obsidian account replace-recovery-key` for a new one".to_owned(),
        };
        return Err(CliError::Invalid(match unchecked {
            Some(unchecked) => format!("{why}. {unchecked}"),
            None => why,
        }));
    };
    let Some(typed) = typed else {
        return kit(
            "Saved the recovery kit",
            account,
            &secret_key.encode(account),
            Some(&pending.encode()),
            kit_file,
            None,
        )
        .map(|reply| {
            let reply = reply.with_hint(match linked {
                true => NEW_KEY_HINT,
                false => super::init::CONFIRM_HINT,
            });
            checked(match &unchecked {
                Some(unchecked) => reply.with_hint(&format!("{unchecked}\n")),
                None => reply,
            })
        });
    };
    let entered = RecoveryKey::parse(typed.trim())
        .map_err(|_| CliError::Invalid("that is not a Recovery Key".to_owned()))?;
    store.confirm_typed_recovery_key(
        &entered,
        Unlock::Account(AccountCredential {
            secret_key: &secret_key,
            password,
        }),
    )?;
    let text = match &unchecked {
        Some(unchecked) => format!(
            "Confirmed the recovery kit on this device only; it is not shown again. {unchecked} Run `obsidian account recovery-kit` when the server is reachable to check.\n"
        ),
        None => "Confirmed the recovery kit. It is not shown again.\n".to_owned(),
    };
    Ok(checked(Reply::new(text, json!({"confirmed": true}))))
}

pub fn replace_recovery_key(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
    json: bool,
) -> Result<Reply, CliError> {
    if let Some(kit_file) = kit_file
        && kit_file.exists()
    {
        return Err(CliError::Invalid(format!(
            "{} already exists",
            kit_file.display()
        )));
    }
    super::init::require_terminal_or_kit_file(kit_file, json)?;
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let credential = AccountCredential {
        secret_key: &secret_key,
        password,
    };
    let mut store = unlock(paths, credential)?;
    let before = recovery_id(&store);
    let mut unfinished = None;
    let (recovery_key, orgs) = if store.linked_server().is_some() {
        let orgs = match rotate_on_server(&mut store, credential, RotationRecovery::New, None) {
            Err(CliError::Undelivered(why, details)) if store.new_recovery_key_waits(before)? => {
                unfinished = Some((why, details));
                Report::default()
            }
            orgs => orgs?,
        };
        let waiting = store.pending_recovery_key()?.ok_or(VaultError::NotFound)?;
        (waiting, orgs)
    } else {
        let recovery_key = RecoveryKey::generate()?;
        store.rotate_keys(Rotation {
            recovery: RotationRecovery::Replace(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Account(credential)),
        })?;
        (recovery_key, Report::default())
    };
    let reply = kit(
        "Replaced the Recovery Key on every device; the old one no longer opens this account",
        account,
        &secret_key.encode(account),
        Some(&recovery_key.encode()),
        kit_file,
        Some(match store.pending_recovery_key()? {
            Some(_) => RECOVERY_KIT,
            None => REPLACE_RECOVERY_KEY,
        }),
    )
    .map_err(|why| orgs.with_failure(why))?;
    let reply = match store.pending_recovery_key()? {
        Some(_) => reply.with_hint(NEW_KEY_HINT),
        None => reply,
    };
    let Some((why, mut details)) = unfinished else {
        return Ok(reply.with_orgs(&orgs));
    };
    if !json {
        println!("{}", reply.text.as_str());
    }
    if let (Some(details), Some(kit)) = (details.as_object_mut(), reply.json.0.as_object()) {
        details.extend(kit.clone());
    }
    Err(CliError::Undelivered(why, details))
}

const CONFIRM_DELETION: &str = "delete my account";
const KEEP_ACCOUNT: &str = "obsidian account delete --cancel";
const STATUS_COMMAND: &str = "obsidian account delete --status";

fn deletion_status(body: &[u8]) -> Result<(Option<u64>, Vec<String>), CliError> {
    let status = decode_account_deletion_status(body)
        .map_err(|_| CliError::Server("the server sent a malformed reply".to_owned()))?;
    let orgs = status
        .blocking_orgs
        .iter()
        .map(|org| hex(org.into_array()))
        .collect();
    Ok((status.due_at, orgs))
}

pub fn deletion(
    client: &Client,
    store: &VaultStore,
    http: &Http,
) -> Result<(Option<u64>, Vec<String>), CliError> {
    let request = account_deletion_request(client, store, stamp()?)?;
    let response = http.exchange(HttpRequest::from_client(&request))?;
    if is_account_gone(&response) {
        return Err(CliError::account_gone());
    }
    if outdated(&response) {
        return Err(CliError::ServerOutdated);
    }
    deletion_status(&super::server::expect_ok(response)?)
}

pub fn deletion_warning(server: &str, due_at: Option<u64>) -> String {
    due_at.map_or_else(String::new, |due| {
        format!(
            "warning: your account on {server} is set to be deleted on {}. If you did not ask for this, run `{KEEP_ACCOUNT}` now to keep it.\n",
            date_time(due)
        )
    })
}

fn only_owner(server: &str, orgs: &[String]) -> CliError {
    CliError::Invalid(format!(
        "you cannot delete your account on {server} yet: you are the only owner of {}, which other people are members of ({}). Make someone else an owner before you delete your account. If you remove the other members instead, they lose the organization's shared vaults",
        if orgs.len() == 1 {
            "an organization"
        } else {
            "organizations"
        },
        orgs.join(", ")
    ))
}

fn load_pending_store(paths: &Paths) -> PendingStore {
    std::fs::read(paths.deletion_operation())
        .map(|bytes| PendingStore::from_bytes(&bytes))
        .unwrap_or_default()
}

fn save_pending_store(paths: &Paths, pending: &PendingStore) -> Result<(), CliError> {
    let path = paths.deletion_operation();
    if pending.is_empty() {
        if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
        return Ok(());
    }
    private_dir(&paths.data)?;
    let bytes = pending
        .to_bytes()
        .map_err(|error| CliError::Invalid(error.to_string()))?;
    let suffix = hex(obsidian_crypto::random_bytes::<16>()?);
    let temp = paths
        .data
        .join(format!("account-deletion-operation.{suffix}.tmp"));
    let mut file = create_private(&temp)?;
    use std::io::Write;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&temp);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&temp, &path) {
        let _ = std::fs::remove_file(&temp);
        return Err(error.into());
    }
    Ok(())
}

fn action_verb(action: AccountDeletionAction) -> &'static str {
    match action {
        AccountDeletionAction::Schedule => "delete",
        AccountDeletionAction::Cancel => "keep",
    }
}

fn unknown_outcome(server: &str, op: &PendingOperation) -> CliError {
    let verb = action_verb(op.action);
    let id = hex(op.id);
    let text = if op.legacy_unknown {
        format!(
            "the outcome of your request to {verb} your account on {server} is unknown; this server does not support operation receipts. Run `{STATUS_COMMAND}` to check its current state"
        )
    } else {
        format!(
            "the outcome of your request to {verb} your account on {server} is unknown (operation {id}); run `{STATUS_COMMAND}` to check again"
        )
    };
    CliError::UnknownOutcome(
        text,
        json!({
            "server": server,
            "outcome": "unknown",
            "action": action_name(op.action),
            "operation_id": id,
            "expires_at": op.expires_at,
            "legacy_unknown": op.legacy_unknown,
        }),
    )
}

enum ResolvedPending {
    Settled {
        id: [u8; 16],
        action: AccountDeletionAction,
        due_at: Option<u64>,
    },
    Refused {
        id: [u8; 16],
        action: AccountDeletionAction,
        refusal: Option<String>,
    },
    Missing {
        id: [u8; 16],
        action: AccountDeletionAction,
    },
}

impl ResolvedPending {
    fn json(&self) -> serde_json::Value {
        match self {
            Self::Settled { id, action, due_at } => json!({
                "id": hex(*id),
                "action": action_name(*action),
                "state": "settled",
                "due_at": due_at,
            }),
            Self::Refused {
                id,
                action,
                refusal,
            } => json!({
                "id": hex(*id),
                "action": action_name(*action),
                "state": "refused",
                "refusal": refusal,
            }),
            Self::Missing { id, action } => json!({
                "id": hex(*id),
                "action": action_name(*action),
                "state": "missing",
            }),
        }
    }

    fn summary(&self, server: &str) -> String {
        match self {
            Self::Settled {
                action: AccountDeletionAction::Schedule,
                due_at: Some(due),
                ..
            } => format!(
                "Your previous request to delete your account on {server} succeeded (scheduled for {}).\n",
                date_time(*due)
            ),
            Self::Settled {
                action: AccountDeletionAction::Cancel,
                ..
            } => format!("Your previous request to keep your account on {server} succeeded.\n"),
            Self::Settled { .. } => String::new(),
            Self::Refused {
                action, refusal, ..
            } => match refusal.as_deref() {
                Some(DELETION_EXPIRED) => format!(
                    "Your previous request to {} your account on {server} expired before it ran; nothing changed.\n",
                    action_verb(*action)
                ),
                Some(DELETION_SUPERSEDED) => format!(
                    "Your previous request to delete your account on {server} was stopped by a cancellation.\n"
                ),
                Some(DELETION_BLOCKED) => format!(
                    "Your previous request to delete your account on {server} was refused because you are the only owner of an organization with other members.\n"
                ),
                _ => format!(
                    "Your previous request to {} your account on {server} was refused.\n",
                    action_verb(*action)
                ),
            },
            Self::Missing { action, .. } => format!(
                "The receipt for your previous request to {} your account on {server} is no longer on the server.\n",
                action_verb(*action)
            ),
        }
    }
}

enum PendingResolution {
    None,
    Resolved(ResolvedPending),
    StillOpen(PendingOperation),
    Unknown(PendingOperation),
}

struct DeletionContext<'a> {
    paths: &'a Paths,
    client: &'a Client,
    store: &'a VaultStore,
    http: &'a Http,
    account: AccountId,
    device: [u8; 16],
}

impl DeletionContext<'_> {
    fn server(&self) -> &str {
        &self.http.server
    }

    fn finish_operation(
        &self,
        pending: &mut PendingStore,
        op: &PendingOperation,
        receipt: AccountDeletionOperation,
    ) -> Result<Option<ResolvedPending>, CliError> {
        match receipt.state {
            AccountDeletionState::Open => Ok(None),
            AccountDeletionState::Settled => {
                if op.action == AccountDeletionAction::Cancel {
                    pending.clear_context(self.account.0, self.device, self.server());
                } else {
                    pending.remove_id(op.id);
                }
                save_pending_store(self.paths, pending)?;
                Ok(Some(ResolvedPending::Settled {
                    id: op.id,
                    action: op.action,
                    due_at: receipt.due_at,
                }))
            }
            AccountDeletionState::Refused => {
                pending.remove_id(op.id);
                save_pending_store(self.paths, pending)?;
                Ok(Some(ResolvedPending::Refused {
                    id: op.id,
                    action: op.action,
                    refusal: receipt.refusal,
                }))
            }
        }
    }

    fn resolve_pending(&self, clear_unexecuted_open: bool) -> Result<PendingResolution, CliError> {
        let mut pending = load_pending_store(self.paths);
        let mut last_resolved = None;
        loop {
            let Some(mut op) = pending.latest_for(self.account.0, self.device, self.server())
            else {
                return Ok(match last_resolved {
                    Some(resolved) => PendingResolution::Resolved(resolved),
                    None => PendingResolution::None,
                });
            };
            if op.legacy_unknown {
                return Ok(PendingResolution::StillOpen(op));
            }
            if op.expires_at.is_some() {
                let request = lookup_account_deletion_operation_request(
                    self.client,
                    self.store,
                    op.id,
                    stamp()?,
                )?;
                let response = match self.http.exchange(HttpRequest::from_client(&request)) {
                    Ok(response) => response,
                    Err(_) => return Ok(PendingResolution::Unknown(op)),
                };
                match classify_lookup(&response, op.id, op.action, op.expires_at) {
                    LookupOutcome::AccountGone => {
                        pending.clear_context(self.account.0, self.device, self.server());
                        save_pending_store(self.paths, &pending)?;
                        return Err(CliError::account_gone());
                    }
                    LookupOutcome::NotFound => {
                        pending.remove_id(op.id);
                        save_pending_store(self.paths, &pending)?;
                        last_resolved = Some(ResolvedPending::Missing {
                            id: op.id,
                            action: op.action,
                        });
                    }
                    LookupOutcome::Unknown => return Ok(PendingResolution::Unknown(op)),
                    LookupOutcome::Operation(receipt) => {
                        if let Some(resolved) = self.finish_operation(&mut pending, &op, receipt)? {
                            last_resolved = Some(resolved);
                        } else if clear_unexecuted_open && !op.execute_sent {
                            pending.remove_id(op.id);
                            save_pending_store(self.paths, &pending)?;
                        } else {
                            return Ok(PendingResolution::StillOpen(op));
                        }
                    }
                }
            } else {
                let request = issue_account_deletion_operation_request(
                    self.client,
                    self.store,
                    op.id,
                    op.action,
                    stamp()?,
                )?;
                let response = match self.http.exchange(HttpRequest::from_client(&request)) {
                    Ok(response) => response,
                    Err(_) => return Ok(PendingResolution::Unknown(op)),
                };
                match classify_issue(&response, op.id, op.action) {
                    IssueOutcome::AccountGone => {
                        pending.clear_context(self.account.0, self.device, self.server());
                        save_pending_store(self.paths, &pending)?;
                        return Err(CliError::account_gone());
                    }
                    IssueOutcome::Unsupported => {
                        pending.remove_id(op.id);
                        save_pending_store(self.paths, &pending)?;
                    }
                    IssueOutcome::Unknown => return Ok(PendingResolution::Unknown(op)),
                    IssueOutcome::Operation(receipt) => {
                        op.expires_at = Some(receipt.expires_at);
                        if let Some(resolved) = self.finish_operation(&mut pending, &op, receipt)? {
                            last_resolved = Some(resolved);
                        } else if clear_unexecuted_open && !op.execute_sent {
                            pending.remove_id(op.id);
                            save_pending_store(self.paths, &pending)?;
                        } else {
                            pending.upsert(op.clone());
                            save_pending_store(self.paths, &pending)?;
                            return Ok(PendingResolution::StillOpen(op));
                        }
                    }
                }
            }
        }
    }

    fn issue_new(
        &self,
        action: AccountDeletionAction,
    ) -> Result<Option<(PendingOperation, Option<AccountDeletionOperation>)>, CliError> {
        let id = obsidian_crypto::random_bytes::<16>()?;
        let mut op = PendingOperation {
            id,
            account: self.account.0,
            device: self.device,
            server: self.server().to_owned(),
            action,
            expires_at: None,
            execute_sent: false,
            legacy_unknown: false,
        };
        let mut pending = load_pending_store(self.paths);
        pending.upsert(op.clone());
        save_pending_store(self.paths, &pending)?;

        let request = issue_account_deletion_operation_request(
            self.client,
            self.store,
            id,
            action,
            stamp()?,
        )?;
        let response = match self.http.exchange(HttpRequest::from_client(&request)) {
            Ok(response) => response,
            Err(_) => return Err(unknown_outcome(self.server(), &op)),
        };
        match classify_issue(&response, id, action) {
            IssueOutcome::Unsupported => {
                pending.remove_id(id);
                save_pending_store(self.paths, &pending)?;
                Ok(None)
            }
            IssueOutcome::AccountGone => {
                pending.clear_context(self.account.0, self.device, self.server());
                save_pending_store(self.paths, &pending)?;
                Err(CliError::account_gone())
            }
            IssueOutcome::Unknown => Err(unknown_outcome(self.server(), &op)),
            IssueOutcome::Operation(receipt) => {
                op.expires_at = Some(receipt.expires_at);
                if receipt.state == AccountDeletionState::Open {
                    pending.upsert(op.clone());
                    save_pending_store(self.paths, &pending)?;
                    Ok(Some((op, None)))
                } else {
                    Ok(Some((op, Some(receipt))))
                }
            }
        }
    }

    fn execute_cancel(&self, mut op: PendingOperation, resumed: bool) -> Result<Reply, CliError> {
        let mut pending = load_pending_store(self.paths);
        op.execute_sent = true;
        pending.upsert(op.clone());
        save_pending_store(self.paths, &pending)?;

        let request = execute_cancel_account_deletion_operation_request(
            self.client,
            self.store,
            op.id,
            stamp()?,
        )?;
        let response = match self.http.exchange(HttpRequest::from_client(&request)) {
            Ok(response) => response,
            Err(_) => return Err(unknown_outcome(self.server(), &op)),
        };
        match classify_execute(
            &response,
            op.id,
            AccountDeletionAction::Cancel,
            op.expires_at,
        ) {
            ExecuteOutcome::AccountGone => {
                pending.clear_context(self.account.0, self.device, self.server());
                save_pending_store(self.paths, &pending)?;
                Err(CliError::account_gone())
            }
            ExecuteOutcome::Unknown => Err(unknown_outcome(self.server(), &op)),
            ExecuteOutcome::Operation(receipt) => match receipt.state {
                AccountDeletionState::Settled => {
                    pending.clear_context(self.account.0, self.device, self.server());
                    save_pending_store(self.paths, &pending)?;
                    Ok(cancelled_reply(self.server(), resumed))
                }
                AccountDeletionState::Refused => {
                    pending.remove_id(op.id);
                    save_pending_store(self.paths, &pending)?;
                    Err(CliError::Invalid(format!(
                        "the request to keep your account on {} expired before it ran; run `{KEEP_ACCOUNT}` again",
                        self.server()
                    )))
                }
                AccountDeletionState::Open => Err(unknown_outcome(self.server(), &op)),
            },
        }
    }

    fn record_legacy_unknown(&self, action: AccountDeletionAction) -> Result<CliError, CliError> {
        let op = PendingOperation {
            id: obsidian_crypto::random_bytes::<16>()?,
            account: self.account.0,
            device: self.device,
            server: self.server().to_owned(),
            action,
            expires_at: None,
            execute_sent: true,
            legacy_unknown: true,
        };
        let mut pending = load_pending_store(self.paths);
        pending.upsert(op.clone());
        save_pending_store(self.paths, &pending)?;
        Ok(unknown_outcome(self.server(), &op))
    }

    fn cancel_legacy(&self) -> Result<Reply, CliError> {
        let request = cancel_account_deletion_request(self.client, self.store, stamp()?)?;
        let response = match self.http.exchange(HttpRequest::from_client(&request)) {
            Ok(response) => response,
            Err(_) => return Err(self.record_legacy_unknown(AccountDeletionAction::Cancel)?),
        };
        let mut pending = load_pending_store(self.paths);
        match classify_legacy_cancel(&response) {
            LegacyCancelOutcome::Cancelled => {
                pending.clear_context(self.account.0, self.device, self.server());
                save_pending_store(self.paths, &pending)?;
                Ok(cancelled_reply(self.server(), false))
            }
            LegacyCancelOutcome::AlreadyDeleted => {
                pending.clear_context(self.account.0, self.device, self.server());
                save_pending_store(self.paths, &pending)?;
                Err(CliError::Invalid(format!(
                    "your account on {} was already deleted; it cannot be kept",
                    self.server()
                )))
            }
            LegacyCancelOutcome::AccountGone => {
                pending.clear_context(self.account.0, self.device, self.server());
                save_pending_store(self.paths, &pending)?;
                Err(CliError::account_gone())
            }
            LegacyCancelOutcome::Unknown => {
                Err(self.record_legacy_unknown(AccountDeletionAction::Cancel)?)
            }
        }
    }

    fn handle_schedule_receipt(
        &self,
        op: &PendingOperation,
        receipt: AccountDeletionOperation,
        resumed: bool,
    ) -> Result<Reply, CliError> {
        let mut pending = load_pending_store(self.paths);
        match receipt.state {
            AccountDeletionState::Settled => {
                pending.remove_id(op.id);
                save_pending_store(self.paths, &pending)?;
                let due = receipt
                    .due_at
                    .ok_or_else(|| unknown_outcome(self.server(), op))?;
                Ok(scheduled_reply(self.server(), due, resumed))
            }
            AccountDeletionState::Refused => {
                pending.remove_id(op.id);
                save_pending_store(self.paths, &pending)?;
                match receipt.refusal.as_deref() {
                    Some(DELETION_BLOCKED) => {
                        let (_, blocking) = deletion(self.client, self.store, self.http)
                            .unwrap_or((None, Vec::new()));
                        if blocking.is_empty() {
                            Err(CliError::Invalid(format!(
                                "you cannot delete your account on {} yet: you are the only owner of an organization that other people are members of; run `{STATUS_COMMAND}` to list them",
                                self.server()
                            )))
                        } else {
                            Err(only_owner(self.server(), &blocking))
                        }
                    }
                    Some(DELETION_SUPERSEDED) => Err(CliError::Invalid(format!(
                        "the deletion request on {} was stopped by a cancellation; your account stays",
                        self.server()
                    ))),
                    Some(DELETION_EXPIRED) => Err(CliError::Invalid(format!(
                        "the deletion request on {} expired before it ran; nothing changed. Check `{STATUS_COMMAND}` and run the command again if you still want to delete your account",
                        self.server()
                    ))),
                    _ => Err(CliError::Invalid(format!(
                        "the deletion request on {} was refused",
                        self.server()
                    ))),
                }
            }
            AccountDeletionState::Open => Err(unknown_outcome(self.server(), op)),
        }
    }

    fn schedule_legacy(&self, secret_key: &SecretKey, password: &str) -> Result<Reply, CliError> {
        let login = auth::login(self.http, self.account, secret_key, password)?;
        let request = schedule_account_deletion_request(
            self.client,
            self.store,
            self.account,
            login.login,
            &login.session_key,
            stamp()?,
        )?;
        let response = match self.http.exchange(HttpRequest::from_client(&request)) {
            Ok(response) => response,
            Err(_) => return Err(self.record_legacy_unknown(AccountDeletionAction::Schedule)?),
        };
        match classify_legacy_schedule(&response) {
            LegacyScheduleOutcome::Scheduled(due) => Ok(scheduled_reply(self.server(), due, false)),
            LegacyScheduleOutcome::Blocked(blocking) => Err(only_owner(self.server(), &blocking)),
            LegacyScheduleOutcome::AccountGone => Err(CliError::account_gone()),
            LegacyScheduleOutcome::Unknown => {
                Err(self.record_legacy_unknown(AccountDeletionAction::Schedule)?)
            }
        }
    }
}

fn scheduled_reply(server: &str, due: u64, resumed: bool) -> Reply {
    Reply::new(
        format!(
            "Your account on {server} is set to be deleted on {}. Until then, any device that is logged in can stop it with `{KEEP_ACCOUNT}`.\n",
            date_time(due)
        ),
        json!({"server": server, "due_at": due, "blocking_orgs": [], "resumed": resumed}),
    )
}

fn cancelled_reply(server: &str, resumed: bool) -> Reply {
    Reply::new(
        format!("Your account on {server} is not set to be deleted. It stays.\n"),
        json!({"server": server, "due_at": null, "resumed": resumed}),
    )
}

fn confirm_deletion(server: &str, from_stdin: bool) -> Result<(), CliError> {
    eprint!(
        "Delete your account?\n\
         Your vault is deleted from {server} in 7 days: items, attached files and share links. \
         Each device keeps its copy until you log out there.\n\
         People you share with keep what is on their devices. You leave the vaults and organizations you share.\n\
         Organizations you own that have no other members are deleted with it.\n\
         Until then, any device that is logged in can stop it with `{KEEP_ACCOUNT}`.\n\
         Save an encrypted backup first with `obsidian backup create --out <file>`.\n"
    );
    let not_confirmed = || {
        CliError::Invalid(format!(
            "nothing was deleted: type \"{CONFIRM_DELETION}\" to confirm"
        ))
    };
    let typed = if from_stdin {
        prompt::stdin_line().map_err(|error| match error {
            CliError::NoPassword => not_confirmed(),
            other => other,
        })?
    } else {
        prompt::visible(&format!("Type \"{CONFIRM_DELETION}\" to delete it: "))?
    };
    if typed.trim() != CONFIRM_DELETION {
        return Err(not_confirmed());
    }
    Ok(())
}

pub fn delete(
    paths: &Paths,
    password: &str,
    status: bool,
    cancel: bool,
    from_stdin: bool,
) -> Result<Reply, CliError> {
    let secret_key = read_secret_key(paths)?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let store = unlock(
        paths,
        AccountCredential {
            secret_key: &secret_key,
            password,
        },
    )?;
    let (client, http) = super::server::linked(&store)?;
    let server = http.server.clone();
    let device = client.state().device().0;
    let ctx = DeletionContext {
        paths,
        client: &client,
        store: &store,
        http: &http,
        account,
        device,
    };

    if cancel {
        let existing = ctx.resolve_pending(false)?;
        let reuse = match existing {
            PendingResolution::Resolved(ResolvedPending::Settled {
                action: AccountDeletionAction::Cancel,
                ..
            }) => return Ok(cancelled_reply(&server, true)),
            PendingResolution::StillOpen(op)
                if op.action == AccountDeletionAction::Cancel && !op.legacy_unknown =>
            {
                Some(op)
            }
            PendingResolution::Unknown(op) if op.action == AccountDeletionAction::Cancel => {
                return Err(unknown_outcome(&server, &op));
            }
            PendingResolution::StillOpen(op)
                if op.action == AccountDeletionAction::Cancel && op.legacy_unknown =>
            {
                return Err(unknown_outcome(&server, &op));
            }
            PendingResolution::None
            | PendingResolution::Resolved(_)
            | PendingResolution::StillOpen(_)
            | PendingResolution::Unknown(_) => None,
        };
        if let Some(op) = reuse {
            return ctx.execute_cancel(op, true);
        }
        return match ctx.issue_new(AccountDeletionAction::Cancel)? {
            None => ctx.cancel_legacy(),
            Some((op, Some(receipt))) => match receipt.state {
                AccountDeletionState::Settled => {
                    let mut pending = load_pending_store(paths);
                    pending.clear_context(account.0, device, &server);
                    save_pending_store(paths, &pending)?;
                    Ok(cancelled_reply(&server, false))
                }
                _ => Err(unknown_outcome(&server, &op)),
            },
            Some((op, None)) => ctx.execute_cancel(op, false),
        };
    }

    if status {
        let resolved = ctx.resolve_pending(true)?;
        let (pending_op, resolved_op) = match resolved {
            PendingResolution::Unknown(op) => return Err(unknown_outcome(&server, &op)),
            PendingResolution::StillOpen(op) => (Some(op), None),
            PendingResolution::Resolved(done) => (None, Some(done)),
            PendingResolution::None => (None, None),
        };
        let (due_at, blocking) = match deletion(&client, &store, &http) {
            Ok(value) => value,
            Err(error) => {
                if let Some(op) = pending_op {
                    return Err(unknown_outcome(&server, &op));
                }
                return Err(error);
            }
        };
        let mut text = resolved_op
            .as_ref()
            .map_or_else(String::new, |done| done.summary(&server));
        if let Some(op) = &pending_op {
            let verb = action_verb(op.action);
            if op.legacy_unknown {
                text.push_str(&format!(
                    "The outcome of your previous request to {verb} your account on {server} is still unknown (this server does not support operation receipts).\n"
                ));
            } else {
                text.push_str(&format!(
                    "Your previous request to {verb} your account on {server} has not settled yet (operation {}); its outcome is still unknown. Run `{STATUS_COMMAND}` again to check.\n",
                    hex(op.id)
                ));
            }
        }
        let status_text = match due_at {
            Some(due) if blocking.is_empty() => format!(
                "Your account on {server} is set to be deleted on {}. Run `{KEEP_ACCOUNT}` to keep it.\n",
                date_time(due)
            ),
            Some(due) => format!(
                "Your account on {server} is set to be deleted on {}, but the deletion waits while you are the only owner of an organization that other people are members of ({}). Run `{KEEP_ACCOUNT}` to keep it.\n",
                date_time(due),
                blocking.join(", ")
            ),
            None if blocking.is_empty() => {
                format!("Your account on {server} is not set to be deleted.\n")
            }
            None => format!(
                "Your account on {server} is not set to be deleted. A request is refused while you are the only owner of an organization that other people are members of ({}).\n",
                blocking.join(", ")
            ),
        };
        text.push_str(&status_text);
        let mut body = json!({
            "server": server,
            "due_at": due_at,
            "blocking_orgs": blocking,
        });
        if let Some(op) = &pending_op {
            body["outcome"] = json!("unknown");
            body["pending_operation"] = json!({
                "id": hex(op.id),
                "action": action_name(op.action),
                "expires_at": op.expires_at,
                "legacy_unknown": op.legacy_unknown,
            });
        }
        if let Some(done) = &resolved_op {
            body["resolved_operation"] = done.json();
        }
        return Ok(Reply::new(text, body));
    }

    let existing = ctx.resolve_pending(false)?;
    let reuse = match existing {
        PendingResolution::Unknown(op) => return Err(unknown_outcome(&server, &op)),
        PendingResolution::StillOpen(op)
            if op.action == AccountDeletionAction::Schedule && !op.legacy_unknown =>
        {
            Some(op)
        }
        PendingResolution::StillOpen(op) => return Err(unknown_outcome(&server, &op)),
        PendingResolution::Resolved(ResolvedPending::Settled {
            action: AccountDeletionAction::Schedule,
            due_at: Some(due),
            ..
        }) => return Ok(scheduled_reply(&server, due, true)),
        PendingResolution::Resolved(ResolvedPending::Refused {
            action: AccountDeletionAction::Schedule,
            refusal,
            ..
        }) => {
            return match refusal.as_deref() {
                Some(DELETION_BLOCKED) => {
                    let (_, blocking) = deletion(&client, &store, &http)?;
                    Err(only_owner(&server, &blocking))
                }
                Some(DELETION_EXPIRED) => Err(CliError::Invalid(format!(
                    "your previous deletion request on {server} expired before it ran; nothing changed. Check `{STATUS_COMMAND}` and run the command again if you still want to delete your account"
                ))),
                Some(DELETION_SUPERSEDED) => Err(CliError::Invalid(format!(
                    "your previous deletion request on {server} was stopped by a cancellation; your account stays. Check `{STATUS_COMMAND}` and run the command again if you still want to delete your account"
                ))),
                _ => Err(CliError::Invalid(format!(
                    "your previous deletion request on {server} was refused; check `{STATUS_COMMAND}`"
                ))),
            };
        }
        PendingResolution::Resolved(ResolvedPending::Missing {
            action: AccountDeletionAction::Schedule,
            ..
        }) => {
            return Err(CliError::Invalid(format!(
                "the receipt for your previous deletion request on {server} is no longer on the server; check `{STATUS_COMMAND}` and run the command again if you still want to delete your account"
            )));
        }
        PendingResolution::None | PendingResolution::Resolved(_) => None,
    };

    if reuse.is_none() {
        let (due_at, blocking) = deletion(&client, &store, &http)?;
        if let Some(due) = due_at {
            return Err(CliError::Invalid(format!(
                "your account on {server} is already set to be deleted on {}; run `{KEEP_ACCOUNT}` to keep it",
                date_time(due)
            )));
        }
        if !blocking.is_empty() {
            return Err(only_owner(&server, &blocking));
        }
    }

    confirm_deletion(&server, from_stdin)?;

    let (mut op, resumed) = match reuse {
        Some(op) => (op, true),
        None => match ctx.issue_new(AccountDeletionAction::Schedule)? {
            None => return ctx.schedule_legacy(&secret_key, password),
            Some((op, Some(receipt))) => return ctx.handle_schedule_receipt(&op, receipt, false),
            Some((op, None)) => (op, false),
        },
    };

    let login = match auth::login(&http, account, &secret_key, password) {
        Ok(login) => login,
        Err(error) => {
            if !op.execute_sent {
                let mut pending = load_pending_store(paths);
                pending.remove_id(op.id);
                let _ = save_pending_store(paths, &pending);
                return Err(error);
            }
            return Err(unknown_outcome(&server, &op));
        }
    };

    let mut pending = load_pending_store(paths);
    op.execute_sent = true;
    pending.upsert(op.clone());
    save_pending_store(paths, &pending)?;

    let request = execute_schedule_account_deletion_operation_request(
        &client,
        &store,
        op.id,
        account,
        login.login,
        &login.session_key,
        stamp()?,
    )?;
    let response = match http.exchange(HttpRequest::from_client(&request)) {
        Ok(response) => response,
        Err(_) => return Err(unknown_outcome(&server, &op)),
    };
    match classify_execute(
        &response,
        op.id,
        AccountDeletionAction::Schedule,
        op.expires_at,
    ) {
        ExecuteOutcome::AccountGone => {
            pending.clear_context(account.0, device, &server);
            save_pending_store(paths, &pending)?;
            Err(CliError::account_gone())
        }
        ExecuteOutcome::Unknown => Err(unknown_outcome(&server, &op)),
        ExecuteOutcome::Operation(receipt) => ctx.handle_schedule_receipt(&op, receipt, resumed),
    }
}
