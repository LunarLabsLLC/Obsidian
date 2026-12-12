use std::io::IsTerminal;

use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::{Argon2Profile, RecoveryKey};
use obsidian_generator::MASTER_PASSWORD_POLICY;
use obsidian_keystore::Location;
use obsidian_vault::{AccountCredential, Protection, VaultStore};
use serde_json::json;
use zeroize::Zeroizing;

use super::{Reply, hex};
use crate::error::CliError;
use crate::paths::{Paths, private_dir, write_private};

const RECOVERY_KEY_UNCHANGED: &str = "unchanged, keep the one from your first kit";

pub const KIT_WARNING: &str = "Keep the Secret Key and the Recovery Key offline and away from this computer. The Recovery Key alone opens this vault.";

pub const CONFIRM_HINT: &str = "Confirm the kit with `obsidian account recovery-kit --confirm` before you link this vault; after that it is never shown again.\n";

pub const KIT_ON_A_TERMINAL_ONLY: &str = "the recovery kit is printed only to a terminal, never as JSON; pass `--kit-file <path>` to save it to a file instead";

pub fn on_terminal(json: bool) -> bool {
    !json && std::io::stdout().is_terminal()
}

pub fn require_terminal_or_kit_file(
    kit_file: Option<&std::path::Path>,
    json: bool,
) -> Result<(), CliError> {
    match kit_file.is_none() && !on_terminal(json) {
        true => Err(CliError::Invalid(KIT_ON_A_TERMINAL_ONLY.to_owned())),
        false => Ok(()),
    }
}

pub fn init(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
    json: bool,
) -> Result<Reply, CliError> {
    private_dir(&paths.data)?;
    if paths.store().exists() || paths.secret_key().exists() {
        return Err(CliError::AlreadyInitialised);
    }
    if let Some(kit_file) = kit_file
        && kit_file.exists()
    {
        return Err(CliError::Invalid(format!(
            "{} already exists",
            kit_file.display()
        )));
    }
    MASTER_PASSWORD_POLICY
        .check(password, &[])
        .map_err(|violation| CliError::Invalid(violation.to_string()))?;
    require_terminal_or_kit_file(kit_file, json)?;
    let created = create(paths, password, kit_file);
    if created.is_err() {
        let _ = std::fs::remove_file(paths.store());
        let _ = paths.secret_keys().forget();
    }
    created
}

fn create(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
) -> Result<Reply, CliError> {
    let secret_key =
        SecretKey::generate().map_err(|_| CliError::Invalid("no randomness".to_owned()))?;
    let mut store = VaultStore::create(
        &paths.store(),
        Protection::Account(
            AccountCredential {
                secret_key: &secret_key,
                password,
            },
            Argon2Profile::Standard,
        ),
    )?;
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let encoded_secret_key = secret_key.encode(account);
    let recovery_key = RecoveryKey::generate()?;
    store.install_pending_recovery_key(&recovery_key)?;
    let recovery_key = recovery_key.encode();
    paths.secret_keys().save(&encoded_secret_key)?;
    let reply = kit(
        "Created the vault",
        account,
        &encoded_secret_key,
        Some(&recovery_key),
        kit_file,
        None,
    )?;
    Ok(reply
        .with_secret_key_storage(paths.secret_keys().location(), &paths.secret_key())
        .with_hint(CONFIRM_HINT))
}

pub fn kit(
    done: &str,
    account: AccountId,
    secret_key: &str,
    recovery_key: Option<&str>,
    kit_file: Option<&std::path::Path>,
    rerun: Option<&str>,
) -> Result<Reply, CliError> {
    let text = Zeroizing::new(format!(
        "Obsidian recovery kit\n\nAccount ID    {}\nSecret Key    {secret_key}\nRecovery Key  {}\n\n{KIT_WARNING}\n",
        hex(account.0),
        recovery_key.unwrap_or(RECOVERY_KEY_UNCHANGED),
    ));
    let printed = |text: String, failure: Option<String>| {
        Reply::new(
            text,
            json!({
                "account": hex(account.0),
                "secret_key": secret_key,
                "recovery_key": recovery_key,
                "warning": KIT_WARNING,
                "kit_file_error": failure,
            }),
        )
    };
    match kit_file {
        Some(kit_file) => match write_private(kit_file, text.as_bytes()) {
            Ok(()) => Ok(Reply::new(
                format!(
                    "{done}. The recovery kit is in {} (mode 0600).\n{KIT_WARNING}\n",
                    kit_file.display()
                ),
                json!({"account": hex(account.0), "kit_file": kit_file}),
            )),
            Err(error) => match rerun {
                Some(_) if std::io::stdout().is_terminal() => Ok(printed(
                    format!(
                        "{done}. The recovery kit could not be written to {} ({error}); it is printed here instead; keep it.\n\n{}",
                        kit_file.display(),
                        text.as_str()
                    ),
                    Some(error.to_string()),
                )),
                Some(rerun) => Err(CliError::Invalid(format!(
                    "{done}, but the recovery kit could not be written to {} ({error}); it is shown only on a terminal, so run `{rerun}` with a writable --kit-file for a new kit",
                    kit_file.display()
                ))),
                None => Err(error),
            },
        },
        None => Ok(printed(text.to_string(), None)),
    }
}

fn secret_key_place(location: Location, file: &std::path::Path) -> String {
    match location {
        Location::SecretService => "the Secret Service keyring".to_owned(),
        Location::SecretPortal => "the keyring behind the Secret portal".to_owned(),
        Location::WindowsHello => "a file sealed by Windows Hello on this device".to_owned(),
        Location::Dpapi => {
            "a file sealed by Windows data protection for this user account".to_owned()
        }
        Location::File => file.display().to_string(),
    }
}

pub fn secret_key_storage(location: Location, file: &std::path::Path) -> String {
    match location {
        Location::File => format!(
            "The Secret Key is kept in {} (mode 0600), not in a keystore, so on this device the vault is protected by the password only.\n",
            file.display()
        ),
        keystore => format!(
            "The Secret Key is kept in {}.\n",
            secret_key_place(keystore, file)
        ),
    }
}

pub fn read_secret_key(paths: &Paths) -> Result<SecretKey, CliError> {
    read_secret_key_from(paths).map(|(secret_key, _)| secret_key)
}

pub fn read_secret_key_from(paths: &Paths) -> Result<(SecretKey, Location), CliError> {
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let file = paths.secret_key();
    let (text, location) = paths.secret_keys().load().ok_or_else(|| {
        CliError::Invalid(format!(
            "the Secret Key is not in {} and no keystore returned it; unlock your keyring and try again, or write the Secret Key from your recovery kit to that file (mode 0600)",
            file.display()
        ))
    })?;
    let secret_key = SecretKey::parse(text.trim(), account).map_err(|_| {
        CliError::Invalid(format!(
            "the Secret Key in {} is damaged",
            secret_key_place(location, &file)
        ))
    })?;
    Ok((secret_key, location))
}
