use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::{Argon2Profile, RecoveryKey};
use obsidian_generator::MASTER_PASSWORD_POLICY;
use obsidian_vault::{AccountCredential, Protection, VaultStore};
use serde_json::json;
use zeroize::Zeroizing;

use super::{Reply, hex};
use crate::error::CliError;
use crate::paths::{Paths, private_dir, write_private};

const RECOVERY_KEY_UNCHANGED: &str = "unchanged, keep the one from your first kit";

pub const KIT_WARNING: &str = "Keep the Secret Key and the Recovery Key offline and away from this computer. The Recovery Key alone opens this vault.";

pub const CONFIRM_HINT: &str = "Confirm the kit with `obsidian account recovery-kit --confirm` before you link this vault; after that it is never shown again.\n";

pub fn init(
    paths: &Paths,
    password: &str,
    kit_file: Option<&std::path::Path>,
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
    let created = create(paths, password, kit_file);
    if created.is_err() {
        let _ = std::fs::remove_file(paths.store());
        let _ = std::fs::remove_file(paths.secret_key());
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
    let mut secret_key_file = Zeroizing::new(encoded_secret_key.as_bytes().to_vec());
    secret_key_file.push(b'\n');
    write_private(&paths.secret_key(), &secret_key_file)?;
    let reply = kit(
        "Created the vault",
        account,
        &encoded_secret_key,
        Some(&recovery_key),
        kit_file,
    )?;
    Ok(reply.with_hint(CONFIRM_HINT))
}

pub fn kit(
    done: &str,
    account: AccountId,
    secret_key: &str,
    recovery_key: Option<&str>,
    kit_file: Option<&std::path::Path>,
) -> Result<Reply, CliError> {
    let text = Zeroizing::new(format!(
        "Obsidian recovery kit\n\nAccount       {}\nSecret Key    {secret_key}\nRecovery Key  {}\n\n{KIT_WARNING}\n",
        hex(account.0),
        recovery_key.unwrap_or(RECOVERY_KEY_UNCHANGED),
    ));
    match kit_file {
        Some(kit_file) => {
            write_private(kit_file, text.as_bytes())?;
            Ok(Reply::new(
                format!(
                    "{done}. The recovery kit is in {} (mode 0600).\n{KIT_WARNING}\n",
                    kit_file.display()
                ),
                json!({"account": hex(account.0), "kit_file": kit_file}),
            ))
        }
        None => Ok(Reply::new(
            text.to_string(),
            json!({
                "account": hex(account.0),
                "secret_key": secret_key,
                "recovery_key": recovery_key,
                "warning": KIT_WARNING,
            }),
        )),
    }
}

pub fn read_secret_key(paths: &Paths) -> Result<SecretKey, CliError> {
    let account = VaultStore::account_id(&paths.store())?.ok_or(CliError::NotInitialised)?;
    let text =
        Zeroizing::new(std::fs::read_to_string(paths.secret_key()).map_err(|_| {
            CliError::Invalid(format!("cannot read {}", paths.secret_key().display()))
        })?);
    SecretKey::parse(text.trim(), account)
        .map_err(|_| CliError::Invalid(format!("{} is damaged", paths.secret_key().display())))
}
