use obsidian_account::SecretKey;
use obsidian_crypto::Argon2Profile;
use obsidian_generator::MASTER_PASSWORD_POLICY;
use obsidian_vault::{AccountCredential, Protection, VaultStore};
use serde_json::json;
use zeroize::Zeroizing;

use super::{Reply, hex};
use crate::error::CliError;
use crate::paths::{Paths, private_dir, write_private};

pub const KIT_WARNING: &str = "This is the only time the Secret Key and the Recovery Key are shown. Keep them offline and away from this computer. The Recovery Key alone opens this vault.";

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
    let recovery_key = store.create_recovery_key()?.encode();
    let mut secret_key_file = Zeroizing::new(encoded_secret_key.as_bytes().to_vec());
    secret_key_file.push(b'\n');
    write_private(&paths.secret_key(), &secret_key_file)?;
    let kit = Zeroizing::new(format!(
        "Obsidian recovery kit\n\nAccount       {}\nSecret Key    {}\nRecovery Key  {}\n\n{KIT_WARNING}\n",
        hex(account.0),
        encoded_secret_key.as_str(),
        recovery_key.as_str(),
    ));
    let reply = match kit_file {
        Some(kit_file) => {
            write_private(kit_file, kit.as_bytes())?;
            Reply::new(
                format!(
                    "Created the vault. The recovery kit is in {} (mode 0600).\n{KIT_WARNING}\n",
                    kit_file.display()
                ),
                json!({"account": hex(account.0), "kit_file": kit_file}),
            )
        }
        None => Reply::new(
            kit.to_string(),
            json!({
                "account": hex(account.0),
                "secret_key": encoded_secret_key.as_str(),
                "recovery_key": recovery_key.as_str(),
                "warning": KIT_WARNING,
            }),
        ),
    };
    store.mark_recovery_key_displayed()?;
    Ok(reply)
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
