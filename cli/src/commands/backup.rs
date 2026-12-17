use std::path::Path;

use obsidian_crypto::RecoveryKey;
use obsidian_vault::{BackupFile, BackupProtection, BackupUnlock, VaultError, VaultStore};
use serde_json::json;

use super::{Reply, Secrets, count};
use crate::error::CliError;
use crate::paths::write_private;

const NOT_IN_IT: &str = "Not in it: shared vaults and files attached to items.";
const NOT_RESTORED: &str = "A restore brings back items only: shares, organizations and emergency access of the old account do not come back.";
const NO_FILES: &str =
    "Restored items can still list attached files; those files are not in the backup.";

fn unopened() -> CliError {
    CliError::Invalid(
        "this Recovery Key does not open the backup, or the file was changed".to_owned(),
    )
}

pub fn create(store: &VaultStore, out: &Path) -> Result<Reply, CliError> {
    store.require_confirmed_recovery_key()?;
    let bytes = store.create_backup(BackupProtection::RecoveryKey, None)?;
    write_private(out, &bytes).map_err(|error| match error {
        CliError::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => CliError::Invalid(
            format!("{} already exists; choose a new file", out.display()),
        ),
        other => other,
    })?;
    Ok(Reply::new(
        format!(
            "Wrote an encrypted backup of your own vaults, trash included, to {}. It opens with the Recovery Key of this account alone, also in a new account; keep it off this device.\n{NOT_IN_IT}\n",
            out.display()
        ),
        json!({"out": out.display().to_string()}),
    ))
}

pub fn restore(
    store: &mut VaultStore,
    file: &Path,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    let typed = secrets.pop_front().ok_or(CliError::NoPassword)?;
    let recovery_key = RecoveryKey::parse(typed.trim())
        .map_err(|_| CliError::Invalid("that is not a Recovery Key".to_owned()))?;
    let bytes = std::fs::read(file)?;
    let contents = BackupFile::from_bytes(&bytes)
        .map_err(|_| unopened())?
        .open(BackupUnlock::RecoveryKey(&recovery_key))
        .map_err(|error| match error {
            VaultError::NotFound => CliError::Invalid(
                "this backup opens only with its password, not with a Recovery Key".to_owned(),
            ),
            _ => unopened(),
        })?;
    let preview = store.preview_restore(&contents)?;
    let new_vaults = preview.report().vaults_created;
    if new_vaults > 0 && store.linked_server().is_some() {
        return Err(CliError::Invalid(format!(
            "the backup would add {} to an account that is already linked to a server; restore it after `obsidian init` and before `obsidian server signup`",
            count(new_vaults, "vault")
        )));
    }
    let report = store.apply_restore(preview)?;
    let sync = match store.linked_server() {
        Some(_) => "Run `obsidian sync` to send them to the server.\n",
        None => "",
    };
    Ok(Reply::new(
        format!(
            "Added {} and {} from the backup; {} already here stayed as they were.\n{sync}{NOT_IN_IT}\n{NO_FILES}\n{NOT_RESTORED}\n",
            count(report.added, "item"),
            count(report.vaults_created, "new vault"),
            count(report.duplicates, "item"),
        ),
        json!({
            "added": report.added,
            "duplicates": report.duplicates,
            "vaults_created": report.vaults_created,
            "folders_created": report.folders_created,
        }),
    ))
}
