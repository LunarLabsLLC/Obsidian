use std::fs::File;
use std::io::Read;
use std::path::Path;

use obsidian_crypto::RecoveryKey;
use obsidian_vault::chunked::MAX_CHUNKED_LEN;
use obsidian_vault::{BackupProtection, VaultStore, open_backup};
use serde_json::json;

use super::{Reply, Secrets, count};
use crate::error::CliError;
use crate::paths::write_private;

const NOT_IN_IT: &str = "Not in it: shared vaults and files attached to items.";
const NOT_RESTORED: &str = "A restore brings back items only: shares, organizations and emergency access of the old account do not come back.";
const NO_FILES: &str =
    "Restored items can still list attached files; those files are not in the backup.";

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
    let file = File::open(file)?;
    let limit = MAX_CHUNKED_LEN as u64;
    let too_large = || CliError::Invalid("this backup exceeds the supported file size".to_owned());
    if file.metadata()?.len() > limit {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CHUNKED_LEN {
        return Err(too_large());
    }
    let (contents, _) =
        open_backup(&bytes, &recovery_key).map_err(|error| CliError::Invalid(error.to_string()))?;
    let synced = store.syncs_registry()?;
    let report = if synced {
        super::server::restore(store, &contents)?
    } else {
        store.restore_backup(&contents)?
    };
    let trash = match report.added_in_trash {
        0 => String::new(),
        1 => "1 of the added items is in the trash.\n".to_owned(),
        n => format!("{n} of the added items are in the trash.\n"),
    };
    let sync = match store.linked_server() {
        Some(_) if !synced => "Run `obsidian sync` to send them to the server.\n",
        _ => "",
    };
    Ok(Reply::new(
        format!(
            "Added {} and {} from the backup; {} already here stayed as they were.\n{trash}{sync}{NOT_IN_IT}\n{NO_FILES}\n{NOT_RESTORED}\n",
            count(report.added, "item"),
            count(report.vaults_created, "new vault"),
            count(report.duplicates, "item"),
        ),
        json!({
            "added": report.added,
            "added_in_trash": report.added_in_trash,
            "duplicates": report.duplicates,
            "vaults_created": report.vaults_created,
            "folders_created": report.folders_created,
        }),
    ))
}
