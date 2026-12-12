use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use obsidian_import::{ExportItem, ExportVault, ImportError, MAX_EXPORT_ITEMS, MAX_EXPORT_LEN};
use obsidian_vault::{PasswordStrength, VaultKind, VaultStore, password_strength};
use serde_json::json;

use super::{Reply, Secrets, count, unix_now, vault};
use crate::error::CliError;

fn refused(error: ImportError) -> CliError {
    let limit = match error {
        ImportError::TooManyItems => format!("{MAX_EXPORT_ITEMS} items"),
        ImportError::TooLarge => format!("{} MiB of item data", MAX_EXPORT_LEN / (1 << 20)),
        other => return other.into(),
    };
    CliError::Invalid(format!(
        "an export file holds at most {limit}, so that an import can read it back; export one vault at a time with --vault"
    ))
}

pub fn export(
    store: &VaultStore,
    out: &Path,
    wanted: &[String],
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    let password = secrets.pop_front().ok_or(CliError::NoPassword)?;
    if secrets.pop_front().is_some_and(|repeat| repeat != password) {
        return Err(CliError::PasswordMismatch);
    }
    if !matches!(
        password_strength(password.as_bytes()),
        PasswordStrength::Strong | PasswordStrength::VeryStrong
    ) {
        return Err(CliError::Invalid(
            "the export password is too weak; use at least 12 characters that are hard to guess, such as `obsidian generate passphrase`".to_owned(),
        ));
    }
    let vaults = if wanted.is_empty() {
        store
            .vaults()
            .into_iter()
            .filter(|(_, vault)| vault.kind() == VaultKind::Personal)
            .map(|(id, _)| id)
            .collect()
    } else {
        wanted
            .iter()
            .map(|name| vault(store, Some(name)))
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut exported = Vec::new();
    for id in &vaults {
        let folders: HashMap<_, _> = store
            .folders(*id)?
            .into_iter()
            .map(|(folder, value)| (folder, value.name()))
            .collect();
        let mut items = Vec::new();
        for (item, record) in store.items(*id)? {
            items.push(ExportItem {
                item: record.item(),
                folder: store
                    .item_folder(*id, item)?
                    .and_then(|folder| folders.get(&folder).copied()),
                tags: record.tags(),
            });
        }
        exported.push(ExportVault {
            name: store.vault(*id).map_or("", |vault| vault.name()),
            items,
        });
    }
    let items: usize = exported.iter().map(|vault| vault.items.len()).sum();
    let bytes = obsidian_import::export(&exported, &password, unix_now()).map_err(refused)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => CliError::Invalid(format!(
                "{} already exists; choose a new file",
                out.display()
            )),
            _ => CliError::Io(error),
        })?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(out);
        return Err(error.into());
    }
    Ok(Reply::new(
        format!(
            "Exported {} from {} to {}. The file opens only with the export password.\n",
            count(items, "item"),
            count(exported.len(), "vault"),
            out.display()
        ),
        json!({"items": items, "vaults": exported.len(), "out": out.display().to_string()}),
    ))
}
