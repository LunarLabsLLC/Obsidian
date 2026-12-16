use std::collections::HashMap;
use std::path::Path;

use obsidian_import::{ExportItem, ExportVault};
use obsidian_vault::{PasswordStrength, VaultKind, password_strength};

use crate::error::{AppError, AppResult};
use crate::platform::files;
use crate::vault::{Session, unix_now};

impl Session {
    pub fn export_to(&self, path: &Path, password: &str) -> AppResult<usize> {
        if !matches!(
            password_strength(password.as_bytes()),
            PasswordStrength::Strong | PasswordStrength::VeryStrong
        ) {
            return Err(AppError::Invalid(
                "the export password is too weak; use at least 12 characters that are hard to guess".to_owned(),
            ));
        }
        let bytes = self.with(|open| {
            let store = &open.store;
            let personal: Vec<_> = store
                .vaults()
                .into_iter()
                .filter(|(_, vault)| vault.kind() == VaultKind::Personal)
                .map(|(id, _)| id)
                .collect();
            let mut records = Vec::new();
            for id in &personal {
                let folders: HashMap<_, _> = store
                    .folders(*id)?
                    .into_iter()
                    .map(|(folder, value)| (folder, value.name().to_owned()))
                    .collect();
                let mut items = Vec::new();
                for (item, record) in store.items(*id)? {
                    let folder = store
                        .item_folder(*id, item)?
                        .and_then(|folder| folders.get(&folder).cloned());
                    items.push((record, folder));
                }
                records.push((store.vault(*id).map_or("", |vault| vault.name()), items));
            }
            let vaults: Vec<ExportVault<'_>> = records
                .iter()
                .map(|(name, items)| ExportVault {
                    name,
                    items: items
                        .iter()
                        .map(|(record, folder)| ExportItem {
                            item: record.item(),
                            folder: folder.as_deref(),
                            tags: record.tags(),
                        })
                        .collect(),
                })
                .collect();
            let count = vaults.iter().map(|vault| vault.items.len()).sum::<usize>();
            obsidian_import::export(&vaults, password, unix_now())
                .map(|bytes| (bytes, count))
                .map_err(|error| AppError::Failed(error.to_string()))
        })?;
        let (bytes, count) = bytes;
        files::write_to_destination(path, &bytes).map_err(|_| AppError::FileNotWritten)?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use crate::vault::items::tests::add_login;
    use crate::vault::testing::{PASSWORD, Scratch};

    #[test]
    fn an_export_imports_into_another_vault_without_duplicates() {
        let source = Scratch::new("export");
        source.session.create_account(PASSWORD, None, None).unwrap();
        add_login(&source.session, "Example Travel");
        let file = source.session.dir.join("export.json");
        assert!(source.session.export_to(&file, "short").is_err());
        assert_eq!(source.session.export_to(&file, PASSWORD).unwrap(), 1);

        let target = Scratch::new("import");
        target.session.create_account(PASSWORD, None, None).unwrap();
        let locked = target.session.import_read(&file).unwrap();
        assert!(locked.needs_password);
        let preview = target.session.import_unlock(PASSWORD).unwrap();
        assert_eq!(preview.total, 1);
        assert_eq!(preview.kinds[0].kind, "login");
        assert_eq!(preview.kinds[0].with_code, 1);
        let vault = target.session.snapshot().unwrap().vaults[0].id.clone();
        assert_eq!(target.session.import_apply(&vault).unwrap(), 1);
        let again = target.session.import_read(&file).unwrap();
        assert!(again.needs_password);
        let preview = target.session.import_unlock(PASSWORD).unwrap();
        assert_eq!((preview.total, preview.duplicates), (0, 1));
    }

    #[test]
    fn an_export_never_writes_into_the_previous_file() {
        let source = Scratch::new("export-again");
        source.session.create_account(PASSWORD, None, None).unwrap();
        let file = source.session.dir.join("export.json");
        let previous = source.session.dir.join("previous.json");
        std::fs::write(&file, b"previous export").unwrap();
        std::fs::hard_link(&file, &previous).unwrap();
        source.session.export_to(&file, PASSWORD).unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"previous export");
        assert_ne!(std::fs::read(&file).unwrap(), b"previous export");
    }

    #[cfg(unix)]
    #[test]
    fn an_export_that_cannot_open_the_chosen_file_leaves_it_as_it_was() {
        use std::os::unix::fs::PermissionsExt;
        let source = Scratch::new("export-read-only");
        source.session.create_account(PASSWORD, None, None).unwrap();
        let file = source.session.dir.join("previous-export.json");
        std::fs::write(&file, b"previous export").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        if std::fs::OpenOptions::new().write(true).open(&file).is_ok() {
            return;
        }
        assert_eq!(
            source.session.export_to(&file, PASSWORD),
            Err(crate::error::AppError::FileNotWritten)
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"previous export");
    }
}
