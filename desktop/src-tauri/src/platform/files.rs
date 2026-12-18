use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::Path;
#[cfg(any(windows, unix))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(windows, unix))]
static STAGED: AtomicU64 = AtomicU64::new(0);

pub fn private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        obsidian_keystore::create_private_dir(path)
    }
    #[cfg(not(windows))]
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(path)?;
        #[cfg(unix)]
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(())
    }
}

pub fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    replace(path, true, |file| file.write_all(contents))
}

pub fn write_to_destination(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    replace(path, false, |file| file.write_all(contents))
}

pub fn write_backup(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    replace(path, cfg!(unix), |file| file.write_all(contents))
}

pub fn name_carries_recovery_kit_id(name: &str, kit_id: &str) -> bool {
    !kit_id.is_empty()
        && name
            .to_ascii_lowercase()
            .contains(&kit_id.to_ascii_lowercase())
}

fn commit(staging: &Path, path: &Path) -> std::io::Result<()> {
    if let Err(error) = std::fs::rename(staging, path) {
        let _ = std::fs::remove_file(staging);
        return Err(error);
    }
    Ok(())
}
fn replace(
    path: &Path,
    current_user_only: bool,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    match std::fs::OpenOptions::new().write(true).open(&path) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let dir = path.parent().ok_or(ErrorKind::InvalidInput)?;
    if current_user_only {
        #[cfg(any(windows, unix))]
        let staging = dir.join(format!(
            ".obsidian-{}.{}-{}.tmp",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("file"),
            std::process::id(),
            STAGED.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(windows)]
        {
            let mut file = obsidian_keystore::create_private(&staging)?;
            let written = write(&mut file).and_then(|()| file.sync_all());
            drop(file);
            if let Err(error) = written {
                let _ = std::fs::remove_file(&staging);
                return Err(error);
            }
            commit(&staging, &path)?;
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&staging)?;
            let written = write(&mut file).and_then(|()| file.sync_all());
            drop(file);
            if let Err(error) = written {
                let _ = std::fs::remove_file(&staging);
                return Err(error);
            }
            commit(&staging, &path)?;
            return Ok(());
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = current_user_only;
        }
    }
    let mut staging = tempfile::Builder::new()
        .prefix(".obsidian-")
        .tempfile_in(dir)?;
    write(staging.as_file_mut())?;
    staging.as_file().sync_all()?;
    staging.persist(&path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Write};

    #[test]
    fn a_write_that_fails_part_way_keeps_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("kept.json");
        super::write_private(&file, b"previous").unwrap();
        let failed = super::replace(&file, true, |staging| {
            staging.write_all(b"next, cut")?;
            Err(ErrorKind::StorageFull.into())
        });
        assert_eq!(failed.unwrap_err().kind(), ErrorKind::StorageFull);
        assert_eq!(std::fs::read(&file).unwrap(), b"previous");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        super::write_private(&file, b"next").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"next");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_write_started_during_another_does_not_break_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        super::replace(&file, true, |staging| {
            staging.write_all(b"outer")?;
            super::write_private(&file, b"inner")?;
            assert_eq!(std::fs::read(&file).unwrap(), b"inner");
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"outer");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_rename_removes_the_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staged");
        std::fs::write(&staging, b"sealed").unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        assert!(super::commit(&staging, &target).is_err());
        assert!(!staging.exists());
        assert!(std::fs::metadata(&target).unwrap().is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_file_is_replaced_where_it_lives() {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = (dir.path().join("target"), dir.path().join("link"));
        std::fs::write(&target, b"previous").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        super::write_private(&link, b"next").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"next");
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().join("data");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::private_dir(&dir).unwrap();
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        let file = dir.join("secret");
        std::fs::write(&file, b"open to others").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::write_private(&file, b"value").unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_file_name_does_not_carry_the_recovery_kit_id() {
        let id = "ab".repeat(32);
        assert!(super::name_carries_recovery_kit_id(
            &format!("backup-{id}.obsidian"),
            &id
        ));
        assert!(!super::name_carries_recovery_kit_id(
            "obsidian-backup.obsidian",
            &id
        ));
        assert!(!super::name_carries_recovery_kit_id(
            "obsidian-recovery-kit.txt",
            &id
        ));
        assert!(!super::name_carries_recovery_kit_id(
            "obsidian-export.json",
            &id
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_backup_replaces_the_file_whole_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("obsidian-backup.obsidian");
        let previous = dir.path().join("previous");
        std::fs::write(&file, b"previous").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&file, &previous).unwrap();
        super::write_backup(&file, b"next").unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"previous");
        assert_eq!(std::fs::read(&file).unwrap(), b"next");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn a_backup_keeps_the_rules_of_its_folder() {
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().join("data");
        super::private_dir(&dir).unwrap();
        let file = dir.join("obsidian-backup.obsidian");
        super::write_backup(&file, b"next").unwrap();
        obsidian_keystore::assert_inherited_current_user_dacl(&file);
    }

    #[cfg(windows)]
    #[test]
    fn private_writes_restrict_the_file() {
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().join("data");
        super::private_dir(&dir).unwrap();
        let file = dir.join("settings.json");
        std::fs::write(&file, b"open").unwrap();
        obsidian_keystore::assert_inherited_current_user_dacl(&file);
        super::write_private(&file, b"closed").unwrap();
        obsidian_keystore::assert_current_user_dacl(&file);
    }

    #[cfg(windows)]
    #[test]
    fn private_dir_restricts_the_folder_and_children_inherit_it() {
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().join("data");
        super::private_dir(&dir).unwrap();
        obsidian_keystore::assert_current_user_dir_dacl(&dir);
        let child = dir.join("vault.sqlite-journal");
        std::fs::write(&child, b"journal").unwrap();
        obsidian_keystore::assert_inherited_current_user_dacl(&child);

        let existing = scratch.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        super::private_dir(&existing).unwrap();
        obsidian_keystore::assert_current_user_dir_dacl(&existing);
        let existing_child = existing.join("settings.json");
        std::fs::write(&existing_child, b"{}").unwrap();
        obsidian_keystore::assert_inherited_current_user_dacl(&existing_child);
    }
}
