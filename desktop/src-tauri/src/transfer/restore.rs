use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use obsidian_crypto::RecoveryKey;
use obsidian_vault::chunked::MAX_CHUNKED_LEN;
use obsidian_vault::{
    BackupContents, BackupOpenError, RestoreOutcome, RestorePreview, RestoreReport, VaultError,
    VaultStore, open_backup,
};
use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::sync::server::over_sync;
use crate::vault::{Live, Open, Session, hex};

pub struct PendingRestore {
    ticket: String,
    stage: Stage,
}

enum Stage {
    Picked(Arc<Vec<u8>>),
    Opened(OpenedBackup),
}

struct OpenedBackup {
    created: u64,
    contents: BackupContents,
    preview: Result<RestorePreview, VaultError>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PickedBackup {
    pub ticket: String,
    pub file: String,
    pub size: u64,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReview {
    pub created: u64,
    pub adds_vaults_to_server: bool,
    pub summary: RestoreSummary,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RestoreSummary {
    pub vaults_created: usize,
    pub folders_created: usize,
    pub added: usize,
    pub added_in_trash: usize,
    pub duplicates: usize,
    pub destinations: Vec<RestoreDestination>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDestination {
    pub vault: String,
    pub name: String,
    pub added: usize,
    pub duplicates: usize,
}

impl Session {
    pub fn check_local_restore(&self) -> AppResult<()> {
        self.with(|open| require_local_restore(&open.store))
    }

    pub fn restore_read(&self, picking: Live<'_>, path: &Path) -> AppResult<PickedBackup> {
        let source = std::fs::File::open(path)?;
        let size = source.metadata()?.len();
        let mut bytes = Vec::new();
        source
            .take(MAX_CHUNKED_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        let file = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ticket = obsidian_crypto::random_bytes::<16>()
            .map(hex)
            .map_err(|_| AppError::Failed("no randomness".to_owned()))?;
        self.with(|open| {
            if !picking.holds() {
                return Err(AppError::RestoreEnded);
            }
            open.restore = Some(PendingRestore {
                ticket: ticket.clone(),
                stage: Stage::Picked(Arc::new(bytes)),
            });
            Ok(PickedBackup { ticket, file, size })
        })
    }

    pub fn restore_preview(
        &self,
        ticket: &str,
        recovery_key: &str,
        allow_linked: bool,
    ) -> AppResult<RestoreReview> {
        let file = self.with(|open| {
            if !allow_linked {
                require_local_restore(&open.store)?;
            }
            match stage(&mut open.restore, ticket)? {
                Stage::Picked(file) => Ok(Arc::clone(file)),
                Stage::Opened(_) => Err(AppError::RestoreEnded),
            }
        })?;
        let recovery_key =
            RecoveryKey::parse(recovery_key.trim()).map_err(|_| AppError::RecoveryKeyMistyped)?;
        let (contents, created) =
            open_backup(&file, &recovery_key).map_err(|error| match error {
                BackupOpenError::Newer => AppError::BackupNewer,
                BackupOpenError::Unopened | BackupOpenError::PasswordOnly => {
                    AppError::BackupUnopened
                }
            })?;
        self.with(|open| {
            if !allow_linked {
                require_local_restore(&open.store)?;
            }
            *stage(&mut open.restore, ticket)? = Stage::Opened(OpenedBackup {
                created,
                contents,
                preview: Err(VaultError::PreviewOutdated),
            });
            let review = recount(open, ticket);
            if review.is_err() {
                open.restore = None;
            }
            review
        })
    }

    pub fn restore_recount(&self, ticket: &str) -> AppResult<RestoreReview> {
        self.with(|open| recount(open, ticket))
    }

    pub fn restore_cancel(&self, ticket: &str) -> AppResult<()> {
        self.with(|open| {
            open.restore.take_if(|pending| pending.ticket == ticket);
            Ok(())
        })
    }

    pub fn restore_apply(&self, ticket: &str, allow_linked: bool) -> AppResult<RestoreSummary> {
        self.with(|open| {
            if !allow_linked {
                require_local_restore(&open.store)?;
            }
            let live = self.live(open);
            let backup = opened(&mut open.restore, ticket)?;
            let store = &mut open.store;
            let report = if store.syncs_registry()? {
                match &backup.preview {
                    Ok(preview) if !preview.outdated(store) => {}
                    Ok(_) => return Err(AppError::RestoreOutdated),
                    Err(error) => return Err((*error).into()),
                }
                over_sync(store, live, |sync, client, store| {
                    sync.restore(client, store, &backup.contents)
                })?
            } else {
                std::mem::replace(&mut backup.preview, Err(VaultError::PreviewOutdated))
                    .and_then(|preview| store.apply_restore(preview))
                    .inspect_err(|error| backup.preview = Err(*error))?
            };
            open.restore = None;
            Ok(summary(&report))
        })
    }
}

fn require_local_restore(store: &VaultStore) -> AppResult<()> {
    if store.linked_server().is_some() {
        return Err(AppError::LinkedRestoreUnavailable);
    }
    Ok(())
}

fn stage<'a>(restore: &'a mut Option<PendingRestore>, ticket: &str) -> AppResult<&'a mut Stage> {
    restore
        .as_mut()
        .filter(|pending| pending.ticket == ticket)
        .map(|pending| &mut pending.stage)
        .ok_or(AppError::RestoreEnded)
}

fn opened<'a>(
    restore: &'a mut Option<PendingRestore>,
    ticket: &str,
) -> AppResult<&'a mut OpenedBackup> {
    match stage(restore, ticket)? {
        Stage::Opened(backup) => Ok(backup),
        Stage::Picked(_) => Err(AppError::RestoreEnded),
    }
}

fn recount(open: &mut Open, ticket: &str) -> AppResult<RestoreReview> {
    let backup = opened(&mut open.restore, ticket)?;
    backup.preview = open.store.preview_restore(&backup.contents);
    let preview = backup.preview.as_ref().map_err(|error| *error)?;
    Ok(RestoreReview {
        created: backup.created,
        adds_vaults_to_server: open.store.restore_adds_vaults_to_server(preview)?,
        summary: summary(preview.report()),
    })
}

fn summary(report: &RestoreReport) -> RestoreSummary {
    RestoreSummary {
        vaults_created: report.vaults_created,
        folders_created: report.folders_created,
        added: report.added,
        added_in_trash: report.added_in_trash,
        duplicates: report.duplicates,
        destinations: report
            .items
            .chunk_by(|one, next| one.vault == next.vault)
            .map(|items| {
                let added = items
                    .iter()
                    .filter(|item| item.outcome == RestoreOutcome::Added)
                    .count();
                RestoreDestination {
                    vault: hex(items[0].vault.0),
                    name: items[0].vault_name.clone(),
                    added,
                    duplicates: items.len() - added,
                }
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use obsidian_vault::BackupProtection;

    use super::PickedBackup;
    use crate::error::AppError;
    use crate::sync::server::tests::server_with;
    use crate::vault::Session;
    use crate::vault::items::tests::add_login;
    use crate::vault::testing::{PASSWORD, Scratch};

    struct Backup {
        source: Scratch,
        file: PathBuf,
        recovery_key: String,
    }

    fn account(name: &str, server: Option<&str>) -> (Scratch, String) {
        let scratch = Scratch::new(name);
        let recovery_key = scratch
            .session
            .create_account(PASSWORD, server, None)
            .unwrap()
            .recovery_key
            .clone();
        scratch.session.confirm_kit(false).unwrap();
        (scratch, recovery_key)
    }

    fn write_backup(session: &Session, file: &Path) {
        let bytes = session
            .with(|open| {
                Ok(open
                    .store
                    .create_backup(BackupProtection::RecoveryKey, None)?)
            })
            .unwrap();
        std::fs::write(file, bytes).unwrap();
    }

    fn backup() -> Backup {
        let (source, recovery_key) = account("restore-source", None);
        add_login(&source.session, "Example Travel");
        let trashed = add_login(&source.session, "Example Shop");
        source.session.trash_items(&[trashed]).unwrap();
        source.session.create_vault("Work", None).unwrap();
        let file = source.session.dir.join("a backup without an extension");
        write_backup(&source.session, &file);
        Backup {
            source,
            file,
            recovery_key,
        }
    }

    fn pick(session: &Session, backup: &Backup) -> PickedBackup {
        session
            .restore_read(session.opening(), &backup.file)
            .unwrap()
    }

    #[test]
    fn a_local_restore_writes_only_on_apply_and_adds_nothing_twice() {
        let backup = backup();
        let (target, own_key) = account("restore-target", None);
        let session = &target.session;
        add_login(session, "Example Forge");
        let picked = pick(session, &backup);
        assert_eq!(picked.file, "a backup without an extension");
        assert_eq!(picked.size, std::fs::metadata(&backup.file).unwrap().len());
        assert_eq!(
            session.restore_apply(&picked.ticket, false),
            Err(AppError::RestoreEnded)
        );
        assert_eq!(
            session.restore_preview(&picked.ticket, "ABCD", false).err(),
            Some(AppError::RecoveryKeyMistyped)
        );
        assert_eq!(
            session
                .restore_preview(&picked.ticket, &own_key, false)
                .err(),
            Some(AppError::BackupUnopened)
        );

        let review = session
            .restore_preview(&picked.ticket, &backup.recovery_key, false)
            .unwrap();
        assert!(!review.adds_vaults_to_server);
        assert!(review.created > 0);
        assert_eq!(review.summary.vaults_created, 1);
        assert_eq!(
            (review.summary.added, review.summary.added_in_trash),
            (2, 1)
        );
        assert_eq!(review.summary.destinations.len(), 1);
        let snapshot = session.snapshot().unwrap();
        assert_eq!((snapshot.vaults.len(), snapshot.items.len()), (1, 1));

        let applied = session.restore_apply(&picked.ticket, false).unwrap();
        assert_eq!(applied, review.summary);
        assert_eq!(applied.destinations[0].vault, snapshot.vaults[0].id);
        let snapshot = session.snapshot().unwrap();
        assert_eq!((snapshot.vaults.len(), snapshot.items.len()), (2, 3));
        assert_eq!(
            session.restore_apply(&picked.ticket, false),
            Err(AppError::RestoreEnded)
        );

        let again = pick(session, &backup);
        let review = session
            .restore_preview(&again.ticket, &backup.recovery_key, false)
            .unwrap();
        assert_eq!(
            (review.summary.vaults_created, review.summary.added),
            (0, 0)
        );
        assert_eq!(review.summary.destinations[0].duplicates, 2);
    }

    #[test]
    fn a_changed_vault_needs_a_recount_before_the_restore_applies() {
        let backup = backup();
        let (target, _) = account("restore-outdated", None);
        let session = &target.session;
        let ticket = pick(session, &backup).ticket;
        let review = session
            .restore_preview(&ticket, &backup.recovery_key, false)
            .unwrap();
        add_login(session, "Example Forge");
        for _ in 0..2 {
            assert_eq!(
                session.restore_apply(&ticket, false),
                Err(AppError::RestoreOutdated)
            );
        }
        assert_eq!(session.snapshot().unwrap().items.len(), 1);
        let recounted = session.restore_recount(&ticket).unwrap();
        assert_eq!(recounted.summary, review.summary);
        assert_eq!(session.restore_apply(&ticket, false), Ok(recounted.summary));
    }

    #[test]
    fn only_the_current_ticket_reaches_the_pending_restore() {
        let backup = backup();
        let (target, _) = account("restore-ticket", None);
        let session = &target.session;
        let first = pick(session, &backup).ticket;
        let second = pick(session, &backup).ticket;
        session.restore_cancel(&first).unwrap();
        assert_eq!(
            session
                .restore_preview(&first, &backup.recovery_key, false)
                .err(),
            Some(AppError::RestoreEnded)
        );
        session
            .restore_preview(&second, &backup.recovery_key, false)
            .unwrap();
        session.restore_cancel(&second).unwrap();
        assert_eq!(
            session.restore_recount(&second).err(),
            Some(AppError::RestoreEnded)
        );
    }

    #[test]
    fn a_lock_ends_the_pending_restore_and_the_open_picker() {
        let backup = backup();
        let (target, _) = account("restore-lock", None);
        let session = &target.session;
        let ticket = pick(session, &backup).ticket;
        session
            .restore_preview(&ticket, &backup.recovery_key, false)
            .unwrap();
        let picking = session.opening();
        session.lock();
        assert_eq!(session.restore_apply(&ticket, false), Err(AppError::Locked));
        assert_eq!(
            session.restore_read(picking, &backup.file).err(),
            Some(AppError::Locked)
        );
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(
            session.restore_read(picking, &backup.file).err(),
            Some(AppError::RestoreEnded)
        );
        assert_eq!(
            session.restore_recount(&ticket).err(),
            Some(AppError::RestoreEnded)
        );
    }

    #[test]
    fn a_server_pin_blocks_local_restore_before_the_first_registry_sync() {
        let (source, recovery_key) = account("restore-unsynced-source", None);
        add_login(&source.session, "Example Travel");
        let file = source.session.dir.join("items-only.backup");
        write_backup(&source.session, &file);

        let (target, _) = account("restore-unsynced-target", None);
        let session = &target.session;
        let picked = session.restore_read(session.opening(), &file).unwrap();
        let review = session
            .restore_preview(&picked.ticket, &recovery_key, false)
            .unwrap();
        assert_eq!(
            (review.summary.vaults_created, review.summary.added),
            (0, 1)
        );

        session
            .with(|open| {
                let receipt_key = obsidian_crypto::SigningKey::generate()
                    .unwrap()
                    .verifying_key();
                open.store.pin_server("https://sync.example", receipt_key)?;
                assert!(open.store.linked_server().is_some());
                assert!(!open.store.syncs_registry()?);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            session.check_local_restore(),
            Err(AppError::LinkedRestoreUnavailable)
        );
        assert_eq!(
            session
                .restore_preview(&picked.ticket, &recovery_key, false)
                .err(),
            Some(AppError::LinkedRestoreUnavailable)
        );
        assert_eq!(
            session.restore_apply(&picked.ticket, false),
            Err(AppError::LinkedRestoreUnavailable)
        );
        assert!(session.snapshot().unwrap().items.is_empty());
    }

    #[test]
    fn restored_vaults_connect_only_after_every_device_is_confirmed_updated() {
        let Some(server) = server_with(&[]) else {
            return;
        };
        let backup = backup();
        let (target, _) = account("restore-connect", None);
        let session = &target.session;
        let ticket = pick(session, &backup).ticket;
        session
            .restore_preview(&ticket, &backup.recovery_key, false)
            .unwrap();
        session.restore_apply(&ticket, false).unwrap();
        assert_eq!(
            session.connect_server(&server.url, None, false, PASSWORD),
            Err(AppError::RestoredVaultsNeedUpdates)
        );
        assert_eq!(session.check_local_restore(), Ok(()));
        session
            .connect_server(&server.url, None, true, PASSWORD)
            .unwrap();
        assert_eq!(session.unsynced_changes(), Ok(Some(0)));
    }

    #[test]
    fn a_linked_restore_syncs_and_keeps_its_ticket_when_the_server_is_gone() {
        let Some(server) = server_with(&[]) else {
            return;
        };
        let backup = backup();
        let (target, _) = account("restore-linked", Some(&server.url));
        let session = &target.session;
        let ticket = pick(session, &backup).ticket;
        let review = session
            .restore_preview(&ticket, &backup.recovery_key, true)
            .unwrap();
        assert!(review.adds_vaults_to_server);
        assert_eq!(
            session.check_local_restore(),
            Err(AppError::LinkedRestoreUnavailable)
        );
        assert_eq!(
            session.restore_apply(&ticket, false),
            Err(AppError::LinkedRestoreUnavailable)
        );
        assert_eq!(session.snapshot().unwrap().vaults.len(), 1);
        add_login(session, "Example Forge");
        assert_eq!(
            session.restore_apply(&ticket, true),
            Err(AppError::RestoreOutdated)
        );
        session.restore_recount(&ticket).unwrap();
        let applied = session.restore_apply(&ticket, true).unwrap();
        assert_eq!((applied.vaults_created, applied.added), (1, 2));
        assert_eq!(session.unsynced_changes(), Ok(Some(0)));
        assert_eq!(session.snapshot().unwrap().vaults.len(), 2);

        add_login(&backup.source.session, "Example Bank");
        write_backup(&backup.source.session, &backup.file);
        let ticket = pick(session, &backup).ticket;
        session
            .restore_preview(&ticket, &backup.recovery_key, true)
            .unwrap();
        drop(server);
        assert!(matches!(
            session.restore_apply(&ticket, true),
            Err(AppError::Unreachable(_))
        ));
        assert_eq!(session.restore_recount(&ticket).unwrap().summary.added, 1);
    }
}
