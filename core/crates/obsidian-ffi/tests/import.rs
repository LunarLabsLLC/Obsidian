use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use data_encoding::BASE32_NOPAD;
use obsidian_ffi::{
    AddResult, Credential, EntryKind, ExistingEntry, ImportFailure, ImportFormat, ImportMatch,
    ImportProgress, ImportSkipReason, ImportSummary, ImportWarning, NewProtection, ObsidianError,
    ObsidianStore, PasswordProfile,
};

const PASSWORD: &[u8] = b"correct horse battery";
const RFC: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = BASE32_NOPAD.encode(&obsidian_crypto::random_bytes::<10>().unwrap());
        let path = std::env::temp_dir().join(format!("obsidian-ffi-import-{name}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn store(&self) -> Arc<ObsidianStore> {
        let store = ObsidianStore::new(self.0.join("vault.sqlite").to_string_lossy().into_owned());
        store
            .create(NewProtection::Password {
                password: PASSWORD.to_vec().into(),
                profile: PasswordProfile::Constrained,
            })
            .unwrap();
        store
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../obsidian-import/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn add(store: &ObsidianStore, vault: &str, uri: &str) -> String {
    match store
        .add_from_uri(vault.to_owned(), uri.as_bytes().to_vec().into(), false)
        .unwrap()
    {
        AddResult::Added { entry_id } => entry_id,
        other => panic!("not added: {other:?}"),
    }
}

#[test]
fn preview_marks_duplicates_and_apply_commits_the_selection() {
    let directory = TempDir::new();
    let store = directory.store();
    let personal = store.vaults().unwrap()[0].id.clone();
    let existing = add(
        &store,
        &personal,
        &format!("otpauth://totp/Example:alice%40example.com?secret={RFC}&issuer=Example"),
    );
    let swapped = add(
        &store,
        &personal,
        "otpauth://totp/Sha256%20Service:carol?secret=ONSWG4TFORZWK3TBORUW63TFNVQW43LF&issuer=Sha256%20Service",
    );

    let preview = store
        .preview_import(personal.clone(), fixture("bitwarden.json"), None)
        .unwrap();
    assert_eq!(preview.format, ImportFormat::BitwardenJson);
    assert_eq!(preview.vault_id, personal);
    let matches: Vec<_> = preview
        .candidates
        .iter()
        .map(|candidate| (candidate.index, candidate.matched.clone()))
        .collect();
    let duplicate = ImportMatch::Duplicate {
        existing: ExistingEntry {
            entry_id: existing.clone(),
            in_trash: false,
        },
    };
    assert_eq!(
        matches,
        [
            (0, duplicate.clone()),
            (1, ImportMatch::New),
            (
                2,
                ImportMatch::PossibleSeedSwap {
                    existing: vec![ExistingEntry {
                        entry_id: swapped,
                        in_trash: false,
                    }],
                }
            ),
            (3, ImportMatch::New),
            (4, ImportMatch::New),
            (5, duplicate),
        ]
    );
    let counter = &preview.candidates[3];
    assert_eq!(counter.kind, EntryKind::Hotp { counter: 42 });
    assert_eq!(counter.warnings, [ImportWarning::HotpCounterMayBeBehind]);
    assert_eq!(counter.source_name.as_deref(), Some("Counter Service"));
    let skipped: Vec<_> = preview
        .skipped
        .iter()
        .map(|skipped| skipped.reason)
        .collect();
    assert_eq!(
        skipped,
        [
            ImportSkipReason::SteamUnsupported,
            ImportSkipReason::InvalidOtp
        ]
    );

    assert_eq!(
        store
            .apply_import(preview.ticket.clone(), vec![1, 99], None, None)
            .err(),
        Some(ObsidianError::InvalidInput)
    );
    assert_eq!(
        store
            .apply_import("not the ticket".to_owned(), vec![1], None, None)
            .err(),
        Some(ObsidianError::NoPendingImport)
    );
    let summary = store
        .apply_import(
            preview.ticket.clone(),
            vec![0, 1, 2, 3, 4, 5, 1],
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        summary,
        ImportSummary {
            added: 4,
            duplicates: 2,
        }
    );
    assert_eq!(
        store
            .apply_import(preview.ticket, vec![1], None, None)
            .err(),
        Some(ObsidianError::NoPendingImport)
    );
    assert_eq!(store.entries(personal.clone()).unwrap().len(), 6);

    store.lock();
    store
        .unlock(Credential::Password {
            password: PASSWORD.to_vec().into(),
        })
        .unwrap();
    let entries = store.entries(personal.clone()).unwrap();
    assert_eq!(entries.len(), 6);
    let bare = entries
        .iter()
        .find(|entry| entry.issuer.as_deref() == Some("Bare Secret"))
        .unwrap();
    assert_eq!(bare.label, "bob");
    assert_eq!(
        store
            .current_code(personal, bare.id.clone())
            .unwrap()
            .code
            .len(),
        6
    );
}

#[test]
fn duplicates_inside_the_file_point_at_the_first_copy() {
    let directory = TempDir::new();
    let store = directory.store();
    let personal = store.vaults().unwrap()[0].id.clone();
    let preview = store
        .preview_import(personal, fixture("bitwarden.json"), None)
        .unwrap();
    assert_eq!(
        preview.candidates[5].matched,
        ImportMatch::DuplicateInFile { index: 0 }
    );
    assert_eq!(preview.candidates[0].matched, ImportMatch::New);
}

#[test]
fn import_errors_keep_their_reason_and_a_lock_drops_the_preview() {
    let directory = TempDir::new();
    let store = directory.store();
    let personal = store.vaults().unwrap()[0].id.clone();
    let encrypted = fixture("proton-authenticator-encrypted.json");
    assert_eq!(
        store
            .preview_import(personal.clone(), encrypted.clone(), None)
            .err(),
        Some(ObsidianError::Import {
            reason: ImportFailure::PasswordRequired
        })
    );
    assert_eq!(
        store
            .preview_import(
                personal.clone(),
                encrypted.clone(),
                Some(b"wrong".to_vec().into())
            )
            .err(),
        Some(ObsidianError::Import {
            reason: ImportFailure::WrongPassword
        })
    );
    assert_eq!(
        store
            .preview_import(personal.clone(), fixture("proton-pass-pgp.zip"), None)
            .err(),
        Some(ObsidianError::Import {
            reason: ImportFailure::EncryptedUnsupported
        })
    );
    let preview = store
        .preview_import(
            personal.clone(),
            encrypted,
            Some(b"correct horse battery staple".to_vec().into()),
        )
        .unwrap();
    assert_eq!(
        preview.format,
        ImportFormat::ProtonAuthenticatorEncryptedJson
    );
    assert_eq!(preview.candidates.len(), 2);

    store.lock();
    assert_eq!(
        store
            .preview_import(personal.clone(), fixture("bitwarden.json"), None)
            .err(),
        Some(ObsidianError::Locked)
    );
    store
        .unlock(Credential::Password {
            password: PASSWORD.to_vec().into(),
        })
        .unwrap();
    assert_eq!(
        store
            .apply_import(preview.ticket, vec![0], None, None)
            .err(),
        Some(ObsidianError::NoPendingImport)
    );
}

#[derive(Default)]
struct Recorded {
    counts: Mutex<Vec<(u32, u32)>>,
}

impl ImportProgress for Recorded {
    fn advanced(&self, done: u32, total: u32) {
        self.counts.lock().unwrap().push((done, total));
    }
}

#[test]
fn apply_import_places_entries_into_the_chosen_folder_and_validates_targets() {
    let directory = TempDir::new();
    let store = directory.store();
    let personal = store.vaults().unwrap()[0].id.clone();
    let work = store
        .create_folder(personal.clone(), "Work".to_owned(), None)
        .unwrap();

    assert_eq!(
        store
            .preview_import("00".repeat(16), fixture("bitwarden.json"), None)
            .err(),
        Some(ObsidianError::NotFound)
    );

    let preview = store
        .preview_import(personal.clone(), fixture("bitwarden.json"), None)
        .unwrap();
    assert!(preview.without_otp >= 1);
    assert_eq!(
        store
            .apply_import(preview.ticket.clone(), vec![0], Some("00".repeat(16)), None)
            .err(),
        Some(ObsidianError::NotFound)
    );
    let progress = Arc::new(Recorded::default());
    let summary = store
        .apply_import(
            preview.ticket,
            vec![0, 1],
            Some(work.clone()),
            Some(progress.clone()),
        )
        .unwrap();
    assert_eq!(*progress.counts.lock().unwrap(), [(1, 2), (2, 2)]);
    assert_eq!(
        summary,
        ImportSummary {
            added: 2,
            duplicates: 0,
        }
    );
    let entries = store.entries(personal).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|entry| entry.folder_id.as_deref() == Some(work.as_str()))
    );
}

struct LockingProgress(Arc<ObsidianStore>);

impl ImportProgress for LockingProgress {
    fn advanced(&self, _: u32, _: u32) {
        assert_eq!(self.0.vaults().err(), Some(ObsidianError::Busy));
        self.0.lock();
        assert!(self.0.is_locked());
    }
}

#[test]
fn import_progress_can_reenter_and_lock_without_waiting_for_apply() {
    let directory = TempDir::new();
    let store = directory.store();
    let personal = store.vaults().unwrap()[0].id.clone();
    let preview = store
        .preview_import(personal.clone(), fixture("bitwarden.json"), None)
        .unwrap();
    let ticket = preview.ticket;
    let summary = store
        .apply_import(
            ticket.clone(),
            vec![0],
            None,
            Some(Arc::new(LockingProgress(store.clone()))),
        )
        .unwrap();
    assert_eq!(summary.added, 1);
    assert!(store.is_locked());
    store
        .unlock(Credential::Password {
            password: PASSWORD.to_vec().into(),
        })
        .unwrap();
    assert_eq!(store.entries(personal).unwrap().len(), 1);
    assert_eq!(
        store.apply_import(ticket, vec![0], None, None).err(),
        Some(ObsidianError::NoPendingImport)
    );
}

#[test]
fn discarding_a_preview_only_invalidates_the_matching_ticket() {
    let directory = TempDir::new();
    let store = directory.store();
    let personal = store.vaults().unwrap()[0].id.clone();
    let first = store
        .preview_import(personal.clone(), fixture("bitwarden.json"), None)
        .unwrap();
    let second = store
        .preview_import(personal, fixture("bitwarden.json"), None)
        .unwrap();
    store.discard_import(first.ticket).unwrap();
    assert_eq!(
        store
            .apply_import(second.ticket.clone(), vec![99], None, None)
            .err(),
        Some(ObsidianError::InvalidInput)
    );
    store.discard_import(second.ticket.clone()).unwrap();
    assert_eq!(
        store.apply_import(second.ticket, vec![0], None, None).err(),
        Some(ObsidianError::NoPendingImport)
    );
}
