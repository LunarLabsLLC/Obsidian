use super::epoch::Artifacts;
use super::rebase_folder_tests::{Folders, Synced, receipt, synced};
use super::tests::{Fixture, fixture};
use super::*;
use obsidian_model::{AttachmentId, Item, ItemKind};

const PASSWORD: &[u8] = b"correct horse battery";

struct Crossing {
    store: VaultStore,
    peer: VaultStore,
    own: Artifacts,
    key: obsidian_crypto::SigningKey,
    now: u64,
    folders: Folders,
    _fixture: Fixture,
}

fn rotation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Current(PASSWORD)),
    }
}

fn own_change_finished() -> Crossing {
    let fixture = fixture();
    let (
        Synced {
            mut store,
            mut remote,
            key,
            now,
        },
        folders,
    ) = synced(&fixture.path);
    let state = store.sync_checkpoint().unwrap();
    store
        .prepare_linked_epoch(&state, rotation(), None, None)
        .unwrap();
    let pending = store.pending_linked_epoch().unwrap().unwrap();
    let own = Artifacts {
        entries: pending.entries().to_vec(),
        blobs: Vec::new(),
        recovery: None,
        sign_in: None,
        vaults: pending
            .vaults()
            .iter()
            .map(|staged| super::epoch::StagedVault {
                vault: staged.vault,
                commit: staged.commit.clone(),
                records: staged.records.clone(),
            })
            .collect(),
        pending_recovery: None,
    };
    store.complete_linked_epoch(rotation()).unwrap();
    let path = fixture.path.with_file_name("replacing.sqlite");
    std::fs::copy(&fixture.path, &path).unwrap();
    let mut peer = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    peer.device = remote.device;
    peer.identity = None;
    std::mem::swap(&mut peer.signer, &mut remote.signer);
    Crossing {
        store,
        peer,
        own,
        key,
        now,
        folders,
        _fixture: fixture,
    }
}

impl Crossing {
    fn altered_item(&self, item: ItemId, edit: RecordEdit) -> (ItemId, Vec<u8>) {
        let state = &self.peer.vaults[&self.folders.id];
        let mut value = state.entries[&item].value.duplicate().unwrap();
        value.apply(edit, value.updated()).unwrap();
        (item, value.to_cbor().unwrap().to_vec())
    }

    fn renamed_folder(&self, folder: ItemId) -> (ItemId, Vec<u8>) {
        let state = &self.peer.vaults[&self.folders.id];
        let mut value = state.folders[&folder].value.clone();
        value.set_name("Altered".into()).unwrap();
        (folder, value.to_cbor())
    }

    fn replaced_keys(&self, altered: Option<(ItemId, Vec<u8>)>) -> Artifacts {
        let (peer, id) = (&self.peer, self.folders.id);
        let state = &peer.vaults[&id];
        peer.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        if let Some((item, bytes)) = altered {
            let (version, key) = match state.folders.get(&item) {
                Some(folder) => (folder.version, &folder.key),
                None => (state.entries[&item].version, &state.entries[&item].key),
            };
            db::put_record(
                &peer.connection,
                &RecordContext {
                    vault_id: id,
                    item_id: item,
                    item_version: version,
                },
                &state.key,
                key,
                &bytes,
            )
            .unwrap();
        }
        let seals = peer.rotation_seals(&rotation()).unwrap();
        let staged = peer.stage_epoch(&seals, peer.epoch() + 1, &BTreeSet::new(), None);
        peer.connection.execute_batch("ROLLBACK").unwrap();
        staged.unwrap().1
    }

    fn receive(&mut self, replaced: &Artifacts) -> Result<(), VaultError> {
        let id = self.folders.id;
        let mut candidate = self.store.sync_checkpoint().unwrap();
        candidate.receive_registry(&[&self.own.entries[..], &replaced.entries[..]].concat())?;
        let (_, blob) = replaced
            .blobs
            .iter()
            .find(|(device, _)| *device == self.store.device)
            .unwrap();
        candidate.receive_epoch_blob(blob.clone(), None)?;
        let staged = |keys: &Artifacts| {
            let staged = keys
                .vaults
                .iter()
                .find(|staged| staged.vault == id)
                .unwrap();
            (staged.commit.clone(), staged.records.clone())
        };
        let (commit, records) = staged(replaced);
        candidate.receive_vault(id, &[staged(&self.own).0, commit], records)?;
        self.now += 1;
        let pulled = receipt(&self.key, &candidate, self.now, &[id]);
        self.store
            .persist_sync(&mut candidate, &pulled, SyncScope::Pull)
    }

    fn tags(&self, item: ItemId) -> Option<Vec<String>> {
        let entry = self.store.item(self.folders.id, item).ok()?;
        Some(entry.tags().to_vec())
    }
}

fn tagged(crossing: &mut Crossing, item: ItemId) {
    crossing
        .store
        .edit_item(
            crossing.folders.id,
            item,
            RecordEdit::Tags(vec!["local".into()]),
        )
        .unwrap();
}

fn deleted(crossing: &mut Crossing, item: ItemId) {
    let id = crossing.folders.id;
    crossing.store.trash_item(id, item).unwrap();
    crossing.store.delete_forever(id, item).unwrap();
}

type Local = fn(&mut Crossing, ItemId);

const ALTERATIONS: [fn() -> RecordEdit; 3] = [
    || RecordEdit::Tags(vec!["altered".into()]),
    || RecordEdit::Item(Item::new(ItemKind::Login, "Altered").unwrap()),
    || {
        let id = AttachmentId([7; crate::ID_LEN]);
        RecordEdit::Attach(crate::Attachment::new(id, "altered.txt", 3, [9; 32], 11).unwrap())
    },
];

#[test]
fn a_key_change_that_alters_an_item_after_an_own_one_is_refused_and_the_honest_one_still_lands() {
    let cases: [(Local, Option<Vec<String>>); 3] = [
        (|_, _| {}, Some(Vec::new())),
        (tagged, Some(vec!["local".into()])),
        (deleted, None),
    ];
    for (case, (change, expected)) in cases.into_iter().enumerate() {
        for altered_elsewhere in [false, true] {
            let mut crossing = own_change_finished();
            let (entry, spare) = (crossing.folders.entry, crossing.folders.spare);
            change(&mut crossing, entry);
            let altered = if altered_elsewhere { spare } else { entry };
            let before = std::fs::read(&crossing._fixture.path).unwrap();
            for (which, edit) in ALTERATIONS.into_iter().enumerate() {
                let forged = crossing.altered_item(altered, edit());
                let forged = crossing.replaced_keys(Some(forged));
                assert_eq!(
                    crossing.receive(&forged),
                    Err(VaultError::Tampered),
                    "{case} {altered_elsewhere} {which}"
                );
            }
            assert_eq!(std::fs::read(&crossing._fixture.path).unwrap(), before);
            assert_eq!(crossing.tags(entry), expected);

            let honest = crossing.replaced_keys(None);
            assert_eq!(crossing.receive(&honest), Ok(()), "{case}");
            assert_eq!(crossing.store.epoch(), crossing.peer.epoch() + 1);
            assert_eq!(crossing.tags(entry), expected);
            assert_eq!(crossing.tags(spare), Some(Vec::new()));
        }
    }
}

fn before_the_guard(crossing: &mut Crossing, change: impl FnOnce(&mut VaultStore)) {
    UNGUARDED.set(true);
    change(&mut crossing.store);
    UNGUARDED.set(false);
}

#[test]
fn a_key_change_that_alters_a_folder_after_an_own_one_is_refused() {
    let cases: [Local; 3] = [
        |_, _| {},
        |crossing, folder| {
            let id = crossing.folders.id;
            before_the_guard(crossing, |store| {
                store.rename_folder(id, folder, "Local").unwrap();
            });
        },
        |crossing, folder| {
            let id = crossing.folders.id;
            before_the_guard(crossing, |store| store.delete_folder(id, folder).unwrap());
        },
    ];
    for change in cases {
        let mut crossing = own_change_finished();
        let folder = crossing.folders.work;
        change(&mut crossing, folder);
        let forged = crossing.replaced_keys(Some(crossing.renamed_folder(folder)));
        assert_eq!(crossing.receive(&forged), Err(VaultError::Tampered));
    }
}

type FolderChange = fn(&mut VaultStore, &Folders) -> Result<(), VaultError>;

const FOLDER_CHANGES: [FolderChange; 4] = [
    |store, folders| store.rename_folder(folders.id, folders.work, "Renamed"),
    |store, folders| store.move_folder(folders.id, folders.work, Some(folders.play)),
    |store, folders| store.reorder_folder(folders.id, folders.work, 2),
    |store, folders| store.delete_folder(folders.id, folders.work),
];

#[test]
fn folder_changes_wait_for_the_first_sync_after_an_own_key_change() {
    for change in FOLDER_CHANGES {
        let mut crossing = own_change_finished();
        let before = std::fs::read(&crossing._fixture.path).unwrap();
        assert_eq!(
            change(&mut crossing.store, &crossing.folders),
            Err(VaultError::RotationRequired)
        );
        assert_eq!(std::fs::read(&crossing._fixture.path).unwrap(), before);

        let (id, entry) = (crossing.folders.id, crossing.folders.entry);
        let added = crossing.store.create_folder(id, "Added", None).unwrap();
        crossing
            .store
            .edit_item(id, entry, RecordEdit::Folder(Some(added)))
            .unwrap();
        let replaced = crossing.replaced_keys(None);
        assert_eq!(crossing.receive(&replaced), Ok(()));
        assert_eq!(crossing.store.item_folder(id, entry), Ok(Some(added)));
        assert_eq!(change(&mut crossing.store, &crossing.folders), Ok(()));
    }
}

#[test]
fn folder_changes_never_wait_on_a_device_that_does_not_sync() {
    for change in FOLDER_CHANGES {
        let fixture = fixture();
        let mut store = VaultStore::create(
            &fixture.path,
            Protection::Password(PASSWORD, Argon2Profile::Constrained),
        )
        .unwrap();
        let id = store.personal_vault();
        let [work, play] =
            ["Work", "Play"].map(|name| store.create_folder(id, name, None).unwrap());
        let folders = Folders {
            id,
            entry: work,
            spare: work,
            work,
            play,
            solo: play,
        };
        store.rotate_keys(rotation()).unwrap();
        assert_eq!(change(&mut store, &folders), Ok(()));
    }
}
