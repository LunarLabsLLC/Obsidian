use super::epoch::{Artifacts, StagedVault};
use super::rebase_folder_tests::{Folders, Synced, receipt, reopen, synced};
use super::tests::{Fixture, fixture};
use super::*;
use obsidian_model::{AttachmentId, Item, ItemKind};

const PASSWORD: &[u8] = b"correct horse battery";

struct Crossing {
    store: VaultStore,
    peer: VaultStore,
    entries: Vec<Vec<u8>>,
    commits: Vec<Vec<u8>>,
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
    let entries = pending.entries().to_vec();
    let commits = vec![staged_vault(pending.vaults(), folders.id).commit.clone()];
    store.complete_linked_epoch(rotation()).unwrap();
    let peer = replacing_peer(&fixture, &mut remote);
    Crossing {
        store,
        peer,
        entries,
        commits,
        key,
        now,
        folders,
        _fixture: fixture,
    }
}

fn change_sent_without_an_answer(change: impl FnOnce(&mut VaultStore, &Folders)) -> Crossing {
    let fixture = fixture();
    let (synced, folders) = synced(&fixture.path);
    let Synced {
        mut store,
        mut remote,
        key,
        now,
    } = synced;
    let sent = db::commits(&store.connection, folders.id).unwrap().len();
    change(&mut store, &folders);
    let commits = db::commits(&store.connection, folders.id)
        .unwrap()
        .split_off(sent);
    let peer = replacing_peer(&fixture, &mut remote);
    Crossing {
        store,
        peer,
        entries: Vec::new(),
        commits,
        key,
        now,
        folders,
        _fixture: fixture,
    }
}

fn replacing_peer(fixture: &Fixture, remote: &mut VaultStore) -> VaultStore {
    let path = fixture.path.with_file_name("replacing.sqlite");
    std::fs::copy(&fixture.path, &path).unwrap();
    let mut peer = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    peer.device = remote.device;
    peer.identity = None;
    std::mem::swap(&mut peer.signer, &mut remote.signer);
    peer
}

fn staged_vault(vaults: &[StagedVault], id: VaultId) -> &StagedVault {
    vaults.iter().find(|staged| staged.vault == id).unwrap()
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
        self.resealed_keys(altered, None, None)
    }

    fn resealed_keys(
        &self,
        altered: Option<(ItemId, Vec<u8>)>,
        renamed_at: Option<Hlc>,
        kept: Option<SyncRecord>,
    ) -> Artifacts {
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
        let (next, mut artifacts) = staged.unwrap();
        if renamed_at.is_some() || kept.is_some() {
            let staged = artifacts
                .vaults
                .iter_mut()
                .find(|staged| staged.vault == id)
                .unwrap();
            let commit = Commit::from_cbor(&staged.commit).unwrap();
            let account = peer.registry.account();
            let vault_key = open_vault_key(&commit, account, &next.user_key).unwrap();
            let mut header = commit.header().clone();
            header.hlc = renamed_at.unwrap_or(header.hlc);
            if let Some(kept) = kept {
                let replaced = staged
                    .records
                    .iter_mut()
                    .find(|record| record.item == kept.item)
                    .unwrap();
                *replaced = kept;
                let leaves: Vec<_> = staged.records.iter().map(SyncRecord::leaf).collect();
                header.records = (
                    leaves.len() as u64,
                    record_set_digest(id, header.epoch, &leaves),
                );
            }
            staged.commit = Commit::seal(&next.signer, header, &vault_key, &state.vault)
                .unwrap()
                .to_cbor();
        }
        artifacts
    }

    fn altered_vault(&mut self, alter: fn(&mut Vault), renamed_at: Option<Hlc>) -> Artifacts {
        let id = self.folders.id;
        let honest = self.peer.vaults[&id].vault.clone();
        alter(&mut self.peer.vaults.get_mut(&id).unwrap().vault);
        let forged = self.resealed_keys(None, renamed_at, None);
        self.peer.vaults.get_mut(&id).unwrap().vault = honest;
        forged
    }

    fn receive(&mut self, replaced: &Artifacts) -> Result<(), VaultError> {
        let id = self.folders.id;
        let mut candidate = self.store.sync_checkpoint().unwrap();
        candidate.receive_registry(&[&self.entries[..], &replaced.entries[..]].concat())?;
        let (_, blob) = replaced
            .blobs
            .iter()
            .find(|(device, _)| *device == self.store.device)
            .unwrap();
        candidate.receive_epoch_blob(blob.clone(), None)?;
        let staged = staged_vault(&replaced.vaults, id);
        let commits = [&self.commits[..], std::slice::from_ref(&staged.commit)].concat();
        candidate.receive_vault(id, &commits, staged.records.clone())?;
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

#[test]
fn a_key_change_that_leaves_an_item_under_the_old_key_is_refused() {
    let starts: [Start; 2] = [
        || change_sent_without_an_answer(|_, _| {}),
        own_change_finished,
    ];
    for start in starts {
        let mut crossing = start();
        let (id, entry) = (crossing.folders.id, crossing.folders.entry);
        let pinned = crossing.store.sync_checkpoint().unwrap();
        let kept = pinned.vaults[&id].records[&entry].clone();
        assert!(matches!(kept.state, SyncRecordState::Live { .. }));
        let forged = crossing.resealed_keys(None, None, Some(kept));
        assert_eq!(crossing.receive(&forged), Err(VaultError::Tampered));
        let honest = crossing.replaced_keys(None);
        assert_eq!(crossing.receive(&honest), Ok(()));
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

type Start = fn() -> Crossing;
type Sent = fn(&mut VaultStore, &Folders);

const SENT: [Sent; 3] = [
    |store, folders| {
        let edit = RecordEdit::Tags(vec!["sent".into()]);
        store.edit_item(folders.id, folders.entry, edit).unwrap();
    },
    |store, folders| {
        let item = Item::new(ItemKind::Login, "Sent").unwrap();
        store
            .edit_item(folders.id, folders.entry, RecordEdit::Item(item))
            .unwrap();
    },
    |store, folders| {
        store
            .rename_folder(folders.id, folders.work, "Sent")
            .unwrap();
        store.trash_item(folders.id, folders.entry).unwrap();
    },
];

fn contents(crossing: &Crossing) -> Vec<(ItemId, Vec<u8>)> {
    let state = &crossing.store.vaults[&crossing.folders.id];
    let entries = state
        .entries
        .iter()
        .map(|(item, row)| (*item, row.value.to_cbor().unwrap().to_vec()));
    let folders = state
        .folders
        .iter()
        .map(|(item, row)| (*item, row.value.to_cbor()));
    entries.chain(folders).collect()
}

#[test]
fn a_change_whose_answer_was_lost_cannot_be_altered_by_a_key_change() {
    for (case, sent) in SENT.into_iter().enumerate() {
        for change_elsewhere in [false, true] {
            let mut crossing = change_sent_without_an_answer(sent);
            let (entry, spare) = (crossing.folders.entry, crossing.folders.spare);
            if change_elsewhere {
                tagged(&mut crossing, spare);
            }
            let before = std::fs::read(&crossing._fixture.path).unwrap();
            let mut forgeries: Vec<_> = ALTERATIONS
                .into_iter()
                .map(|edit| crossing.altered_item(entry, edit()))
                .collect();
            forgeries.push(crossing.renamed_folder(crossing.folders.work));
            for (which, forged) in forgeries.into_iter().enumerate() {
                let forged = crossing.replaced_keys(Some(forged));
                assert_eq!(
                    crossing.receive(&forged),
                    Err(VaultError::Tampered),
                    "{case} {change_elsewhere} {which}"
                );
            }
            assert_eq!(std::fs::read(&crossing._fixture.path).unwrap(), before);

            let kept = contents(&crossing);
            let honest = crossing.replaced_keys(None);
            assert_eq!(crossing.receive(&honest), Ok(()), "{case}");
            assert_eq!(contents(&crossing), kept, "{case} {change_elsewhere}");
        }
    }
}

#[test]
fn an_item_added_without_an_answer_cannot_be_altered_by_a_key_change() {
    let mut crossing = change_sent_without_an_answer(|store, folders| {
        let item = Item::new(ItemKind::Login, "Added").unwrap();
        store.add_item(folders.id, item).unwrap();
    });
    let state = &crossing.store.vaults[&crossing.folders.id];
    let known = [crossing.folders.entry, crossing.folders.spare];
    let added = *state
        .entries
        .keys()
        .find(|item| !known.contains(item))
        .unwrap();
    for edit in ALTERATIONS {
        let forged = crossing.replaced_keys(Some(crossing.altered_item(added, edit())));
        assert_eq!(crossing.receive(&forged), Err(VaultError::Tampered));
    }
    let kept = contents(&crossing);
    let honest = crossing.replaced_keys(None);
    assert_eq!(crossing.receive(&honest), Ok(()));
    assert_eq!(contents(&crossing), kept);
}

#[test]
fn a_later_edit_replaces_what_a_key_change_did_to_the_one_sent_before() {
    let later: [Local; 3] = [
        |crossing, entry| {
            crossing
                .store
                .set_favourite(crossing.folders.id, entry, true)
                .unwrap();
        },
        |crossing, entry| {
            let item = Item::new(ItemKind::Login, "Later").unwrap();
            crossing
                .store
                .edit_item(crossing.folders.id, entry, RecordEdit::Item(item))
                .unwrap();
        },
        deleted,
    ];
    for (case, sent) in SENT.into_iter().take(2).enumerate() {
        for (which, change) in later.into_iter().enumerate() {
            for edit in ALTERATIONS.into_iter().map(Some).chain([None]) {
                let mut crossing = change_sent_without_an_answer(sent);
                let entry = crossing.folders.entry;
                change(&mut crossing, entry);
                let kept = contents(&crossing);
                let altered = edit.map(|edit| crossing.altered_item(entry, edit()));
                let replaced = crossing.replaced_keys(altered);
                assert_eq!(crossing.receive(&replaced), Ok(()), "{case} {which}");
                assert_eq!(contents(&crossing), kept, "{case} {which}");
                let path = crossing._fixture.path.clone();
                crossing.store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
                assert_eq!(contents(&crossing), kept, "{case} {which}");
            }
        }
    }
}

#[test]
fn a_key_change_elsewhere_removes_the_copy_of_a_sent_edit() {
    let mut crossing = change_sent_without_an_answer(|store, folders| {
        let edit = RecordEdit::Tags(vec!["sent".into()]);
        store.edit_item(folders.id, folders.entry, edit).unwrap();
        store.mark_sent(folders.id, None, 0).unwrap();
    });
    let (id, entry) = (crossing.folders.id, crossing.folders.entry);
    tagged(&mut crossing, entry);
    assert!(crossing.store.outbox[&id].items[&entry].sent.copy.is_some());
    let replaced = crossing.replaced_keys(None);
    crossing.receive(&replaced).unwrap();
    assert_eq!(crossing.tags(entry), Some(vec!["local".into()]));
    assert_eq!(
        crossing.store.outbox[&id].items[&entry].sent,
        crate::merge::Sent::default()
    );
}

#[test]
fn a_key_change_that_alters_the_vault_details_is_refused() {
    let cases: [(Start, &str); 5] = [
        (|| change_sent_without_an_answer(|_, _| {}), "Personal"),
        (|| change_sent_without_an_answer(SENT[0]), "Personal"),
        (own_change_finished, "Personal"),
        (
            || {
                change_sent_without_an_answer(|store, folders| {
                    store.rename_vault(folders.id, "Mine").unwrap();
                })
            },
            "Mine",
        ),
        (
            || {
                let mut crossing = own_change_finished();
                let id = crossing.folders.id;
                crossing.store.rename_vault(id, "Mine").unwrap();
                crossing
            },
            "Mine",
        ),
    ];
    let alterations: [fn(&mut Vault); 4] = [
        |vault| vault.set_name("Altered".into()).unwrap(),
        |vault| vault.set_order(vault.order() + 1),
        |vault| vault.set_icon(Some(VaultIcon::Plane)).unwrap(),
        |vault| vault.set_account_name(Some("Altered")).unwrap(),
    ];
    for (case, (start, name)) in cases.into_iter().enumerate() {
        let mut crossing = start();
        let id = crossing.folders.id;
        let later = crossing.peer.next_hlc().unwrap();
        for (which, alter) in alterations.into_iter().enumerate() {
            for renamed_at in [None, Some(later)] {
                let forged = crossing.altered_vault(alter, renamed_at);
                assert_eq!(
                    crossing.receive(&forged),
                    Err(VaultError::Tampered),
                    "{case} {which}"
                );
            }
        }
        let honest = crossing.replaced_keys(None);
        assert_eq!(crossing.receive(&honest), Ok(()), "{case}");
        assert_eq!(crossing.store.vault(id).unwrap().name(), name, "{case}");
    }
}

#[test]
fn a_real_rename_and_a_key_change_arrive_in_one_pull() {
    let mut crossing = own_change_finished();
    let id = crossing.folders.id;
    let sent = db::commits(&crossing.peer.connection, id).unwrap().len();
    crossing.peer.rename_vault(id, "Renamed there").unwrap();
    crossing.commits.extend(
        db::commits(&crossing.peer.connection, id)
            .unwrap()
            .split_off(sent),
    );
    let forged = crossing.altered_vault(|vault| vault.set_name("Altered".into()).unwrap(), None);
    assert_eq!(crossing.receive(&forged), Err(VaultError::Tampered));
    let honest = crossing.replaced_keys(None);
    assert_eq!(crossing.receive(&honest), Ok(()));
    assert_eq!(crossing.store.vault(id).unwrap().name(), "Renamed there");
}

#[test]
fn an_attachment_sent_and_removed_again_does_not_remove_the_item() {
    let id = AttachmentId([7; crate::ID_LEN]);
    let mut crossing = change_sent_without_an_answer(|store, folders| {
        let file =
            crate::Attachment::new(AttachmentId([7; crate::ID_LEN]), "sent.txt", 3, [9; 32], 11);
        let edit = RecordEdit::Attach(file.unwrap());
        store.edit_item(folders.id, folders.entry, edit).unwrap();
    });
    let (vault, entry) = (crossing.folders.id, crossing.folders.entry);
    crossing
        .store
        .edit_item(vault, entry, RecordEdit::Detach(id))
        .unwrap();
    let kept = contents(&crossing);
    let honest = crossing.replaced_keys(None);
    assert_eq!(crossing.receive(&honest), Ok(()));
    assert_eq!(contents(&crossing), kept);
}

#[test]
fn a_folder_renamed_again_keeps_the_later_name() {
    let rename: Sent = |store, folders| {
        store
            .rename_folder(folders.id, folders.work, "Later")
            .unwrap();
    };
    for (sent, alter) in [
        (SENT[2], true),
        (SENT[2], false),
        ((|_, _| {}) as Sent, false),
    ] {
        let mut crossing = change_sent_without_an_answer(sent);
        rename(&mut crossing.store, &crossing.folders);
        let kept = contents(&crossing);
        let altered = alter.then(|| crossing.renamed_folder(crossing.folders.work));
        let replaced = crossing.replaced_keys(altered);
        assert_eq!(crossing.receive(&replaced), Ok(()));
        assert_eq!(contents(&crossing), kept);
    }
}

#[test]
fn the_time_a_key_change_went_out_alone_belongs_to_that_change() {
    let fixture = fixture();
    let (mut synced, _) = synced(&fixture.path);
    let state = synced.store.sync_checkpoint().unwrap();
    let store = &mut synced.store;
    assert_eq!(store.linked_epoch_sent_alone(), Ok(None));
    assert_eq!(
        store.note_linked_epoch_sent_alone(100),
        Err(VaultError::NotFound)
    );
    store
        .prepare_linked_epoch(&state, rotation(), None, None)
        .unwrap();
    assert_eq!(store.linked_epoch_sent_alone(), Ok(Some(0)));
    for (now, latest) in [(100, 100), (50, 100), (120, 120)] {
        store.note_linked_epoch_sent_alone(now).unwrap();
        assert_eq!(store.linked_epoch_sent_alone(), Ok(Some(latest)));
    }
    reopen(&mut synced, &fixture.path);
    let store = &mut synced.store;
    assert_eq!(store.linked_epoch_sent_alone(), Ok(Some(120)));
    store.reset_linked_epoch_sent_alone(90).unwrap();
    assert_eq!(store.linked_epoch_sent_alone(), Ok(Some(90)));
    let sent = db::slot(&store.connection, ROTATION_SENT_SLOT).unwrap();
    store.discard_linked_epoch().unwrap();
    assert_eq!(store.linked_epoch_sent_alone(), Ok(None));
    store
        .prepare_linked_epoch(&state, rotation(), None, None)
        .unwrap();
    assert_eq!(store.linked_epoch_sent_alone(), Ok(Some(0)));
    db::put_slot(&store.connection, ROTATION_SENT_SLOT, &sent.unwrap()).unwrap();
    assert_eq!(store.linked_epoch_sent_alone(), Ok(None));
}
