use obsidian_crypto::SigningKey;
use obsidian_model::{Item, ItemKind};
use rusqlite::OptionalExtension;

use super::tests::fixture;
use super::*;
use crate::Receipt;

const PASSWORD: &[u8] = b"correct horse battery";
const URL: &str = "https://example.test";

pub(super) struct Synced {
    pub(super) store: VaultStore,
}

fn receipt(key: &SigningKey, state: &SyncState, time: u64, vaults: &[VaultId]) -> Vec<u8> {
    Receipt::sign(
        key,
        URL,
        state.account(),
        state.device(),
        [0; crate::JTI_LEN],
        time,
        state.registry_head(),
        vaults
            .iter()
            .map(|id| {
                let (seq, hash, counter) = state.vault_head(*id).unwrap();
                crate::ReceiptVault {
                    vault: *id,
                    seq,
                    hash,
                    counter,
                }
            })
            .collect(),
    )
    .unwrap()
    .to_cbor()
}

pub(super) fn synced(path: &std::path::Path, setup: impl FnOnce(&mut VaultStore)) -> Synced {
    let mut store = VaultStore::create(
        path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap();
    setup(&mut store);
    super::tests::paired_device(&mut store);
    let key = SigningKey::generate().unwrap();
    store.pin_server(URL, key.verifying_key()).unwrap();
    let mut state = store.sync_checkpoint().unwrap();
    let now = unix_now_ms().unwrap();
    let registered = receipt(&key, &state, now, &[]);
    store
        .persist_sync(&mut state, &registered, SyncScope::Registration)
        .unwrap();
    let ids: Vec<VaultId> = state.vault_ids().collect();
    for (index, id) in ids.iter().enumerate() {
        let uploaded = receipt(&key, &state, now + 1 + index as u64, &ids[..=index]);
        store
            .persist_sync(&mut state, &uploaded, SyncScope::Push(*id))
            .unwrap();
    }
    let peer_path = path.with_file_name("peer.sqlite");
    std::fs::copy(path, &peer_path).unwrap();
    Synced { store }
}

fn add(store: &mut VaultStore, vault: VaultId, name: &str) -> ItemId {
    store
        .add_item(vault, Item::new(ItemKind::Login, name).unwrap())
        .unwrap()
}

fn outbox_row(path: &std::path::Path) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let raw = rusqlite::Connection::open(path).unwrap();
    raw.query_row("SELECT vault_id, nonce, data FROM outbox", [], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })
    .optional()
    .unwrap()
}

fn locked_with_two_offline_edits(
    tamper: impl FnOnce(&std::path::Path, (Vec<u8>, Vec<u8>, Vec<u8>)),
) -> (std::path::PathBuf, Result<VaultStore, VaultError>) {
    let fixture = fixture();
    let mut item = None;
    let mut s = synced(&fixture.path, |store| {
        item = Some(add(store, store.personal_vault(), "Synthetic"));
    });
    let item = item.unwrap();
    let id = s.store.personal_vault();
    s.store
        .edit_item(
            id,
            item,
            RecordEdit::Tags(vec!["first offline name".into()]),
        )
        .unwrap();
    let captured = outbox_row(&fixture.path).expect("outbox row after the first offline edit");
    s.store
        .edit_item(
            id,
            item,
            RecordEdit::Tags(vec!["final offline name".into()]),
        )
        .unwrap();
    let path = fixture.path.clone();
    let placeholder = VaultStore::unlock(
        &fixture.path.with_file_name("peer.sqlite"),
        Unlock::Password(PASSWORD),
    )
    .unwrap();
    drop(std::mem::replace(&mut s.store, placeholder));
    tamper(&path, captured);
    let unlocked = VaultStore::unlock(&path, Unlock::Password(PASSWORD));
    std::mem::forget(fixture);
    (path, unlocked)
}

#[test]
fn an_untouched_outbox_unlocks() {
    let (_, unlocked) = locked_with_two_offline_edits(|_, _| {});
    assert!(unlocked.is_ok());
}

#[test]
fn a_replayed_outbox_row_is_tampered_at_unlock() {
    let (_, unlocked) = locked_with_two_offline_edits(|path, (vault, nonce, data)| {
        let raw = rusqlite::Connection::open(path).unwrap();
        let changed = raw
            .execute(
                "UPDATE outbox SET nonce = ?2, data = ?3 WHERE vault_id = ?1",
                rusqlite::params![vault, nonce, data],
            )
            .unwrap();
        assert_eq!(changed, 1);
    });
    assert_eq!(unlocked.err(), Some(VaultError::Tampered));
}

#[test]
fn a_deleted_outbox_row_is_tampered_at_unlock() {
    let (_, unlocked) = locked_with_two_offline_edits(|path, _| {
        let raw = rusqlite::Connection::open(path).unwrap();
        assert_eq!(raw.execute("DELETE FROM outbox", []).unwrap(), 1);
    });
    assert_eq!(unlocked.err(), Some(VaultError::Tampered));
}

#[test]
fn a_vault_written_before_the_outbox_was_bound_unlocks_and_binds_on_the_next_write() {
    let fixture = fixture();
    let mut item = None;
    let mut s = synced(&fixture.path, |store| {
        item = Some(add(store, store.personal_vault(), "Synthetic"));
    });
    let item = item.unwrap();
    let id = s.store.personal_vault();
    s.store
        .edit_item(id, item, RecordEdit::Tags(vec!["offline name".into()]))
        .unwrap();
    let mut legacy = s.store.account.clone();
    assert!(legacy.slots.remove("outbox").is_some());
    let sealed = legacy.seal(&s.store.user_key, s.store.store).unwrap();
    db::put_slot(&s.store.connection, ACCOUNT_SLOT, &sealed).unwrap();
    let path = fixture.path.clone();
    let placeholder = VaultStore::unlock(
        &fixture.path.with_file_name("peer.sqlite"),
        Unlock::Password(PASSWORD),
    )
    .unwrap();
    drop(std::mem::replace(&mut s.store, placeholder));
    let mut reopened = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    assert!(!reopened.account.slots.contains_key("outbox"));
    reopened
        .edit_item(id, item, RecordEdit::Tags(vec!["next name".into()]))
        .unwrap();
    assert!(reopened.account.slots.contains_key("outbox"));
    drop(reopened);
    assert!(VaultStore::unlock(&path, Unlock::Password(PASSWORD)).is_ok());
}
