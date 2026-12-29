use obsidian_crypto::SigningKey;

use super::rebase_folder_tests::receipt;
use super::tests::{Fixture, fixture, paired_device};
use super::*;

const PASSWORD: &[u8] = b"correct horse battery";

struct Peer {
    device: DeviceId,
    signer: SigningKey,
}

fn registered(
    fixture: &Fixture,
) -> Result<(VaultStore, VaultId, Peer, SigningKey, u64), VaultError> {
    let mut store = VaultStore::create(
        &fixture.path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )?;
    let id = store.create_vault("Sent")?;
    let (device, signer) = paired_device(&mut store);
    let key = SigningKey::generate()?;
    store.pin_server("https://example.test", key.verifying_key())?;
    let mut state = store.sync_checkpoint()?;
    let now = unix_now_ms()?;
    let registered = receipt(&key, &state, now, &[]);
    store.persist_sync(&mut state, &registered, SyncScope::Registration)?;
    Ok((store, id, Peer { device, signer }, key, now))
}

fn pull_from_peer(replaced: bool) -> Result<String, VaultError> {
    let fixture = fixture();
    let (mut store, id, peer, key, now) = registered(&fixture)?;
    let peer_path = fixture.path.with_file_name("peer.sqlite");
    std::fs::copy(&fixture.path, &peer_path).unwrap();
    let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(PASSWORD))?;
    remote.device = peer.device;
    remote.signer = peer.signer;
    if replaced {
        db::delete_vault(&remote.connection, id, 0)?;
        db::clear_outbox(&remote.connection, id)?;
        remote.outbox.remove(&id);
        let vault = remote.vaults.remove(&id).unwrap().vault;
        remote.apply(vec![Change::Vault(id, vault)])?;
    }
    remote.rename_vault(id, "Peer")?;
    store.create_folder(id, "Later", None)?;
    let mut candidate = store.sync_checkpoint()?;
    candidate.drop_first_upload(id)?;
    let commits = db::commits(&remote.connection, id)?;
    candidate.receive_vault(id, &commits, Vec::new())?;
    let pulled = receipt(&key, &candidate, now + 1, &[id]);
    store.persist_sync(&mut candidate, &pulled, SyncScope::Pull)?;
    assert_eq!(store.folders(id)?.len(), 1);
    assert_eq!(
        candidate.drop_first_upload(id).err(),
        Some(VaultError::Stale)
    );
    Ok(store.vault(id).unwrap().name().to_owned())
}

#[test]
fn only_a_chain_that_starts_with_the_own_first_upload_is_merged() {
    assert_eq!(pull_from_peer(false), Ok("Peer".to_owned()));
    assert_eq!(pull_from_peer(true), Err(VaultError::Stale));
}

#[test]
fn an_unconfirmed_vault_is_only_dropped_with_a_signed_deletion() {
    let fixture = fixture();
    let (mut store, id, peer, key, now) = registered(&fixture).unwrap();
    let mut omitted = store.sync_checkpoint().unwrap();
    omitted.drop_first_upload(id).unwrap();
    let receipt_without = receipt(&key, &omitted, now + 1, &[]);
    assert_eq!(
        store.persist_sync(&mut omitted, &receipt_without, SyncScope::Pull),
        Err(VaultError::Stale)
    );
    assert!(store.vault(id).is_some());
    let mut deleted = store.sync_checkpoint().unwrap();
    let mut registry = deleted.registry.clone();
    let entry = registry
        .append(
            EntryKind::VaultDelete { vault: id },
            Signer::Device(peer.device),
            &[&peer.signer],
        )
        .unwrap();
    deleted.receive_registry(&[entry]).unwrap();
    let receipt_after = receipt(&key, &deleted, now + 2, &[]);
    store
        .persist_sync(&mut deleted, &receipt_after, SyncScope::Pull)
        .unwrap();
    assert!(store.vault(id).is_none());
}
