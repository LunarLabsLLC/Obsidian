use obsidian_crypto::SigningKey;

use super::rebase_folder_tests::receipt;
use super::tests::{fixture, paired_device};
use super::*;

const PASSWORD: &[u8] = b"correct horse battery";

fn pull_from_peer(replaced: bool) -> Result<String, VaultError> {
    let fixture = fixture();
    let mut store = VaultStore::create(
        &fixture.path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )?;
    let id = store.create_vault("Sent")?;
    let (peer, peer_key) = paired_device(&mut store);
    let key = SigningKey::generate()?;
    store.pin_server("https://example.test", key.verifying_key())?;
    let mut state = store.sync_checkpoint()?;
    let now = unix_now_ms()?;
    let registered = receipt(&key, &state, now, &[]);
    store.persist_sync(&mut state, &registered, SyncScope::Registration)?;
    let peer_path = fixture.path.with_file_name("peer.sqlite");
    std::fs::copy(&fixture.path, &peer_path).unwrap();
    let mut remote = VaultStore::unlock(&peer_path, Unlock::Password(PASSWORD))?;
    remote.device = peer;
    remote.signer = peer_key;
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
