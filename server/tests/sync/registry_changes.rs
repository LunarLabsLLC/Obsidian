use super::*;
use obsidian_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, NONCE_LEN, Nonce, Purpose, SubKey,
};
use obsidian_sync::{IdentityRotation, RegistryAppendRequest, VaultCreate, VaultPin, VaultRemoval};

struct MemoryKey(SubKey);

impl MemoryKey {
    fn new() -> Self {
        Self(SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap))
    }
}

impl DeviceWrappingKey for MemoryKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Nonce::generate()?;
        let mut wrapped = nonce.as_bytes().to_vec();
        wrapped.extend(obsidian_crypto::encrypt(&self.0, &nonce, aad, key)?);
        Ok(wrapped)
    }

    fn unwrap(
        &self,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ciphertext) = wrapped
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::DeviceKey)?;
        let plaintext =
            obsidian_crypto::decrypt(&self.0, &Nonce::from_bytes(*nonce), aad, ciphertext)?;
        Ok(zeroize::Zeroizing::new(plaintext.as_bytes().to_vec()))
    }
}

fn reopen(device: &mut Device, unlock: Unlock<'_>) {
    let path = device._dir.0.join("vault.sqlite");
    device.store = VaultStore::unlock(&path, unlock).unwrap();
    device.client = Client::open(&device.store).unwrap();
}

fn work_vault(session: &mut Session<Wire<'_>>, a: &mut Device, b: &mut Device) -> VaultId {
    let work = session
        .create_vault(&mut a.client, &mut a.store, "Work")
        .unwrap();
    sync(session, b).unwrap();
    work
}

fn add(device: &mut Device, vault: VaultId, title: &str) -> ItemId {
    device
        .store
        .add_item(
            vault,
            obsidian_model::Item::new(obsidian_model::ItemKind::Login, title).unwrap(),
        )
        .unwrap()
}

fn titles(device: &Device, vault: VaultId) -> Vec<String> {
    let mut titles: Vec<_> = device
        .store
        .items(vault)
        .unwrap()
        .into_iter()
        .map(|(_, record)| record.item().title().to_owned())
        .collect();
    titles.sort();
    titles
}

fn delete(session: &mut Session<Wire<'_>>, device: &mut Device, vault: VaultId) {
    session
        .delete_vault(&mut device.client, &mut device.store, vault, false)
        .unwrap();
}

fn append(session: &mut Session<Wire<'_>>, device: &Device, body: Vec<u8>) -> HttpResponse {
    let url = format!("{PUBLIC_URL}/v1/registry");
    let stamp = stamp();
    let proof = RequestProof::sign_with(
        HttpMethod::Post,
        &url,
        stamp.now_secs,
        stamp.jti,
        &body,
        device.client.state().account(),
        device.store.device_id(),
        |signed| {
            Ok(device.store.sync_signer()?.sign_proof(
                PUBLIC_URL,
                device.client.state().account(),
                device.store.device_id(),
                signed,
            )?)
        },
    )
    .unwrap();
    session
        .send(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                (obsidian_sync::session::PROOF_HEADER, proof.to_header()),
            ],
            body,
        })
        .unwrap()
}

#[test]
fn a_deleted_vault_leaves_every_device_and_its_items_move_to_personal() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = work_vault(&mut session, &mut a, &mut b);
    add(&mut a, work, "work-canary");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(titles(&b, work), vec!["work-canary"]);

    delete(&mut session, &mut a, work);
    sync(&mut session, &mut b).unwrap();
    for device in [&a, &b] {
        assert!(device.store.vault(work).is_none());
        assert_eq!(device.store.vaults().len(), 1);
        assert!(titles(device, device.vault).contains(&"work-canary".to_owned()));
    }
    assert_eq!(titles(&a, a.vault), titles(&b, b.vault));
    assert!(a.client.state().vault_ids().all(|vault| vault != work));
}

fn stored_rows(h: &Harness, query: &'static str, vault: VaultId) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar(query)
            .bind(vault.0.to_vec())
            .fetch_one(&h.server.state.db),
    )
    .unwrap()
}

#[test]
fn a_deleted_vault_releases_its_quota() {
    deleted_vault_releases_its_quota(&Harness::sqlite());
}

#[test]
fn a_deleted_vault_releases_its_quota_on_postgres() {
    if let Some(h) = Harness::postgres() {
        deleted_vault_releases_its_quota(&h);
    }
}

fn deleted_vault_releases_its_quota(h: &Harness) {
    let (mut session, mut a, mut b) = two_devices(h);
    let work = work_vault(&mut session, &mut a, &mut b);
    add(&mut a, work, "work-canary");
    sync(&mut session, &mut a).unwrap();

    delete(&mut session, &mut a, work);
    sync(&mut session, &mut b).unwrap();

    let used: i64 =
        h.rt.block_on(
            sqlx::query_scalar("SELECT used_bytes FROM sync_accounts")
                .fetch_one(&h.server.state.db),
        )
        .unwrap();
    let live: i64 =
        h.rt.block_on(
            sqlx::query_scalar(
                "SELECT CAST((SELECT COALESCE(SUM(length(c.body)), 0) FROM sync_commits c \
             JOIN sync_vaults v ON v.account_id = c.account_id AND v.vault_id = c.vault_id \
             WHERE v.deleted_at IS NULL) + \
             (SELECT COALESCE(SUM(r.size), 0) FROM sync_records r \
             JOIN sync_vaults v ON v.account_id = r.account_id AND v.vault_id = r.vault_id \
             WHERE v.deleted_at IS NULL) AS BIGINT)",
            )
            .fetch_one(&h.server.state.db),
        )
        .unwrap();
    assert_eq!(used, live);
    assert_eq!(
        stored_rows(
            h,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM sync_commits WHERE vault_id = $1",
            work
        ),
        0
    );
    assert_eq!(
        stored_rows(
            h,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM sync_records WHERE vault_id = $1",
            work
        ),
        0
    );
    assert_eq!(
        stored_rows(
            h,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM sync_vaults WHERE vault_id = $1 AND deleted_at IS NOT NULL",
            work
        ),
        1
    );
}

#[test]
fn a_delete_racing_an_edit_is_refused_and_the_edit_survives() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = work_vault(&mut session, &mut a, &mut b);
    sync(&mut session, &mut a).unwrap();
    let removal = VaultRemoval::prepare(&a.client, &a.store, work, stamp()).unwrap();
    add(&mut b, work, "raced-into-work");
    sync(&mut session, &mut b).unwrap();
    let sent = session
        .send(HttpRequest::from_client(removal.request()))
        .unwrap();
    assert_eq!(sent.status, 409);
    assert_eq!(
        SyncErrorBody::from_cbor(&sent.body).unwrap().error,
        SyncErrorCode::HeadMoved
    );
    drop(removal);

    delete(&mut session, &mut a, work);
    sync(&mut session, &mut b).unwrap();
    for device in [&a, &b] {
        assert!(device.store.vault(work).is_none());
        assert!(titles(device, device.vault).contains(&"raced-into-work".to_owned()));
    }
}

#[test]
fn an_offline_edit_in_a_vault_deleted_elsewhere_is_kept_in_personal() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = work_vault(&mut session, &mut a, &mut b);
    let item = add(&mut a, work, "shared-work-item");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let mut edited = obsidian_model::Item::from_cbor(
        &b.store.item(work, item).unwrap().item().to_cbor().unwrap(),
    )
    .unwrap();
    edited.set_title("edited-offline-on-b").unwrap();
    b.store
        .edit_item(work, item, RecordEdit::Item(edited))
        .unwrap();
    add(&mut b, work, "added-offline-on-b");

    delete(&mut session, &mut a, work);
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    for device in [&a, &b] {
        assert!(device.store.vault(work).is_none());
        let personal = titles(device, device.vault);
        for title in [
            "shared-work-item",
            "edited-offline-on-b",
            "added-offline-on-b",
        ] {
            assert!(personal.contains(&title.to_owned()), "{title} {personal:?}");
        }
    }
    assert_eq!(titles(&a, a.vault), titles(&b, b.vault));
}

#[test]
fn a_delete_the_server_accepted_before_a_crash_finishes_on_the_next_sync() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = work_vault(&mut session, &mut a, &mut b);
    add(&mut a, work, "moved-before-crash");
    sync(&mut session, &mut a).unwrap();
    a.store.empty_vault(work, false).unwrap();
    sync(&mut session, &mut a).unwrap();
    let removal = VaultRemoval::prepare(&a.client, &a.store, work, stamp()).unwrap();
    let sent = session
        .send(HttpRequest::from_client(removal.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
    drop(removal);
    reopen(&mut a, Unlock::Account(credential()));
    assert!(a.store.vault(work).is_some());
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    for device in [&a, &b] {
        assert!(device.store.vault(work).is_none());
        assert!(titles(device, device.vault).contains(&"moved-before-crash".to_owned()));
    }
    assert!(matches!(
        session.delete_vault(&mut a.client, &mut a.store, work, false),
        Err(SessionError::Sync(SyncError::Vault(VaultError::NotFound)))
    ));
}

#[test]
fn the_server_refuses_a_vault_delete_without_the_expected_head() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = work_vault(&mut session, &mut a, &mut b);
    sync(&mut session, &mut a).unwrap();
    let removal = VaultRemoval::prepare(&a.client, &a.store, work, stamp()).unwrap();
    let request = RegistryAppendRequest::from_cbor(removal.request().body()).unwrap();
    let pin = request.deleted[0];
    let without = RegistryAppendRequest {
        entries: request.entries.clone(),
        deleted: Vec::new(),
    };
    assert_eq!(
        append(&mut session, &a, without.to_cbor().unwrap()).status,
        400
    );
    let stale = RegistryAppendRequest {
        entries: request.entries.clone(),
        deleted: vec![VaultPin {
            hash: [0x11; 32],
            ..pin
        }],
    };
    let refused = append(&mut session, &a, stale.to_cbor().unwrap());
    assert_eq!(refused.status, 409);
    let other = RegistryAppendRequest {
        entries: request.entries.clone(),
        deleted: vec![
            pin,
            VaultPin {
                vault: a.vault,
                ..pin
            },
        ],
    };
    assert_eq!(
        append(&mut session, &a, other.to_cbor().unwrap()).status,
        400
    );
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.vault(work).is_some());
}

#[test]
fn a_linked_store_refuses_local_vault_creates_and_deletes() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let work = work_vault(&mut session, &mut a, &mut b);
    assert_eq!(
        a.store.create_vault("Local only").err(),
        Some(VaultError::LinkedChange)
    );
    assert_eq!(
        a.store.delete_vault(work, false).err(),
        Some(VaultError::LinkedChange)
    );
}

#[test]
fn the_pending_vault_slot_is_cleared_once_the_vault_is_installed() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    work_vault(&mut session, &mut a, &mut b);
    assert!(a.store.pending_vault().unwrap().is_none());

    sync(&mut session, &mut a).unwrap();
    let create = VaultCreate::prepare(&a.client, &mut a.store, "Crashed", stamp()).unwrap();
    assert!(a.store.pending_vault().unwrap().is_some());
    let sent = session
        .send(HttpRequest::from_client(create.request()))
        .unwrap();
    assert_eq!(sent.status, 201);
    drop(create);
    reopen(&mut a, Unlock::Account(credential()));
    assert!(a.store.pending_vault().unwrap().is_some());
    sync(&mut session, &mut a).unwrap();
    assert!(a.store.pending_vault().unwrap().is_none());
    assert_eq!(a.store.vaults().len(), 3);
}

#[test]
fn enrolling_a_device_key_on_a_linked_store_rotates_the_identity_over_sync() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let before = a.store.device_id();
    let key = MemoryKey::new();
    assert_eq!(
        a.store
            .set_device_key(&key, Some(Unlock::Account(credential())))
            .err(),
        Some(VaultError::RotationRequired)
    );
    assert_eq!(a.store.device_id(), before);

    session
        .rotate_identity_then(
            &mut a.client,
            &mut a.store,
            Via::DeviceCredential,
            |store| {
                store.with_landed_identity(|store| {
                    store.set_device_key(&key, Some(Unlock::Account(credential())))
                })
            },
        )
        .unwrap();
    let after = a.store.device_id();
    assert_ne!(after, before);
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.active_devices().contains(&after));
    assert!(!b.store.active_devices().contains(&before));
    let listed = b
        .store
        .devices()
        .into_iter()
        .find(|listed| listed.device == after)
        .unwrap();
    assert_eq!(listed.via, Some(Via::DeviceCredential));
    assert_eq!(listed.joined, None);

    reopen(&mut a, Unlock::Device(&key));
    assert_eq!(a.store.device_id(), after);
    let id = add_entry(&mut a, "after-enrolment@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.item(b.vault, id).is_ok());
}

#[test]
fn an_enrolment_the_server_accepted_is_finished_after_a_crash() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let rotation =
        IdentityRotation::prepare(&a.client, &mut a.store, Via::PasswordCredential, stamp())
            .unwrap();
    let fresh = a
        .store
        .pending_identity_rotation()
        .unwrap()
        .unwrap()
        .device();
    let sent = session
        .send(HttpRequest::from_client(rotation.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
    drop(rotation);
    reopen(&mut a, Unlock::Account(credential()));

    let key = MemoryKey::new();
    session
        .rotate_identity_then(
            &mut a.client,
            &mut a.store,
            Via::DeviceCredential,
            |store| {
                store.with_landed_identity(|store| {
                    store.set_device_key(&key, Some(Unlock::Account(credential())))
                })
            },
        )
        .unwrap();
    assert_eq!(a.store.device_id(), fresh);
    assert!(a.store.pending_identity_rotation().unwrap().is_none());
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.active_devices().len(), 2);
    assert!(b.store.active_devices().contains(&fresh));
    reopen(&mut a, Unlock::Device(&key));
    assert_eq!(a.store.device_id(), fresh);
}
