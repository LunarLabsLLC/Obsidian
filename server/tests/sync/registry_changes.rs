use super::*;
use obsidian_crypto::{
    CryptoError, DeviceKeyKind, DeviceWrappingKey, NONCE_LEN, Nonce, Purpose, SubKey,
};
use obsidian_crypto::{RecoveryId, RecoveryKey};
use obsidian_server::state::RECOVERY_CLAIMS_PER_SOURCE_PER_MINUTE;
use obsidian_sync::recovery::{
    RecoveryClaims, RecoveryRelease, RecoveryStartRequest, cancel_request,
};
use obsidian_sync::{
    IdentityRotation, RecoveryProof, RegistryAppendRequest, VaultCreate, VaultPin, VaultRemoval,
};
use obsidian_vault::relay::RelayRegistry;
use obsidian_vault::{Rotation, RotationPassword, RotationRecovery};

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
    assert_eq!(used, live + registry_bytes(h));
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
    let request = HttpRequest::from_client(removal.request());
    let sent = session.send(signed_again(&a.store, &request)).unwrap();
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
fn a_pending_vault_survives_a_peer_commit_before_the_creator_pulls() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let create = VaultCreate::prepare(&a.client, &mut a.store, "Shared", stamp()).unwrap();
    let pending = a.store.pending_vault().unwrap().unwrap();
    let sent = session
        .send(HttpRequest::from_client(create.request()))
        .unwrap();
    assert_eq!(sent.status, 201);
    drop(create);
    reopen(&mut a, Unlock::Account(credential()));
    assert_eq!(a.store.pending_vault().unwrap(), Some(pending.clone()));

    sync(&mut session, &mut b).unwrap();
    add(&mut b, pending.vault, "From B");
    sync(&mut session, &mut b).unwrap();

    sync(&mut session, &mut a).unwrap();
    assert!(a.store.pending_vault().unwrap().is_none());
    assert_eq!(titles(&a, pending.vault), vec!["From B".to_owned()]);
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

fn pulled_key_rotation(h: &Harness) -> (Session<Wire<'_>>, Device, Device, MemoryKey) {
    let (mut session, mut a, mut b) = two_devices(h);
    let key = MemoryKey::new();
    enrol(&mut session, &mut a, &key).unwrap();
    session
        .rotate_keys(
            &mut b.client,
            &mut b.store,
            Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::Account(credential())),
            },
            None,
            None,
        )
        .unwrap();
    reopen(&mut a, Unlock::Device(&key));
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    (session, a, b, key)
}

fn enrol(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    key: &MemoryKey,
) -> Result<(), SessionError> {
    session.rotate_identity_then(
        &mut device.client,
        &mut device.store,
        Via::PasswordCredential,
        |store| {
            store.with_landed_identity(|store| {
                store.set_device_key(key, Some(Unlock::Account(credential())))
            })
        },
    )
}

fn assert_opens_and_syncs(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    peer: &mut Device,
    unlock: Unlock<'_>,
) {
    reopen(device, unlock);
    assert!(!device.store.is_read_only());
    let id = add_entry(device, "after-rotation@example.com", "JBSWY3DPEHPK3PXP");
    sync(session, device).unwrap();
    sync(session, peer).unwrap();
    assert!(peer.store.item(peer.vault, id).is_ok());
}

#[test]
fn a_device_key_enrolled_again_after_a_synced_key_rotation_keeps_the_account_credential() {
    for stopped_first in [false, true] {
        let h = Harness::sqlite();
        let (mut session, mut a, mut b, key) = pulled_key_rotation(&h);
        let next = MemoryKey::new();
        if stopped_first {
            assert_eq!(
                a.store
                    .set_device_key(&next, Some(Unlock::Account(credential())))
                    .err(),
                Some(VaultError::RotationRequired)
            );
            for unlock in [Unlock::Account(credential()), Unlock::Device(&key)] {
                assert_opens_and_syncs(&mut session, &mut a, &mut b, unlock);
            }
        }
        enrol(&mut session, &mut a, &next).unwrap();
        for unlock in [Unlock::Account(credential()), Unlock::Device(&next)] {
            assert_opens_and_syncs(&mut session, &mut a, &mut b, unlock);
        }
        let path = a._dir.0.join("vault.sqlite");
        assert!(VaultStore::unlock(&path, Unlock::Device(&key)).is_err());
    }
}

#[test]
fn an_identity_rotation_after_a_synced_key_rotation_keeps_the_account_credential() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, key) = pulled_key_rotation(&h);
    session
        .rotate_identity(&mut a.client, &mut a.store, credential(), Some(&key))
        .unwrap();
    for unlock in [Unlock::Account(credential()), Unlock::Device(&key)] {
        assert_opens_and_syncs(&mut session, &mut a, &mut b, unlock);
    }
}

#[test]
fn a_device_key_alone_never_locks_out_a_carried_account_credential() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, key) = pulled_key_rotation(&h);
    let next = MemoryKey::new();
    let before = a.store.device_id();
    for (via, sent) in [
        (Via::DeviceCredential, false),
        (Via::PasswordCredential, true),
    ] {
        assert!(matches!(
            session.rotate_identity_then(&mut a.client, &mut a.store, via, |store| {
                store.with_landed_identity(|store| {
                    store.set_device_key(&next, Some(Unlock::Device(&key)))
                })
            }),
            Err(SessionError::Sync(SyncError::Vault(
                VaultError::CredentialRequired
            )))
        ));
        assert_eq!(a.store.device_id(), before);
        assert_eq!(a.store.pending_identity_rotation().unwrap().is_some(), sent);
    }
    let path = a._dir.0.join("vault.sqlite");
    VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    reopen(&mut a, Unlock::Device(&key));
    enrol(&mut session, &mut a, &next).unwrap();
    for unlock in [Unlock::Account(credential()), Unlock::Device(&next)] {
        assert_opens_and_syncs(&mut session, &mut a, &mut b, unlock);
    }
}

#[test]
fn removing_a_device_key_on_a_linked_store_rotates_the_identity_over_sync() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let key = MemoryKey::new();
    let account = || Unlock::Account(credential());
    session
        .rotate_identity_then(
            &mut a.client,
            &mut a.store,
            Via::DeviceCredential,
            |store| store.with_landed_identity(|store| store.set_device_key(&key, Some(account()))),
        )
        .unwrap();
    assert_eq!(
        a.store.remove_device_key(&account()).err(),
        Some(VaultError::RotationRequired)
    );
    session
        .rotate_keys(
            &mut b.client,
            &mut b.store,
            Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::Account(credential())),
            },
            None,
            None,
        )
        .unwrap();
    reopen(&mut a, Unlock::Device(&key));
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    let sealed = a.store.device_id();

    session
        .rotate_identity_then(
            &mut a.client,
            &mut a.store,
            Via::PasswordCredential,
            |store| store.with_landed_identity(|store| store.remove_device_key(&account())),
        )
        .unwrap();
    let path = a._dir.0.join("vault.sqlite");
    assert!(VaultStore::unlock(&path, Unlock::Device(&key)).is_err());
    reopen(&mut a, account());
    let id = add_entry(&mut a, "after-removal@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert!(b.store.item(b.vault, id).is_ok());
    assert!(!b.store.active_devices().contains(&sealed));
}

#[test]
fn the_recovery_key_removes_a_device_key_after_a_synced_key_rotation() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = devices::three_devices(&h);
    let key = MemoryKey::new();
    let account = || Unlock::Account(credential());
    session
        .rotate_identity_then(
            &mut a.client,
            &mut a.store,
            Via::DeviceCredential,
            |store| store.with_landed_identity(|store| store.set_device_key(&key, Some(account()))),
        )
        .unwrap();
    session
        .rotate_keys(
            &mut b.client,
            &mut b.store,
            Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::Account(credential())),
            },
            None,
            Some(c.store.device_id()),
        )
        .unwrap();
    let recovery_key = b.store.pending_recovery_key().unwrap().unwrap();
    reopen(&mut a, Unlock::Device(&key));
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    a.store
        .remove_device_key(&Unlock::RecoveryKey(&recovery_key))
        .unwrap();
    reopen(&mut a, account());
    assert!(!a.store.needs_device_enrolment());
    add_entry(&mut a, "after-removal@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
}

#[test]
fn a_device_key_is_removed_right_after_a_finished_identity_rotation() {
    let h = Harness::sqlite();
    let (mut session, mut a, _) = two_devices(&h);
    let key = MemoryKey::new();
    let account = || Unlock::Account(credential());
    session
        .rotate_identity_then(
            &mut a.client,
            &mut a.store,
            Via::DeviceCredential,
            |store| store.with_landed_identity(|store| store.set_device_key(&key, Some(account()))),
        )
        .unwrap();
    session
        .rotate_identity(&mut a.client, &mut a.store, credential(), Some(&key))
        .unwrap();
    a.store.remove_device_key(&account()).unwrap();
    let path = a._dir.0.join("vault.sqlite");
    assert!(VaultStore::unlock(&path, Unlock::Device(&key)).is_err());
    reopen(&mut a, account());
    sync(&mut session, &mut a).unwrap();
}

#[test]
fn a_device_key_is_removed_and_enrolled_on_the_same_carried_vault() {
    for steps in [["remove", "enrol"], ["enrol", "remove"]] {
        let h = Harness::sqlite();
        let (mut session, mut a, mut b, key) = pulled_key_rotation(&h);
        let next = MemoryKey::new();
        let account = || Unlock::Account(credential());
        for step in steps {
            if step == "enrol" {
                enrol(&mut session, &mut a, &next).unwrap();
            } else {
                session
                    .rotate_identity_then(
                        &mut a.client,
                        &mut a.store,
                        Via::PasswordCredential,
                        |store| {
                            store.with_landed_identity(|store| store.remove_device_key(&account()))
                        },
                    )
                    .unwrap();
            }
        }
        assert_opens_and_syncs(&mut session, &mut a, &mut b, account());
        let path = a._dir.0.join("vault.sqlite");
        assert!(VaultStore::unlock(&path, Unlock::Device(&key)).is_err());
        if steps[1] == "enrol" {
            assert_opens_and_syncs(&mut session, &mut a, &mut b, Unlock::Device(&next));
        } else {
            assert!(VaultStore::unlock(&path, Unlock::Device(&next)).is_err());
        }
    }
}

fn scalar(h: &Harness, query: &'static str) -> i64 {
    h.rt.block_on(sqlx::query_scalar(query).fetch_one(&h.server.state.db))
        .unwrap()
}

fn used(h: &Harness) -> i64 {
    scalar(h, "SELECT used_bytes FROM sync_accounts")
}

fn registry_bytes(h: &Harness) -> i64 {
    scalar(
        h,
        "SELECT CAST(COALESCE(SUM(length(entry)), 0) AS BIGINT) FROM sync_registry_entries",
    )
}

fn live_bytes(h: &Harness) -> i64 {
    scalar(
        h,
        "SELECT CAST((SELECT COALESCE(SUM(length(c.body)), 0) FROM sync_commits c \
         JOIN sync_vaults v ON v.account_id = c.account_id AND v.vault_id = c.vault_id \
         WHERE v.deleted_at IS NULL) + \
         (SELECT COALESCE(SUM(r.size), 0) FROM sync_records r \
         JOIN sync_vaults v ON v.account_id = r.account_id AND v.vault_id = r.vault_id \
         WHERE v.deleted_at IS NULL) AS BIGINT)",
    )
}

#[test]
fn registry_entries_are_charged_and_a_delete_at_a_full_quota_still_succeeds() {
    registry_entries_are_charged(&Harness::sqlite());
}

#[test]
fn registry_entries_are_charged_on_postgres() {
    if let Some(h) = Harness::postgres() {
        registry_entries_are_charged(&h);
    }
}

fn registry_entries_are_charged(h: &Harness) {
    let (mut session, mut a, mut b) = two_devices(h);
    assert_eq!(used(h), live_bytes(h) + registry_bytes(h));
    let genesis_registry = registry_bytes(h);

    let personal = a.vault;
    let work = work_vault(&mut session, &mut a, &mut b);
    add(&mut a, personal, "personal-canary");
    sync(&mut session, &mut a).unwrap();
    let grown = registry_bytes(h);
    let filled = used(h);
    assert!(grown > genesis_registry);
    assert_eq!(filled, live_bytes(h) + grown);

    let removal = VaultRemoval::prepare(&a.client, &a.store, work, stamp()).unwrap();
    let body = removal.request().body().to_vec();
    h.rt.block_on(
        sqlx::query("UPDATE sync_accounts SET quota_bytes = used_bytes")
            .execute(&h.server.state.db),
    )
    .unwrap();
    assert_eq!(append(&mut session, &a, body).status, 200);
    assert!(registry_bytes(h) > grown);
    assert_eq!(used(h), live_bytes(h) + registry_bytes(h));
    assert!(used(h) < filled);
}

fn snapshot_of(registry: &RelayRegistry) -> String {
    format!(
        "{:?} {} {:?} {:?} {:?}",
        registry.head(),
        registry.epoch(),
        registry.recovery().map(|(id, key)| (id, key.to_bytes())),
        registry.devices().collect::<Vec<_>>(),
        registry.vaults().collect::<Vec<_>>(),
    )
}

fn cached_matches_stored(h: &Harness, server: &TestServer, account: [u8; 16]) {
    h.rt.block_on(async {
        let mut connection = server.state.db.acquire().await.unwrap();
        let cached = server
            .state
            .registry_cache
            .current(&mut connection, account)
            .await
            .unwrap();
        let entries = obsidian_server::store::sync::registry_entries(
            &server.state.db,
            account,
            None,
            usize::MAX,
        )
        .await
        .unwrap();
        let stored = RelayRegistry::from_stored(&entries).unwrap();
        assert_eq!(snapshot_of(&cached), snapshot_of(&stored));
    });
}

fn second_server(h: &Harness) -> TestServer {
    h.rt.block_on(start(h.server.config.clone()))
}

fn session_for<'h>(h: &'h Harness, server: &TestServer) -> Session<Wire<'h>> {
    Session::new(Wire {
        rt: &h.rt,
        app: server.app.clone(),
        intercept: None,
        tamper: None,
        log: Vec::new(),
    })
}

#[test]
fn the_cached_registry_matches_a_full_replay_after_writes_from_two_instances() {
    let h = Harness::sqlite();
    let second = second_server(&h);
    let (mut first_session, mut a, mut b) = two_devices(&h);
    let account = a.client.state().account().0;
    let mut second_session = session_for(&h, &second);

    let personal = a.vault;
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut vaults: Vec<VaultId> = Vec::new();
    let mut rotated = false;
    for round in 0..12 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let on_second = round % 3 == 2;
        let session = if on_second {
            &mut second_session
        } else {
            &mut first_session
        };
        match seed >> 62 {
            0 if vaults.len() < 3 => vaults.push(
                session
                    .create_vault(&mut a.client, &mut a.store, &format!("vault-{round}"))
                    .unwrap(),
            ),
            1 if !vaults.is_empty() => {
                let vault = vaults.remove(0);
                session
                    .delete_vault(&mut a.client, &mut a.store, vault, false)
                    .unwrap();
            }
            2 if !rotated => {
                rotated = true;
                session
                    .rotate_keys(
                        &mut a.client,
                        &mut a.store,
                        Rotation {
                            recovery: RotationRecovery::None,
                            device_key: None,
                            password: Some(RotationPassword::Account(credential())),
                        },
                        None,
                        None,
                    )
                    .unwrap();
            }
            _ => {
                add(&mut a, personal, &format!("item-{round}"));
                session.sync(&mut a.client, &mut a.store).unwrap();
            }
        }
        cached_matches_stored(&h, &h.server, account);
        cached_matches_stored(&h, &second, account);
    }
    first_session.sync(&mut b.client, &mut b.store).unwrap();
    assert!(
        scalar(
            &h,
            "SELECT CAST(COUNT(*) AS BIGINT) FROM sync_registry_entries"
        ) > 1
    );
}

#[test]
fn a_restart_backfills_the_cached_recovery_key() {
    let h = Harness::sqlite();
    let (_session, a, _) = device_with_recovery_key(&h);
    let account = a.client.state().account().0;
    let stored = stored_recovery(&h, account);

    h.rt.block_on(
        sqlx::query(
            "UPDATE sync_accounts SET recovery_id = NULL, recovery_key = NULL, recovery_seq = -1",
        )
        .execute(&h.server.state.db),
    )
    .unwrap();
    assert_eq!(stored_recovery(&h, account), None);

    let restarted = second_server(&h);
    let backfilled =
        h.rt.block_on(obsidian_server::store::sync::recovery(
            &restarted.state.db,
            account,
        ))
        .unwrap()
        .map(|(id, key)| (id, key.to_bytes()));
    assert_eq!(backfilled, stored);
}

fn device_with_recovery_key<'h>(h: &'h Harness) -> (Session<Wire<'h>>, Device, RecoveryKey) {
    let (session, _, device, recovery) = owner_with_recovery_key(h);
    (session, device, recovery)
}

fn owner_with_recovery_key<'h>(h: &'h Harness) -> (Session<Wire<'h>>, Owner, Device, RecoveryKey) {
    let owner = h.owner();
    let (session, device, recovery) = with_recovery_key(h, &owner);
    (session, owner, device, recovery)
}

pub(super) fn with_recovery_key<'h>(
    h: &'h Harness,
    owner: &Owner,
) -> (Session<Wire<'h>>, Device, RecoveryKey) {
    let mut session = h.session();
    let recovery = RecoveryKey::generate().unwrap();
    let mut device = registered_device(h, &mut session, owner, |store| {
        store.install_recovery_key(&recovery, true).unwrap();
    });
    session.push(&mut device.client, &mut device.store).unwrap();
    assert!(
        stored_recovery(h, device.client.state().account().0).is_some(),
        "the account was created without a cached recovery key"
    );
    (session, device, recovery)
}

fn stored_recovery(h: &Harness, account: [u8; 16]) -> Option<([u8; 32], [u8; 32])> {
    h.rt.block_on(obsidian_server::store::sync::recovery(
        &h.server.state.db,
        account,
    ))
    .unwrap()
    .map(|(id, key)| (id, key.to_bytes()))
}

fn claim(
    session: &mut Session<Wire<'_>>,
    account: [u8; 16],
    key: &SigningKey,
    recovery_id: RecoveryId,
) -> HttpResponse {
    recovery_post(session, account, key, recovery_id, "/v1/recovery/claims")
}

fn recovery_post(
    session: &mut Session<Wire<'_>>,
    account: [u8; 16],
    key: &SigningKey,
    recovery_id: RecoveryId,
    path: &str,
) -> HttpResponse {
    session
        .send(recovery_request(account, key, recovery_id, path))
        .unwrap()
}

pub(super) fn recovery_request(
    account: [u8; 16],
    key: &SigningKey,
    recovery_id: RecoveryId,
    path: &str,
) -> HttpRequest {
    let body = RecoveryStartRequest { account }.to_cbor();
    let url = format!("{PUBLIC_URL}{path}");
    let stamp = stamp();
    let proof = RecoveryProof::sign(
        key,
        HttpMethod::Post,
        &url,
        stamp.now_secs,
        stamp.jti,
        &body,
        recovery_id,
    )
    .unwrap();
    HttpRequest::from_recovery(&proof, body)
}

#[test]
fn a_recovery_claim_reads_no_registry_entries_and_is_limited_by_source() {
    let h = Harness::sqlite();
    let (mut session, a, _) = device_with_recovery_key(&h);
    let account = a.client.state().account().0;
    let stranger = SigningKey::generate().unwrap();

    let deleted =
        h.rt.block_on(sqlx::query("DELETE FROM sync_registry_entries").execute(&h.server.state.db))
            .unwrap()
            .rows_affected();
    assert!(deleted > 1);
    let wrong_id = RecoveryId::from_bytes([7; 32]);
    let refused = claim(&mut session, account, &stranger, wrong_id);
    assert_eq!(refused.status, 401);
    assert_eq!(
        SyncErrorBody::from_cbor(&refused.body).unwrap().error,
        SyncErrorCode::Proof
    );

    for n in 1..RECOVERY_CLAIMS_PER_SOURCE_PER_MINUTE {
        let unknown = claim(
            &mut session,
            obsidian_crypto::random_bytes().unwrap(),
            &stranger,
            wrong_id,
        );
        assert_eq!(unknown.status, 404, "claim {n}");
    }
    let over = claim(
        &mut session,
        obsidian_crypto::random_bytes().unwrap(),
        &stranger,
        wrong_id,
    );
    assert_eq!(over.status, 429);
    assert_eq!(
        SyncErrorBody::from_cbor(&over.body).unwrap().error,
        SyncErrorCode::RateLimited
    );
}

#[test]
fn maintenance_keeps_signed_recovery_cancellation_available() {
    let check = |h: &Harness| {
        let (mut session, device, recovery) = device_with_recovery_key(h);
        let account = device.client.state().account().0;
        let start = |session: &mut Session<Wire<'_>>| {
            claim(
                session,
                account,
                &recovery.signing_key(),
                recovery.recovery_id(),
            )
        };
        let started = start(&mut session);
        assert_eq!(started.status, 200);
        let claims = RecoveryClaims::from_cbor(&started.body).unwrap();
        let request = cancel_request(
            &device.client,
            &device.store,
            claims.claims[0].claim,
            stamp(),
        )
        .unwrap();

        h.rt.block_on(
            sqlx::query("UPDATE instance_maintenance SET enabled = 1").execute(&h.server.state.db),
        )
        .unwrap();
        let refused = start(&mut session);
        assert_eq!(refused.status, 503);
        assert_eq!(
            SyncErrorBody::from_cbor(&refused.body).unwrap().error,
            SyncErrorCode::Maintenance
        );
        assert_eq!(
            session
                .send(HttpRequest::from_client(&request))
                .unwrap()
                .status,
            204
        );

        let listed =
            obsidian_sync::recovery::claims_request(&device.client, &device.store, stamp())
                .unwrap();
        let listed = session.send(HttpRequest::from_client(&listed)).unwrap();
        assert_eq!(listed.status, 200);
        assert!(
            RecoveryClaims::from_cbor(&listed.body)
                .unwrap()
                .claims
                .is_empty()
        );
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

#[test]
fn only_the_owner_lists_or_cancels_a_recovery_claim_and_a_repeated_cancel_is_not_found() {
    let check = |h: &Harness| {
        let (mut session, device, recovery) = device_with_recovery_key(h);
        let outsider_owner = h.owner();
        let outsider = first_device(h, &mut session, &outsider_owner);
        let account = device.client.state().account().0;
        let started = claim(
            &mut session,
            account,
            &recovery.signing_key(),
            recovery.recovery_id(),
        );
        assert_eq!(started.status, 200);
        let id = RecoveryClaims::from_cbor(&started.body).unwrap().claims[0].claim;

        let list = |session: &mut Session<Wire<'_>>, device: &Device| {
            let request =
                obsidian_sync::recovery::claims_request(&device.client, &device.store, stamp())
                    .unwrap();
            let listed = session.send(HttpRequest::from_client(&request)).unwrap();
            assert_eq!(listed.status, 200);
            RecoveryClaims::from_cbor(&listed.body).unwrap().claims
        };
        let cancel = |session: &mut Session<Wire<'_>>, device: &Device| {
            let request = cancel_request(&device.client, &device.store, id, stamp()).unwrap();
            session
                .send(HttpRequest::from_client(&request))
                .unwrap()
                .status
        };

        assert!(list(&mut session, &outsider).is_empty());
        assert_eq!(cancel(&mut session, &outsider), 404);
        let listed = list(&mut session, &device);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].claim, id);

        assert_eq!(cancel(&mut session, &device), 204);
        assert_eq!(cancel(&mut session, &device), 404);
        assert!(list(&mut session, &device).is_empty());

        let restarted = claim(
            &mut session,
            account,
            &recovery.signing_key(),
            recovery.recovery_id(),
        );
        assert_eq!(restarted.status, 200);
        let open = session
            .recovery_claims(&device.client, &device.store)
            .unwrap();
        let ids = open.iter().map(|claim| claim.claim).collect();
        for _ in 0..2 {
            session
                .cancel_recovery(&device.client, &device.store, &ids, open[0].claim)
                .unwrap();
        }
        assert!(list(&mut session, &device).is_empty());
        assert_eq!(
            session.cancel_recovery(&device.client, &device.store, &ids, id),
            Err(SessionError::Refused {
                status: 404,
                code: Some(SyncErrorCode::NotFound),
            })
        );
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

fn released_claim(
    h: &Harness,
    session: &mut Session<Wire<'_>>,
    account: [u8; 16],
    recovery: &RecoveryKey,
) -> ([u8; 16], RecoveryRelease) {
    let started = claim(
        session,
        account,
        &recovery.signing_key(),
        recovery.recovery_id(),
    );
    assert_eq!(started.status, 200);
    let id = RecoveryClaims::from_cbor(&started.body).unwrap().claims[0].claim;
    h.rt.block_on(
        sqlx::query("UPDATE recovery_claims SET started_at = 0, ready_at = 0 WHERE id = $1")
            .bind(id.to_vec())
            .execute(&h.server.state.db),
    )
    .unwrap();
    (id, release(session, account, recovery, id))
}

fn release(
    session: &mut Session<Wire<'_>>,
    account: [u8; 16],
    recovery: &RecoveryKey,
    id: [u8; 16],
) -> RecoveryRelease {
    let released = recovery_post(
        session,
        account,
        &recovery.signing_key(),
        recovery.recovery_id(),
        &release_path(id),
    );
    assert_eq!(released.status, 200);
    RecoveryRelease::from_cbor(&released.body).unwrap()
}

pub(super) fn release_path(id: [u8; 16]) -> String {
    format!(
        "/v1/recovery/claims/{}/release",
        data_encoding::HEXLOWER.encode(&id)
    )
}

fn owner_ready_for_release<'h>(h: &'h Harness) -> (Session<Wire<'h>>, Owner, Device, RecoveryKey) {
    let ready = owner_with_recovery_key(h);
    store_identity(h, &ready.1);
    ready
}

pub(super) fn store_identity(h: &Harness, owner: &Owner) {
    h.rt.block_on(obsidian_server::store::accounts::set_sign_in(
        &h.server.state.db,
        owner.account.id,
        b"sign-in identity",
        None,
    ))
    .unwrap();
}

fn enrol_released(
    h: &Harness,
    owner: &Owner,
    release: &RecoveryRelease,
    key: &SigningKey,
) -> common::Reply {
    let kind = obsidian_account::DeviceKind::Native;
    let (mac, signature) = obsidian_account::DeviceEnrolment {
        account: owner.account.id,
        login: release.login,
        signing_key: key.verifying_key(),
        kind,
    }
    .authenticate(
        &obsidian_account::SessionKey::from_bytes(*release.session),
        key,
    )
    .unwrap();
    let request = obsidian_server::api::wire::EnrolDeviceRequest {
        mac: serde_bytes::ByteArray::new(mac),
        kind: kind.name().to_owned(),
        login: serde_bytes::ByteArray::new(release.login),
        signature: serde_bytes::ByteArray::new(signature.to_bytes()),
        signing_key: serde_bytes::ByteArray::new(key.verifying_key().to_bytes()),
    };
    h.rt.block_on(h.server.post("/v1/auth/devices", CLIENT_IP, &request))
}

fn enrol_status(h: &Harness, owner: &Owner, release: &RecoveryRelease) -> u16 {
    enrol_released(h, owner, release, &SigningKey::generate().unwrap())
        .status
        .as_u16()
}

fn change_released(
    h: &Harness,
    owner: &Owner,
    release: &RecoveryRelease,
    between: impl FnOnce(),
) -> u16 {
    use obsidian_server::api::wire::{
        CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
    };
    let account = owner.account.id;
    let (client, request) =
        obsidian_account::RegistrationClient::start(&owner.account.secret_key, "a new password")
            .unwrap();
    let started = h.rt.block_on(h.server.post(
        "/v1/auth/opaque/change/start",
        CLIENT_IP,
        &CredentialChangeStartRequest {
            login: serde_bytes::ByteArray::new(release.login),
            request: serde_bytes::ByteBuf::from(request),
        },
    ));
    assert_eq!(started.status.as_u16(), 200);
    let response: CredentialChangeStartResponse = started.decode();
    let outcome = client
        .finish(account, common::PROFILE, &response.response)
        .unwrap();
    let server_slot = obsidian_account::RootKeySlot::seal_server_password(
        account,
        common::EPOCH,
        &owner.account.root_key,
        &outcome.export_key,
    )
    .unwrap()
    .to_cbor();
    let mac = obsidian_account::CredentialChange {
        account,
        login: release.login,
        profile: common::PROFILE,
        upload: &outcome.upload,
        server_slot: &server_slot,
    }
    .authenticate(&obsidian_account::SessionKey::from_bytes(*release.session));
    between();
    h.rt.block_on(h.server.post(
        "/v1/auth/opaque/change/finish",
        CLIENT_IP,
        &CredentialChangeFinishRequest {
            mac: serde_bytes::ByteArray::new(mac),
            login: serde_bytes::ByteArray::new(release.login),
            upload: serde_bytes::ByteBuf::from(outcome.upload),
            profile: common::PROFILE.name().to_owned(),
            server_slot: serde_bytes::ByteBuf::from(server_slot),
        },
    ))
    .status
    .as_u16()
}

#[test]
fn cancelling_a_released_recovery_claim_refuses_the_sign_up_its_release_issued() {
    let check = |h: &Harness| {
        let (mut session, owner, device, recovery) = owner_ready_for_release(h);
        let account = device.client.state().account().0;
        let cancel = |session: &mut Session<Wire<'_>>, id: [u8; 16]| {
            let request = cancel_request(&device.client, &device.store, id, stamp()).unwrap();
            session
                .send(HttpRequest::from_client(&request))
                .unwrap()
                .status
        };

        let (_, kept) = released_claim(h, &mut session, account, &recovery);
        assert_eq!(enrol_status(h, &owner, &kept), 201);

        let (id, dropped) = released_claim(h, &mut session, account, &recovery);
        assert_eq!(cancel(&mut session, id), 204);
        assert_eq!(enrol_status(h, &owner, &dropped), 401);

        let (id, dropped) = released_claim(h, &mut session, account, &recovery);
        assert_eq!(
            change_released(h, &owner, &dropped, || assert_eq!(
                cancel(&mut session, id),
                204
            )),
            401
        );

        let (_, kept) = released_claim(h, &mut session, account, &recovery);
        assert_eq!(change_released(h, &owner, &kept, || {}), 204);
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

#[test]
fn a_console_sign_in_refuses_a_login_from_a_cancelled_recovery_claim() {
    let check = |h: &Harness| {
        let (mut session, owner, device, recovery) = owner_ready_for_release(h);
        let account = device.client.state().account().0;
        let admin =
            h.rt.block_on(obsidian_server::admin::operator::grant(
                &h.server.state.db,
                &h.server.state.sealer,
                owner.account.id,
            ))
            .unwrap();
        let key = SigningKey::generate().unwrap();
        let (id, first) = released_claim(h, &mut session, account, &recovery);
        let enrolled = enrol_released(h, &owner, &first, &key);
        assert_eq!(enrolled.status.as_u16(), 201);
        let console_device = enrolled
            .decode::<obsidian_server::api::wire::EnrolDeviceResponse>()
            .device
            .into_array();
        let sign_in = |release: &RecoveryRelease, code: &str| {
            let path = "/v1/admin/session";
            let body =
                obsidian_sync::cbor::encode(&obsidian_server::admin::session::ConsoleSignIn {
                    code: code.to_owned(),
                    login: serde_bytes::ByteArray::new(release.login),
                });
            let headers = [
                (
                    "obsidian-proof",
                    common::proof(
                        &key,
                        owner.account.id,
                        console_device,
                        HttpMethod::Post,
                        path,
                        &body,
                        common::now_secs(),
                    ),
                ),
                (
                    "content-type",
                    obsidian_server::api::cbor::CBOR_MEDIA_TYPE.to_owned(),
                ),
            ];
            h.rt.block_on(h.server.send(Method::POST, path, CLIENT_IP, &headers, body))
                .status
                .as_u16()
        };

        let second = release(&mut session, account, &recovery, id);
        let request = cancel_request(&device.client, &device.store, id, stamp()).unwrap();
        assert_eq!(
            session
                .send(HttpRequest::from_client(&request))
                .unwrap()
                .status,
            204
        );
        assert_eq!(sign_in(&second, admin.recovery_codes[0].as_str()), 401);

        let (_, kept) = released_claim(h, &mut session, account, &recovery);
        assert_eq!(sign_in(&kept, admin.recovery_codes[1].as_str()), 200);
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}
