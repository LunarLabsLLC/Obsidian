use super::*;
use std::sync::LazyLock;

use obsidian_crypto::RecoveryKey;
use obsidian_sync::EpochRotation;
use obsidian_vault::{DeviceId, Rotation, RotationPassword, RotationRecovery};

fn rotation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Account(credential())),
    }
}

static REPLACEMENT: LazyLock<RecoveryKey> = LazyLock::new(|| RecoveryKey::generate().unwrap());

fn revocation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::Replace(&REPLACEMENT),
        device_key: None,
        password: Some(RotationPassword::Account(credential())),
    }
}

fn revoke(session: &mut Session<Wire<'_>>, device: &mut Device, target: DeviceId) {
    session
        .rotate_keys(
            &mut device.client,
            &mut device.store,
            revocation(),
            None,
            Some(target),
        )
        .unwrap();
}

fn reopen(device: &mut Device) {
    let path = device._dir.0.join("vault.sqlite");
    device.store = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    device.client = Client::open(&device.store).unwrap();
}

fn titles(device: &Device) -> Vec<String> {
    snapshot(device)
        .0
        .into_iter()
        .map(|(_, title)| title)
        .collect()
}

fn refused(outcome: Result<(), SessionError>) -> u16 {
    match outcome {
        Err(SessionError::Refused { status, .. }) => status,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn set_active(h: &Harness, device: DeviceId) {
    h.rt.block_on(async {
        sqlx::query("UPDATE sync_devices SET active = 1 WHERE device_id = $1")
            .bind(device.0.to_vec())
            .execute(&h.server.state.db)
            .await
            .unwrap();
    });
}

fn three_devices(h: &Harness) -> (Session<Wire<'_>>, Device, Device, Device) {
    let mut session = h.session();
    let dir = Dir(temp_dir());
    let mut store = VaultStore::create(
        &dir.0.join("vault.sqlite"),
        Protection::Account(credential(), Argon2Profile::Constrained),
    )
    .unwrap();
    store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
    let vault = store.personal_vault();
    store.create_folder(vault, "Shared folder", None).unwrap();
    let account = VaultStore::account_id(&dir.0.join("vault.sqlite"))
        .unwrap()
        .unwrap();
    let owner = h.owner_as(Some(account));
    let mut a = register_store(h, &mut session, &owner, store, vault, dir);
    session.push(&mut a.client, &mut a.store).unwrap();
    let mut b = pair(&mut session, &mut a);
    let mut c = pair(&mut session, &mut a);
    add_entry(&mut a, "before-revocation@example.com", "JBSWY3DPEHPK3PXP");
    for device in [&mut a, &mut b, &mut c] {
        sync(&mut session, device).unwrap();
    }
    (session, a, b, c)
}

#[test]
fn a_revoked_device_is_refused_by_the_server_and_dropped_by_every_peer() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, mut c) = three_devices(&h);
    let revoked = c.store.device_id();
    let epoch = a.store.epoch();
    revoke(&mut session, &mut a, revoked);
    assert_eq!(a.store.epoch(), epoch + 1);
    assert!(!a.store.active_devices().contains(&revoked));

    assert_eq!(refused(sync(&mut session, &mut c)), 401);

    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 1);
    assert!(!b.store.active_devices().contains(&revoked));
    let listed = b
        .store
        .devices()
        .into_iter()
        .find(|listed| listed.device == revoked)
        .unwrap();
    assert!(listed.revoked.is_some());
    assert_eq!(listed.joined, Some(obsidian_vault::Via::Pairing));

    add_entry(&mut a, "after-revocation@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(titles(&c).contains(&"before-revocation@example.com".to_owned()));
    assert!(!titles(&c).contains(&"after-revocation@example.com".to_owned()));
}

#[test]
fn a_server_that_keeps_serving_a_revoked_device_still_cannot_give_it_new_items() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b, mut c) = three_devices(&h);
    let revoked = c.store.device_id();
    revoke(&mut session, &mut a, revoked);
    add_entry(&mut a, "after-revocation@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();

    set_active(&h, revoked);
    assert_eq!(refused(sync(&mut session, &mut c)), 404);
    assert!(!titles(&c).contains(&"after-revocation@example.com".to_owned()));
    let path = c._dir.0.join("vault.sqlite");
    drop(c.store);
    let reopened = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    let items: Vec<String> = reopened
        .items(c.vault)
        .unwrap()
        .into_iter()
        .map(|(_, record)| record.item().title().to_owned())
        .collect();
    assert!(!items.contains(&"after-revocation@example.com".to_owned()));
}

#[test]
fn revoking_this_device_or_an_unknown_one_is_refused_before_anything_is_sent() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b, _c) = three_devices(&h);
    let epoch = a.store.epoch();
    let own = a.store.device_id();
    for target in [own, DeviceId([0x99; 16])] {
        assert_eq!(
            session
                .rotate_keys(
                    &mut a.client,
                    &mut a.store,
                    revocation(),
                    None,
                    Some(target)
                )
                .err(),
            Some(SessionError::Sync(obsidian_sync::SyncError::Vault(
                VaultError::NotFound
            )))
        );
    }
    assert_eq!(a.store.epoch(), epoch);
    assert!(a.store.pending_linked_epoch().unwrap().is_none());
}

#[test]
fn revoking_a_device_without_replacing_the_recovery_key_is_refused_before_anything_is_sent() {
    let h = Harness::sqlite();
    let (mut session, mut a, _b, c) = three_devices(&h);
    let epoch = a.store.epoch();
    assert_eq!(
        session
            .rotate_keys(
                &mut a.client,
                &mut a.store,
                Rotation {
                    recovery: RotationRecovery::Entered(&REPLACEMENT),
                    ..rotation()
                },
                None,
                Some(c.store.device_id()),
            )
            .err(),
        Some(SessionError::Sync(obsidian_sync::SyncError::Vault(
            VaultError::CredentialRequired
        )))
    );
    assert_eq!(a.store.epoch(), epoch);
    assert!(a.store.pending_linked_epoch().unwrap().is_none());
    assert!(a.store.active_devices().contains(&c.store.device_id()));
}

#[test]
fn a_revocation_the_server_accepted_is_finished_after_a_crash() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, mut c) = three_devices(&h);
    let revoked = c.store.device_id();
    let epoch = a.store.epoch();
    let prepared = EpochRotation::prepare(
        &a.client,
        &mut a.store,
        revocation(),
        None,
        Some(revoked),
        stamp(),
    )
    .unwrap();
    let sent = session
        .send(HttpRequest::from_client(prepared.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
    drop(prepared);
    reopen(&mut a);
    assert_eq!(a.store.epoch(), epoch);
    assert_eq!(refused(sync(&mut session, &mut c)), 401);

    revoke(&mut session, &mut a, revoked);
    assert_eq!(a.store.epoch(), epoch + 1);
    assert!(!a.store.active_devices().contains(&revoked));
    sync(&mut session, &mut b).unwrap();
    assert!(!b.store.active_devices().contains(&revoked));
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn a_revocation_prepared_but_never_sent_is_redone_and_the_device_stays_usable_until_then() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, mut c) = three_devices(&h);
    let revoked = c.store.device_id();
    drop(
        EpochRotation::prepare(
            &a.client,
            &mut a.store,
            revocation(),
            None,
            Some(revoked),
            stamp(),
        )
        .unwrap(),
    );
    reopen(&mut a);
    sync(&mut session, &mut c).unwrap();
    revoke(&mut session, &mut a, revoked);
    assert_eq!(refused(sync(&mut session, &mut c)), 401);
    sync(&mut session, &mut b).unwrap();
    assert!(!b.store.active_devices().contains(&revoked));
}
