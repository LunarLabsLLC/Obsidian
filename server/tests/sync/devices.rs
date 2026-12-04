use super::*;
use obsidian_sync::EpochRotation;
use obsidian_vault::{DeviceId, Rotation, RotationPassword, RotationRecovery};

fn rotation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Account(credential())),
    }
}

fn revoke(session: &mut Session<Wire<'_>>, device: &mut Device, target: DeviceId) {
    session
        .rotate_keys(
            &mut device.client,
            &mut device.store,
            rotation(),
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
    let (mut session, mut a, _b, c) = three_devices(&h);
    let epoch = a.store.epoch();
    let own = a.store.device_id();
    for target in [own, DeviceId([0x99; 16])] {
        assert_eq!(
            session
                .rotate_keys(&mut a.client, &mut a.store, rotation(), None, Some(target))
                .err(),
            Some(SessionError::Sync(obsidian_sync::SyncError::Vault(
                VaultError::NotFound
            )))
        );
    }
    let made_by_the_app = obsidian_crypto::RecoveryKey::generate().unwrap();
    assert!(
        session
            .rotate_keys(
                &mut a.client,
                &mut a.store,
                Rotation {
                    recovery: RotationRecovery::Replace(&made_by_the_app),
                    ..rotation()
                },
                None,
                Some(c.store.device_id()),
            )
            .is_err()
    );
    assert_eq!(a.store.epoch(), epoch);
    assert!(a.store.pending_linked_epoch().unwrap().is_none());
    assert!(!a.store.revocation_unfinished().unwrap());
    assert!(a.store.pending_recovery_key().unwrap().is_none());
}

#[test]
fn a_revocation_holds_the_new_recovery_key_until_it_is_confirmed() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    revoke(&mut session, &mut a, c.store.device_id());
    let replacement = a.store.pending_recovery_key().unwrap().unwrap();
    assert!(!a.store.recovery_key_displayed());
    assert_eq!(a.store.require_confirmed_recovery_key(), Ok(()));
    reopen(&mut a);
    assert!(a.store.pending_recovery_key().unwrap().is_some());
    add_entry(&mut a, "after-revocation@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(b.store.pending_recovery_key().unwrap().is_none());
    assert_eq!(
        a.store.confirm_recovery_key(),
        Err(VaultError::CredentialRequired)
    );
    a.store
        .confirm_recovery_key_with(Unlock::Account(credential()))
        .unwrap();
    assert!(a.store.recovery_key_displayed());
    assert_eq!(
        a.store.reauthenticate(Unlock::RecoveryKey(&replacement)),
        Ok(())
    );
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
        rotation(),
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
    assert!(a.store.revocation_unfinished().unwrap());
    assert!(a.store.pending_recovery_key().unwrap().is_none());
    assert_eq!(refused(sync(&mut session, &mut c)), 401);

    revoke(&mut session, &mut a, revoked);
    assert!(!a.store.revocation_unfinished().unwrap());
    assert_eq!(a.store.epoch(), epoch + 1);
    assert!(!a.store.active_devices().contains(&revoked));
    assert!(a.store.pending_recovery_key().unwrap().is_some());
    assert!(!a.store.recovery_key_displayed());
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
            rotation(),
            None,
            Some(revoked),
            stamp(),
        )
        .unwrap(),
    );
    reopen(&mut a);
    assert!(a.store.revocation_unfinished().unwrap());
    assert!(a.store.pending_recovery_key().unwrap().is_none());
    sync(&mut session, &mut c).unwrap();
    revoke(&mut session, &mut a, revoked);
    assert_eq!(refused(sync(&mut session, &mut c)), 401);
    sync(&mut session, &mut b).unwrap();
    assert!(!b.store.active_devices().contains(&revoked));
}

#[test]
fn a_newer_revocation_drops_the_recovery_key_it_superseded() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    let d = pair(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    revoke(&mut session, &mut a, c.store.device_id());
    let superseded = a.store.pending_recovery_key().unwrap().unwrap();
    sync(&mut session, &mut b).unwrap();
    revoke(&mut session, &mut b, d.store.device_id());
    let current = b.store.pending_recovery_key().unwrap().unwrap();
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    assert!(a.store.pending_recovery_key().unwrap().is_none());
    assert_eq!(a.store.require_confirmed_recovery_key(), Ok(()));
    assert!(
        a.store
            .reauthenticate(Unlock::RecoveryKey(&superseded))
            .is_err()
    );
    assert_eq!(
        a.store.reauthenticate(Unlock::RecoveryKey(&current)),
        Ok(())
    );
    reopen(&mut a);
    assert!(a.store.pending_recovery_key().unwrap().is_none());
    assert_eq!(a.store.require_confirmed_recovery_key(), Ok(()));
}

#[test]
fn a_peer_rotation_keeps_an_unconfirmed_revocation_key_it_did_not_replace() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    revoke(&mut session, &mut a, c.store.device_id());
    let pending = a.store.pending_recovery_key().unwrap().unwrap();
    sync(&mut session, &mut b).unwrap();
    session
        .rotate_keys(
            &mut b.client,
            &mut b.store,
            Rotation {
                recovery: RotationRecovery::Entered(&pending),
                device_key: None,
                password: Some(RotationPassword::Account(credential())),
            },
            None,
            None,
        )
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    assert!(
        a.store
            .pending_recovery_key()
            .unwrap()
            .is_some_and(|kept| kept.recovery_id() == pending.recovery_id())
    );
    assert_eq!(a.store.require_confirmed_recovery_key(), Ok(()));
    assert!(!a.store.recovery_key_displayed());
    a.store
        .confirm_recovery_key_with(Unlock::Account(credential()))
        .unwrap();
    assert!(a.store.recovery_key_displayed());
    assert_eq!(
        a.store.reauthenticate(Unlock::RecoveryKey(&pending)),
        Ok(())
    );
}

#[test]
fn a_second_revocation_while_a_key_waits_replaces_it() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    let d = pair(&mut session, &mut a);
    revoke(&mut session, &mut a, c.store.device_id());
    let first = a.store.pending_recovery_key().unwrap().unwrap();
    revoke(&mut session, &mut a, d.store.device_id());
    let second = a.store.pending_recovery_key().unwrap().unwrap();
    assert!(second.recovery_id() != first.recovery_id());
    assert!(a.store.reauthenticate(Unlock::RecoveryKey(&first)).is_err());
    assert_eq!(a.store.reauthenticate(Unlock::RecoveryKey(&second)), Ok(()));
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), a.store.epoch());
    assert!(b.store.pending_recovery_key().unwrap().is_none());
    assert_eq!(b.store.active_devices(), a.store.active_devices());
    a.store
        .confirm_recovery_key_with(Unlock::Account(credential()))
        .unwrap();
    assert!(a.store.pending_recovery_key().unwrap().is_none());
}

#[test]
fn a_key_rotation_keeps_a_waiting_revocation_key() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    revoke(&mut session, &mut a, c.store.device_id());
    let waiting = a.store.pending_recovery_key().unwrap().unwrap();
    let epoch = a.store.epoch();
    session
        .rotate_keys(
            &mut a.client,
            &mut a.store,
            Rotation {
                recovery: RotationRecovery::Entered(&waiting),
                device_key: None,
                password: Some(RotationPassword::Account(credential())),
            },
            None,
            None,
        )
        .unwrap();
    assert_eq!(a.store.epoch(), epoch + 1);
    assert!(
        a.store
            .pending_recovery_key()
            .unwrap()
            .is_some_and(|kept| kept.recovery_id() == waiting.recovery_id())
    );
    assert!(!a.store.recovery_key_displayed());
    assert_eq!(a.store.require_confirmed_recovery_key(), Ok(()));
    add_entry(&mut a, "after-rotation@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
    reopen(&mut a);
    a.store
        .confirm_recovery_key_with(Unlock::Account(credential()))
        .unwrap();
    assert!(a.store.recovery_key_displayed());
    assert_eq!(
        a.store.reauthenticate(Unlock::RecoveryKey(&waiting)),
        Ok(())
    );
}
