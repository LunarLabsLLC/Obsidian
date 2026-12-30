use super::*;
use obsidian_sync::recovery::{RecoveryConfirmRequest, RecoveryConfirmationResponse};
use obsidian_sync::{EpochRotation, SyncedDevicesResponse};
use obsidian_vault::{DeviceId, Rotation, RotationPassword, RotationRecovery};

pub fn rotation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Account(credential())),
    }
}

pub fn revoke(session: &mut Session<Wire<'_>>, device: &mut Device, target: DeviceId) {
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

pub fn three_devices(h: &Harness) -> (Session<Wire<'_>>, Device, Device, Device) {
    let (_, session, a, b, c) = owned_devices(h);
    (session, a, b, c)
}

fn owned_devices(h: &Harness) -> (Owner, Session<Wire<'_>>, Device, Device, Device) {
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
    (owner, session, a, b, c)
}

fn list_status(h: &Harness, account: &Account, key: &SigningKey, device: [u8; 16]) -> u16 {
    let header = common::proof(
        key,
        account.id,
        device,
        HttpMethod::Get,
        "/v1/devices",
        b"",
        common::now_secs(),
    );
    h.rt.block_on(h.server.send(
        Method::GET,
        "/v1/devices",
        CLIENT_IP,
        &[("obsidian-proof", header)],
        Vec::new(),
    ))
    .status
    .as_u16()
}

fn sign_in_ends_with_sync_access(h: &Harness) {
    let (owner, mut session, a, mut b, c) = owned_devices(h);
    let listed = |key: &SigningKey, device| list_status(h, &owner.account, key, device);
    let sign_in_again = || {
        let key = SigningKey::from_seed(SymmetricKey::generate().unwrap());
        let login = h.rt.block_on(log_in(&h.server, &owner.account, CLIENT_IP));
        let device =
            h.rt.block_on(enrol(&h.server, &owner.account, &login, &key));
        (key, device)
    };

    revoke(&mut session, &mut b, c.store.device_id());
    assert_eq!(listed(&owner.key, owner.device), 200);

    let (unlinked, unlinked_device) = sign_in_again();
    assert_eq!(listed(&unlinked, unlinked_device), 200);
    revoke(&mut session, &mut b, a.store.device_id());
    assert_eq!(listed(&owner.key, owner.device), 401);
    assert_eq!(listed(&unlinked, unlinked_device), 401);

    let (key, device) = sign_in_again();
    let mut again = pair(&mut session, &mut b);
    add_entry(&mut b, "after-return@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut again).unwrap();
    assert_eq!(snapshot(&again), snapshot(&b));
    assert_eq!(listed(&key, device), 200);
}

#[test]
fn a_revoked_device_cannot_sign_in_requests_until_it_signs_in_again_on_sqlite() {
    sign_in_ends_with_sync_access(&Harness::sqlite());
}

#[test]
fn a_revoked_device_cannot_sign_in_requests_until_it_signs_in_again_on_postgres() {
    if let Some(h) = Harness::postgres() {
        sign_in_ends_with_sync_access(&h);
    }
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

const CONFIRMATION: &str = "/v1/account/recovery-confirmation";

fn backup(device: &Device) -> Result<(), VaultError> {
    device
        .store
        .create_backup(obsidian_vault::BackupProtection::RecoveryKey, None)
        .map(drop)
}

fn confirm(device: &mut Device) {
    device
        .store
        .confirm_recovery_key_with(Unlock::Account(credential()))
        .unwrap();
}

fn stored_confirmation(h: &Harness, device: &Device) -> Option<String> {
    h.rt.block_on(obsidian_server::store::sync::recovery_confirmation(
        &h.server.state.db,
        device.client.state().account().0,
    ))
    .unwrap()
}

fn confirmation_sent(session: &mut Session<Wire<'_>>, device: &Device, body: Vec<u8>) -> u16 {
    let proof = signed_proof(device, HttpMethod::Put, CONFIRMATION, &body);
    session
        .send(HttpRequest {
            method: HttpMethod::Put,
            url: format!("{PUBLIC_URL}{CONFIRMATION}"),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("obsidian-proof", proof.to_header()),
            ],
            body,
        })
        .unwrap()
        .status
}

fn confirming(device: &Device) -> Vec<u8> {
    let recovery = device
        .store
        .unsettled_recovery_setter()
        .unwrap()
        .unwrap()
        .recovery;
    RecoveryConfirmRequest { recovery }.to_cbor()
}

const ELSEWHERE: Result<(), VaultError> = Err(VaultError::RecoveryKeyUnconfirmedElsewhere);

fn confirmation_reaches_every_device(h: &Harness) {
    let (mut session, mut a, mut b, c) = three_devices(h);
    assert_eq!(backup(&a), Ok(()));
    assert_eq!(backup(&b), Ok(()));
    assert!(
        !session
            .transport
            .log
            .iter()
            .any(|(line, _)| line.ends_with(CONFIRMATION))
    );

    revoke(&mut session, &mut a, c.store.device_id());
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&a), Err(VaultError::RecoveryKeyPending));
    assert_eq!(backup(&b), ELSEWHERE);
    assert_eq!(stored_confirmation(h, &a), None);

    confirm(&mut a);
    assert_eq!(backup(&a), Ok(()));
    reopen(&mut a);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), ELSEWHERE);

    let registry = a.client.state().registry_head();
    sync(&mut session, &mut a).unwrap();
    assert!(stored_confirmation(h, &a).is_some());
    assert_eq!(backup(&b), ELSEWHERE);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), Ok(()));
    reopen(&mut b);
    assert_eq!(backup(&b), Ok(()));
    assert_eq!(b.client.state().registry_head(), registry);

    let sent = session.transport.log.len();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert!(
        !session.transport.log[sent..]
            .iter()
            .any(|(line, _)| line.ends_with(CONFIRMATION))
    );
}

#[test]
fn a_recovery_key_confirmation_reaches_every_device_on_sqlite() {
    confirmation_reaches_every_device(&Harness::sqlite());
}

#[test]
fn a_recovery_key_confirmation_reaches_every_device_on_postgres() {
    if let Some(h) = Harness::postgres() {
        confirmation_reaches_every_device(&h);
    }
}

#[test]
fn a_server_cannot_forge_replay_or_roll_back_a_recovery_key_confirmation() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    let d = pair(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    revoke(&mut session, &mut a, c.store.device_id());
    confirm(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), Ok(()));
    let old_key = stored_confirmation(&h, &a).unwrap();

    revoke(&mut session, &mut a, d.store.device_id());
    sync(&mut session, &mut b).unwrap();
    assert_eq!(stored_confirmation(&h, &a).as_ref(), Some(&old_key));
    assert_eq!(backup(&b), ELSEWHERE);

    let body = confirming(&b);
    let account = a.client.state().account();
    let setter = a.store.device_id();
    let url = format!("{PUBLIC_URL}{CONFIRMATION}");
    let server_made = RequestProof::sign(
        &h.receipt_key(),
        HttpMethod::Put,
        &url,
        common::now_secs(),
        stamp().jti,
        &body,
        account,
        setter,
    )
    .unwrap();
    let genuine = signed_proof(&a, HttpMethod::Put, CONFIRMATION, &body).to_header();
    let answers = [
        old_key,
        server_made.to_header(),
        signed_proof(&b, HttpMethod::Put, CONFIRMATION, &body).to_header(),
        signed_proof(&a, HttpMethod::Get, CONFIRMATION, &body).to_header(),
        signed_proof(&a, HttpMethod::Put, "/v1/account/email", &body).to_header(),
        signed_proof(&a, HttpMethod::Put, CONFIRMATION, b"").to_header(),
        "not a proof".to_owned(),
        genuine.clone(),
    ];
    for proof in answers {
        let expected = if proof == genuine { Ok(()) } else { ELSEWHERE };
        let answer = RecoveryConfirmationResponse { proof }.to_cbor();
        session.transport.tamper = Some(Box::new(move |request, response| {
            match is(request, HttpMethod::Get, CONFIRMATION) {
                true => HttpResponse {
                    status: 200,
                    body: answer.clone(),
                },
                false => response,
            }
        }));
        sync(&mut session, &mut b).unwrap();
        assert_eq!(backup(&b), expected);
    }
    session.transport.tamper = None;

    confirm(&mut a);
    sync(&mut session, &mut a).unwrap();
    h.rt.block_on(
        sqlx::query("UPDATE sync_accounts SET recovery_confirmation = NULL")
            .execute(&h.server.state.db),
    )
    .unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), Ok(()));
    let mut late = pair(&mut session, &mut a);
    sync(&mut session, &mut late).unwrap();
    assert_eq!(backup(&late), ELSEWHERE);
}

#[test]
fn the_server_takes_a_confirmation_only_from_the_setter_for_the_current_key() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    revoke(&mut session, &mut a, c.store.device_id());
    sync(&mut session, &mut b).unwrap();
    let body = confirming(&b);
    let older = RecoveryConfirmRequest { recovery: [7; 32] }.to_cbor();
    assert_eq!(confirmation_sent(&mut session, &b, body.clone()), 403);
    assert_eq!(confirmation_sent(&mut session, &a, older), 409);
    assert_eq!(confirmation_sent(&mut session, &a, b"\xa0".to_vec()), 400);
    assert_eq!(confirmation_sent(&mut session, &c, body), 401);
    assert_eq!(stored_confirmation(&h, &a), None);
}

#[test]
fn sync_survives_a_server_without_confirmations_and_publishes_after_its_update() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    session.transport.intercept = Some(Box::new(|request| {
        request.url.ends_with(CONFIRMATION).then(|| HttpResponse {
            status: 404,
            body: Vec::new(),
        })
    }));
    revoke(&mut session, &mut a, c.store.device_id());
    confirm(&mut a);
    add_entry(&mut a, "old-server@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(titles(&b), titles(&a));
    assert_eq!(backup(&a), Ok(()));
    assert_eq!(backup(&b), ELSEWHERE);

    session.transport.intercept = None;
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), ELSEWHERE);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), Ok(()));
}

#[test]
fn revoking_the_confirming_device_asks_for_a_new_confirmation() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, mut c) = three_devices(&h);
    let d = pair(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    revoke(&mut session, &mut a, d.store.device_id());
    confirm(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut c).unwrap();
    assert_eq!(backup(&c), Ok(()));

    revoke(&mut session, &mut b, a.store.device_id());
    sync(&mut session, &mut c).unwrap();
    assert_eq!(backup(&b), Err(VaultError::RecoveryKeyPending));
    assert_eq!(backup(&c), ELSEWHERE);
    confirm(&mut b);
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut c).unwrap();
    assert_eq!(backup(&b), Ok(()));
    assert_eq!(backup(&c), Ok(()));
}

#[test]
fn a_confirmation_outlives_key_rotations_that_keep_the_recovery_key() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    revoke(&mut session, &mut a, c.store.device_id());
    let key = a.store.pending_recovery_key().unwrap().unwrap();
    confirm(&mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let before = stored_confirmation(&h, &a);
    session
        .rotate_keys(
            &mut a.client,
            &mut a.store,
            Rotation {
                recovery: RotationRecovery::Entered(&key),
                ..rotation()
            },
            None,
            None,
        )
        .unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(backup(&b), Ok(()));
    sync(&mut session, &mut a).unwrap();
    assert_ne!(stored_confirmation(&h, &a), before);
    let mut late = pair(&mut session, &mut a);
    sync(&mut session, &mut late).unwrap();
    assert_eq!(backup(&late), Ok(()));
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

fn answer(status: u16) -> HttpResponse {
    HttpResponse {
        status,
        body: Vec::new(),
    }
}

fn revocation_sent(session: &mut Session<Wire<'_>>, a: &mut Device, target: DeviceId) {
    let prepared = EpochRotation::prepare(
        &a.client,
        &mut a.store,
        rotation(),
        None,
        Some(target),
        stamp(),
    )
    .unwrap();
    let sent = session
        .send(HttpRequest::from_client(prepared.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
}

fn pending_entries(device: &Device) -> Vec<Vec<u8>> {
    device
        .store
        .pending_linked_epoch()
        .unwrap()
        .unwrap()
        .entries()
        .to_vec()
}

fn holds_entries(device: &Device, entries: &[Vec<u8>]) -> bool {
    device
        .client
        .state()
        .registry_entries()
        .windows(entries.len())
        .any(|window| window == entries)
}

fn assert_finished_with(
    session: &mut Session<Wire<'_>>,
    a: &mut Device,
    b: &mut Device,
    c: &mut Device,
    entries: &[Vec<u8>],
) {
    let revoked = c.store.device_id();
    assert!(!a.store.revocation_unfinished().unwrap());
    assert!(holds_entries(a, entries));
    assert!(!a.store.active_devices().contains(&revoked));
    let replacement = a.store.pending_recovery_key().unwrap().unwrap();
    assert_eq!(
        a.store.reauthenticate(Unlock::RecoveryKey(&replacement)),
        Ok(())
    );
    assert_eq!(refused(sync(session, c)), 401);
    sync(session, b).unwrap();
    assert!(holds_entries(b, entries));
    assert_eq!(
        b.store.reauthenticate(Unlock::RecoveryKey(&replacement)),
        Ok(())
    );
}

#[test]
fn a_landed_revocation_is_kept_when_the_server_says_it_did_not_land() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, mut c) = three_devices(&h);
    let revoked = c.store.device_id();
    revocation_sent(&mut session, &mut a, revoked);
    let entries = pending_entries(&a);
    for status in [404, 401, 403] {
        session.transport.tamper = Some(Box::new(move |request, response| {
            if is(request, HttpMethod::Get, "/v1/registry?after=") {
                answer(status)
            } else {
                response
            }
        }));
        assert!(
            session
                .rotate_keys(&mut a.client, &mut a.store, rotation(), None, Some(revoked))
                .is_err()
        );
        assert!(a.store.revocation_unfinished().unwrap());
        assert_eq!(pending_entries(&a), entries);
    }
    session.transport.tamper = None;
    revoke(&mut session, &mut a, revoked);
    assert_finished_with(&mut session, &mut a, &mut b, &mut c, &entries);
}

#[test]
fn a_revocation_refused_after_it_landed_is_finished() {
    for status in [409, 400, 403] {
        let h = Harness::sqlite();
        let (mut session, mut a, mut b, mut c) = three_devices(&h);
        let revoked = c.store.device_id();
        let entries = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let sent = entries.clone();
        session.transport.tamper = Some(Box::new(move |request, response| {
            if is(request, HttpMethod::Post, "/v1/epochs") {
                let body = obsidian_sync::EpochWriteRequest::from_cbor(&request.body).unwrap();
                sent.borrow_mut().push(body.entries);
                answer(status)
            } else {
                response
            }
        }));
        revoke(&mut session, &mut a, revoked);
        session.transport.tamper = None;
        let sent = entries.borrow().clone();
        assert_eq!(sent.len(), 1, "{status}");
        assert_finished_with(&mut session, &mut a, &mut b, &mut c, &sent[0]);
    }
}

#[test]
fn a_revocation_refused_before_it_reached_the_server_is_kept_and_sent_again() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, mut c) = three_devices(&h);
    let revoked = c.store.device_id();
    let mut entries = None;
    for (status, outcome) in [
        (409, SessionError::Contended),
        (
            400,
            SessionError::Refused {
                status: 400,
                code: None,
            },
        ),
        (
            403,
            SessionError::Refused {
                status: 403,
                code: None,
            },
        ),
    ] {
        session.transport.intercept = Some(Box::new(move |request| {
            is(request, HttpMethod::Post, "/v1/epochs").then(|| answer(status))
        }));
        assert_eq!(
            session
                .rotate_keys(&mut a.client, &mut a.store, rotation(), None, Some(revoked))
                .err(),
            Some(outcome)
        );
        assert!(a.store.revocation_unfinished().unwrap());
        let kept = pending_entries(&a);
        assert_eq!(entries.get_or_insert_with(|| kept.clone()), &kept);
    }
    session.transport.intercept = None;
    revoke(&mut session, &mut a, revoked);
    assert_finished_with(&mut session, &mut a, &mut b, &mut c, &entries.unwrap());
}

#[test]
fn a_revocation_whose_place_another_device_took_is_dropped_and_redone() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, c) = three_devices(&h);
    let d = pair(&mut session, &mut a);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let epoch = a.store.epoch();
    drop(
        EpochRotation::prepare(
            &a.client,
            &mut a.store,
            rotation(),
            None,
            Some(d.store.device_id()),
            stamp(),
        )
        .unwrap(),
    );
    let lost = pending_entries(&a);
    revoke(&mut session, &mut b, c.store.device_id());
    revoke(&mut session, &mut a, d.store.device_id());
    assert_eq!(a.store.epoch(), epoch + 2);
    assert!(!a.store.revocation_unfinished().unwrap());
    assert!(!holds_entries(&a, &lost[..1]));
    let active = a.store.active_devices();
    assert!(!active.contains(&c.store.device_id()));
    assert!(!active.contains(&d.store.device_id()));
}

#[test]
fn a_discarded_revocation_keeps_the_device_as_a_reminder() {
    let h = Harness::sqlite();
    let (mut session, mut a, b, c) = three_devices(&h);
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
    assert_eq!(
        a.store.reseal_plan().err(),
        Some(VaultError::RevocationUnfinished)
    );
    a.store.discard_linked_epoch().unwrap();
    assert!(a.store.active_devices().contains(&revoked));
    assert_eq!(a.store.unfinished_revocation(), Ok(Some(revoked)));
    assert!(a.store.reseal_plan().unwrap().is_none());
    revoke(&mut session, &mut a, b.store.device_id());
    assert!(a.store.reseal_plan().unwrap().is_some());
    assert_eq!(a.store.unfinished_revocation(), Ok(Some(revoked)));
}

#[test]
fn a_forged_entry_in_the_revocation_place_does_not_drop_it() {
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
    let entries = pending_entries(&a);
    drop(
        EpochRotation::prepare(
            &b.client,
            &mut b.store,
            rotation(),
            None,
            Some(revoked),
            stamp(),
        )
        .unwrap(),
    );
    let mut forged = pending_entries(&b)[0].clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    reopen(&mut b);
    b.store.discard_linked_epoch().unwrap();
    let key = h.receipt_key();
    let (account, device) = (a.client.state().account(), a.client.state().device());
    session.transport.tamper = Some(Box::new(move |request, response| {
        if response.status != 200 {
            return response;
        }
        if is(request, HttpMethod::Get, "/v1/heads") {
            let honest = HeadsResponse::from_cbor(&response.body).unwrap();
            let vaults = ServerReceipt::from_cbor(&honest.receipt).unwrap().vaults;
            let registry = obsidian_sync::HeadRef {
                seq: honest.registry.seq + 1,
                hash: [0x42; 32],
            };
            let receipt = ServerReceipt::sign(
                &key,
                PUBLIC_URL,
                account,
                device,
                proof_jti(request),
                now_ms() + 1000,
                (registry.seq, registry.hash),
                vaults,
            )
            .unwrap();
            return HttpResponse {
                status: 200,
                body: HeadsResponse {
                    registry,
                    vaults: honest.vaults,
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            };
        }
        if is(request, HttpMethod::Get, "/v1/registry?after=") {
            return HttpResponse {
                status: 200,
                body: RegistryResponse {
                    entries: vec![forged.clone()],
                    receipt: None,
                }
                .to_cbor()
                .unwrap(),
            };
        }
        response
    }));
    assert_eq!(
        session
            .rotate_keys(&mut a.client, &mut a.store, rotation(), None, Some(revoked))
            .err(),
        Some(SessionError::Sync(SyncError::Vault(VaultError::Tampered)))
    );
    assert!(a.store.revocation_unfinished().unwrap());
    assert_eq!(pending_entries(&a), entries);
    session.transport.tamper = None;
    revoke(&mut session, &mut a, revoked);
    assert_finished_with(&mut session, &mut a, &mut b, &mut c, &entries);
}

#[test]
fn a_browser_device_cannot_create_a_sync_account() {
    let h = Harness::sqlite();
    let account = h.rt.block_on(sign_up_as(&h.server, CLIENT_IP, None));
    let login = h.rt.block_on(log_in(&h.server, &account, CLIENT_IP));
    let key = SigningKey::from_seed(SymmetricKey::generate().unwrap());
    let request = common::enrolment_request(
        &account,
        &login,
        &key,
        obsidian_account::DeviceKind::Browser,
    );
    let reply =
        h.rt.block_on(h.server.post("/v1/auth/devices", CLIENT_IP, &request));
    let device = reply
        .decode::<obsidian_server::api::wire::EnrolDeviceResponse>()
        .device
        .into_array();
    let dir = Dir(temp_dir());
    let mut store = VaultStore::create(
        &dir.0.join("vault.sqlite"),
        Protection::Account(credential(), Argon2Profile::Constrained),
    )
    .unwrap();
    let mut client =
        Client::turn_on_sync(&mut store, PUBLIC_URL, h.receipt_key().verifying_key()).unwrap();
    let outcome = h.session().register(&mut client, &mut store, |http| {
        Ok(common::proof(
            &key,
            account.id,
            device,
            http.method,
            http.url.strip_prefix(PUBLIC_URL).unwrap(),
            &http.body,
            common::now_secs(),
        ))
    });
    assert_eq!(refused(outcome), 403);
}

fn asked_synced(session: &mut Session<Wire<'_>>, device: &Device) -> HttpResponse {
    let signer = device.store.sync_signer().unwrap();
    let request = device.client.synced_devices(&signer, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn told_synced(session: &mut Session<Wire<'_>>, device: &Device) -> SyncedDevicesResponse {
    let response = asked_synced(session, device);
    assert_eq!(response.status, 200);
    SyncedDevicesResponse::from_cbor(&response.body).unwrap()
}

fn synced(session: &mut Session<Wire<'_>>, device: &Device) -> Vec<DeviceId> {
    told_synced(session, device).synced
}

fn only_own_devices_that_synced_are_listed(h: &Harness) {
    let ids = |devices: &[&Device]| {
        let mut ids: Vec<_> = devices.iter().map(|it| it.store.device_id()).collect();
        ids.sort();
        ids
    };
    let (mut session, mut a, b, c) = three_devices(h);
    let (mut other_session, other, mut second) = two_devices(h);
    sync(&mut other_session, &mut second).unwrap();
    let others = synced(&mut other_session, &other);
    assert!(others.contains(&second.store.device_id()));
    assert_eq!(synced(&mut session, &a), ids(&[&a, &b, &c]));

    let first = a.store.device_id();
    let mut d = pair(&mut session, &mut a);
    let told = told_synced(&mut session, &d);
    assert_eq!(told.synced, ids(&[&a, &b, &c]));
    assert_eq!(told.unsynced, ids(&[&d]));
    sync(&mut session, &mut d).unwrap();
    let told = told_synced(&mut session, &b);
    assert_eq!(told.synced, ids(&[&a, &b, &c, &d]));
    assert!(told.unsynced.is_empty());

    revoke(&mut session, &mut a, c.store.device_id());
    let replaced = synced(&mut session, &a);
    let renewed = a.store.device_id();
    for known in ids(&[&b, &c, &d]).into_iter().chain([first, renewed]) {
        assert!(replaced.contains(&known));
    }
    assert_ne!(first, renewed);
    assert_ne!(asked_synced(&mut session, &c).status, 200);
    assert_eq!(synced(&mut other_session, &other), others);
}

#[test]
fn only_own_devices_that_synced_are_listed_on_sqlite() {
    only_own_devices_that_synced_are_listed(&Harness::sqlite());
}

#[test]
fn only_own_devices_that_synced_are_listed_on_postgres() {
    if let Some(h) = Harness::postgres() {
        only_own_devices_that_synced_are_listed(&h);
    }
}

#[test]
fn the_synced_devices_are_not_told_for_a_query_or_a_body() {
    let h = Harness::sqlite();
    let (mut session, a, ..) = three_devices(&h);
    let mut asked = |path: &str, body: &[u8]| {
        let proof = signed_proof(&a, HttpMethod::Get, path, body);
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: format!("{PUBLIC_URL}{path}"),
            headers: vec![("obsidian-proof", proof.to_header())],
            body: body.to_vec(),
        };
        session.send(request).unwrap().status
    };
    for path in ["/v1/account/synced-devices", "/v1/heads"] {
        assert_eq!(asked(path, b""), 200);
        assert_eq!(asked(&format!("{path}?all=1"), b""), 400);
        assert_eq!(asked(path, b"all"), 400);
    }
}
