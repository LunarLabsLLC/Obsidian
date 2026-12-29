use super::*;
use obsidian_crypto::{CryptoError, RecoveryKey};
use obsidian_sync::EpochRotation;
use obsidian_vault::{Rotation, RotationPassword, RotationRecovery};

pub fn rotation() -> Rotation<'static> {
    Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Account(credential())),
    }
}

pub fn rotate_keys(session: &mut Session<Wire<'_>>, device: &mut Device) {
    session
        .rotate_keys(
            &mut device.client,
            &mut device.store,
            rotation(),
            None,
            None,
        )
        .unwrap();
}

pub fn reopen(device: &mut Device) {
    let path = device._dir.0.join("vault.sqlite");
    device.store = VaultStore::unlock(&path, Unlock::Account(credential())).unwrap();
    device.client = Client::open(&device.store).unwrap();
}

fn user_key(device: &Device) -> SymmetricKey {
    device.store.account_root_key(credential()).unwrap().0
}

fn titles(device: &Device) -> Vec<String> {
    snapshot(device)
        .0
        .into_iter()
        .map(|(_, title)| title)
        .collect()
}

fn assert_key_absent(h: &Harness, key: SymmetricKey) {
    let found = h.rt.block_on(async {
        let db = &h.server.state.db;
        let mut blobs = Vec::new();
        for query in [
            "SELECT entry FROM sync_registry_entries",
            "SELECT body FROM sync_commits",
            "SELECT wrapped_key FROM sync_records WHERE wrapped_key IS NOT NULL",
            "SELECT blob FROM sync_epoch_blobs",
        ] {
            blobs.extend(
                sqlx::query_scalar::<_, Vec<u8>>(query)
                    .fetch_all(db)
                    .await
                    .unwrap(),
            );
        }
        blobs
    });
    let needle = *key.into_zeroizing();
    for blob in found {
        assert!(!blob.windows(needle.len()).any(|window| window == needle));
    }
}

#[test]
fn a_key_rotation_reaches_every_device_and_every_item_stays_readable() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let mut c = pair(&mut session, &mut a);
    let before = add_entry(&mut a, "before-rotation@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut c).unwrap();
    let old = user_key(&a);
    let epoch = a.store.epoch();
    rotate_keys(&mut session, &mut a);
    assert_eq!(a.store.epoch(), epoch + 1);
    let next = user_key(&a);
    assert_ne!(next.user_key_id(), old.user_key_id());
    let next_id = next.user_key_id();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 1);
    assert_eq!(user_key(&b).user_key_id(), next_id);
    assert_eq!(titles(&a), titles(&b));
    let renamed = format!("{CANARY}-after-rotation");
    rename(&mut b, before, &renamed);
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut c).unwrap();
    sync(&mut session, &mut a).unwrap();
    assert_eq!(c.store.epoch(), epoch + 1);
    assert_eq!(snapshot(&a), snapshot(&b));
    assert_eq!(snapshot(&a), snapshot(&c));
    assert!(titles(&c).contains(&renamed));
    reopen(&mut b);
    reopen(&mut b);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
    assert_key_absent(&h, next);
    assert_key_absent(&h, old);
    assert_no_plaintext(&h, &[CANARY, "JBSWY3DPEHPK3PXP"]);
}

fn a_removal_right_after_new_keys(h: &Harness, rotations: u64) {
    const PASSWORD: &[u8] = b"only on this one device";
    let (mut session, mut a, _, lost) = devices::three_devices(h);
    let protection = Protection::Password(PASSWORD, Argon2Profile::Constrained);
    let mut b = pair_with(&mut session, &mut a, protection);
    let lost = lost.store.device_id();
    add_entry(&mut a, "before-removal@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    let epoch = a.store.epoch() + rotations;
    for _ in 0..rotations {
        let rotation = Rotation {
            recovery: RotationRecovery::Replace(&RecoveryKey::generate().unwrap()),
            ..rotation()
        };
        session
            .rotate_keys(&mut a.client, &mut a.store, rotation, None, None)
            .unwrap();
    }
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch);

    let mut remove = |password| {
        let rotation = Rotation {
            recovery: RotationRecovery::None,
            device_key: None,
            password: Some(RotationPassword::Current(password)),
        };
        session.rotate_keys(&mut b.client, &mut b.store, rotation, None, Some(lost))
    };
    let wrong = remove(b"not the password at all");
    assert_eq!(wrong, Err(VaultError::Crypto(CryptoError::Decrypt).into()));
    remove(PASSWORD).unwrap();
    assert_eq!(b.store.epoch(), epoch + 1);
    assert!(!b.store.active_devices().contains(&lost));

    let path = b._dir.0.join("vault.sqlite");
    b.store = VaultStore::unlock(&path, Unlock::Password(PASSWORD)).unwrap();
    b.client = Client::open(&b.store).unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    assert!(!a.store.active_devices().contains(&lost));
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn a_device_is_removed_right_after_new_keys_arrive_on_sqlite() {
    for rotations in 0..=2 {
        a_removal_right_after_new_keys(&Harness::sqlite(), rotations);
    }
}

#[test]
fn a_device_is_removed_right_after_new_keys_arrive_on_postgres() {
    for rotations in 0..=2 {
        if let Some(h) = Harness::postgres() {
            a_removal_right_after_new_keys(&h, rotations);
        }
    }
}

#[test]
fn a_device_that_missed_two_rotations_catches_up_in_one_sync() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let id = add_entry(&mut a, "missed@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let epoch = b.store.epoch();
    rotate_keys(&mut session, &mut a);
    rename(&mut a, id, "between rotations");
    sync(&mut session, &mut a).unwrap();
    rotate_keys(&mut session, &mut a);
    assert_eq!(a.store.epoch(), epoch + 2);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 2);
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(titles(&b).contains(&"between rotations".to_owned()));
    reopen(&mut b);
    rename(&mut b, id, "after catching up");
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn a_device_that_missed_a_rotation_and_the_rotators_new_identity_catches_up() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let id = add_entry(&mut a, "missed@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let epoch = b.store.epoch();
    let before = a.store.device_id();
    rotate_keys(&mut session, &mut a);
    session
        .rotate_identity(&mut a.client, &mut a.store, credential(), None)
        .unwrap();
    let after = a.store.device_id();
    assert_ne!(after, before);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 1);
    assert!(b.store.active_devices().contains(&after));
    assert!(!b.store.active_devices().contains(&before));
    rename(&mut a, id, "after the new identity");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(titles(&b).contains(&"after the new identity".to_owned()));
}

#[test]
fn a_rotation_prepared_but_never_sent_blocks_edits_and_is_redone() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let epoch = a.store.epoch();
    drop(EpochRotation::prepare(&a.client, &mut a.store, rotation(), None, None, stamp()).unwrap());
    reopen(&mut a);
    assert_eq!(
        a.store
            .add_item(
                a.vault,
                obsidian_model::Item::new(obsidian_model::ItemKind::Login, "blocked").unwrap()
            )
            .err(),
        Some(VaultError::RotationRequired)
    );
    assert!(sync(&mut session, &mut a).is_err());
    rotate_keys(&mut session, &mut a);
    assert!(a.store.pending_linked_epoch().unwrap().is_none());
    assert_eq!(a.store.epoch(), epoch + 1);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 1);
    let id = add_entry(&mut a, "redone@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(snapshot(&b).0.iter().any(|(item, _)| *item == id));
}

#[test]
fn a_rotation_the_server_accepted_is_completed_after_a_crash() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    add_entry(&mut a, "crashed@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    let epoch = a.store.epoch();
    let prepared =
        EpochRotation::prepare(&a.client, &mut a.store, rotation(), None, None, stamp()).unwrap();
    let sent = session
        .send(HttpRequest::from_client(prepared.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
    drop(prepared);
    reopen(&mut a);
    assert_eq!(a.store.epoch(), epoch);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 1);
    rotate_keys(&mut session, &mut a);
    assert_eq!(a.store.epoch(), epoch + 1);
    assert_eq!(user_key(&a).user_key_id(), user_key(&b).user_key_id());
    let first = snapshot(&b).0[0].0;
    rename(&mut b, first, "after the crash");
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

pub fn lose_key_change_answer(session: &mut Session<Wire<'_>>, device: &mut Device) {
    let prepared = EpochRotation::prepare(
        &device.client,
        &mut device.store,
        rotation(),
        None,
        None,
        stamp(),
    )
    .unwrap();
    let sent = session
        .send(HttpRequest::from_client(prepared.request()))
        .unwrap();
    assert_eq!(sent.status, 200);
}

#[test]
fn keys_replaced_elsewhere_after_a_lost_answer_reach_the_device_that_finishes_its_own() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let id = add_entry(&mut a, "crossed@example.com", "JBSWY3DPEHPK3PXP");
    add_entry(&mut a, "untouched@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    let epoch = a.store.epoch();
    lose_key_change_answer(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    rotate_keys(&mut session, &mut b);
    let seals = a.store.rotation_seals(&rotation()).unwrap();
    assert!(
        session
            .resume_key_rotation(&mut a.client, &mut a.store, &seals)
            .unwrap()
    );
    assert_eq!(a.store.epoch(), epoch + 2);
    assert_eq!(snapshot(&a), snapshot(&b));
    reopen(&mut a);
    rename(&mut a, id, "after both changes");
    sync(&mut session, &mut a).unwrap();
    rotate_keys(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 3);
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(titles(&b).contains(&"after both changes".to_owned()));
}

#[test]
fn a_folder_changes_only_after_the_sync_that_follows_a_lost_answer() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let (vault, shared) = (a.vault, folder(&a));
    let id = add_entry(&mut a, "filed@example.com", "JBSWY3DPEHPK3PXP");
    a.store
        .edit_item(vault, id, RecordEdit::Folder(Some(shared)))
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    let epoch = a.store.epoch();
    lose_key_change_answer(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    a.store.complete_linked_epoch(rotation()).unwrap();
    reopen(&mut a);
    assert_eq!(
        a.store.rename_folder(vault, shared, "Too early"),
        Err(VaultError::RotationRequired)
    );
    b.store
        .rename_folder(vault, shared, "Renamed there")
        .unwrap();
    sync(&mut session, &mut b).unwrap();
    rotate_keys(&mut session, &mut b);
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), epoch + 2);
    assert_eq!(snapshot(&a), snapshot(&b));
    a.store
        .rename_folder(vault, shared, "Renamed here")
        .unwrap();
    sync(&mut session, &mut a).unwrap();
    rotate_keys(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.epoch(), epoch + 3);
    assert_eq!(snapshot(&a), snapshot(&b));
    assert_eq!(snapshot(&b).1, [(shared, "Renamed here".to_owned())]);
    assert_eq!(b.store.item_folder(vault, id), Ok(Some(shared)));
}

#[test]
fn changes_made_after_a_lost_answer_merge_with_what_the_other_device_did() {
    for replaced_again in [false, true] {
        let h = Harness::sqlite();
        let (mut session, mut a, mut b) = two_devices(&h);
        let [edited, removed, renamed, _] = ["edited", "removed", "renamed", "untouched"]
            .map(|account| add_entry(&mut a, account, "JBSWY3DPEHPK3PXP"));
        sync(&mut session, &mut a).unwrap();
        let epoch = a.store.epoch();
        lose_key_change_answer(&mut session, &mut a);
        a.store.complete_linked_epoch(rotation()).unwrap();
        reopen(&mut a);
        rename(&mut a, edited, "edited here");
        add_entry(&mut a, "added-here", "JBSWY3DPEHPK3PXP");
        a.store.trash_item(a.vault, removed).unwrap();
        a.store.delete_forever(a.vault, removed).unwrap();
        sync(&mut session, &mut b).unwrap();
        rename(&mut b, renamed, "renamed there");
        sync(&mut session, &mut b).unwrap();
        if replaced_again {
            rotate_keys(&mut session, &mut b);
        }
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        assert_eq!(a.store.epoch(), epoch + 1 + u64::from(replaced_again));
        assert_eq!(snapshot(&a), snapshot(&b));
        let mut found = titles(&a);
        found.sort();
        let expected = ["added-here", "edited here", "renamed there", "untouched"];
        assert_eq!(found, expected);
        rotate_keys(&mut session, &mut a);
        sync(&mut session, &mut b).unwrap();
        assert_eq!(snapshot(&a), snapshot(&b));
    }
}

#[test]
fn a_rotation_completed_before_a_crash_needs_only_a_sync() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    sync(&mut session, &mut a).unwrap();
    let epoch = a.store.epoch();
    let prepared =
        EpochRotation::prepare(&a.client, &mut a.store, rotation(), None, None, stamp()).unwrap();
    let sent = session
        .send(HttpRequest::from_client(prepared.request()))
        .unwrap();
    prepared.accept(&a.client, &sent.body).unwrap();
    a.store.complete_linked_epoch(rotation()).unwrap();
    reopen(&mut a);
    assert_eq!(a.store.epoch(), epoch + 1);
    let seals = a.store.rotation_seals(&rotation()).unwrap();
    assert!(
        !session
            .resume_key_rotation(&mut a.client, &mut a.store, &seals)
            .unwrap()
    );
    add_entry(&mut a, "completed@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn an_edit_pushed_before_the_rotation_lands_is_carried_into_the_new_epoch() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let id = add_entry(&mut a, "contested@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let prepared =
        EpochRotation::prepare(&a.client, &mut a.store, rotation(), None, None, stamp()).unwrap();
    rename(&mut b, id, "pushed first");
    sync(&mut session, &mut b).unwrap();
    let request = HttpRequest::from_client(prepared.request());
    let sent = session.send(signed_again(&a.store, &request)).unwrap();
    assert_eq!(sent.status, 409);
    drop(prepared);
    rotate_keys(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(titles(&a).contains(&"pushed first".to_owned()));
}

#[test]
fn an_edit_made_offline_during_a_rotation_is_rebased_under_the_new_key() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let id = add_entry(&mut a, "offline@example.com", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    rename(&mut b, id, "edited offline");
    rotate_keys(&mut session, &mut a);
    session.transport.log.clear();
    session.push(&mut b.client, &mut b.store).unwrap();
    let statuses: Vec<_> = session
        .transport
        .log
        .iter()
        .map(|(_, status)| *status)
        .collect();
    assert_eq!(statuses.first(), Some(&409), "{:?}", session.transport.log);
    assert_eq!(statuses.last(), Some(&200), "{:?}", session.transport.log);
    sync(&mut session, &mut a).unwrap();
    assert_eq!(a.store.epoch(), b.store.epoch());
    assert_eq!(snapshot(&a), snapshot(&b));
    assert!(titles(&a).contains(&"edited offline".to_owned()));
}

#[test]
fn a_vault_rotated_before_its_first_link_is_uploaded_whole_and_checked() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let mut a = registered_device(&h, &mut session, &owner, |store| {
        store.rotate_keys(rotation()).unwrap();
    });
    add_entry(&mut a, "after-rotation@example.com", "JBSWY3DPEHPK3PXP");
    let rotated = folder(&a);
    for forge in [
        |body: &mut obsidian_sync::CommitWriteRequest, rotated: ItemId| {
            body.records.retain(|record| record.item != rotated);
        },
        |body: &mut obsidian_sync::CommitWriteRequest, rotated: ItemId| {
            let other = body
                .records
                .iter()
                .position(|record| record.item != rotated)
                .unwrap();
            let kept = body.records[other].clone();
            let target = body
                .records
                .iter_mut()
                .find(|record| record.item == rotated)
                .unwrap();
            target.state = kept.state;
        },
    ] {
        let response = push_forged(&mut session, &mut a, |body| forge(body, rotated));
        assert_eq!(response.status, 400);
    }
    session.push(&mut a.client, &mut a.store).unwrap();
    assert!(a.client.latest_receipt(a.vault).is_some());
    let b = pair(&mut session, &mut a);
    assert_eq!(b.store.epoch(), a.store.epoch());
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn an_accepted_emergency_grant_still_opens_after_a_linked_and_an_adopted_rotation() {
    use obsidian_account::{ACCOUNT_ID_LEN, AccountId};
    use obsidian_keys::{
        DEFAULT_WAITING_PERIOD_SECS, DirectoryEntry, EmergencyGrant, EmergencyGrantId,
        IdentityKeys, IssuerHead, Pin, VaultKey,
    };

    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let owner_keys = IdentityKeys::generate().unwrap();
    let owner = DirectoryEntry::first(AccountId([0x55; ACCOUNT_ID_LEN]), &owner_keys);
    let contact = DirectoryEntry::first(
        AccountId(a.client.state().account().0),
        &a.store.identity_keys().unwrap(),
    );
    let id = EmergencyGrantId([0x31; 16]);
    let key = VaultKey::generate(VaultId([0x44; 16]), 1).unwrap();
    let grant = EmergencyGrant::seal(
        id,
        [&key],
        DEFAULT_WAITING_PERIOD_SECS,
        IssuerHead {
            seq: 0,
            hash: [0; 32],
        },
        (&owner_keys, &Pin::trust_on_first_use(&owner).unwrap().1),
        &Pin::trust_on_first_use(&contact).unwrap().1,
    )
    .unwrap()
    .to_cbor();
    for device in [&mut a, &mut b] {
        device
            .store
            .accept_emergency_grant(id, &owner, &owner.fingerprint())
            .unwrap();
    }
    rotate_keys(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    for device in [&mut a, &mut b] {
        let current =
            DirectoryEntry::first(contact.account(), &device.store.identity_keys().unwrap());
        assert_ne!(current.fingerprint(), contact.fingerprint());
        reopen(device);
        assert!(device.store.open_emergency_grant(id, &grant).is_ok());
    }
}
