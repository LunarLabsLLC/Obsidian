mod support;

use obsidian_crypto::CryptoError;
use obsidian_keys::{
    ItemKey, ItemRecord, KeyError, MembershipChange, MembershipLog, RekeyJob, Role, Rotation,
    ShareGrant, VaultKey, WrappedItemKey,
};
use obsidian_model::{ItemId, VaultId};
use support::{HEAD, Person, VAULT, item_id, login, same, shared_log};

struct Stored {
    id: ItemId,
    version: u64,
    wrapped: WrappedItemKey,
    record: ItemRecord,
}

fn store(vault_key: &VaultKey, count: u8) -> Vec<Stored> {
    (1..=count)
        .map(|byte| {
            let key = ItemKey::generate().unwrap();
            Stored {
                id: item_id(byte),
                version: 1,
                wrapped: vault_key.wrap_item_key(item_id(byte), &key).unwrap(),
                record: key
                    .seal_item(VAULT, item_id(byte), 1, &login(&format!("Item {byte}")))
                    .unwrap(),
            }
        })
        .collect()
}

#[test]
fn a_revocation_keeps_an_anchored_log_verifiable_for_the_remaining_members() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let alice_id = alice.verified();
    let manager = (&alice.keys, &alice_id);
    let (mut log, genesis) = MembershipLog::genesis_at(VAULT, 1, manager, HEAD).unwrap();
    let add = MembershipChange::Add {
        member: bob.account,
        role: Role::View,
    };
    let mut entries = vec![genesis, log.issue_at(add, manager, HEAD).unwrap()];
    let current = VaultKey::generate(VAULT, 1).unwrap();
    let rotation =
        Rotation::revoke(&mut log, &current, &[bob.account], &[], manager, HEAD, []).unwrap();
    entries.extend(rotation.entries);
    let verified = MembershipLog::verify_with_heads(&entries, None, |account, head| {
        (account == alice.account && head == HEAD).then(|| alice_id.clone())
    })
    .unwrap();
    assert_eq!(verified, log);
    assert_eq!((verified.epoch(), verified.role(bob.account)), (2, None));
}

#[test]
fn revoking_a_member_rotates_the_vault_key_and_reseals_it_to_the_remaining_members() {
    let (alice, bob, carol) = (Person::new(1), Person::new(2), Person::new(3));
    let current = VaultKey::generate(VAULT, 1).unwrap();
    let mut log = shared_log(&alice, 1, &[(&bob, Role::Edit), (&carol, Role::View)]);
    let rotation = Rotation::revoke(
        &mut log,
        &current,
        &[carol.account],
        &[bob.verified()],
        (&alice.keys, &alice.verified()),
        HEAD,
        [item_id(1)],
    )
    .unwrap();
    assert_eq!((rotation.key.vault(), rotation.key.epoch()), (VAULT, 2));
    assert_eq!(rotation.grants.len(), 1);
    let grant = ShareGrant::from_cbor(&rotation.grants[0].to_cbor()).unwrap();
    assert_eq!(grant.epoch(), 2);
    assert_eq!((log.epoch(), log.role(carol.account)), (2, None));
    let (bob_key, _) = grant
        .open_at(
            (&bob.keys, &bob.verified()),
            &alice.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    let probe = ItemKey::generate().unwrap();
    let wrapped = rotation.key.wrap_item_key(item_id(1), &probe).unwrap();
    assert!(bob_key.open_item_key(&wrapped, item_id(1)).is_ok());
    assert_eq!(
        grant
            .open_at(
                (&carol.keys, &carol.verified()),
                &alice.verified(),
                &log,
                &log.head()
            )
            .err(),
        Some(KeyError::WrongRecipient)
    );
    assert_eq!(
        Rotation::revoke(
            &mut shared_log(&alice, 1, &[(&bob, Role::View)]),
            &current,
            &[bob.account],
            &[bob.verified()],
            (&alice.keys, &alice.verified()),
            HEAD,
            [],
        )
        .err(),
        Some(KeyError::InvalidMembership)
    );
}

#[test]
fn a_removed_member_cannot_open_items_rekeyed_or_written_after_rotation() {
    let (alice, carol) = (Person::new(1), Person::new(3));
    let current = VaultKey::generate(VAULT, 1).unwrap();
    let carol_grant = ShareGrant::seal(
        &current,
        Role::Edit,
        (&alice.keys, &alice.verified()),
        &carol.verified(),
    )
    .unwrap();
    let mut log = shared_log(&alice, 1, &[(&carol, Role::Edit)]);
    let (carol_old_key, _) = carol_grant
        .open_at(
            (&carol.keys, &carol.verified()),
            &alice.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    let items = store(&current, 2);
    let carol_old_item_key = carol_old_key
        .open_item_key(&items[0].wrapped, items[0].id)
        .unwrap();
    let mut rotation = Rotation::revoke(
        &mut log,
        &current,
        &[carol.account],
        &[],
        (&alice.keys, &alice.verified()),
        HEAD,
        items.iter().map(|stored| stored.id),
    )
    .unwrap();
    let rekeyed = rotation
        .job
        .rekey(
            &current,
            &rotation.key,
            items[0].id,
            items[0].version,
            &items[0].wrapped,
            &items[0].record,
        )
        .unwrap();
    assert_eq!(rekeyed.version, 2);
    assert_eq!(
        carol_old_key
            .open_item_key(&rekeyed.wrapped_key, items[0].id)
            .err(),
        Some(KeyError::WrongKey)
    );
    assert_eq!(
        carol_old_item_key
            .open(&rekeyed.record, VAULT, items[0].id, rekeyed.version)
            .err(),
        Some(KeyError::Crypto(CryptoError::Decrypt))
    );
    let new_key = ItemKey::generate().unwrap();
    let new_wrapped = rotation.key.wrap_item_key(item_id(7), &new_key).unwrap();
    assert_eq!(
        carol_old_key.open_item_key(&new_wrapped, item_id(7)).err(),
        Some(KeyError::WrongKey)
    );
    let alice_copy = rotation
        .key
        .open_item_key(&rekeyed.wrapped_key, items[0].id)
        .unwrap()
        .open_item(&rekeyed.record, VAULT, items[0].id, rekeyed.version)
        .unwrap();
    assert!(same(&alice_copy, &login("Item 1")));
}

#[test]
fn a_removed_member_keeps_what_it_already_synced() {
    let (alice, carol) = (Person::new(1), Person::new(3));
    let current = VaultKey::generate(VAULT, 1).unwrap();
    let grant = ShareGrant::seal(
        &current,
        Role::View,
        (&alice.keys, &alice.verified()),
        &carol.verified(),
    )
    .unwrap();
    let mut log = shared_log(&alice, 1, &[(&carol, Role::View)]);
    let (carol_key, _) = grant
        .open_at(
            (&carol.keys, &carol.verified()),
            &alice.verified(),
            &log,
            &log.head(),
        )
        .unwrap();
    let items = store(&current, 1);
    let _rotation = Rotation::revoke(
        &mut log,
        &current,
        &[carol.account],
        &[],
        (&alice.keys, &alice.verified()),
        HEAD,
        [items[0].id],
    )
    .unwrap();
    let kept = carol_key
        .open_item_key(&items[0].wrapped, items[0].id)
        .unwrap()
        .open_item(&items[0].record, VAULT, items[0].id, 1)
        .unwrap();
    assert!(same(&kept, &login("Item 1")));
}

#[test]
fn the_rekey_job_tracks_progress_until_every_item_is_done() {
    let (alice, carol) = (Person::new(1), Person::new(3));
    let current = VaultKey::generate(VAULT, 4).unwrap();
    let items = store(&current, 3);
    let mut rotation = Rotation::revoke(
        &mut shared_log(&alice, 4, &[(&carol, Role::View)]),
        &current,
        &[carol.account],
        &[],
        (&alice.keys, &alice.verified()),
        HEAD,
        items.iter().map(|stored| stored.id).chain([item_id(9)]),
    )
    .unwrap();
    assert_eq!(rotation.job.progress(), (0, 4));
    assert_eq!((rotation.job.from_epoch(), rotation.job.to_epoch()), (4, 5));
    let first = &items[0];
    rotation
        .job
        .rekey(
            &current,
            &rotation.key,
            first.id,
            1,
            &first.wrapped,
            &first.record,
        )
        .unwrap();
    assert_eq!(
        rotation
            .job
            .rekey(
                &current,
                &rotation.key,
                first.id,
                1,
                &first.wrapped,
                &first.record
            )
            .err(),
        Some(KeyError::NotPending)
    );
    assert_eq!(
        rotation
            .job
            .rekey(
                &rotation.key,
                &current,
                items[1].id,
                1,
                &items[1].wrapped,
                &items[1].record
            )
            .err(),
        Some(KeyError::WrongKey)
    );
    let mut resumed = RekeyJob::from_cbor(&rotation.job.to_cbor()).unwrap();
    assert_eq!(resumed, rotation.job);
    assert_eq!(resumed.progress(), (1, 4));
    assert!(resumed.forget(item_id(9)));
    for stored in &items[1..] {
        resumed
            .rekey(
                &current,
                &rotation.key,
                stored.id,
                stored.version,
                &stored.wrapped,
                &stored.record,
            )
            .unwrap();
    }
    assert!(resumed.is_complete());
    assert_eq!(resumed.progress(), (3, 3));
    assert_eq!(resumed.pending().count(), 0);
}

#[test]
fn a_tampered_rekey_job_is_refused_and_moves_no_item() {
    let current = VaultKey::generate(VAULT, 1).unwrap();
    let next = VaultKey::generate(VAULT, 2).unwrap();
    let items = store(&current, 2);
    let [first, second] = &items[..] else {
        unreachable!()
    };
    let rekey = |job: RekeyJob, stored: &Stored| {
        let mut job = RekeyJob::from_cbor(&job.to_cbor())?;
        let before = job.clone();
        let result = job.rekey(
            &current,
            &next,
            stored.id,
            stored.version,
            &stored.wrapped,
            &stored.record,
        );
        if result.is_err() {
            assert_eq!(job, before);
        }
        result.map(|rekeyed| Stored {
            id: stored.id,
            version: rekeyed.version,
            wrapped: rekeyed.wrapped_key,
            record: rekeyed.record,
        })
    };
    let job = |vault, from, to, item| RekeyJob::new(vault, from, to, [item]);
    let moved = rekey(job(VAULT, 1, 2, first.id), first).unwrap();

    let wrong = Some(KeyError::WrongKey);
    for tampered in [
        job(VaultId([0x52; 16]), 1, 2, first.id),
        job(VAULT, 0, 2, first.id),
        job(VAULT, 1, 3, first.id),
    ] {
        assert_eq!(rekey(tampered, first).err(), wrong);
    }
    assert_eq!(rekey(job(VAULT, 1, 2, moved.id), &moved).err(), wrong);
    for (from, to) in [(1, 1), (2, 1)] {
        assert_eq!(
            rekey(job(VAULT, from, to, first.id), first).err(),
            Some(KeyError::Malformed)
        );
    }
    assert_eq!(
        rekey(job(VAULT, 1, 2, second.id), first).err(),
        Some(KeyError::NotPending)
    );
    let swapped = Stored {
        id: second.id,
        version: first.version,
        wrapped: WrappedItemKey::from_cbor(&first.wrapped.to_cbor()).unwrap(),
        record: ItemRecord::from_cbor(&first.record.to_cbor()).unwrap(),
    };
    assert!(rekey(job(VAULT, 1, 2, second.id), &swapped).is_err());
}
