use super::devices::{revoke, rotation, three_devices};
use super::kept_originals::on_both;
use super::late_pushes::refusal;
use super::*;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_vault::{DeviceId, Rotation, RotationRecovery};

pub fn set_room(h: &Harness, room: i64) {
    let update = sqlx::query(
        "UPDATE sync_accounts SET used_bytes = used_bytes + $1, quota_bytes = used_bytes + $2",
    )
    .bind((-room).max(0))
    .bind(room.max(0))
    .execute(&h.server.state.db);
    h.rt.block_on(update).unwrap();
}

fn over_quota(h: &Harness) -> i64 {
    let over = sqlx::query_scalar("SELECT used_bytes - quota_bytes FROM sync_accounts")
        .fetch_one(&h.server.state.db);
    h.rt.block_on(over).unwrap()
}

pub fn full() -> Result<(), SessionError> {
    refusal(413, &Some(SyncErrorCode::QuotaExceeded))
}

pub fn change_keys(
    session: &mut Session<Wire<'_>>,
    device: &mut Device,
    revoke: Option<DeviceId>,
) -> Result<(), SessionError> {
    let (client, store) = (&mut device.client, &mut device.store);
    let recovery = match revoke {
        Some(_) => RotationRecovery::None,
        None => RotationRecovery::New,
    };
    let rotation = Rotation {
        recovery,
        ..rotation()
    };
    session.rotate_keys(client, store, rotation, None, revoke)
}

#[test]
fn a_full_account_can_remove_a_device_but_not_only_change_its_keys() {
    on_both(|h| {
        let (mut session, mut a, mut b, _c) = three_devices(h);
        set_room(h, 0);
        assert_eq!(change_keys(&mut session, &mut b, None), full());
        assert_eq!(over_quota(h), 0);
        revoke(&mut session, &mut a, b.store.device_id());
        let over = over_quota(h);
        assert!(over > 0);
        assert!(!a.store.active_devices().contains(&b.store.device_id()));
        assert_eq!(change_keys(&mut session, &mut a, None), full());
        assert_eq!(over_quota(h), over);
    });
}

#[test]
fn removing_devices_never_goes_far_over_the_quota() {
    on_both(|h| {
        let cap = i64::try_from(MAX_KEY_CHANGE_REQUEST_LEN).unwrap();
        let (mut session, mut a, b, _c) = three_devices(h);
        let removed = Some(b.store.device_id());
        set_room(h, -cap);
        assert_eq!(change_keys(&mut session, &mut a, removed), full());
        assert_eq!(over_quota(h), cap);
        set_room(h, 100_000 - cap);
        assert_eq!(change_keys(&mut session, &mut a, removed), Ok(()));
        assert!(over_quota(h) <= cap);
    });
}

#[test]
fn an_account_over_its_quota_can_always_free_space() {
    on_both(|h| {
        let (mut session, mut a, mut b) = two_devices(h);
        let (client, store) = (&mut a.client, &mut a.store);
        let work = session.create_vault(client, store, "Work").unwrap();
        a.vault = work;
        let item = add_entry(&mut a, "first", &"A".repeat(128));
        sync(&mut session, &mut a).unwrap();
        set_room(h, -50_000);
        let used = over_quota(h);
        a.store.trash_item(work, item).unwrap();
        a.store.delete_forever(work, item).unwrap();
        sync(&mut session, &mut a).unwrap();
        assert!(over_quota(h) < used);
        let used = over_quota(h);
        let (client, store) = (&mut a.client, &mut a.store);
        session.delete_vault(client, store, work, false).unwrap();
        assert!(over_quota(h) < used);
        assert!(over_quota(h) > 0);
        sync(&mut session, &mut b).unwrap();
    });
}

#[test]
fn a_huge_quota_still_allows_a_removal() {
    on_both(|h| {
        let (mut session, mut a, b, c) = three_devices(h);
        for (removed, quota) in [(b, i64::MAX - 20_000_000), (c, i64::MAX)] {
            let update = sqlx::query("UPDATE sync_accounts SET quota_bytes = $1")
                .bind(quota)
                .execute(&h.server.state.db);
            h.rt.block_on(update).unwrap();
            let removed = Some(removed.store.device_id());
            for change in [None, removed] {
                assert_eq!(change_keys(&mut session, &mut a, change), Ok(()), "{quota}");
            }
        }
    });
}
