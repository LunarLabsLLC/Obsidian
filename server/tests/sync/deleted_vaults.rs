use super::crossing_changes::everything;
use super::devices::{rotation, three_devices};
use super::first_uploads::on_each;
use super::kept_originals::on_both;
use super::*;
use obsidian_sync::RegistryResponse;
use obsidian_vault::{DeviceId, Rotation, RotationRecovery};

const SECRET: &str = "JBSWY3DPEHPK3PXP";

#[derive(Clone, Copy, Debug)]
enum Step {
    Delete(usize, bool),
    ChangeKeys,
    ChangeIdentity,
    Remove,
    Create,
}

use Step::{ChangeIdentity, ChangeKeys, Create, Delete, Remove};

fn act(
    session: &mut Session<Wire<'_>>,
    a: &mut Device,
    vaults: &[VaultId],
    other: DeviceId,
    step: Step,
) {
    let (client, store) = (&mut a.client, &mut a.store);
    let change = |recovery| Rotation {
        recovery,
        ..rotation()
    };
    match step {
        Delete(vault, into_trash) => session.delete_vault(client, store, vaults[vault], into_trash),
        ChangeKeys => session.rotate_keys(client, store, change(RotationRecovery::New), None, None),
        ChangeIdentity => session.rotate_identity(client, store, credential(), None),
        Remove => session.rotate_keys(client, store, rotation(), None, Some(other)),
        Create => session.create_vault(client, store, "Work").map(drop),
    }
    .unwrap();
}

fn in_vault(device: &mut Device, vault: VaultId, title: &str) -> ItemId {
    let home = std::mem::replace(&mut device.vault, vault);
    let item = add_entry(device, title, SECRET);
    device.vault = home;
    item
}

fn titles(device: &Device, vault: VaultId) -> Vec<(String, bool)> {
    let live = device.store.items(vault).unwrap();
    let live = live
        .iter()
        .map(|(_, record)| (record.item().title().to_owned(), false));
    let trash = device.store.trash();
    let trash = trash.iter().filter(|(home, _)| *home == vault);
    let trash = trash.map(|(home, item)| {
        let record = device.store.item(*home, *item).unwrap();
        (record.item().title().to_owned(), true)
    });
    let mut titles: Vec<_> = live.chain(trash).collect();
    titles.sort();
    titles
}

fn away(h: &Harness, steps: &[Step]) {
    let (mut session, mut a, b, mut c) = three_devices(h);
    let mut vaults = Vec::new();
    for name in ["First", "Second", "Kept"] {
        let (client, store) = (&mut a.client, &mut a.store);
        vaults.push(session.create_vault(client, store, name).unwrap());
    }
    let stored: Vec<ItemId> = vaults
        .iter()
        .map(|vault| in_vault(&mut a, *vault, "stored"))
        .collect();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut c).unwrap();
    for (vault, item) in vaults.iter().zip(&stored) {
        in_vault(&mut c, *vault, "written-while-away");
        let edit = RecordEdit::Tags(vec!["away".to_owned()]);
        c.store.edit_item(*vault, *item, edit).unwrap();
    }
    let personal = c.vault;
    in_vault(&mut c, personal, "written-at-home");

    for step in steps {
        act(&mut session, &mut a, &vaults, b.store.device_id(), *step);
    }
    sync(&mut session, &mut c).unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut c).unwrap();

    assert_eq!(everything(&a), everything(&c), "{steps:?}");
    let home = titles(&c, personal);
    let holds = |title: &str, trashed: bool| {
        let wanted = (title.to_owned(), trashed);
        home.iter().filter(|held| **held == wanted).count()
    };
    let deleted: Vec<_> = steps
        .iter()
        .filter_map(|step| match step {
            Delete(vault, into_trash) => Some((*vault, *into_trash)),
            _ => None,
        })
        .collect();
    let trashed = deleted.iter().filter(|(_, into_trash)| *into_trash).count();
    assert_eq!(holds("written-at-home", false), 1, "{steps:?}");
    assert_eq!(
        holds("written-while-away", false),
        deleted.len(),
        "{steps:?}"
    );
    assert_eq!(holds("stored", true), trashed, "{steps:?}");
    assert_eq!(
        holds("stored", false),
        2 * deleted.len() - trashed,
        "{steps:?}"
    );
    for (place, vault) in vaults.iter().enumerate() {
        if deleted.iter().any(|(gone, _)| *gone == place) {
            assert!(c.store.vault(*vault).is_none(), "{steps:?}");
            continue;
        }
        let kept = c.store.item(*vault, stored[place]).unwrap();
        assert_eq!(kept.tags(), ["away"], "{steps:?}");
        let written = ("written-while-away".to_owned(), false);
        assert!(titles(&c, *vault).contains(&written), "{steps:?}");
    }
}

#[test]
fn a_device_that_was_away_while_vaults_were_deleted_and_keys_changed_syncs_again() {
    let orders: [&[Step]; 10] = [
        &[Delete(0, false), ChangeKeys],
        &[Delete(0, true), ChangeKeys],
        &[Delete(0, false), Remove],
        &[Delete(0, false), ChangeIdentity],
        &[ChangeKeys, Delete(0, false)],
        &[Remove, Delete(0, true)],
        &[Delete(0, false), Delete(1, true), Remove],
        &[Delete(0, false), ChangeKeys, Delete(1, false), Remove],
        &[Delete(0, false), Create, ChangeIdentity, ChangeKeys],
        &[
            Remove,
            Delete(0, false),
            ChangeKeys,
            Delete(1, true),
            ChangeIdentity,
        ],
    ];
    on_each(&orders, away);
}

#[test]
fn the_deletion_and_the_key_change_may_arrive_on_different_pages() {
    on_both(|h| {
        let (mut session, mut a, b, mut c) = three_devices(h);
        let client = (&mut a.client, &mut a.store);
        let work = session.create_vault(client.0, client.1, "Work").unwrap();
        for size in 1..6 {
            let (client, store) = (&mut a.client, &mut a.store);
            let next = session.create_vault(client, store, "Next").unwrap();
            sync(&mut session, &mut c).unwrap();
            in_vault(&mut c, next, "written-while-away");
            let vaults = [next, work];
            for step in [Delete(0, false), ChangeKeys] {
                act(&mut session, &mut a, &vaults, b.store.device_id(), step);
            }
            session.transport.tamper = Some(Box::new(move |request, mut response| {
                if request.url.contains("/v1/registry?after=") {
                    let mut page = RegistryResponse::from_cbor(&response.body).unwrap();
                    page.entries.truncate(size);
                    response.body = page.to_cbor().unwrap();
                }
                response
            }));
            sync(&mut session, &mut c).unwrap();
            session.transport.tamper = None;
            sync(&mut session, &mut a).unwrap();
            assert_eq!(everything(&a), everything(&c), "{size}");
            assert!(c.store.vault(next).is_none());
            let personal = c.vault;
            let written = ("written-while-away".to_owned(), false);
            let held = titles(&c, personal);
            assert_eq!(held.iter().filter(|held| **held == written).count(), size);
        }
    });
}

#[test]
fn a_server_that_hides_the_deletion_is_still_refused() {
    on_both(|h| {
        let (mut session, mut a, b, mut c) = three_devices(h);
        let (client, store) = (&mut a.client, &mut a.store);
        let work = session.create_vault(client, store, "Work").unwrap();
        sync(&mut session, &mut c).unwrap();
        for step in [Delete(0, false), ChangeKeys] {
            act(&mut session, &mut a, &[work], b.store.device_id(), step);
        }
        let before = everything(&c);
        session.transport.tamper = Some(Box::new(|request, mut response| {
            if request.url.contains("/v1/registry?after=") {
                let mut page = RegistryResponse::from_cbor(&response.body).unwrap();
                page.entries.remove(0);
                response.body = page.to_cbor().unwrap();
            }
            response
        }));
        let refused = sync(&mut session, &mut c);
        assert_eq!(
            refused,
            Err(SessionError::Sync(SyncError::Vault(VaultError::Tampered)))
        );
        assert_eq!(everything(&c), before);
        session.transport.tamper = None;
        sync(&mut session, &mut c).unwrap();
        assert!(c.store.vault(work).is_none());
    });
}

#[test]
fn an_own_key_change_waiting_since_before_the_deletion_does_not_stop_the_sync() {
    on_both(|h| {
        let (mut session, mut a, b, mut c) = three_devices(h);
        let (client, store) = (&mut a.client, &mut a.store);
        let work = session.create_vault(client, store, "Work").unwrap();
        sync(&mut session, &mut c).unwrap();
        let removed = b.store.device_id();
        session.transport.intercept = Some(Box::new(|request| {
            request.url.ends_with("/v1/epochs").then(|| HttpResponse {
                status: 504,
                body: Vec::new(),
            })
        }));
        let (client, store) = (&mut c.client, &mut c.store);
        session
            .rotate_keys(client, store, rotation(), None, Some(removed))
            .unwrap_err();
        assert!(c.store.pending_linked_epoch().unwrap().is_some());
        session.transport.intercept = None;
        for step in [Delete(0, false), ChangeKeys] {
            act(&mut session, &mut a, &[work], removed, step);
        }
        act(&mut session, &mut c, &[work], removed, Remove);
        assert!(!c.store.active_devices().contains(&removed));
        assert!(c.store.vault(work).is_none());
        let personal = c.vault;
        in_vault(&mut c, personal, "after");
        sync(&mut session, &mut c).unwrap();
        sync(&mut session, &mut a).unwrap();
        assert_eq!(everything(&a), everything(&c));
    });
}
