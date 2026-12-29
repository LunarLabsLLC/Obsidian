use super::devices::{revoke, three_devices};
use super::epochs::reopen;
use super::*;
use obsidian_vault::{DeviceId, DeviceLabel};

fn label(name: &str) -> DeviceLabel {
    DeviceLabel {
        name: Some(name.to_owned()),
        added_on: Some("2019-03-04".to_owned()),
    }
}

fn names_reach_every_device_but_not_the_server(h: &Harness) {
    let (mut session, mut a, mut b, mut c) = three_devices(h);
    let first: [DeviceId; 3] = [&a, &b, &c].map(|device| device.store.device_id());
    let names = ["Kestrel desk", "Kestrel phone", "Kestrel tablet"].map(label);
    for (device, name) in [&mut a, &mut b].into_iter().zip(&names) {
        let this = device.store.device_id();
        device.store.set_device_label(this, name).unwrap();
    }
    a.store.set_device_label(first[2], &names[2]).unwrap();
    sync(&mut session, &mut a).unwrap();
    for device in [&mut b, &mut c, &mut a] {
        sync(&mut session, device).unwrap();
    }
    let shown = |device: &Device| first.map(|id| device.store.device_label(id));
    for device in [&a, &b, &c] {
        assert_eq!(shown(device), names);
    }

    let renamed = label("Kestrel laptop");
    b.store.set_device_label(first[0], &renamed).unwrap();
    revoke(&mut session, &mut a, first[2]);
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    let expected = [renamed.clone(), names[1].clone(), names[2].clone()];
    for device in [&mut a, &mut b] {
        reopen(device);
        assert_eq!(shown(device), expected);
        let listed = device.store.devices().into_iter();
        let mut removed = listed.filter(|listed| listed.revoked.is_some());
        let removed = removed.next().unwrap().device;
        assert_eq!(device.store.device_label(removed), names[2]);
    }
    let newest = label("Kestrel tower");
    a.store.set_device_label(first[0], &newest).unwrap();
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(b.store.device_label(a.store.device_id()), newest);
    let keys = first.map(|id| format!("device.{}", data_encoding::HEXLOWER.encode(&id.0)));
    assert_no_plaintext(h, &["Kestrel", "2019-03-04", &keys[0], &keys[1], &keys[2]]);
}

#[test]
fn devices_that_run_out_of_room_agree_and_keep_the_account_name() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, _) = three_devices(&h);
    for _ in 0..25 {
        pair(&mut session, &mut a);
        let db = &h.server.state.db;
        h.rt.block_on(sqlx::query("DELETE FROM rate_windows").execute(db))
            .unwrap();
    }
    let full = |name: &str| label(&format!("{name:x<64}"));
    let ids = a.store.active_devices();
    assert_eq!(ids.len(), 28);
    let account = "n".repeat(256);
    for round in ["one", "two"] {
        a.store.set_account_name(None).unwrap();
        for id in &ids[2..] {
            a.store.set_device_label(*id, &full(round)).unwrap();
        }
        for id in &ids[..2] {
            a.store
                .set_device_label(*id, &DeviceLabel::default())
                .unwrap();
        }
        for device in [&mut a, &mut b] {
            sync(&mut session, device).unwrap();
        }
        a.store.set_device_label(ids[0], &full("first")).unwrap();
        a.store.set_account_name(Some(&account)).unwrap();
        b.store.set_device_label(ids[1], &full("second")).unwrap();
        for _ in 0..2 {
            for device in [&mut a, &mut b] {
                sync(&mut session, device).unwrap();
            }
        }
        let view = |device: &Device| {
            let state = device.store.sync_state().unwrap();
            let names: Vec<_> = ids
                .iter()
                .map(|id| device.store.device_label(*id))
                .collect();
            (state.vault_head(device.vault).unwrap().0, names)
        };
        let agreed = view(&a);
        assert_eq!(agreed, view(&b));
        let named = agreed.1.iter().filter(|label| label.name.is_some()).count();
        assert_eq!(named, 27);
        for device in [&mut a, &mut b] {
            sync(&mut session, device).unwrap();
            assert_eq!(view(device), agreed);
            assert_eq!(device.store.account_name(), Some(account.as_str()));
        }
        std::mem::swap(&mut a, &mut b);
    }
}

#[test]
fn device_names_reach_every_device_but_not_the_server_on_sqlite() {
    names_reach_every_device_but_not_the_server(&Harness::sqlite());
}

#[test]
fn device_names_reach_every_device_but_not_the_server_on_postgres() {
    if let Some(h) = Harness::postgres() {
        names_reach_every_device_but_not_the_server(&h);
    }
}
