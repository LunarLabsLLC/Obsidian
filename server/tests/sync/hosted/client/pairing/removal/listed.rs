use obsidian_ffi::{DeviceJoin, DeviceView};

use super::*;

fn this(phone: &Phone) -> DeviceView {
    let mut listed = phone.store.devices().unwrap();
    listed.retain(|device| device.this_device);
    assert_eq!(listed.len(), 1);
    listed.remove(0)
}

fn sign_in_entries(phone: &Phone) -> Vec<String> {
    let listed = phone.store.devices().unwrap().into_iter();
    listed
        .filter(|device| device.sign_in_entry && device.removed_at_entry.is_none())
        .map(|device| device.device_id)
        .collect()
}

#[test]
fn the_device_list_tells_real_devices_from_the_sign_in_entry() {
    everywhere(|place| {
        let first = this(&place.phone);
        assert_eq!((first.joined_by, first.sign_in_entry), (None, false));
        let before = sign_in_entries(&place.phone);
        assert_eq!(before.len(), 1);

        let (paired, device) = place.paired();
        let own = this(&paired);
        assert_eq!(own.device_id, device);
        assert_eq!(own.joined_by, Some(DeviceJoin::Pairing));
        assert!(!own.sign_in_entry);
        assert_eq!(sign_in_entries(&paired), before);

        let fresh = place.fresh_sign_in().unwrap();
        let signed_in = this(&fresh);
        assert_eq!(signed_in.joined_by, Some(DeviceJoin::PasswordCredential));
        assert!(!signed_in.sign_in_entry);
        assert_eq!(sign_in_entries(&fresh), before);

        place.phone.store.sync_now(place.wire.clone()).unwrap();
        place.remove(&place.phone, &device).unwrap();
        let listed = place.phone.store.devices().unwrap();
        let removed: Vec<_> = listed
            .iter()
            .filter(|it| it.removed_at_entry.is_some() && !it.sign_in_entry)
            .map(|it| it.device_id.clone())
            .collect();
        assert_eq!(removed, [device]);
        let after = sign_in_entries(&place.phone);
        assert_eq!(after.len(), 1);
        assert_ne!(after, before);
        let active = listed
            .into_iter()
            .filter(|it| it.removed_at_entry.is_none());
        assert_eq!(
            active.map(|it| it.device_id).collect::<BTreeSet<_>>(),
            place.active()
        );
        assert!(!this(&place.phone).sign_in_entry);
    });
}
