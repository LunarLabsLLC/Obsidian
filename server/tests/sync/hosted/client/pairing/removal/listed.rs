use obsidian_ffi::{DeviceJoin, DeviceView};
use obsidian_sync::SignInSetup;

use super::super::check::Paired;
use super::replaced::device_of;
use super::*;

pub(super) fn this(phone: &Phone) -> DeviceView {
    let mut listed = phone.store.devices().unwrap();
    listed.retain(|device| device.this_device);
    assert_eq!(listed.len(), 1);
    listed.remove(0)
}

pub(super) fn entry(phone: &Phone, device: &str) -> Option<DeviceView> {
    let mut listed = phone.store.devices().unwrap().into_iter();
    listed.find(|entry| entry.device_id == device)
}

fn active(phone: &Phone) -> BTreeSet<String> {
    let listed = phone.store.devices().unwrap().into_iter();
    listed
        .filter(|entry| entry.removed_at_entry.is_none())
        .map(|entry| entry.device_id)
        .collect()
}

#[test]
fn the_device_list_holds_every_entry_of_the_account() {
    everywhere(|place| {
        let first = this(&place.phone);
        assert_eq!(first.joined_by, None);
        let sign_in = device_of(&place.stored_identity());
        assert_eq!(
            active(&place.phone),
            [first.device_id, sign_in.clone()].into()
        );

        let (paired, device) = place.paired();
        let own = this(&paired);
        assert_eq!(own.device_id, device);
        assert_eq!(own.joined_by, Some(DeviceJoin::Pairing));

        let fresh = place.fresh_sign_in().unwrap();
        assert_eq!(this(&fresh).joined_by, Some(DeviceJoin::PasswordCredential));
        assert_eq!(active(&fresh), place.active());

        place.phone.store.sync_now(place.wire.clone()).unwrap();
        place.remove(&place.phone, &device).unwrap();
        assert_eq!(active(&place.phone), place.active());
        for removed in [device, sign_in] {
            let removed = entry(&place.phone, &removed).unwrap();
            assert!(removed.removed_at_entry > Some(removed.added_at_entry));
        }
    });
}

#[test]
fn an_entry_a_stolen_phone_adds_is_listed_until_it_is_removed() {
    everywhere(|place| {
        let (stolen, device) = place.paired();
        let known = active(&place.phone);
        stolen.store.lock();
        let store = place.opened(&stolen);
        let client = Client::open(&store).unwrap();
        let secret_key = place.secret_key();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
        };
        let setup =
            SignInSetup::prepare(&client, &store, Unlock::Account(credential), stamp()).unwrap();
        let answer = Session::new(Raw(place.wire.clone()))
            .send(HttpRequest::from_client(setup.request()))
            .unwrap();
        assert_eq!(answer.status, 200);

        place.phone.store.sync_now(place.wire.clone()).unwrap();
        let listed = active(&place.phone);
        let added: Vec<_> = listed.difference(&known).cloned().collect();
        let [added] = added.as_slice() else {
            panic!("{added:?}");
        };
        place.remove(&place.phone, &device).unwrap();
        let left = entry(&place.phone, added).unwrap();
        assert_eq!(left.joined_by, Some(DeviceJoin::PasswordCredential));
        assert_eq!(left.removed_at_entry, None);
        assert_eq!(active(&place.phone), place.active());

        place.remove(&place.phone, added).unwrap();
        assert!(!place.is_active(added));
        assert_eq!(active(&place.phone), place.active());
    });
}

fn a_stolen_phone_continues_as(planting: bool, joined: DeviceJoin) {
    everywhere(|place| {
        let stolen = Paired::new(place);
        let own = (DeviceId(*stolen.qr.pairing_id()), &stolen.key);
        let (genuine, mut state) = place.sign_in_state();
        let planted = planting.then(|| place.adds(&state, own));
        if planting {
            (_, state) = place.sign_in_state();
        }
        let taken = match &planted {
            Some((device, key)) => (*device, key),
            None => (genuine.device(), genuine.signing_key()),
        };
        place.takes_over(&state, Vec::new(), own, taken);
        let phone = &place.phone;
        phone
            .store
            .unlock(place.credential(MASTER_PASSWORD))
            .unwrap();
        phone.store.sync_now(place.wire.clone()).unwrap();

        assert_eq!(entry(phone, &HEXLOWER.encode(&own.0.0)), None);
        let taken = HEXLOWER.encode(&taken.0.0);
        let listed = entry(phone, &taken).unwrap();
        assert_eq!(listed.joined_by, Some(joined));
        assert_eq!(listed.removed_at_entry, None);
        assert_eq!(active(phone), place.active());

        place.remove(phone, &taken).unwrap();
        assert!(!place.is_active(&taken));
        assert_eq!(active(phone), place.active());
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_stolen_phone_that_continues_as_an_entry_it_added_stays_listed_as_paired() {
    a_stolen_phone_continues_as(true, DeviceJoin::Pairing);
}

#[test]
fn a_stolen_phone_that_continues_as_the_sign_in_entry_leaves_that_entry_listed() {
    a_stolen_phone_continues_as(false, DeviceJoin::PasswordCredential);
}
