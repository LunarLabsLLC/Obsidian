use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;

use super::*;

const FULL: ObsidianError = ObsidianError::SyncHttp { status: 413 };

impl Place {
    fn set_room(&self, room: i64) {
        self.rest();
        crate::full_accounts::set_room(&self.h, room);
    }

    fn vault(&self, phone: &Phone, name: &str) -> Result<String, ObsidianError> {
        phone
            .store
            .create_vault(name.to_owned(), Some(self.wire.clone()))
    }
}

#[test]
fn a_device_is_removed_from_a_full_account_after_a_refused_vault() {
    everywhere(|place| {
        place.item(&place.phone, "before");
        let (_, device) = place.paired();
        let (kept, _) = place.paired();
        place.set_room(0);
        assert_eq!(place.vault(&place.phone, "Work").err(), Some(FULL));
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));
        assert_eq!(place.titles(&kept), ["before"]);

        place.set_room(1_000_000);
        place.vault(&place.phone, "Work").unwrap();
        place.item(&place.phone, "after");
        assert_eq!(place.titles(&kept), ["after", "before"]);
        assert_eq!(kept.vault_ids(), place.phone.vault_ids());
        let fresh = place.fresh_sign_in().unwrap();
        assert_eq!(place.titles(&fresh), ["after", "before"]);
    });
}

#[test]
fn a_removal_the_server_refuses_as_full_leaves_the_device_usable() {
    for older in [false, true] {
        on(older, |place| {
            place.item(&place.phone, "before");
            let work = place.vault(&place.phone, "Work").unwrap();
            let (_, device) = place.paired();
            place.set_room(-i64::try_from(MAX_KEY_CHANGE_REQUEST_LEN).unwrap());
            let store = &place.phone.store;
            for _ in 0..2 {
                let refused = place.remove(&place.phone, &device);
                assert_eq!(refused.err(), Some(FULL));
                let unfinished = store.unfinished_device_removal();
                assert_eq!(unfinished, Ok(Some(device.clone())));
                assert_eq!(store.dismiss_unfinished_device_removal(), Ok(()));
                assert_eq!(place.titles(&place.phone), ["before"]);
            }
            let deleted = store.delete_vault(work, false, Some(place.wire.clone()));
            assert_eq!(deleted, Ok(()));
            place.set_room(1_000_000);
            place.remove(&place.phone, &device).unwrap();
            assert!(!place.is_active(&device));
            place.item(&place.phone, "after");
        });
    }
}

#[test]
fn a_removal_on_a_full_account_survives_closing_the_app() {
    everywhere(|place| {
        for reached in [false, true] {
            let (_, device) = place.paired();
            place.set_room(0);
            let stopped = place.stopped_at(KEYS_AT_ONCE, reached);
            assert!(place.remove_over(&place.phone, &device, stopped).is_err());
            let phone = place.restarted();
            place.remove(&phone, &device).unwrap();
            assert!(!place.is_active(&device));
            assert_eq!(phone.store.unfinished_device_removal(), Ok(None));
            phone.store.lock();
            place
                .phone
                .store
                .unlock(place.credential(MASTER_PASSWORD))
                .unwrap();
            place.set_room(1_000_000);
            place.item(&place.phone, "after");
        }
    });
}

#[test]
fn a_refused_device_unlock_change_on_a_full_account_leaves_the_device_usable() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let store = &place.phone.store;
        let key = hardware();
        let mut saved = Vec::new();
        for on in [false, true] {
            let change = || match on {
                true => place.turn_off(MASTER_PASSWORD, place.wire.clone()),
                false => place.turn_on(&key, MASTER_PASSWORD, place.wire.clone()),
            };
            for reopened in [false, true] {
                place.set_room(0);
                assert_eq!(change(), Err(FULL));
                assert_eq!(place.wire.paths().last().unwrap(), REGISTRY);
                if reopened {
                    store.lock();
                    store.unlock(place.credential(MASTER_PASSWORD)).unwrap();
                }
                let title = format!("{on} {reopened}");
                assert_eq!(save(&place.phone, &title), Ok(()), "{title}");
                assert_eq!(store.unlock_methods().unwrap().device_key, on);
                saved.push(title);
                place.set_room(1_000_000);
                assert_eq!(place.titles(&place.phone), saved);
                assert_eq!(place.titles(&other), saved);
            }
            change().unwrap();
            assert_eq!(store.unlock_methods().unwrap().device_key, !on);
        }
        assert_eq!(place.added(), 1);
    });
}

#[test]
fn an_unanswered_device_unlock_change_is_finished_on_a_full_account() {
    everywhere(|place| {
        let store = &place.phone.store;
        for reached in [false, true] {
            let held = Held::default();
            let holding = Arc::clone(&held);
            let wire = place.between(move |wire, request| {
                if path(wire, &request) != REGISTRY || !matches!(request.method, SyncMethod::Post) {
                    return wire.send(request);
                }
                *holding.lock().unwrap() = Some(request);
                Err(SyncTransportError::Failed)
            });
            let key = hardware();
            let turn_on = |wire| place.turn_on(&key, MASTER_PASSWORD, wire);
            assert_eq!(turn_on(wire), Err(ObsidianError::SyncTransport));
            if reached {
                assert_eq!(place.arrives(&held), 200);
            }
            place.set_room(0);
            if !reached {
                assert_eq!(turn_on(place.wire.clone()), Err(FULL));
                place.set_room(1_000_000);
                assert_eq!(place.arrives(&held), 200);
                place.set_room(0);
            }
            store.unlock(place.credential(MASTER_PASSWORD)).unwrap();
            turn_on(place.wire.clone()).unwrap();
            place.set_room(1_000_000);
            place.item(&place.phone, "after");
            store.lock();
            let key = DeviceKey::Wrapping { key };
            store.unlock(Credential::Device { key }).unwrap();
            place.item(&place.phone, "after");
            place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
            assert_eq!(place.added(), 0);
        }
    });
}
