use super::*;

fn a_removal_finishes_after_the_device_key_is_lost(older: bool) {
    on(older, |place| {
        let store = &place.phone.store;
        let answered = !place.hosted;
        let mut target = None;
        let mut interrupted = 0;
        for at in 0.. {
            let (key, device) = target.take().unwrap_or_else(|| {
                let (_, device) = place.paired();
                let key = hardware();
                place
                    .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                    .unwrap();
                (key, device)
            });
            let remove = |key: Option<Arc<HardwareKey>>, wire, confirmed| {
                place.rest();
                store.revoke_device(
                    device.clone(),
                    place.credential(MASTER_PASSWORD),
                    key.map(|key| DeviceKey::Wrapping { key }),
                    None,
                    None,
                    Some(wire),
                    confirmed,
                )
            };
            let (cut, sent) = cut_at(&place.wire, at, answered);
            let removed = remove(Some(key.clone()), cut, place.confirmation()).is_ok();
            if sent.load(Ordering::SeqCst) <= at {
                assert!(removed && interrupted > 1);
                break;
            }
            if removed {
                place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
                continue;
            }
            store.lock();
            store.unlock(place.credential(MASTER_PASSWORD)).unwrap();
            let confirmed = place.confirmation();
            place.wire.paths();
            for given in [None, Some(hardware())] {
                let refused = remove(given, place.wire.clone(), confirmed.clone());
                assert!(refused.is_err(), "{at}");
                assert_eq!(place.wire.paths(), [""; 0], "{at}");
            }
            if !store.revocation_unfinished().unwrap() {
                target = Some((key, device));
                continue;
            }
            interrupted += 1;
            place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
            assert_eq!(place.wire.paths(), [""; 0], "{at}");
            assert!(!place.device_unlock_is_on());
            let finish = || remove(None, place.wire.clone(), place.confirmation());
            let finished = finish().or_else(|_| finish()).map(drop);
            assert!(
                matches!(finished, Ok(()) | Err(ObsidianError::DeviceAlreadyRemoved)),
                "{at}: {finished:?}"
            );
            assert!(!place.is_active(&device));
            assert!(!store.revocation_unfinished().unwrap());
            place.item(&place.phone, "after");
        }
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_removal_finishes_with_the_master_password_after_the_device_key_is_lost() {
    a_removal_finishes_after_the_device_key_is_lost(false);
}

#[test]
fn a_removal_on_an_older_server_finishes_after_the_device_key_is_lost() {
    a_removal_finishes_after_the_device_key_is_lost(true);
}
