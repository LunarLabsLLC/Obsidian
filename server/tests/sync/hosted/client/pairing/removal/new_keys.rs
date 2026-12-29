use super::*;

#[test]
fn an_approval_after_new_keys_on_this_device_starts_again() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (offer, scan, code) = place.matched();
        place.remove(&place.phone, &device).unwrap();
        let before = place.active();
        for _ in 0..2 {
            assert_eq!(
                place.confirm(&scan, &code),
                Err(ObsidianError::PairingKeysChanged)
            );
        }
        assert_eq!(scan.cancel(), Ok(None));
        assert_eq!(place.active(), before);
        let waiting = offer.approved_account(password(), place.wire.clone());
        assert!(waiting.unwrap().is_none());

        let (joined, _) = place.paired();
        assert_eq!(joined.vault_ids(), place.phone.vault_ids());
    });
}

#[test]
fn an_approval_after_new_keys_from_another_device_still_adds_the_new_one() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (other, _) = place.paired();
        let (offer, scan, code) = place.matched();
        place.remove(&other, &device).unwrap();
        place.confirm(&scan, &code).unwrap();
        let wire = place.wire.clone();
        assert!(offer.approved_account(password(), wire).unwrap().is_some());
        let joined = place.accept(&offer).unwrap();
        assert_eq!(joined.vault_ids(), place.phone.vault_ids());
    });
}

#[test]
fn new_keys_before_the_code_is_read_start_again() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let offer = place.offer();
        let scan = place.scan(&offer).unwrap();
        let code = offer.pairing_code(place.wire.clone()).unwrap();
        assert!(code.is_some());
        place.remove(&place.phone, &device).unwrap();
        let before = place.active();
        for _ in 0..2 {
            assert_eq!(place.ready(&scan), Err(ObsidianError::PairingKeysChanged));
        }
        assert_eq!(scan.cancel(), Ok(None));
        assert_eq!(place.active(), before);
    });
}

#[test]
fn an_unfinished_approval_is_named_after_the_account_moved_on() {
    everywhere(|place| {
        let (_, other) = place.paired();
        for new_keys in [false, true] {
            let (offer, scan, code) = place.matched();
            assert_eq!(
                place.confirm_over(&scan, &code, place.no_mailbox()),
                Err(ObsidianError::PairingIncomplete)
            );
            if new_keys {
                place.remove(&place.phone, &other).unwrap();
            } else {
                let wire = place.wire.clone();
                let store = &place.phone.store;
                store
                    .create_vault("Between".to_owned(), Some(wire))
                    .unwrap();
            }
            assert_eq!(
                place.confirm(&scan, &code),
                Err(ObsidianError::PairingIncomplete)
            );
            let again = place.scan(&offer).unwrap();
            assert_eq!(
                place.confirm(&again, &code),
                Err(ObsidianError::PairingUnconfirmed)
            );
            let device = scan.device_id();
            assert!(place.is_active(&device));
            assert_eq!(again.cancel(), Ok(None));
            assert_eq!(scan.cancel(), Ok(Some(device)));
        }
    });
}

#[test]
fn a_working_device_is_not_named_when_its_old_code_is_scanned_again() {
    everywhere(|place| {
        let (offer, scan, code) = place.matched();
        place.confirm(&scan, &code).unwrap();
        let wire = || place.wire.clone();
        assert!(
            offer
                .approved_account(password(), wire())
                .unwrap()
                .is_some()
        );
        let second = place.accept(&offer).unwrap();
        assert_eq!(place.scan(&offer).unwrap().cancel(), Ok(None));
        let store = &place.phone.store;
        store
            .create_vault("After".to_owned(), Some(wire()))
            .unwrap();
        let before = place.active();
        let again = place.scan(&offer).unwrap();
        for _ in 0..2 {
            assert_eq!(
                place.confirm(&again, &code),
                Err(ObsidianError::PairingUnconfirmed)
            );
        }
        assert_eq!(again.cancel(), Ok(None));
        assert_eq!(place.active(), before);
        second.store.sync_now(wire()).unwrap();
    });
}
