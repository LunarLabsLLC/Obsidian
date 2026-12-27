use super::*;

#[test]
fn the_kit_of_a_removal_is_confirmed_with_the_key_the_password_and_the_secret_key() {
    everywhere(|place| {
        let (stolen, first) = place.paired();
        let (_, second) = place.paired();
        let (kept, _) = place.paired();
        let outdated = place.remove(&place.phone, &first).unwrap().grouped();
        let shown = place.remove(&place.phone, &second).unwrap().grouped();
        let confirm = |phone: &Phone, typed: &str, password: &[u8]| {
            phone.store.confirm_new_recovery_kit(
                typed.as_bytes().to_vec().into(),
                again(&place.created.secret_key),
                password.to_vec().into(),
            )
        };
        let phone = &place.phone;
        for (typed, password, refused) in [
            (
                &outdated,
                MASTER_PASSWORD,
                ObsidianError::RecoveryKeyMismatch,
            ),
            (
                &shown,
                b"not the master password".as_slice(),
                ObsidianError::WrongCredential,
            ),
        ] {
            assert_eq!(confirm(phone, typed, password), Err(refused));
            assert!(phone.store.pending_new_recovery_key().unwrap().is_some());
            assert!(!phone.store.recovery_key_displayed().unwrap());
        }
        kept.store.sync_now(place.wire.clone()).unwrap();
        assert_eq!(
            kept.store.create_backup().err(),
            Some(ObsidianError::RecoveryKeyUnconfirmedElsewhere)
        );
        for other in [&kept, &stolen] {
            assert_eq!(
                confirm(other, &shown, MASTER_PASSWORD),
                Err(ObsidianError::NotFound)
            );
        }

        confirm(phone, &shown, MASTER_PASSWORD).unwrap();
        assert!(phone.store.pending_new_recovery_key().unwrap().is_none());
        assert!(phone.store.recovery_key_displayed().unwrap());
        phone.store.sync_now(place.wire.clone()).unwrap();
        phone.store.create_backup().unwrap();
        kept.store.sync_now(place.wire.clone()).unwrap();
        kept.store.create_backup().unwrap();
    });
}
