use super::*;

const WRONG_PASSWORD: &[u8] = b"not the master password";

type Changed = Result<(), ObsidianError>;

fn hardware() -> Arc<HardwareKey> {
    Arc::new(HardwareKey(
        SymmetricKey::generate().unwrap().derive(Purpose::KeyWrap),
    ))
}

impl Place {
    fn turn_on(
        &self,
        key: &Arc<HardwareKey>,
        password: &[u8],
        wire: Arc<dyn SyncTransport>,
    ) -> Changed {
        let key = DeviceKey::Wrapping { key: key.clone() };
        let credential = Some(self.credential(password));
        self.phone.store.enrol_device(key, credential, Some(wire))
    }

    fn turn_off(&self, password: &[u8], wire: Arc<dyn SyncTransport>) -> Changed {
        let credential = self.credential(password);
        self.phone.store.remove_device(credential, Some(wire))
    }

    fn device_unlock_is_on(&self) -> bool {
        let on = self.phone.store.unlock_methods().unwrap().device_key;
        assert_eq!(self.phone.store.device_protection().unwrap().is_some(), on);
        on
    }

    fn opens_and_syncs(&self, credential: Credential, title: &str) {
        self.phone.store.lock();
        self.phone.store.unlock(credential).unwrap();
        self.item(&self.phone, title);
    }
}

#[test]
fn a_wrong_password_sends_nothing_and_changes_nothing_about_device_unlock() {
    everywhere(|place| {
        let key = hardware();
        let before = place.active();
        place.wire.paths();
        assert_eq!(
            place.turn_on(&key, WRONG_PASSWORD, place.wire.clone()),
            Err(ObsidianError::WrongCredential)
        );
        assert_eq!(
            place.phone.store.enrol_device(
                DeviceKey::Wrapping { key: key.clone() },
                None,
                Some(place.wire.clone())
            ),
            Err(ObsidianError::CredentialTooWeak)
        );
        assert!(place.wire.paths().is_empty());
        assert!(!place.device_unlock_is_on());
        place.item(&place.phone, "after a wrong password to turn it on");
        assert_eq!(place.active(), before);

        place
            .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
            .unwrap();
        assert!(place.device_unlock_is_on());
        let before = place.active();
        place.wire.paths();
        assert_eq!(
            place.turn_off(WRONG_PASSWORD, place.wire.clone()),
            Err(ObsidianError::WrongCredential)
        );
        assert!(place.wire.paths().is_empty());
        assert!(place.device_unlock_is_on());
        place.item(&place.phone, "after a wrong password to turn it off");
        assert_eq!(place.active(), before);

        place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
        assert!(!place.device_unlock_is_on());
        place.opens_and_syncs(place.credential(MASTER_PASSWORD), "after turning it off");
    });
}
