use obsidian_ffi::SyncNowOutcome;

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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    RequestLost,
    AnswerLost,
    Refused,
}

const FAULTS: [Fault; 3] = [Fault::RequestLost, Fault::AnswerLost, Fault::Refused];

impl Fault {
    fn error(self) -> ObsidianError {
        match self {
            Self::RequestLost | Self::AnswerLost => ObsidianError::SyncTransport,
            Self::Refused => ObsidianError::SyncHttp { status: 403 },
        }
    }
}

impl Place {
    fn faulty(&self, fault: Fault) -> Arc<dyn SyncTransport> {
        self.between(move |wire, request| {
            if path(wire, &request) != REGISTRY || !matches!(request.method, SyncMethod::Post) {
                return wire.send(request);
            }
            match fault {
                Fault::RequestLost => Err(SyncTransportError::Failed),
                Fault::AnswerLost => {
                    assert_eq!(wire.send(request)?.status, 200);
                    Err(SyncTransportError::Failed)
                }
                Fault::Refused => Ok(SyncResponse {
                    status: 403,
                    body: Vec::new(),
                }),
            }
        })
    }

    fn sync(&self) -> Result<SyncNowOutcome, ObsidianError> {
        self.phone.store.sync_now(self.wire.clone())
    }
}

#[test]
fn an_unfinished_turn_on_is_settled_by_the_next_sync() {
    everywhere(|place| {
        for fault in FAULTS {
            for reopened in [false, true] {
                let key = hardware();
                assert_eq!(
                    place.turn_on(&key, MASTER_PASSWORD, place.faulty(fault)),
                    Err(fault.error()),
                    "{fault:?}"
                );
                if reopened {
                    place.phone.store.lock();
                    let credential = place.credential(MASTER_PASSWORD);
                    place.phone.store.unlock(credential).unwrap();
                }
                assert_eq!(place.sync(), Ok(SyncNowOutcome::Synced), "{fault:?}");
                assert!(!place.device_unlock_is_on());
                place.item(&place.phone, "after an unfinished turn on");
                place.opens_and_syncs(place.credential(MASTER_PASSWORD), "after opening again");
                assert_eq!(place.added(), 0);

                place
                    .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                    .unwrap();
                let key = DeviceKey::Wrapping { key };
                place.opens_and_syncs(Credential::Device { key }, "opened by the device");
                assert!(place.device_unlock_is_on());
                place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
            }
        }
    });
}

#[test]
fn an_unfinished_turn_off_is_settled_by_the_next_sync() {
    everywhere(|place| {
        for fault in FAULTS {
            let key = hardware();
            place
                .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                .unwrap();
            assert_eq!(
                place.turn_off(MASTER_PASSWORD, place.faulty(fault)),
                Err(fault.error()),
                "{fault:?}"
            );
            assert!(place.device_unlock_is_on());
            let busy = place.between(|_, _| {
                Ok(SyncResponse {
                    status: 503,
                    body: Vec::new(),
                })
            });
            assert_eq!(
                place.phone.store.sync_now(busy),
                Err(ObsidianError::SyncHttp { status: 503 })
            );
            if fault == Fault::Refused {
                let refusing = place.faulty(fault);
                let synced = place.phone.store.sync_now(refusing);
                assert_eq!(synced, Ok(SyncNowOutcome::Synced));
                assert!(place.device_unlock_is_on());
            }
            assert_eq!(place.sync(), Ok(SyncNowOutcome::Synced), "{fault:?}");
            assert!(!place.device_unlock_is_on());
            place.item(&place.phone, "after an unfinished turn off");
            place.phone.store.lock();
            let key = DeviceKey::Wrapping { key };
            assert!(
                place
                    .phone
                    .store
                    .unlock(Credential::Device { key })
                    .is_err()
            );
            place.opens_and_syncs(place.credential(MASTER_PASSWORD), "after opening again");
            assert_eq!(place.added(), 0);
        }
    });
}

#[test]
fn a_turn_off_left_unfinished_before_a_lock_asks_for_the_master_password() {
    everywhere(|place| {
        let key = hardware();
        place
            .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
            .unwrap();
        assert_eq!(
            place.turn_off(MASTER_PASSWORD, place.faulty(Fault::AnswerLost)),
            Err(ObsidianError::SyncTransport)
        );
        let by_device = || Credential::Device {
            key: DeviceKey::Wrapping { key: key.clone() },
        };
        for credential in [by_device(), place.credential(MASTER_PASSWORD)] {
            place.phone.store.lock();
            place.phone.store.unlock(credential).unwrap();
            assert_eq!(place.sync(), Err(ObsidianError::MasterPasswordRequired));
            assert!(place.phone.store.unlock_methods().unwrap().device_key);
        }
        place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
        assert_eq!(place.sync(), Ok(SyncNowOutcome::Synced));
        assert!(!place.device_unlock_is_on());
        place.opens_and_syncs(place.credential(MASTER_PASSWORD), "after the repeat");
        assert_eq!(place.added(), 0);
    });
}

#[test]
fn a_device_removed_elsewhere_is_not_asked_for_the_master_password() {
    everywhere(|place| {
        let phone = place.active();
        let (other, _) = place.paired();
        assert_eq!(
            other.store.enrol_device(
                DeviceKey::Wrapping { key: hardware() },
                Some(place.credential(MASTER_PASSWORD)),
                Some(place.faulty(Fault::AnswerLost))
            ),
            Err(ObsidianError::SyncTransport)
        );
        place.sync().unwrap();
        let active = place.active();
        let device = active.difference(&phone).next().unwrap();
        place.remove(&place.phone, device).unwrap();
        assert!(matches!(
            other.store.sync_now(place.wire.clone()),
            Err(ObsidianError::SyncHttp { status: 401 | 403 })
        ));
    });
}

#[test]
fn device_unlock_turns_on_right_after_the_keys_changed_elsewhere() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let (_third, removed) = place.paired();
        other.store.sync_now(place.wire.clone()).unwrap();
        place.remove(&other, &removed).unwrap();
        let key = hardware();
        place
            .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
            .unwrap();
        let key = DeviceKey::Wrapping { key };
        place.opens_and_syncs(place.credential(MASTER_PASSWORD), "opened by the password");
        place.opens_and_syncs(Credential::Device { key }, "opened by the device");
    });
}
