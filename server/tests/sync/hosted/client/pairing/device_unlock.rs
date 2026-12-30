use obsidian_ffi::SyncNowOutcome;

use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};

use super::*;

const WRONG_PASSWORD: &[u8] = b"not the master password";

type Changed = Result<(), ObsidianError>;

impl Phone {
    pub(super) fn reopened(&self, credential: Credential) -> Self {
        self.store.lock();
        let path = self._dir.0.join("vault.sqlite");
        let phone = Self {
            store: ObsidianStore::new(path.to_str().unwrap().to_owned()),
            _dir: Dir(temp_dir()),
        };
        phone.store.unlock(credential).unwrap();
        phone
    }

    pub(super) fn has_device_unlock(&self) -> bool {
        self.store.unlock_methods().unwrap().device_key
    }
}

impl Place {
    pub(super) fn turn_on(
        &self,
        key: &Arc<HardwareKey>,
        password: &[u8],
        wire: Arc<dyn SyncTransport>,
    ) -> Changed {
        let key = DeviceKey::Wrapping { key: key.clone() };
        let credential = Some(self.credential(password));
        self.phone.store.enrol_device(key, credential, Some(wire))
    }

    pub(super) fn turn_off(&self, password: &[u8], wire: Arc<dyn SyncTransport>) -> Changed {
        let credential = self.credential(password);
        self.phone.store.remove_device(credential, Some(wire))
    }

    pub(super) fn device_unlock_is_on(&self) -> bool {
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
pub(super) enum Fault {
    RequestLost,
    AnswerLost,
    Refused,
}

pub(super) const FAULTS: [Fault; 3] = [Fault::RequestLost, Fault::AnswerLost, Fault::Refused];

impl Fault {
    pub(super) fn error(self) -> ObsidianError {
        match self {
            Self::RequestLost | Self::AnswerLost => ObsidianError::SyncTransport,
            Self::Refused => ObsidianError::SyncHttp { status: 403 },
        }
    }

    pub(super) fn on(self) -> impl FnMut(&ClientWire, SyncRequest) -> Sent + Send + 'static {
        move |wire, request| {
            if path(wire, &request) != REGISTRY || !matches!(request.method, SyncMethod::Post) {
                return wire.send(request);
            }
            match self {
                Self::RequestLost => Err(SyncTransportError::Failed),
                Self::AnswerLost => {
                    assert_eq!(wire.send(request)?.status, 200);
                    Err(SyncTransportError::Failed)
                }
                Self::Refused => Ok(SyncResponse {
                    status: 403,
                    body: Vec::new(),
                }),
            }
        }
    }
}

impl Place {
    fn faulty(&self, fault: Fault) -> Arc<dyn SyncTransport> {
        self.between(fault.on())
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
                assert_eq!(synced, Err(fault.error()));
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
fn a_turn_off_left_unfinished_before_a_restart_is_finished_by_the_master_password() {
    everywhere(|place| {
        for fault in FAULTS {
            for asked_first in [false, true] {
                let key = hardware();
                let by_device = || Credential::Device {
                    key: DeviceKey::Wrapping { key: key.clone() },
                };
                let sync = |phone: &Phone| phone.store.sync_now(place.wire.clone());
                place
                    .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                    .unwrap();
                assert_eq!(
                    place.turn_off(MASTER_PASSWORD, place.faulty(fault)),
                    Err(fault.error()),
                    "{fault:?}"
                );
                if asked_first {
                    let phone = place.phone.reopened(by_device());
                    assert_eq!(sync(&phone), Err(ObsidianError::MasterPasswordRequired));
                    assert_eq!(
                        save(&phone, "too early"),
                        Err(ObsidianError::RotationRequired)
                    );
                    assert!(phone.has_device_unlock());
                    phone.store.lock();
                }

                let phone = place.phone.reopened(place.credential(MASTER_PASSWORD));
                assert_eq!(sync(&phone), Ok(SyncNowOutcome::Synced), "{fault:?}");
                assert!(!phone.has_device_unlock());
                place.item(&phone, "after a restart");
                phone.store.lock();
                assert!(place.phone.store.unlock(by_device()).is_err());
                let credential = place.credential(MASTER_PASSWORD);
                place.phone.store.unlock(credential).unwrap();
                place.item(&place.phone, "after opening again");
                assert_eq!(place.added(), 0);
            }
        }
    });
}

#[test]
fn a_turn_off_without_an_answer_can_be_repeated_after_a_restart() {
    everywhere(|place| {
        let key = hardware();
        place
            .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
            .unwrap();
        assert_eq!(
            place.turn_off(MASTER_PASSWORD, place.faulty(Fault::AnswerLost)),
            Err(ObsidianError::SyncTransport)
        );
        let key = DeviceKey::Wrapping { key };
        let phone = place.phone.reopened(Credential::Device { key });
        phone
            .store
            .remove_device(place.credential(MASTER_PASSWORD), Some(place.wire.clone()))
            .unwrap();
        assert_eq!(
            phone.store.sync_now(place.wire.clone()),
            Ok(SyncNowOutcome::Synced)
        );
        assert!(!phone.has_device_unlock());
        place.item(&phone, "after the repeat");
        assert_eq!(place.added(), 0);
    });
}

#[test]
fn a_turn_off_that_was_never_sent_leaves_device_unlock_on_after_a_restart() {
    everywhere(|place| {
        let key = hardware();
        place
            .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
            .unwrap();
        let offline = place.between(|_, _| Err(SyncTransportError::Failed));
        assert_eq!(
            place.turn_off(MASTER_PASSWORD, offline),
            Err(ObsidianError::SyncTransport)
        );
        let device = Credential::Device {
            key: DeviceKey::Wrapping { key },
        };
        for credential in [place.credential(MASTER_PASSWORD), device] {
            let phone = place.phone.reopened(credential);
            place.item(&phone, "after a turn off that was never sent");
            assert!(phone.has_device_unlock());
            phone.store.lock();
        }
    });
}

#[test]
fn turning_device_unlock_on_again_replaces_a_waiting_turn_off() {
    everywhere(|place| {
        for fault in FAULTS {
            let (key, next) = (hardware(), hardware());
            place
                .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                .unwrap();
            assert_eq!(
                place.turn_off(MASTER_PASSWORD, place.faulty(fault)),
                Err(fault.error())
            );
            let offline = place.between(|_, _| Err(SyncTransportError::Failed));
            assert_eq!(
                place.turn_on(&next, MASTER_PASSWORD, offline),
                Err(ObsidianError::SyncTransport)
            );
            let phone = place.phone.reopened(place.credential(MASTER_PASSWORD));
            assert_eq!(
                phone.store.sync_now(place.wire.clone()),
                Err(ObsidianError::MasterPasswordRequired),
                "{fault:?}"
            );
            assert!(phone.has_device_unlock());
            phone.store.lock();
            let credential = place.credential(MASTER_PASSWORD);
            place.phone.store.unlock(credential).unwrap();
            place
                .turn_on(&next, MASTER_PASSWORD, place.wire.clone())
                .unwrap();
            let key = DeviceKey::Wrapping { key: next };
            place.opens_and_syncs(Credential::Device { key }, "opened by the new key");
            place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
        }
    });
}

#[test]
fn an_overtaken_turn_off_takes_its_marker_along() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let marked = || {
            place.phone.store.lock();
            let path = place.phone._dir.0.join("vault.sqlite");
            place.h.rt.block_on(async {
                let options = SqliteConnectOptions::new().filename(path);
                let mut vault = options.connect().await.unwrap();
                let marked = "SELECT COUNT(*) FROM slots WHERE name = 'device-off'";
                let marked: i64 = sqlx::query_scalar(marked)
                    .fetch_one(&mut vault)
                    .await
                    .unwrap();
                vault.close().await.unwrap();
                marked == 1
            })
        };
        for by_device in [false, true] {
            let key = hardware();
            place
                .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                .unwrap();
            assert_eq!(
                place.turn_off(MASTER_PASSWORD, place.faulty(Fault::RequestLost)),
                Err(ObsidianError::SyncTransport)
            );
            assert!(marked());
            other
                .store
                .enrol_device(
                    DeviceKey::Wrapping { key: hardware() },
                    Some(place.credential(MASTER_PASSWORD)),
                    Some(place.wire.clone()),
                )
                .unwrap();
            let credential = match by_device {
                true => Credential::Device {
                    key: DeviceKey::Wrapping { key },
                },
                false => place.credential(MASTER_PASSWORD),
            };
            place.phone.store.unlock(credential).unwrap();
            assert_eq!(place.sync(), Ok(SyncNowOutcome::Synced));
            assert!(place.phone.has_device_unlock());
            assert!(!marked(), "opened by the device {by_device}");
            let credential = place.credential(MASTER_PASSWORD);
            place.phone.store.unlock(credential).unwrap();
        }
    });
}

#[test]
fn restarts_after_a_finished_turn_off_change_nothing_more() {
    everywhere(|place| {
        place
            .turn_on(&hardware(), MASTER_PASSWORD, place.wire.clone())
            .unwrap();
        assert_eq!(
            place.turn_off(MASTER_PASSWORD, place.faulty(Fault::AnswerLost)),
            Err(ObsidianError::SyncTransport)
        );
        let restart = || {
            let phone = place.phone.reopened(place.credential(MASTER_PASSWORD));
            let synced = phone.store.sync_now(place.wire.clone());
            assert_eq!(synced, Ok(SyncNowOutcome::Synced));
            assert!(!phone.has_device_unlock());
            phone.store.lock();
            place.count("SELECT COUNT(*) FROM sync_registry_entries")
        };
        let entries = restart();
        assert_eq!([restart(), restart()], [entries; 2]);
    });
}

#[test]
fn a_new_change_forgets_an_overtaken_turn_off() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let turn_on = |key: &Arc<HardwareKey>, wire| place.turn_on(key, MASTER_PASSWORD, wire);
        let (key, next) = (hardware(), hardware());
        turn_on(&key, place.wire.clone()).unwrap();
        assert_eq!(
            place.turn_off(MASTER_PASSWORD, place.faulty(Fault::RequestLost)),
            Err(ObsidianError::SyncTransport)
        );
        other
            .store
            .enrol_device(
                DeviceKey::Wrapping { key: hardware() },
                Some(place.credential(MASTER_PASSWORD)),
                Some(place.wire.clone()),
            )
            .unwrap();
        let phone = place.phone.reopened(place.credential(MASTER_PASSWORD));
        let synced = phone.store.sync_now(place.wire.clone());
        assert_eq!(synced, Ok(SyncNowOutcome::Synced));
        place.item(&phone, "after the turn off was overtaken");
        assert!(phone.has_device_unlock());
        phone.store.lock();

        let password = || place.credential(MASTER_PASSWORD);
        place.phone.store.unlock(password()).unwrap();
        assert_eq!(
            turn_on(&next, place.faulty(Fault::RequestLost)),
            Err(ObsidianError::SyncTransport)
        );
        let phone = place.phone.reopened(password());
        assert_eq!(
            phone.store.sync_now(place.wire.clone()),
            Err(ObsidianError::MasterPasswordRequired)
        );
        assert!(phone.has_device_unlock());
        phone.store.lock();
        place.phone.store.unlock(password()).unwrap();
        turn_on(&next, place.wire.clone()).unwrap();
        let key = DeviceKey::Wrapping { key: next };
        place.opens_and_syncs(Credential::Device { key }, "opened by the new key");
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
