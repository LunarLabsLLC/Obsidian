use obsidian_crypto::Argon2Profile;
use obsidian_ffi::SignInBehind;

use super::super::check::HEADS;
use super::*;

const LEFT_LOGINS: &str = "SELECT COUNT(*) FROM audit_log WHERE event = 'login.abandoned'";

impl Place {
    fn learn_password(&self, phone: &Phone) {
        phone.store.lock();
        let mut store = self.opened(phone);
        let secret_key = self.secret_key();
        let with = |password| AccountCredential {
            secret_key: &secret_key,
            password,
        };
        let old = with(std::str::from_utf8(MASTER_PASSWORD).unwrap());
        let mut client = Client::open(&store).unwrap();
        Session::new(Raw(self.wire.clone()))
            .rotate_identity(&mut client, &mut store, old, None)
            .unwrap();
        store
            .change_account_credential(old, with(NEW_PASSWORD), Argon2Profile::Standard, None)
            .unwrap();
        drop(store);
        phone
            .store
            .unlock(self.credential(NEW_PASSWORD.as_bytes()))
            .unwrap();
    }

    fn told_before(&self) -> Phone {
        self.phone.store.lock();
        let mut store = self.opened(&self.phone);
        let removed = Some(DeviceId([7; 16]));
        store
            .set_sign_in_behind(Some(obsidian_vault::SignInBehind { removed }))
            .unwrap();
        drop(store);
        self.restarted()
    }

    fn told_until_repaired(&self, other: &Phone, device: &str) {
        let told = Some(ObsidianError::PasswordChangedElsewhere);
        let behind = Some(SignInBehind {
            removed_device: Some(device.to_owned()),
        });
        assert!(!self.is_active(device));
        let again = self.restarted();
        assert_eq!(again.store.sign_in_behind(), Ok(behind.clone()));
        assert_eq!(again.store.unfinished_device_removal(), Ok(None));
        assert_eq!(again.store.revocation_unfinished(), Ok(false));
        assert!(again.store.pending_new_recovery_key().unwrap().is_some());
        assert_eq!(self.remove(&again, device).err(), told);
        let new = NEW_PASSWORD.as_bytes();
        assert!(self.fresh_sign_in_with(new).is_err());

        self.learn_password(other);
        let sign_in = self.log_in(NEW_PASSWORD).unwrap().finished.identity;
        let (_, sign_in) = obsidian_vault::sign_in_identity_device(&sign_in.unwrap()).unwrap();
        let repeat = |device: &str| {
            self.remove_as(other, device, new, self.wire.clone())
                .map(drop)
        };
        assert_eq!(
            repeat(&HEXLOWER.encode(&sign_in.0)),
            Err(ObsidianError::NotAllowed)
        );
        assert_eq!(repeat(device), Err(ObsidianError::DeviceAlreadyRemoved));
        assert_eq!(other.store.sign_in_behind(), Ok(None));
        let fresh = self.fresh_sign_in_with(new).unwrap();
        self.item(&fresh, "after");
        assert_eq!(self.titles(&again), ["after"]);
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        assert_eq!(
            self.log_in(old).err(),
            Some(SessionError::Sync(SyncError::WrongCredential))
        );

        assert_eq!(again.store.sign_in_behind(), Ok(behind));
        again.store.dismiss_sign_in_behind().unwrap();
        again.store.lock();
        assert_eq!(self.restarted().store.sign_in_behind(), Ok(None));
    }
}

fn the_other_password_is_kept(when: &'static str) {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (other, _) = place.paired();
        let helper = Arc::clone(place);
        let racing = place.at_once(when, move || helper.change_password());
        let mut refused = place.remove_over(&place.phone, &device, racing).err();
        if place.hosted {
            assert_eq!(refused, Some(ObsidianError::SignInExpired), "{when}");
            assert_eq!(place.phone.store.sign_in_behind(), Ok(None));
            assert_eq!(
                place.phone.store.unfinished_device_removal(),
                Ok(Some(device.clone()))
            );
            refused = place.remove(&place.phone, &device).err();
        }
        assert_eq!(
            refused,
            Some(ObsidianError::PasswordChangedElsewhere),
            "{when}"
        );
        place.told_until_repaired(&other, &device);
    });
}

#[test]
fn a_password_changed_before_the_new_credential_is_kept() {
    the_other_password_is_kept(CHANGE_START);
}

#[test]
fn a_password_changed_during_the_new_credential_is_kept() {
    the_other_password_is_kept(CHANGE_FINISH);
}

#[test]
fn a_password_changed_before_an_interrupted_removal_goes_on_is_kept() {
    for reached in [false, true] {
        everywhere(|place| {
            let (_, device) = place.paired();
            let (other, _) = place.paired();
            let mut armed = true;
            let failing = place.between(move |wire, request| {
                let hit = path(wire, &request) == EPOCHS && std::mem::take(&mut armed);
                if hit && !reached {
                    return Err(SyncTransportError::Failed);
                }
                let answer = wire.send(request);
                if hit {
                    return Err(SyncTransportError::Failed);
                }
                answer
            });
            assert_eq!(
                place.remove_over(&place.phone, &device, failing).err(),
                Some(ObsidianError::SyncTransport)
            );
            assert_eq!(place.is_active(&device), !reached);
            place.change_password();
            if reached {
                let garbled = place.between(|wire, request| match path(wire, &request).as_str() {
                    HEADS => Ok(SyncResponse {
                        status: 200,
                        body: b"garbage".to_vec(),
                    }),
                    _ => wire.send(request),
                });
                assert!(place.remove_over(&place.phone, &device, garbled).is_err());
                let removed_device = Some(device.clone());
                assert_eq!(
                    place.phone.store.sign_in_behind(),
                    Ok(Some(SignInBehind { removed_device }))
                );
            }
            assert_eq!(
                place.remove(&place.phone, &device).err(),
                Some(ObsidianError::PasswordChangedElsewhere)
            );
            place.told_until_repaired(&other, &device);
        });
    }
}

#[test]
fn only_a_finished_removal_is_reported_as_finished() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (_, next) = place.paired();
        place.change_password();
        let wrong = Some(ObsidianError::WrongCredential);
        assert_eq!(place.remove(&place.phone, &device).err(), wrong);
        assert!(place.is_active(&device));
        assert_eq!(place.phone.store.sign_in_behind(), Ok(None));

        let again = place.told_before();
        assert_eq!(place.remove(&again, &next).err(), wrong);
        assert!(place.is_active(&next));
    });
}

#[test]
fn a_new_credential_from_this_device_ends_the_notice() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let again = place.told_before();
        assert!(again.store.sign_in_behind().unwrap().is_some());
        place.remove(&again, &device).unwrap();
        assert_eq!(again.store.sign_in_behind(), Ok(None));
    });
}

#[test]
fn a_login_started_before_a_password_change_cannot_undo_it() {
    everywhere(|place| {
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let secret_key = place.secret_key();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: old,
        };
        let account = place.log_in(old).unwrap().account;
        let ticket = place.hosted.then(|| place.ticket());
        let left = place.count(LEFT_LOGINS);
        let helper = Arc::clone(place);
        let racing = place.at_once(LOGIN_FINISH, move || helper.change_password());
        let mut thief = Session::new(Raw(racing));
        assert_eq!(
            thief
                .login(place.wire.server, account, credential, ticket.as_ref())
                .err(),
            Some(SessionError::Sync(SyncError::WrongCredential))
        );
        assert_eq!(place.count(LEFT_LOGINS), left + 1);
        assert!(place.log_in(NEW_PASSWORD).is_ok());
    });
}

#[test]
fn a_login_cut_off_by_new_keys_starts_again() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let secret_key = place.secret_key();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: old,
        };
        let account = place.log_in(old).unwrap().account;
        let ticket = place.hosted.then(|| place.ticket());
        let helper = Arc::clone(place);
        let racing = place.at_once(LOGIN_FINISH, move || {
            helper.remove(&helper.phone, &device).unwrap();
        });
        let login = Session::new(Raw(racing))
            .login(place.wire.server, account, credential, ticket.as_ref())
            .unwrap();
        assert_eq!(login.root_epoch(), Ok(1));
    });
}
