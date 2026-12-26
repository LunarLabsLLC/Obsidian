use std::sync::mpsc::channel;

use obsidian_crypto::Argon2Profile;
use obsidian_ffi::SignInBehind;

use super::super::check::HEADS;
use super::*;

const LEFT_LOGINS: &str = "SELECT COUNT(*) FROM audit_log WHERE event = 'login.abandoned'";

type CredentialRow = (Vec<u8>, Vec<u8>);
type SessionRow = (Vec<u8>, i64, Vec<u8>);

impl Place {
    pub(super) fn learn_password(&self, phone: &Phone) {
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

    pub(super) fn credential_row(&self) -> CredentialRow {
        self.h.rt.block_on(async {
            sqlx::query_as("SELECT opaque_record, server_slot FROM accounts")
                .fetch_one(&self.h.server.state.db)
                .await
                .unwrap()
        })
    }

    pub(super) fn put_credential(&self, (record, slot): CredentialRow) {
        self.h.rt.block_on(async {
            sqlx::query("UPDATE accounts SET opaque_record = $1, server_slot = $2")
                .bind(record)
                .bind(slot)
                .execute(&self.h.server.state.db)
                .await
                .unwrap()
        });
    }

    fn session_row(&self, login: &[u8; 16]) -> Option<SessionRow> {
        self.h.rt.block_on(async {
            sqlx::query_as(
                "SELECT payload, expires_at, account_id FROM pending_auth WHERE kind = 'enrolment' AND id = $1",
            )
            .bind(login.to_vec())
            .fetch_optional(&self.h.server.state.db)
            .await
            .unwrap()
        })
    }

    fn put_back(&self, login: &[u8; 16], (payload, expires, account): SessionRow) {
        self.h.rt.block_on(async {
            sqlx::query(
                "INSERT INTO pending_auth (kind, id, payload, expires_at, account_id) VALUES ('enrolment', $1, $2, $3, $4)",
            )
            .bind(login.to_vec())
            .bind(payload)
            .bind(expires)
            .bind(account)
            .execute(&self.h.server.state.db)
            .await
            .unwrap()
        });
    }

    fn garbled_heads(&self) -> Arc<dyn SyncTransport> {
        self.between(|wire, request| match path(wire, &request).as_str() {
            HEADS => Ok(SyncResponse {
                status: 200,
                body: b"garbage".to_vec(),
            }),
            _ => wire.send(request),
        })
    }

    fn nothing_was_replaced(&self, refused: Option<ObsidianError>, other: &Phone, device: &str) {
        assert_eq!(refused, Some(ObsidianError::PasswordOutdated));
        assert!(self.is_active(device));
        let store = &self.phone.store;
        assert_eq!(store.sign_in_behind(), Ok(None));
        assert_eq!(store.revocation_unfinished(), Ok(false));
        assert_eq!(
            store.unfinished_device_removal(),
            Ok(Some(device.to_owned()))
        );
        let new = NEW_PASSWORD.as_bytes();
        self.fresh_sign_in_with(new).unwrap();
        self.learn_password(other);
        self.remove_as(other, device, new, self.wire.clone())
            .unwrap();
        self.fresh_sign_in_with(new).unwrap();
        self.phone.store.sync_now(self.wire.clone()).unwrap();
        assert_eq!(self.phone.store.unfinished_device_removal(), Ok(None));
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
        assert_eq!(
            self.remove_as(other, device, new, self.wire.clone()).err(),
            Some(ObsidianError::DeviceAlreadyRemoved)
        );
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
    on(true, |place| {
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
    on(true, |place| {
        let (_, device) = place.paired();
        let (other, _) = place.paired();
        let failing = place.stopped_at(EPOCHS, true);
        assert_eq!(
            place.remove_over(&place.phone, &device, failing).err(),
            Some(ObsidianError::SyncTransport)
        );
        assert!(!place.is_active(&device));
        place.change_password();
        assert!(
            place
                .remove_over(&place.phone, &device, place.garbled_heads())
                .is_err()
        );
        let removed_device = Some(device.clone());
        assert_eq!(
            place.phone.store.sign_in_behind(),
            Ok(Some(SignInBehind { removed_device }))
        );
        assert_eq!(
            place.remove(&place.phone, &device).err(),
            Some(ObsidianError::PasswordChangedElsewhere)
        );
        place.told_until_repaired(&other, &device);
    });
}

#[test]
fn a_password_changed_before_the_new_keys_were_sent_leaves_the_keys_alone() {
    for older in [false, true] {
        on(older, |place| {
            let (_, device) = place.paired();
            let (other, _) = place.paired();
            let failing = place.stopped_at(new_keys(older), false);
            assert_eq!(
                place.remove_over(&place.phone, &device, failing).err(),
                Some(ObsidianError::SyncTransport)
            );
            place.change_password();
            assert!(
                place
                    .remove_over(&place.phone, &device, place.garbled_heads())
                    .is_err()
            );
            assert_eq!(place.phone.store.revocation_unfinished(), Ok(true));
            let refused = place.remove(&place.phone, &device).err();
            place.nothing_was_replaced(refused, &other, &device);
        });
    }
}

fn the_other_password_stops_the_new_keys(when: &'static str) {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (other, _) = place.paired();
        let helper = Arc::clone(place);
        let racing = place.at_once(when, move || helper.change_password());
        let mut refused = place.remove_over(&place.phone, &device, racing).err();
        if place.hosted {
            assert_eq!(refused, Some(ObsidianError::SignInExpired), "{when}");
            refused = place.remove(&place.phone, &device).err();
        }
        place.nothing_was_replaced(refused, &other, &device);
    });
}

#[test]
fn a_password_changed_before_the_new_credential_stops_the_new_keys() {
    the_other_password_stops_the_new_keys(CHANGE_START);
}

#[test]
fn a_password_changed_during_the_only_request_stops_the_new_keys() {
    the_other_password_stops_the_new_keys(KEYS_AT_ONCE);
}

#[test]
fn only_a_finished_removal_is_reported_as_finished() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (_, next) = place.paired();
        place.change_password();
        let outdated = Some(ObsidianError::PasswordOutdated);
        assert_eq!(place.remove(&place.phone, &device).err(), outdated);
        assert!(place.is_active(&device));
        assert_eq!(place.phone.store.sign_in_behind(), Ok(None));

        let again = place.told_before();
        assert_eq!(place.remove(&again, &next).err(), outdated);
        assert!(place.is_active(&next));
    });
}

#[test]
fn a_removal_dropped_by_a_password_change_elsewhere_stays_a_reminder() {
    for done_elsewhere in [false, true] {
        everywhere(|place| {
            let (stolen, device) = place.paired();
            let (other, _) = place.paired();
            assert_eq!(
                place
                    .remove_over(&place.phone, &device, place.stopped_at(KEYS_AT_ONCE, false))
                    .err(),
                Some(ObsidianError::SyncTransport)
            );
            assert_eq!(
                place.phone.store.dismiss_unfinished_device_removal(),
                Err(ObsidianError::RotationRequired)
            );
            let password = Some(SecretBytes::from(MASTER_PASSWORD.to_vec()));
            assert_eq!(
                place
                    .phone
                    .store
                    .resume_rotation(None, password, None, Some(place.wire.clone())),
                Err(ObsidianError::MasterPasswordRequired)
            );
            place.learn_password(&other);
            place.change_password();
            let told = Some(ObsidianError::PasswordOutdated);
            assert_eq!(place.remove(&place.phone, &device).err(), told);
            assert!(place.is_active(&device));

            let again = place.restarted();
            assert_eq!(again.store.revocation_unfinished(), Ok(false));
            assert_eq!(again.store.sign_in_behind(), Ok(None));
            let left = || again.store.unfinished_device_removal();
            assert_eq!(left(), Ok(Some(device.clone())));

            place.learn_password(&stolen);
            again.store.sync_now(place.wire.clone()).unwrap();
            let device = left().unwrap().unwrap();
            assert!(place.is_active(&device));
            assert_eq!(place.remove(&again, &device).err(), told);

            if done_elsewhere {
                let new = NEW_PASSWORD.as_bytes();
                place
                    .remove_as(&other, &device, new, place.wire.clone())
                    .unwrap();
                again.store.sync_now(place.wire.clone()).unwrap();
                assert_eq!(left(), Ok(None));
                assert_eq!(
                    place.remove(&again, &device).err(),
                    Some(ObsidianError::DeviceAlreadyRemoved)
                );
            } else {
                again.store.dismiss_unfinished_device_removal().unwrap();
                assert_eq!(left(), Ok(None));
            }
            again.store.lock();
            assert_eq!(
                place.restarted().store.unfinished_device_removal(),
                Ok(None)
            );
        });
    }
}

#[test]
fn an_interrupted_removal_that_another_device_finished_is_not_asked_for_again() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (other, _) = place.paired();
        assert!(
            place
                .remove_over(&place.phone, &device, place.stopped_at(KEYS_AT_ONCE, false))
                .is_err()
        );
        place.remove(&other, &device).unwrap();
        place.change_password();
        assert_eq!(
            place.remove(&place.phone, &device).err(),
            Some(ObsidianError::DeviceAlreadyRemoved)
        );
        assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));
    });
}

#[test]
fn a_reminder_left_behind_is_not_reported_as_removed() {
    everywhere(|place| {
        let (_, first) = place.paired();
        let (_, second) = place.paired();
        let (other, _) = place.paired();
        let lost = Some(ObsidianError::SyncTransport);
        let cut_off = place.stopped_at(KEYS_AT_ONCE, false);
        assert_eq!(place.remove_over(&place.phone, &first, cut_off).err(), lost);
        place.learn_password(&other);
        place.wire.lose_reply_once(KEYS_AT_ONCE);
        assert_eq!(place.remove(&place.phone, &second).err(), lost);
        place.change_password();
        assert_eq!(
            place.remove(&place.phone, &second).err(),
            Some(ObsidianError::PasswordChangedElsewhere)
        );
        assert!(place.is_active(&first) && !place.is_active(&second));
        assert_eq!(
            place.phone.store.sign_in_behind(),
            Ok(Some(SignInBehind {
                removed_device: Some(second)
            }))
        );
        assert_eq!(
            place.phone.store.unfinished_device_removal(),
            Ok(Some(first.clone()))
        );
        assert_eq!(
            place.remove(&place.phone, &first).err(),
            Some(ObsidianError::PasswordOutdated)
        );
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
fn a_login_finishing_during_a_password_change_cannot_undo_it() {
    everywhere(|place| {
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let secret_key = place.secret_key();
        let with = |password| AccountCredential {
            secret_key: &secret_key,
            password,
        };
        let owner = place.log_in(old).unwrap();
        let (account, root) = (owner.account, owner.root_key().unwrap());
        let ticket = place.hosted.then(|| place.ticket());
        let (at_finish, thief_waits) = channel();
        let (go, gone) = channel::<()>();
        let helper = Arc::clone(place);
        let changing = place.at_once(CHANGE_FINISH, move || {
            thief_waits.recv().unwrap();
            let (held, holding) = channel();
            std::thread::spawn(move || {
                helper.h.rt.block_on(async {
                    let guard = helper.h.server.state.ledger.lock().await;
                    held.send(()).unwrap();
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    drop(guard);
                });
            });
            holding.recv().unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(500));
                go.send(()).unwrap();
            });
        });
        let undone = std::thread::scope(|scope| {
            let thief = scope.spawn(|| {
                let waiting = place.at_once(LOGIN_FINISH, move || {
                    at_finish.send(()).unwrap();
                    gone.recv().unwrap();
                });
                let mut thief = Session::new(Raw(waiting));
                let login = thief.login(place.wire.server, account, with(old), ticket.as_ref())?;
                thief.change_credential(
                    place.wire.server,
                    (login.account, login.login, &login.session_key),
                    (&root, 0),
                    with(old),
                )
            });
            Session::new(Raw(changing))
                .change_credential(
                    place.wire.server,
                    (account, owner.login, &owner.session_key),
                    (&root, 0),
                    with(NEW_PASSWORD),
                )
                .unwrap();
            thief.join().unwrap()
        });
        assert_eq!(undone, Err(SessionError::Sync(SyncError::WrongCredential)));
        assert_eq!(place.log_in(NEW_PASSWORD).err(), None);
        assert!(place.log_in(old).is_err());
    });
}

#[test]
fn a_login_is_refused_when_the_password_changed_before_it_finished() {
    everywhere(|place| {
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let account = place.log_in(old).unwrap().account;
        let before = place.credential_row();
        place.change_password();
        let changed = place.credential_row();
        place.put_credential(before);
        let ticket = place.hosted.then(|| place.ticket());
        let helper = Arc::clone(place);
        let racing = place.at_once(LOGIN_FINISH, move || helper.put_credential(changed));
        let secret_key = place.secret_key();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: old,
        };
        assert_eq!(
            Session::new(Raw(racing))
                .login(place.wire.server, account, credential, ticket.as_ref())
                .err(),
            Some(SessionError::Sync(SyncError::WrongCredential))
        );
    });
}

#[test]
fn a_session_from_before_a_password_change_cannot_undo_it() {
    everywhere(|place| {
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let secret_key = place.secret_key();
        let left = place.log_in(old).unwrap();
        let root = left.root_key().unwrap();
        let kept = place.session_row(&left.login);
        place.change_password();
        assert!(place.session_row(&left.login).is_none());
        place.put_back(&left.login, kept.unwrap());
        let undone = Session::new(Raw(place.wire.clone())).change_credential(
            place.wire.server,
            (left.account, left.login, &left.session_key),
            (&root, 0),
            AccountCredential {
                secret_key: &secret_key,
                password: old,
            },
        );
        assert_eq!(undone, Err(SessionError::Sync(SyncError::WrongCredential)));
        assert_eq!(place.log_in(NEW_PASSWORD).err(), None);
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
