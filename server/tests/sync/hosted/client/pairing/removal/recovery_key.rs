use obsidian_vault::{Rotation, RotationPassword};

use super::*;

impl Place {
    fn replace_with(
        &self,
        phone: &Phone,
        credential: Credential,
        wire: Arc<dyn SyncTransport>,
        sign_in: Option<Arc<HostedSignIn>>,
    ) -> Removed {
        let store = &phone.store;
        store.replace_synced_recovery_key(credential, None, None, wire, sign_in)
    }

    fn replace_over(&self, phone: &Phone, wire: Arc<dyn SyncTransport>) -> Removed {
        self.rest();
        let credential = self.credential(MASTER_PASSWORD);
        self.replace_with(phone, credential, wire, self.confirmation())
    }

    fn replace(&self, phone: &Phone) -> Removed {
        self.replace_over(phone, self.wire.clone())
    }

    fn confirm_key(&self, phone: &Phone, typed: &str) -> Result<(), ObsidianError> {
        phone.store.confirm_new_recovery_kit(
            typed.as_bytes().to_vec().into(),
            again(&self.created.secret_key),
            password(),
        )
    }

    fn opens(&self, phone: &Phone, recovery_key: &str) -> Result<(), ObsidianError> {
        phone.store.lock();
        let recovery_key = recovery_key.as_bytes().to_vec().into();
        let opened = phone.store.unlock(Credential::RecoveryKey { recovery_key });
        phone.store.lock();
        phone
            .store
            .unlock(self.credential(MASTER_PASSWORD))
            .unwrap();
        opened
    }

    fn copied(&self, phone: &Phone) -> (Vec<u8>, String) {
        phone.store.lock();
        let copy = Phone::new();
        for entry in std::fs::read_dir(&phone._dir.0).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), copy._dir.0.join(entry.file_name())).unwrap();
        }
        phone
            .store
            .unlock(self.credential(MASTER_PASSWORD))
            .unwrap();
        let sealed = self.h.rt.block_on(async {
            let path = copy._dir.0.join("vault.sqlite");
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
                .await
                .unwrap();
            let sealed =
                sqlx::query_scalar("SELECT data FROM slots WHERE name = 'pending-rotation'")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            pool.close().await;
            sealed
        });
        let mut store = self.opened(&copy);
        store
            .complete_linked_epoch(Rotation {
                recovery: RotationRecovery::None,
                device_key: None,
                password: Some(RotationPassword::Account(AccountCredential {
                    secret_key: &self.secret_key(),
                    password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
                })),
            })
            .unwrap();
        let prepared = store.pending_recovery_key().unwrap().unwrap();
        (sealed, prepared.encode().to_string())
    }

    fn epochs(&self) -> i64 {
        self.count("SELECT COALESCE(MAX(epoch), 0) FROM sync_epochs")
    }
}

fn waiting(phone: &Phone) -> Option<String> {
    let pending = phone.store.pending_new_recovery_key().unwrap();
    pending.map(|key| key.grouped())
}

fn on_disk(phone: &Phone, sealed: &[u8]) -> bool {
    let end = &sealed[sealed.len() - 64..];
    std::fs::read_dir(&phone._dir.0).unwrap().any(|entry| {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        bytes.windows(end.len()).any(|bytes| bytes == end)
    })
}

#[test]
fn a_new_recovery_key_reaches_every_device_and_waits_for_the_kit() {
    for older in [false, true] {
        on(older, |place| {
            let (kept, _) = place.paired();
            let first = place.replace(&place.phone).unwrap().grouped();
            place.confirm_key(&place.phone, &first).unwrap();
            place.phone.store.sync_now(place.wire.clone()).unwrap();
            assert_eq!(place.titles(&kept), [""; 0]);
            kept.store.create_backup().unwrap();
            assert_eq!(place.opens(&kept, &first), Ok(()));

            let devices = place.active().len();
            let shown = place.replace(&place.phone).unwrap().grouped();
            assert_ne!(shown, first);
            assert_eq!(waiting(&place.phone), Some(shown.clone()));
            assert_eq!(place.phone.store.revocation_unfinished(), Ok(false));
            assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));
            assert_eq!(place.active().len(), devices);
            assert_eq!(
                place.phone.store.finish_new_recovery_key(true),
                Err(ObsidianError::CredentialTooWeak)
            );
            assert!(place.phone.store.create_backup().is_err());

            place.item(&place.phone, "after");
            assert_eq!(place.titles(&kept), ["after"]);
            assert_eq!(waiting(&kept), None);
            assert_eq!(
                kept.store.create_backup().err(),
                Some(ObsidianError::RecoveryKeyUnconfirmedElsewhere)
            );
            for phone in [&place.phone, &kept] {
                assert_eq!(
                    place.opens(phone, &first),
                    Err(ObsidianError::WrongCredential)
                );
                assert_eq!(place.opens(phone, &shown), Ok(()));
            }

            assert_eq!(
                place.confirm_key(&place.phone, &first),
                Err(ObsidianError::RecoveryKeyMismatch)
            );
            place.confirm_key(&place.phone, &shown).unwrap();
            assert_eq!(waiting(&place.phone), None);
            place.phone.store.create_backup().unwrap();
            for phone in [&place.phone, &kept] {
                phone.store.sync_now(place.wire.clone()).unwrap();
            }
            kept.store.create_backup().unwrap();
            assert_eq!(place.titles(&place.fresh_sign_in().unwrap()), ["after"]);
        });
    }
}

#[test]
fn a_waiting_recovery_key_is_checked_with_the_server_before_it_counts_as_current() {
    everywhere(|place| {
        let checked = |phone: &Phone, wire: Arc<dyn SyncTransport>| {
            let current = phone.store.checked_new_recovery_key(wire);
            current.map(|key| key.grouped())
        };
        let (other, device) = place.paired();
        assert_eq!(
            checked(&place.phone, place.wire.clone()),
            Err(ObsidianError::NoPendingRecoveryKey)
        );
        let ours = place.replace(&place.phone).unwrap().grouped();
        let offline = place.between(|_, _| Err(SyncTransportError::Failed));
        assert_eq!(
            checked(&place.phone, offline),
            Err(ObsidianError::SyncTransport)
        );
        assert_eq!(waiting(&place.phone), Some(ours.clone()));
        assert_eq!(checked(&place.phone, place.wire.clone()), Ok(ours.clone()));

        let theirs = place.replace(&other).unwrap().grouped();
        assert_eq!(
            checked(&place.phone, place.wire.clone()),
            Err(ObsidianError::RecoveryKeyReplacedElsewhere)
        );
        assert_eq!(waiting(&place.phone), None);
        assert_eq!(
            place.confirm_key(&place.phone, &ours),
            Err(ObsidianError::NotFound)
        );
        assert_eq!(checked(&other, place.wire.clone()), Ok(theirs.clone()));

        place.remove(&place.phone, &device).unwrap();
        assert_eq!(
            checked(&other, place.wire.clone()),
            Err(ObsidianError::SyncHttp { status: 401 })
        );
        assert_eq!(waiting(&other), Some(theirs));
    });
}

#[test]
fn a_new_recovery_key_the_app_never_showed_is_shown_after_a_restart() {
    everywhere(|place| {
        let sent = place.replace(&place.phone).unwrap().grouped();
        let again = place.restarted();
        assert_eq!(waiting(&again), Some(sent.clone()));
        place.confirm_key(&again, &sent).unwrap();
        assert_eq!(waiting(&again), None);
    });
}

fn shown_after_a_lost_answer(older: bool, steps: &[(&'static str, bool)]) {
    for &(step, reached) in steps {
        on(older, |place| {
            let before = place.epochs();
            let failing = place.stopped_at(step, reached);
            assert_eq!(
                place.replace_over(&place.phone, failing).err(),
                Some(ObsidianError::SyncTransport)
            );
            assert_eq!(waiting(&place.phone), None);
            let (_, prepared) = place.copied(&place.phone);

            let again = place.restarted();
            assert_eq!(again.store.recovery_key_change_unfinished(), Ok(true));
            assert_eq!(again.store.revocation_unfinished(), Ok(false));
            assert_eq!(again.store.unfinished_device_removal(), Ok(None));
            let shown = place.replace(&again).unwrap().grouped();
            assert_eq!(again.store.recovery_key_change_unfinished(), Ok(false));
            assert_eq!(shown, prepared);
            assert_eq!(place.epochs(), before + 1, "{step} {reached}");
            assert_eq!(waiting(&again), Some(shown.clone()));
            place.confirm_key(&again, &shown).unwrap();
            assert_eq!(place.opens(&again, &shown), Ok(()));
            place.item(&again, "after");
            assert_eq!(place.titles(&place.fresh_sign_in().unwrap()), ["after"]);
        });
    }
}

#[test]
fn a_new_recovery_key_with_a_lost_answer_is_the_one_shown_after_a_restart() {
    shown_after_a_lost_answer(false, &[(KEYS_AT_ONCE, false), (KEYS_AT_ONCE, true)]);
}

#[test]
fn a_new_recovery_key_an_older_server_took_is_the_one_shown_after_a_restart() {
    shown_after_a_lost_answer(true, &[(EPOCHS, false), (EPOCHS, true)]);
}

#[test]
fn a_new_recovery_key_waits_until_an_older_server_has_the_new_credential() {
    let steps = [
        (CHANGE_START, false),
        (CHANGE_FINISH, false),
        (CHANGE_FINISH, true),
    ];
    shown_after_a_lost_answer(true, &steps);
}

#[test]
fn a_new_recovery_key_needs_the_password_and_a_sign_in_to_this_account() {
    everywhere(|place| {
        let confirmed = place.confirmation();
        let kit = place.phone.store.recovery_kit_id().unwrap();
        let recovery_key = RecoveryKey::generate().unwrap().encode();
        let recovery_key = recovery_key.as_bytes().to_vec().into();
        let (wrong, right) = (b"not the master password".as_slice(), MASTER_PASSWORD);
        let mut refusals = vec![
            (
                place.credential(wrong),
                confirmed.clone(),
                ObsidianError::WrongCredential,
            ),
            (
                Credential::RecoveryKey { recovery_key },
                confirmed.clone(),
                ObsidianError::MasterPasswordRequired,
            ),
        ];
        let unfinished = Some(HostedSignIn::for_confirmation().unwrap());
        if place.hosted {
            let (other_phone, other) = Phone::with_vault();
            let sub = person();
            place.sign_up(&other_phone, &other, sub);
            let theirs = HostedSignIn::for_confirmation().unwrap();
            let returned = place.wire.approve(&theirs.browser_url().unwrap(), sub);
            theirs.finish(returned, place.wire.clone()).unwrap();
            refusals.extend([
                (place.credential(right), None, ObsidianError::SignInOver),
                (
                    place.credential(right),
                    unfinished,
                    ObsidianError::SignInOver,
                ),
                (
                    place.credential(right),
                    Some(theirs),
                    ObsidianError::HostedAccountMismatch,
                ),
            ]);
        } else {
            refusals.push((
                place.credential(right),
                unfinished,
                ObsidianError::InvalidInput,
            ));
        }
        place.wire.paths();
        for (credential, sign_in, refused) in refusals {
            let asked = place.replace_with(&place.phone, credential, place.wire.clone(), sign_in);
            assert_eq!(asked.err(), Some(refused));
        }
        assert_eq!(place.wire.paths(), [""; 0]);
        assert_eq!(place.phone.store.recovery_kit_id().unwrap(), kit);
        assert_eq!(waiting(&place.phone), None);

        let credential = place.credential(right);
        place
            .replace_with(&place.phone, credential, place.wire.clone(), confirmed)
            .unwrap();
        assert_ne!(place.phone.store.recovery_kit_id().unwrap(), kit);
    });
}

#[test]
fn two_new_recovery_keys_that_meet_leave_the_last_one() {
    for older in [false, true] {
        on(older, |place| {
            let (other, _) = place.paired();
            let helper = Arc::clone(place);
            let shown = Arc::new(Mutex::new(None));
            let kept = Arc::clone(&shown);
            let racing = place.at_once(new_keys(older), move || {
                let theirs = helper.replace(&other).unwrap().grouped();
                *kept.lock().unwrap() = Some((other, theirs));
            });
            let mut asked = place.replace_over(&place.phone, racing);
            if place.hosted && asked.is_err() {
                assert_eq!(asked.err(), Some(ObsidianError::SignInExpired));
                assert_eq!(waiting(&place.phone), None);
                asked = place.replace(&place.phone);
            }
            let ours = asked.unwrap().grouped();
            let (other, theirs) = shown.lock().unwrap().take().unwrap();
            place.replaced_theirs(&other, &theirs, &ours);
        });
    }
}

#[test]
fn a_prepared_recovery_key_that_was_overtaken_is_never_used_again() {
    for (older, reached) in [(false, false), (false, true), (true, false), (true, true)] {
        on(older, |place| {
            let (other, _) = place.paired();
            let failing = place.stopped_at(new_keys(older), reached);
            assert!(place.replace_over(&place.phone, failing).is_err());
            let (sealed, prepared) = place.copied(&place.phone);
            assert!(on_disk(&place.phone, &sealed));
            let theirs = place.replace(&other).unwrap().grouped();
            let mut asked = place.replace(&place.phone);
            if asked.is_err() {
                assert!(place.hosted);
                assert_eq!(asked.err(), Some(ObsidianError::SignInExpired));
                asked = place.replace(&place.phone);
            }
            let ours = asked.unwrap().grouped();
            assert_ne!(ours, prepared);
            assert_eq!(
                place.opens(&place.phone, &prepared),
                Err(ObsidianError::WrongCredential)
            );
            assert!(!on_disk(&place.phone, &sealed));
            place.replaced_theirs(&other, &theirs, &ours);
        });
    }
}

impl Place {
    fn replaced_theirs(&self, other: &Phone, theirs: &str, ours: &str) {
        assert_ne!(theirs, ours);
        assert_eq!(waiting(&self.phone).as_deref(), Some(ours));
        self.item(&self.phone, "after");
        assert_eq!(self.titles(other), ["after"]);
        assert_eq!(waiting(other), None);
        for phone in [&self.phone, other] {
            assert_eq!(
                self.opens(phone, theirs),
                Err(ObsidianError::WrongCredential)
            );
            assert_eq!(self.opens(phone, ours), Ok(()));
        }
        self.confirm_key(&self.phone, ours).unwrap();
        self.fresh_sign_in().unwrap();
    }
}

#[test]
fn an_unfinished_removal_and_a_new_recovery_key_finish_each_other() {
    everywhere(|place| {
        let (_, first) = place.paired();
        let (_, second) = place.paired();
        let failing = place.stopped_at(KEYS_AT_ONCE, false);
        assert!(place.remove_over(&place.phone, &first, failing).is_err());
        assert_eq!(place.phone.store.revocation_unfinished(), Ok(true));
        let shown = place.replace(&place.phone).unwrap().grouped();
        assert!(!place.is_active(&first));
        assert_eq!(place.phone.store.revocation_unfinished(), Ok(false));
        assert_eq!(waiting(&place.phone), Some(shown));

        let failing = place.stopped_at(KEYS_AT_ONCE, true);
        assert!(place.replace_over(&place.phone, failing).is_err());
        let mut asked = place.remove(&place.phone, &second);
        if place.hosted {
            assert_eq!(asked.err(), Some(ObsidianError::SignInExpired));
            assert!(waiting(&place.phone).is_some());
            asked = place.remove(&place.phone, &second);
        }
        assert_eq!(waiting(&place.phone), Some(asked.unwrap().grouped()));
        assert!(!place.is_active(&second));
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_device_unlock_change_overtaken_by_another_device_blocks_nothing_after_a_restart() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let mut saved = Vec::new();
        for on in [true, false] {
            for new_key in [true, false] {
                for reopened_first in [true, false] {
                    let key = hardware();
                    let stopped = place.stopped_at(REGISTRY, false);
                    let interrupted = if on {
                        place
                            .turn_on(&key, MASTER_PASSWORD, place.wire.clone())
                            .unwrap();
                        place.turn_off(MASTER_PASSWORD, stopped)
                    } else {
                        place.turn_on(&key, MASTER_PASSWORD, stopped)
                    };
                    assert_eq!(interrupted, Err(ObsidianError::SyncTransport));
                    let case = format!("{on} {new_key} {reopened_first}");
                    let reopen = || {
                        place.phone.store.lock();
                        let credential = place.credential(MASTER_PASSWORD);
                        place.phone.store.unlock(credential).unwrap();
                    };
                    let phone = reopened_first.then(|| place.restarted());
                    if new_key {
                        let shown = place.replace(&other).unwrap().grouped();
                        place.confirm_key(&other, &shown).unwrap();
                        other.store.sync_now(place.wire.clone()).unwrap();
                    } else {
                        let wire = Some(place.wire.clone() as Arc<dyn SyncTransport>);
                        other.store.create_vault(case.clone(), wire).unwrap();
                    }
                    let phone = phone.unwrap_or_else(|| place.restarted());
                    phone.store.sync_now(place.wire.clone()).unwrap();
                    assert_eq!(save(&phone, &case), Ok(()), "{case}");
                    saved.push(case);
                    drop(phone);
                    reopen();
                    saved.sort();
                    assert_eq!(place.titles(&place.phone), saved);
                    assert_eq!(place.titles(&other), saved);
                    if on {
                        place.turn_off(MASTER_PASSWORD, place.wire.clone()).unwrap();
                    }
                    assert!(!place.device_unlock_is_on());
                    reopen();
                }
            }
        }
        assert_eq!(place.added(), 1);
    });
}
