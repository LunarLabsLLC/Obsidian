use obsidian_ffi::SignInReplaced;
use obsidian_sync::auth::LoginFinishResponse;
use serde_bytes::ByteBuf;

use super::super::check::HEADS;
use super::posing::naming;
use super::*;

impl Place {
    pub(super) fn store_identity(&self, identity: Vec<u8>) {
        self.posed.store(true, Ordering::SeqCst);
        self.h.rt.block_on(async {
            sqlx::query("UPDATE accounts SET sign_in_identity = $1")
                .bind(identity)
                .execute(&self.h.server.state.db)
                .await
                .unwrap()
        });
    }

    pub(super) fn stored_identity(&self) -> Vec<u8> {
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        self.log_in(old)
            .unwrap()
            .finished
            .identity
            .unwrap()
            .into_vec()
    }

    pub(super) fn change_keys(&self) -> Result<(), SessionError> {
        self.change_keys_over(self.wire.clone())
    }

    pub(super) fn change_keys_over(
        &self,
        wire: Arc<dyn SyncTransport>,
    ) -> Result<(), SessionError> {
        let recovery = RecoveryKey::generate().unwrap();
        self.change_keys_with(wire, RotationRecovery::Replace(&recovery))
    }

    pub(super) fn change_keys_with(
        &self,
        wire: Arc<dyn SyncTransport>,
        recovery: RotationRecovery<'_>,
    ) -> Result<(), SessionError> {
        self.rest();
        self.phone.store.lock();
        let mut store = self.opened(&self.phone);
        let mut client = Client::open(&store).unwrap();
        let ticket = self.hosted.then(|| self.ticket());
        Session::new(Raw(wire)).change_account_keys(
            &mut client,
            &mut store,
            &KeyChange {
                credential: AccountCredential {
                    secret_key: &self.secret_key(),
                    password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
                },
                recovery,
                device_key: None,
                revoke: None,
                ticket: ticket.as_ref(),
            },
        )
    }

    pub(super) fn warning(&self) -> Option<Vec<String>> {
        let replaced = self.restarted().store.sign_in_replaced().unwrap();
        replaced.map(|replaced| replaced.devices)
    }

    fn answers_with(
        &self,
        identity: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> Arc<dyn SyncTransport> {
        self.logs_in_with(move |stored| stored.map(|stored| identity(&stored)))
    }

    pub(super) fn logs_in_with(
        &self,
        identity: impl Fn(Option<Vec<u8>>) -> Option<Vec<u8>> + Send + 'static,
    ) -> Arc<dyn SyncTransport> {
        self.posed.store(true, Ordering::SeqCst);
        self.between(move |wire, request| {
            let finishing = path(wire, &request) == LOGIN_FINISH;
            let mut answer = wire.send(request)?;
            if finishing && answer.status == 200 {
                let mut login: LoginFinishResponse =
                    obsidian_sync::cbor::decode_canonical(&answer.body, 64 * 1024).unwrap();
                login.identity = identity(login.identity.map(ByteBuf::into_vec)).map(ByteBuf::from);
                answer.body = encode(&login);
            }
            Ok(answer)
        })
    }

    fn told_until_dismissed(&self, left: &str, removed: &[&str]) {
        assert!(self.is_active(left));
        assert!(!removed.iter().any(|device| self.is_active(device)));
        let again = self.restarted();
        let owned = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect();
        let told = |devices: &[&str]| {
            Ok(Some(SignInReplaced {
                devices: owned(devices),
                removed: owned(removed),
            }))
        };
        assert_eq!(again.store.sign_in_replaced(), told(&[left]));
        self.fresh_sign_in().unwrap();
        self.remove(&again, left).unwrap();
        assert!(!self.is_active(left));
        assert_eq!(again.store.sign_in_replaced(), told(&[]));
        self.fresh_sign_in().unwrap();
        again.store.dismiss_sign_in_replaced().unwrap();
        again.store.lock();
        assert_eq!(self.warning(), None);
        self.change_keys().unwrap();
        assert_eq!(self.warning(), None);
    }
}

fn flipped(stored: &[u8]) -> Vec<u8> {
    let at = stored
        .windows(3)
        .position(|part| part == b"ct\x58")
        .unwrap();
    let mut garbage = stored.to_vec();
    garbage[at + 10] ^= 1;
    garbage
}

pub(super) fn device_of(identity: &[u8]) -> String {
    let (_, device) = obsidian_vault::sign_in_identity_device(identity).unwrap();
    HEXLOWER.encode(&device.0)
}

fn a_replaced_copy_is_told(removing: bool) {
    everywhere(|place| {
        let (_, device) = place.paired();
        let genuine = place.stored_identity();
        let own = HEXLOWER.decode(device.as_bytes()).unwrap();
        place.store_identity(naming(&genuine, own.try_into().unwrap()));
        assert_eq!(
            place.fresh_sign_in().err(),
            Some(ObsidianError::SignInReplaced)
        );
        assert_eq!(place.phone.store.sign_in_replaced(), Ok(None));
        if removing {
            place.remove(&place.phone, &device).unwrap();
        } else {
            place.change_keys().unwrap();
        }
        assert!(!place.is_active(&device));
        place.told_until_dismissed(&device_of(&genuine), &[&device]);
    });
}

#[test]
fn a_removal_tells_about_a_replaced_sign_in_identity() {
    a_replaced_copy_is_told(true);
}

#[test]
fn a_key_change_tells_about_a_replaced_sign_in_identity() {
    a_replaced_copy_is_told(false);
}

fn an_identity_replaced_with_the_keys_is_told(names_the_phone: bool) {
    everywhere(|place| {
        let (stolen, _) = place.paired();
        place.phone.store.lock();
        let phone = place.opened(&place.phone).device_id();
        let own = place.rotates_and_names(&stolen, names_the_phone.then_some(phone));
        assert!(place.fresh_sign_in().is_err());
        assert_eq!(place.warning(), None);
        place.change_keys().unwrap();
        let own = HEXLOWER.encode(&own.0);
        assert_eq!(place.is_active(&own), names_the_phone);
        let left = place.warning().unwrap();
        assert_eq!(left.len(), 1);
        assert_ne!(left[0], own);
        assert_ne!(left[0], device_of(&place.stored_identity()));
        let removed: &[&str] = if names_the_phone { &[] } else { &[&own] };
        place.told_until_dismissed(&left[0], removed);
    });
}

#[test]
fn a_key_change_tells_about_an_identity_replaced_with_the_keys() {
    an_identity_replaced_with_the_keys_is_told(false);
}

#[test]
fn a_key_change_tells_about_an_identity_that_names_this_device() {
    an_identity_replaced_with_the_keys_is_told(true);
}

fn an_identity_replaced_during_an_interrupted_change_is_told(removing: bool) {
    for (older, names_the_phone) in [(false, false), (false, true), (true, false), (true, true)] {
        on(older, |place| {
            let (_, device) = place.paired();
            let (stolen, _) = place.paired();
            let cut = place.stopped_at(new_keys(older), false);
            if removing {
                assert_eq!(
                    place.remove_over(&place.phone, &device, cut).err(),
                    Some(ObsidianError::SyncTransport)
                );
            } else {
                assert_eq!(place.change_keys_over(cut), Err(SessionError::Unreachable));
            }
            assert_eq!(place.warning(), None);
            let own = place.opened(&place.phone).device_id();
            let own = place.rotates_and_names(&stolen, names_the_phone.then_some(own));
            let phone = place.restarted();
            let again = || match removing {
                true => place.remove(&phone, &device).is_ok(),
                false => place.change_keys().is_ok(),
            };
            assert_eq!(again(), !place.hosted);
            if place.hosted {
                assert!(again());
            }
            phone.store.lock();
            assert_eq!(place.is_active(&device), !removing);
            let own = HEXLOWER.encode(&own.0);
            let left = place.warning().unwrap();
            assert_eq!(left.len(), 1);
            assert_ne!(left[0], own);
            assert_ne!(left[0], device_of(&place.stored_identity()));
            let removed: &[&str] = if names_the_phone { &[] } else { &[&own] };
            place.told_until_dismissed(&left[0], removed);
        });
    }
}

#[test]
fn a_resumed_removal_tells_about_an_identity_replaced_meanwhile() {
    an_identity_replaced_during_an_interrupted_change_is_told(true);
}

#[test]
fn a_resumed_key_change_tells_about_an_identity_replaced_meanwhile() {
    an_identity_replaced_during_an_interrupted_change_is_told(false);
}

#[test]
fn a_removal_that_landed_before_tells_about_an_identity_replaced_since() {
    for older in [false, true] {
        on(older, |place| {
            let (_, device) = place.paired();
            let (stolen, _) = place.paired();
            let cut = place.stopped_at(new_keys(older), true);
            let lost = Some(ObsidianError::SyncTransport);
            assert_eq!(place.remove_over(&place.phone, &device, cut).err(), lost);
            assert!(!place.is_active(&device));
            assert_eq!(place.warning(), None);
            let own = place.rotates_and_names(&stolen, None);
            let phone = place.restarted();
            if place.hosted {
                let asked = place.remove(&phone, &device).err();
                assert_eq!(asked, Some(ObsidianError::SignInExpired));
            }
            let asked = place.remove(&phone, &device).err();
            assert_eq!(asked, Some(ObsidianError::RecoveryKeyReplacedElsewhere));
            phone.store.lock();
            let own = HEXLOWER.encode(&own.0);
            let left = place.warning().unwrap();
            assert_eq!(left.len(), 1);
            assert_ne!(left[0], own);
            assert_ne!(left[0], device_of(&place.stored_identity()));
            place.change_keys().unwrap();
            place.told_until_dismissed(&left[0], &[&own]);
        });
    }
}

#[test]
fn a_removal_sent_again_tells_about_an_identity_replaced_meanwhile() {
    for older in [false, true] {
        on(older, |place| {
            let (_, device) = place.paired();
            let cut = place.stopped_at(new_keys(older), false);
            let lost = Some(ObsidianError::SyncTransport);
            assert_eq!(place.remove_over(&place.phone, &device, cut).err(), lost);
            let genuine = place.stored_identity();
            let own = HEXLOWER.decode(device.as_bytes()).unwrap();
            place.store_identity(naming(&genuine, own.try_into().unwrap()));
            place.remove(&place.phone, &device).unwrap();
            assert!(!place.is_active(&device));
            assert!(place.warning().is_some());
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn a_removal_resumed_after_an_honest_key_change_needs_no_other_confirmation() {
    for (older, reached) in [(false, false), (false, true), (true, false), (true, true)] {
        on(older, |place| {
            let (_, first) = place.paired();
            let (_, second) = place.paired();
            let (other, _) = place.paired();
            let cut = place.stopped_at(new_keys(older), reached);
            let lost = Some(ObsidianError::SyncTransport);
            assert_eq!(place.remove_over(&place.phone, &first, cut).err(), lost);
            place.remove(&other, &second).unwrap();
            let again = place.remove(&place.phone, &first).err();
            let told = reached.then_some(ObsidianError::RecoveryKeyReplacedElsewhere);
            assert_eq!(again, told);
            assert!(!place.is_active(&first));
            let shown = place.phone.store.pending_new_recovery_key().unwrap();
            assert_eq!(shown.is_some(), !reached);
            let own = Some(ObsidianError::DeviceAlreadyRemoved);
            let restarted = place.restarted();
            assert_eq!(place.remove(&restarted, &first).err(), told.or(own));
            restarted.store.lock();
            assert_eq!(place.warning(), None);
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn a_device_that_signed_in_changes_the_keys_without_a_warning() {
    everywhere(|place| {
        let signed_in = place.fresh_sign_in().unwrap();
        for _ in 0..2 {
            let (_, device) = place.paired();
            place.remove(&signed_in, &device).unwrap();
            assert!(!place.is_active(&device));
            let (_, device) = place.paired();
            place.remove(&place.phone, &device).unwrap();
        }
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_leftover_identity_cannot_point_at_a_device_that_signed_in() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let before = place.active();
        let signed_in = place.fresh_sign_in().unwrap();
        let after = place.active();
        let [phone] = after.difference(&before).collect::<Vec<_>>()[..] else {
            panic!("one device signed in");
        };
        let genuine = place.stored_identity();
        place.takes_over_a_throwaway();
        let own = HEXLOWER.decode(device.as_bytes()).unwrap();
        place.store_identity(naming(&genuine, own.try_into().unwrap()));
        place.change_keys().unwrap();
        let genuine = device_of(&genuine);
        assert!(place.is_active(phone));
        assert_eq!(place.warning(), Some(vec![genuine.clone()]));
        place.told_until_dismissed(&genuine, &[&device]);
        signed_in.store.sync_now(place.wire.clone()).unwrap();
    });
}

#[test]
fn garbage_from_the_server_only_causes_the_warning() {
    everywhere(|place| {
        for _ in 0..2 {
            let garbage = place.answers_with(flipped);
            place.change_keys_over(garbage).unwrap();
            assert_eq!(place.warning(), Some(Vec::new()));
        }
        let genuine = place.stored_identity();
        let naming_nobody = place.answers_with(|stored| naming(stored, [9; 16]));
        place.change_keys_over(naming_nobody).unwrap_err();
        assert_eq!(place.warning(), Some(vec![device_of(&genuine)]));
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn an_unreadable_identity_is_told_and_a_newer_one_is_not() {
    everywhere(|place| {
        let newer = place.answers_with(|stored| {
            let mut newer = stored.to_vec();
            newer[3] = 2;
            newer
        });
        assert_eq!(
            place.change_keys_over(newer),
            Err(SessionError::Sync(SyncError::Vault(
                obsidian_vault::VaultError::UnsupportedVersion
            )))
        );
        assert_eq!(place.warning(), None);
        let garbage = place.answers_with(|_| b"garbage".to_vec());
        place.change_keys_over(garbage).unwrap_err();
        assert_eq!(place.warning().map(|left| left.len()), Some(1));
        place.change_keys().unwrap();
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn an_interrupted_key_change_is_no_replaced_identity() {
    for step in [CHANGE_START, CHANGE_FINISH] {
        on(true, |place| {
            let cut = place.stopped_at(step, false);
            assert_eq!(place.change_keys_over(cut), Err(SessionError::Unreachable));
            assert_eq!(
                place.fresh_sign_in().err(),
                Some(ObsidianError::SyncIntegrity),
                "{step}"
            );
            finishes_without_a_warning(place);
        });
    }
}

#[test]
fn an_interrupted_change_of_keys_and_credential_is_no_replaced_identity() {
    for reached in [false, true] {
        everywhere(|place| {
            let cut = place.stopped_at(KEYS_AT_ONCE, reached);
            assert_eq!(place.change_keys_over(cut), Err(SessionError::Unreachable));
            if reached {
                place.fresh_sign_in().unwrap();
            }
            place.wire.paths();
            finishes_without_a_warning(place);
            let apart = [EPOCHS, CHANGE_FINISH];
            let paths = place.wire.paths();
            assert!(!paths.iter().any(|sent| apart.contains(&sent.as_str())));
        });
    }
}

fn finishes_without_a_warning(place: &Place) {
    assert_eq!(place.warning(), None);
    assert_eq!(place.change_keys().is_err(), place.hosted);
    assert_eq!(place.warning(), None);
    place.change_keys().unwrap();
    assert_eq!(place.warning(), None);
    place.fresh_sign_in().unwrap();
}

#[test]
fn keys_changed_elsewhere_during_a_login_are_no_replaced_identity() {
    for twice in [false, true] {
        everywhere(|place| {
            let (_, first) = place.paired();
            let (_, second) = place.paired();
            let (_, third) = place.paired();
            let (other, _) = place.paired();
            let helper = Arc::clone(place);
            let (mut login, mut read) = (false, false);
            let racing = place.between(move |wire, request| {
                let at = path(wire, &request);
                if at == LOGIN_START && !std::mem::replace(&mut login, true) {
                    helper.remove(&other, &second).unwrap();
                }
                if twice && login && at == HEADS && !std::mem::replace(&mut read, true) {
                    helper.remove(&other, &third).unwrap();
                    return wire.send(helper.signed_again(request));
                }
                wire.send(request)
            });
            let mut asked = place.remove_over(&place.phone, &first, racing).err();
            if asked == Some(ObsidianError::SignInExpired) {
                asked = place.remove(&place.phone, &first).err();
            }
            assert_eq!(asked, None);
            assert!(!place.is_active(&first));
            assert_eq!(place.warning(), None);
            place.fresh_sign_in().unwrap();
        });
    }
}
