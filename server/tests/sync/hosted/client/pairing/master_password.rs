use obsidian_crypto::{CryptoError, DeviceKeyKind, DeviceWrappingKey};
use obsidian_ffi::SyncNowOutcome;
use obsidian_vault::{Rotation, RotationPassword, RotationRecovery};
use zeroize::Zeroizing;

use super::device_unlock::{FAULTS, Fault};
use super::*;

const NEXT_PASSWORD: &[u8] = b"another long master password";
const EPOCHS: &str = "/v1/epochs";

struct RawKey(Arc<HardwareKey>);

impl DeviceWrappingKey for RawKey {
    fn kind(&self) -> DeviceKeyKind {
        DeviceKeyKind::Wrapping
    }

    fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let wrapped = self.0.wrap(aad.to_vec(), key.to_vec());
        wrapped.map_err(|_| CryptoError::DeviceKey)
    }

    fn unwrap(&self, aad: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let key = self.0.unwrap(aad.to_vec(), wrapped.to_vec());
        key.map(|key| Zeroizing::new(key.bytes().to_vec()))
            .map_err(|_| CryptoError::DeviceKey)
    }
}

struct Linked {
    h: Harness,
    wire: Arc<ClientWire>,
    phone: Phone,
    key: Arc<HardwareKey>,
}

fn typed(password: &[u8]) -> Credential {
    Credential::Password {
        password: password.to_vec().into(),
    }
}

impl Linked {
    fn on(h: Harness) -> Self {
        let dir = Dir(temp_dir());
        let path = dir.0.join("vault.sqlite");
        let protection = Protection::Password(MASTER_PASSWORD, Argon2Profile::Standard);
        let store = VaultStore::create(&path, protection).unwrap();
        let vault = store.personal_vault();
        let account = AccountId(store.sync_state().unwrap().account().0);
        let owner = h.owner_as(Some(account));
        let Device { store, _dir, .. } =
            register_store(&h, &mut h.session(), &owner, store, vault, dir);
        drop(store);
        let store = ObsidianStore::new(path.to_str().unwrap().to_owned());
        let linked = Self {
            wire: ClientWire::new(&h, PUBLIC_URL, Issuer::new()),
            phone: Phone { store, _dir },
            key: hardware(),
            h,
        };
        let store = &linked.phone.store;
        store.unlock(typed(MASTER_PASSWORD)).unwrap();
        store
            .enrol_device(
                linked.device_key(),
                Some(typed(MASTER_PASSWORD)),
                Some(linked.wire.clone()),
            )
            .unwrap();
        linked.syncs();
        linked
    }

    fn device_key(&self) -> DeviceKey {
        DeviceKey::Wrapping {
            key: self.key.clone(),
        }
    }

    fn syncs(&self) {
        assert_eq!(
            self.phone.store.sync_now(self.wire.clone()),
            Ok(SyncNowOutcome::Synced)
        );
    }

    fn opens(&self, password: &[u8]) {
        let key = self.device_key();
        for credential in [Credential::Device { key }, typed(password)] {
            self.phone.store.lock();
            self.phone.store.unlock(credential).unwrap();
        }
    }

    fn registry_head(&self) -> i64 {
        self.h.rt.block_on(async {
            sqlx::query_scalar("SELECT MAX(seq) FROM sync_registry_entries")
                .fetch_one(&self.h.server.state.db)
                .await
                .unwrap()
        })
    }

    fn change_keys_without_an_answer(&self) {
        let password = Some(RotationPassword::Current(MASTER_PASSWORD));
        self.start_without_an_answer(RotationRecovery::None, password);
    }

    fn start_without_an_answer(
        &self,
        recovery: RotationRecovery<'_>,
        password: Option<RotationPassword<'_>>,
    ) {
        self.wire.lose_reply_once(EPOCHS);
        assert_eq!(
            self.rotate(recovery, password),
            Err(SessionError::Unreachable)
        );
        self.phone.store.unlock(typed(MASTER_PASSWORD)).unwrap();
    }

    fn rotate(
        &self,
        recovery: RotationRecovery<'_>,
        password: Option<RotationPassword<'_>>,
    ) -> Result<(), SessionError> {
        self.phone.store.lock();
        let path = self.phone._dir.0.join("vault.sqlite");
        let mut store = VaultStore::unlock(&path, Unlock::Password(MASTER_PASSWORD)).unwrap();
        let mut client = Client::open(&store).unwrap();
        let rotation = Rotation {
            recovery,
            device_key: Some(&RawKey(self.key.clone())),
            password,
        };
        Session::new(Raw(self.wire.clone())).rotate_keys(
            &mut client,
            &mut store,
            rotation,
            None,
            None,
        )
    }

    fn change(
        &self,
        key: Option<DeviceKey>,
        profile: PasswordProfile,
    ) -> Result<(), ObsidianError> {
        self.change_over(
            [MASTER_PASSWORD, NEXT_PASSWORD],
            key,
            profile,
            self.wire.clone(),
        )
    }

    fn change_over(
        &self,
        [current, next]: [&[u8]; 2],
        key: Option<DeviceKey>,
        profile: PasswordProfile,
        wire: Arc<dyn SyncTransport>,
    ) -> Result<(), ObsidianError> {
        self.phone.store.set_master_password(
            typed(current),
            next.to_vec().into(),
            profile,
            false,
            None,
            key,
            Some(wire),
        )
    }

    fn faulty(&self, fault: Fault) -> Arc<dyn SyncTransport> {
        Arc::new(Between {
            wire: self.wire.clone(),
            step: Mutex::new(fault.on()),
        })
    }

    fn refuses(
        &self,
        call: impl Fn(&Self, Option<DeviceKey>, PasswordProfile) -> Result<(), ObsidianError>,
    ) {
        let head = self.registry_head();
        self.wire.paths();
        for (key, profile, refusal) in [
            (
                None,
                PasswordProfile::Standard,
                ObsidianError::CredentialTooWeak,
            ),
            (
                Some(self.device_key()),
                PasswordProfile::Constrained,
                ObsidianError::NotAllowed,
            ),
        ] {
            assert_eq!(call(self, key, profile), Err(refusal));
            assert_eq!(self.wire.paths(), Vec::<String>::new());
            assert_eq!(self.registry_head(), head);
            self.opens(MASTER_PASSWORD);
        }
    }

    fn refuses_device_unlock_alone(&self) {
        let key = || self.device_key();
        let head = self.registry_head();
        let store = &self.phone.store;
        store.lock();
        store.unlock(Credential::Device { key: key() }).unwrap();
        self.wire.paths();
        for may_have_leaked in [false, true] {
            let set = store.set_master_password(
                Credential::Device { key: key() },
                NEXT_PASSWORD.to_vec().into(),
                PasswordProfile::Standard,
                may_have_leaked,
                None,
                Some(key()),
                Some(self.wire.clone()),
            );
            assert_eq!(set, Err(ObsidianError::MasterPasswordRequired));
        }
        assert_eq!(self.wire.paths(), Vec::<String>::new());
        assert_eq!(self.registry_head(), head);
        self.opens(MASTER_PASSWORD);
    }
}

fn a_refused_password_change_leaves_server_and_phone_unchanged(h: Harness) {
    let linked = Linked::on(h);
    linked.refuses(Linked::change);
    linked.refuses_device_unlock_alone();
    linked.syncs();
    linked.wire.lose_reply_once(REGISTRY);
    assert_eq!(
        linked.change(Some(linked.device_key()), PasswordProfile::Standard),
        Err(ObsidianError::SyncTransport)
    );
    linked.refuses_device_unlock_alone();
    linked
        .change(Some(linked.device_key()), PasswordProfile::Standard)
        .unwrap();
    linked.opens(NEXT_PASSWORD);
    linked.syncs();
}

#[test]
fn a_refused_password_change_leaves_server_and_phone_unchanged_on_sqlite() {
    a_refused_password_change_leaves_server_and_phone_unchanged(Harness::sqlite());
}

#[test]
fn a_refused_password_change_leaves_server_and_phone_unchanged_on_postgres() {
    if let Some(h) = Harness::postgres() {
        a_refused_password_change_leaves_server_and_phone_unchanged(h);
    }
}

fn an_unfinished_password_change_is_never_called_synced(h: Harness) {
    let linked = Linked::on(h);
    let mut passwords = [MASTER_PASSWORD, NEXT_PASSWORD];
    for fault in FAULTS {
        let change = |wire| {
            let key = Some(linked.device_key());
            linked.change_over(passwords, key, PasswordProfile::Standard, wire)
        };
        let waits = |phone: &Phone| {
            assert_eq!(
                phone.store.sync_now(linked.wire.clone()),
                Err(ObsidianError::MasterPasswordRequired),
                "{fault:?}"
            );
            assert!(phone.has_device_unlock());
        };
        assert_eq!(change(linked.faulty(fault)), Err(fault.error()));
        waits(&linked.phone);
        let key = linked.device_key();
        for credential in [Credential::Device { key }, typed(passwords[0])] {
            let phone = linked.phone.reopened(credential);
            waits(&phone);
            phone.store.lock();
        }
        linked.phone.store.unlock(typed(passwords[0])).unwrap();
        change(linked.wire.clone()).unwrap();
        linked.opens(passwords[1]);
        save(&linked.phone, "after the repeat").unwrap();
        linked.syncs();
        passwords.reverse();
    }
}

#[test]
fn an_unfinished_password_change_is_never_called_synced_on_sqlite() {
    an_unfinished_password_change_is_never_called_synced(Harness::sqlite());
}

#[test]
fn an_unfinished_password_change_is_never_called_synced_on_postgres() {
    if let Some(h) = Harness::postgres() {
        an_unfinished_password_change_is_never_called_synced(h);
    }
}

fn a_turn_off_replaces_another_waiting_change(h: Harness) {
    let linked = Linked::on(h);
    let store = &linked.phone.store;
    let credential = || Some(typed(MASTER_PASSWORD));
    for fault in FAULTS {
        for new_password in [false, true] {
            let wire = linked.faulty(fault);
            let key = linked.device_key();
            let waiting = match new_password {
                true => linked.change_over(
                    [MASTER_PASSWORD, NEXT_PASSWORD],
                    Some(key),
                    PasswordProfile::Standard,
                    wire,
                ),
                false => store.enrol_device(key, credential(), Some(wire)),
            };
            assert_eq!(waiting, Err(fault.error()));
            let offline = Arc::new(Between {
                wire: linked.wire.clone(),
                step: Mutex::new(|_: &ClientWire, _| Err(SyncTransportError::Failed)),
            });
            assert_eq!(
                store.remove_device(typed(MASTER_PASSWORD), Some(offline)),
                Err(ObsidianError::SyncTransport)
            );
            let phone = linked.phone.reopened(typed(MASTER_PASSWORD));
            assert_eq!(
                phone.store.sync_now(linked.wire.clone()),
                Ok(SyncNowOutcome::Synced),
                "{fault:?}, new password {new_password}"
            );
            assert!(!phone.has_device_unlock());
            save(&phone, "after the turn off").unwrap();
            phone.store.lock();
            store.unlock(typed(MASTER_PASSWORD)).unwrap();
            let key = linked.device_key();
            store
                .enrol_device(key, credential(), Some(linked.wire.clone()))
                .unwrap();
            linked.syncs();
        }
    }
}

#[test]
fn a_turn_off_replaces_another_waiting_change_on_sqlite() {
    a_turn_off_replaces_another_waiting_change(Harness::sqlite());
}

#[test]
fn a_turn_off_replaces_another_waiting_change_on_postgres() {
    if let Some(h) = Harness::postgres() {
        a_turn_off_replaces_another_waiting_change(h);
    }
}

fn a_plain_sync_finishes_a_turn_off_or_says_that_saving_waits(h: Harness) {
    let linked = Linked::on(h);
    let path = linked.phone._dir.0.join("vault.sqlite");
    let key = RawKey(linked.key.clone());
    let sync = |unlock| {
        linked.phone.store.lock();
        let mut store = VaultStore::unlock(&path, unlock).unwrap();
        let mut client = Client::open(&store).unwrap();
        Session::new(Raw(linked.wire.clone())).sync_unless_maintenance(
            &mut client,
            &mut store,
            None,
        )
    };
    for fault in FAULTS {
        assert_eq!(
            linked
                .phone
                .store
                .remove_device(typed(MASTER_PASSWORD), Some(linked.faulty(fault))),
            Err(fault.error())
        );
        let waits = match fault {
            Fault::AnswerLost => SessionError::Refused {
                status: 401,
                code: Some(SyncErrorCode::Proof),
            },
            _ => VaultError::RotationRequired.into(),
        };
        assert_eq!(sync(Unlock::Device(&key)), Err(waits));
        assert_eq!(
            sync(Unlock::Password(MASTER_PASSWORD)),
            Ok(obsidian_sync::session::SyncOutcome::Synced)
        );
        let store = &linked.phone.store;
        store.unlock(typed(MASTER_PASSWORD)).unwrap();
        assert!(!linked.phone.has_device_unlock());
        save(&linked.phone, "after a plain sync").unwrap();
        linked.syncs();
        let credential = Some(typed(MASTER_PASSWORD));
        store
            .enrol_device(linked.device_key(), credential, Some(linked.wire.clone()))
            .unwrap();
    }
}

#[test]
fn a_plain_sync_finishes_a_turn_off_or_says_that_saving_waits_on_sqlite() {
    a_plain_sync_finishes_a_turn_off_or_says_that_saving_waits(Harness::sqlite());
}

#[test]
fn a_plain_sync_finishes_a_turn_off_or_says_that_saving_waits_on_postgres() {
    if let Some(h) = Harness::postgres() {
        a_plain_sync_finishes_a_turn_off_or_says_that_saving_waits(h);
    }
}

fn a_refused_resume_leaves_server_and_phone_unchanged(h: Harness) {
    let linked = Linked::on(h);
    linked.change_keys_without_an_answer();
    linked.refuses(Linked::change);
    linked.refuses_device_unlock_alone();
    let head = linked.registry_head();
    linked.wire.paths();
    assert_eq!(
        linked.phone.store.resume_rotation(
            Some(linked.device_key()),
            Some(NEXT_PASSWORD.to_vec().into()),
            Some(PasswordProfile::Standard),
            Some(linked.wire.clone()),
        ),
        Err(ObsidianError::MasterPasswordRequired)
    );
    assert_eq!(linked.wire.paths(), Vec::<String>::new());
    linked
        .change(Some(linked.device_key()), PasswordProfile::Standard)
        .unwrap();
    assert_eq!(linked.registry_head(), head);
    linked.opens(NEXT_PASSWORD);
    linked.syncs();
}

#[test]
fn a_refused_resume_leaves_server_and_phone_unchanged_on_sqlite() {
    a_refused_resume_leaves_server_and_phone_unchanged(Harness::sqlite());
}

#[test]
fn a_refused_resume_leaves_server_and_phone_unchanged_on_postgres() {
    if let Some(h) = Harness::postgres() {
        a_refused_resume_leaves_server_and_phone_unchanged(h);
    }
}

fn device_unlock_alone_replaces_the_recovery_key_and_still_opens(h: Harness) {
    let linked = Linked::on(h);
    let store = &linked.phone.store;
    let device = || Credential::Device {
        key: linked.device_key(),
    };
    let unlock = || {
        store.lock();
        store.unlock(device()).unwrap();
    };
    let replace = |wire| {
        store
            .replace_synced_recovery_key(device(), Some(linked.device_key()), None, wire, None)
            .map(|shown| shown.grouped())
    };
    let opens = |shown: String| {
        let recovery_key = shown.into_bytes().into();
        store.lock();
        store
            .unlock(Credential::RecoveryKey { recovery_key })
            .unwrap();
        unlock();
        linked.syncs();
    };
    let refuses = || {
        unlock();
        let head = linked.registry_head();
        linked.wire.paths();
        assert_eq!(
            replace(linked.wire.clone()),
            Err(ObsidianError::MasterPasswordRequired)
        );
        assert_eq!(linked.wire.paths(), Vec::<String>::new());
        assert_eq!(linked.registry_head(), head);
        linked.opens(MASTER_PASSWORD);
    };
    let shown = || store.pending_new_recovery_key().unwrap().unwrap().grouped();
    refuses();

    linked.start_without_an_answer(RotationRecovery::New, None);
    refuses();
    let head = linked.registry_head();
    store
        .resume_rotation(
            Some(linked.device_key()),
            Some(MASTER_PASSWORD.to_vec().into()),
            None,
            Some(linked.wire.clone()),
        )
        .unwrap();
    assert_eq!(linked.registry_head(), head);
    linked.opens(MASTER_PASSWORD);
    opens(shown());

    linked.rotate(RotationRecovery::New, None).unwrap();
    unlock();
    assert!(!store.unlock_methods().unwrap().password);
    opens(shown());

    for answered in [false, true] {
        for at in 0.. {
            let (cut, sent) = cut_at(&linked.wire, at, answered);
            let replaced = replace(cut);
            unlock();
            opens(replaced.unwrap_or_else(|_| replace(linked.wire.clone()).unwrap()));
            if sent.load(Ordering::SeqCst) <= at {
                assert!(at > 2);
                break;
            }
        }
    }
}

#[test]
fn device_unlock_alone_replaces_the_recovery_key_and_still_opens_on_sqlite() {
    device_unlock_alone_replaces_the_recovery_key_and_still_opens(Harness::sqlite());
}

#[test]
fn device_unlock_alone_replaces_the_recovery_key_and_still_opens_on_postgres() {
    if let Some(h) = Harness::postgres() {
        device_unlock_alone_replaces_the_recovery_key_and_still_opens(h);
    }
}

fn a_key_change_finishes_after_the_device_key_is_lost(h: Harness) {
    let linked = Linked::on(h);
    let store = &linked.phone.store;
    let finish = |wire| {
        store.resume_rotation(
            None,
            Some(MASTER_PASSWORD.to_vec().into()),
            None,
            Some(wire),
        )
    };
    for answered in [false, true] {
        for at in 0.. {
            linked.change_keys_without_an_answer();
            let head = linked.registry_head();
            linked.wire.paths();
            assert_eq!(
                finish(linked.wire.clone()),
                Err(ObsidianError::CredentialTooWeak)
            );
            store
                .remove_device(typed(MASTER_PASSWORD), Some(linked.wire.clone()))
                .unwrap();
            assert_eq!(linked.wire.paths(), Vec::<String>::new());
            assert!(!store.unlock_methods().unwrap().device_key);
            let (cut, sent) = cut_at(&linked.wire, at, answered);
            let finished = finish(cut);
            store.lock();
            store.unlock(typed(MASTER_PASSWORD)).unwrap();
            finished.or_else(|_| finish(linked.wire.clone())).unwrap();
            assert_eq!(linked.registry_head(), head);
            linked.syncs();
            store
                .enrol_device(
                    linked.device_key(),
                    Some(typed(MASTER_PASSWORD)),
                    Some(linked.wire.clone()),
                )
                .unwrap();
            linked.opens(MASTER_PASSWORD);
            linked.syncs();
            if sent.load(Ordering::SeqCst) <= at {
                assert!(at > 0);
                break;
            }
        }
    }
}

#[test]
fn a_key_change_finishes_after_the_device_key_is_lost_on_sqlite() {
    a_key_change_finishes_after_the_device_key_is_lost(Harness::sqlite());
}

#[test]
fn a_key_change_finishes_after_the_device_key_is_lost_on_postgres() {
    if let Some(h) = Harness::postgres() {
        a_key_change_finishes_after_the_device_key_is_lost(h);
    }
}
