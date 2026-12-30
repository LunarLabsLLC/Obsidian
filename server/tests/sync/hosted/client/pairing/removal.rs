use obsidian_account::RootKeySlot;
use obsidian_crypto::RecoveryKey;
use obsidian_ffi::RecoveryKeyDisplay;
use obsidian_sync::{AccountLogin, KeyChange};
use obsidian_vault::{AccountCredential, DeviceId, RotationRecovery, Unlock, VaultStore, Via};

use super::*;

mod at_once;
mod elsewhere;
mod full;
mod kit;
mod listed;
mod long_registry;
mod lost_key;
mod named;
mod new_keys;
mod organization;
mod posing;
mod recovery_key;
mod refused;
mod replaced;
mod stalled;

const EPOCHS: &str = "/v1/epochs";
const CHANGE_START: &str = "/v1/auth/opaque/change/start";
const CHANGE_FINISH: &str = "/v1/auth/opaque/change/finish";
const NEW_PASSWORD: &str = "a password chosen on another device";

fn new_keys(older: bool) -> &'static str {
    if older { EPOCHS } else { KEYS_AT_ONCE }
}

type Removed = Result<Arc<RecoveryKeyDisplay>, ObsidianError>;
type Held = Arc<Mutex<Option<SyncRequest>>>;

impl Place {
    fn confirmation(&self) -> Option<Arc<HostedSignIn>> {
        self.hosted.then(|| {
            let sign_in = HostedSignIn::for_confirmation().unwrap();
            let returned = self
                .wire
                .approve(&sign_in.browser_url().unwrap(), self.person);
            let account = sign_in.finish(returned, self.wire.clone()).unwrap();
            assert_eq!(account, existing(&self.created));
            sign_in
        })
    }

    pub(super) fn paired(&self) -> (Phone, String) {
        self.rest();
        let (offer, scan, code) = self.matched();
        self.confirm(&scan, &code).unwrap();
        let wire = self.wire.clone();
        assert!(offer.approved_account(password(), wire).unwrap().is_some());
        let phone = self.accept(&offer).unwrap();
        phone.store.sync_now(self.wire.clone()).unwrap();
        self.phone.store.sync_now(self.wire.clone()).unwrap();
        self.rest();
        (phone, scan.device_id())
    }

    pub(super) fn rest(&self) {
        self.h.rt.block_on(async {
            sqlx::query("DELETE FROM rate_windows")
                .execute(&self.h.server.state.db)
                .await
                .unwrap();
        });
        self.forget_logins();
    }

    fn forget_logins(&self) {
        let state = &self.h.server.state;
        let logins: Vec<Vec<u8>> = self.h.rt.block_on(async {
            sqlx::query_scalar("SELECT id FROM pending_auth WHERE kind = 'enrolment'")
                .fetch_all(&state.db)
                .await
                .unwrap()
        });
        for login in logins {
            state.enrolments.take(&login.try_into().unwrap());
        }
    }

    pub(super) fn remove(&self, phone: &Phone, device: &str) -> Removed {
        self.remove_over(phone, device, self.wire.clone())
    }

    fn remove_over(&self, phone: &Phone, device: &str, wire: Arc<dyn SyncTransport>) -> Removed {
        self.remove_as(phone, device, MASTER_PASSWORD, wire)
    }

    fn remove_as(
        &self,
        phone: &Phone,
        device: &str,
        password: &[u8],
        wire: Arc<dyn SyncTransport>,
    ) -> Removed {
        self.rest();
        let removed = phone.store.revoke_device(
            device.to_owned(),
            self.credential(password),
            None,
            None,
            None,
            Some(wire),
            self.confirmation(),
        );
        if !self.posed.load(Ordering::SeqCst) {
            assert_eq!(phone.store.sign_in_replaced(), Ok(None));
        }
        removed
    }

    fn fresh_sign_in(&self) -> Result<Phone, ObsidianError> {
        self.fresh_sign_in_with(MASTER_PASSWORD)
    }

    fn fresh_sign_in_with(&self, password: &[u8]) -> Result<Phone, ObsidianError> {
        self.rest();
        self.sign_in_with(password)
    }

    fn sign_in_with(&self, password: &[u8]) -> Result<Phone, ObsidianError> {
        let password = || password.to_vec().into();
        let phone = Phone::new();
        if self.hosted {
            let (sign_in, account) = entered(&self.wire, self.person);
            assert_eq!(account, existing(&self.created));
            phone.sign_in(&sign_in, &self.created.secret_key, password(), &self.wire)?;
        } else {
            phone.sign_in_local(
                &self.created,
                &self.created.secret_key,
                password(),
                &self.wire,
            )?;
        }
        Ok(phone)
    }

    fn secret_key(&self) -> SecretKey {
        let account = HEXLOWER.decode(self.created.account_id.as_bytes()).unwrap();
        let text = std::str::from_utf8(self.created.secret_key.bytes()).unwrap();
        SecretKey::parse(text, AccountId(account.try_into().unwrap())).unwrap()
    }

    fn opened(&self, phone: &Phone) -> VaultStore {
        let credential = AccountCredential {
            secret_key: &self.secret_key(),
            password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
        };
        VaultStore::unlock(
            &phone._dir.0.join("vault.sqlite"),
            Unlock::Account(credential),
        )
        .unwrap()
    }

    fn arrives(&self, held: &Held) -> u16 {
        self.phone.store.lock();
        let late = held.lock().unwrap().take().unwrap();
        self.h.rt.block_on(async {
            sqlx::query("UPDATE pending_auth SET expires_at = expires_at + 3600")
                .execute(&self.h.server.state.db)
                .await
                .unwrap()
        });
        self.wire.send(self.signed_again(late)).unwrap().status
    }

    fn signed_again(&self, mut request: SyncRequest) -> SyncRequest {
        if let Some(proof) = &mut request.proof {
            let held = RequestProof::from_header(proof).unwrap();
            let store = self.opened(&self.phone);
            *proof = signed_now(&store, &held, *held.jti(), &request.body);
        }
        request
    }

    fn restarted(&self) -> Phone {
        self.phone.store.lock();
        let path = self.phone._dir.0.join("vault.sqlite");
        let phone = Phone {
            store: ObsidianStore::new(path.to_str().unwrap().to_owned()),
            _dir: Dir(temp_dir()),
        };
        phone
            .store
            .unlock(self.credential(MASTER_PASSWORD))
            .unwrap();
        phone
    }

    fn log_in(&self, password: &str) -> Result<AccountLogin, SessionError> {
        self.log_in_over(password, self.wire.clone())
    }

    fn log_in_over(
        &self,
        password: &str,
        wire: Arc<dyn SyncTransport>,
    ) -> Result<AccountLogin, SessionError> {
        self.rest();
        let account = HEXLOWER.decode(self.created.account_id.as_bytes()).unwrap();
        let ticket = self.hosted.then(|| self.ticket());
        Session::new(Raw(wire)).login(
            self.wire.server,
            AccountId(account.try_into().unwrap()),
            AccountCredential {
                secret_key: &self.secret_key(),
                password,
            },
            ticket.as_ref(),
        )
    }

    fn ticket(&self) -> [u8; 32] {
        self.ticket_of(self.person)
    }

    fn ticket_of(&self, person: [u8; 16]) -> [u8; 32] {
        let mut claims = self.wire.issuer.claims(person, "confirm");
        claims.aud = HOSTED_SERVER.to_owned();
        let body = encode(&HostedSignInRequest {
            token: self.wire.issuer.sign(&claims),
        });
        let answer = self
            .wire
            .send(SyncRequest {
                method: SyncMethod::Post,
                url: format!("{HOSTED_SERVER}{SIGN_IN}"),
                body,
                proof: None,
                mailbox_read_secret: None,
                ticket: None,
                json: false,
            })
            .unwrap();
        let answer: HostedSignInResponse =
            obsidian_sync::cbor::decode_canonical(&answer.body, 1024).unwrap();
        *answer.ticket
    }

    fn change_password(&self) {
        let login = self
            .log_in(std::str::from_utf8(MASTER_PASSWORD).unwrap())
            .unwrap();
        let slot = RootKeySlot::from_cbor(&login.finished.server_slot).unwrap();
        Session::new(Raw(self.wire.clone()))
            .change_credential(
                self.wire.server,
                (login.account, login.login, &login.session_key),
                (&login.root_key().unwrap(), slot.epoch()),
                AccountCredential {
                    secret_key: &self.secret_key(),
                    password: NEW_PASSWORD,
                },
            )
            .unwrap();
    }

    fn stopped_at(&self, step: &'static str, reached: bool) -> Arc<dyn SyncTransport> {
        let mut armed = true;
        self.between(move |wire, request| {
            let hit = path(wire, &request) == step
                && matches!(request.method, SyncMethod::Post)
                && std::mem::take(&mut armed);
            if hit && !reached {
                return Err(SyncTransportError::Failed);
            }
            let answer = wire.send(request);
            if hit {
                assert!(answer.unwrap().status < 300);
                return Err(SyncTransportError::Failed);
            }
            answer
        })
    }

    fn at_once(
        self: &Arc<Self>,
        when: &'static str,
        meanwhile: impl FnOnce() + Send + 'static,
    ) -> Arc<dyn SyncTransport> {
        let place = Arc::clone(self);
        let mut meanwhile = Some(meanwhile);
        self.between(move |wire, request| {
            if path(wire, &request) == when
                && matches!(request.method, SyncMethod::Post)
                && let Some(meanwhile) = meanwhile.take()
            {
                meanwhile();
                return wire.send(place.signed_again(request));
            }
            wire.send(request)
        })
    }
}

#[test]
fn a_device_away_during_a_vault_deletion_and_a_removal_syncs_again() {
    everywhere(|place| {
        let work = place
            .phone
            .store
            .create_vault("Work".to_owned(), Some(place.wire.clone()))
            .unwrap();
        let (_, stolen) = place.paired();
        let (away, _) = place.paired();
        assert!(away.vault_ids().contains(&work));
        place
            .phone
            .store
            .delete_vault(work, false, Some(place.wire.clone()))
            .unwrap();
        place.remove(&place.phone, &stolen).unwrap();
        place.item(&place.phone, "after");
        assert_eq!(place.titles(&away), ["after"]);
        assert_eq!(away.vault_ids(), place.phone.vault_ids());
        place.item(&away, "from-away");
        assert_eq!(place.titles(&place.phone), ["after", "from-away"]);
    });
}

#[test]
fn a_removed_device_is_out_and_everyone_else_stays_in() {
    everywhere(|place| {
        place.item(&place.phone, "before");
        let (stolen, device) = place.paired();
        let (kept, _) = place.paired();
        let first_kit = place.phone.store.recovery_kit_id().unwrap();
        let shown = place.remove(&place.phone, &device).unwrap();

        assert!(!place.is_active(&device));
        let pending = place.phone.store.pending_new_recovery_key();
        assert_eq!(pending.unwrap().unwrap().grouped(), shown.grouped());
        assert_ne!(place.phone.store.recovery_kit_id().unwrap(), first_kit);
        assert!(!place.phone.store.revocation_unfinished().unwrap());
        assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));

        place.item(&place.phone, "after");
        assert_eq!(
            stolen.store.sync_now(place.wire.clone()).err(),
            Some(ObsidianError::SyncHttp { status: 401 })
        );
        let items = stolen.store.items(None).unwrap();
        assert!(items.iter().all(|item| item.title != "after"));
        assert!(place.remove(&stolen, &device).is_err());
        assert_eq!(place.titles(&kept), ["after", "before"]);
        let fresh = place.fresh_sign_in().unwrap();
        assert_eq!(place.titles(&fresh), ["after", "before"]);
        assert_eq!(
            place.remove(&place.phone, &device).err(),
            Some(ObsidianError::DeviceAlreadyRemoved)
        );
    });
}

#[test]
fn only_the_master_password_with_the_secret_key_removes_a_device() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let confirmed = place.confirmation();
        place.wire.paths();
        let remove = |credential, wire: Option<Arc<dyn SyncTransport>>, sign_in| {
            place
                .phone
                .store
                .revoke_device(device.clone(), credential, None, None, None, wire, sign_in)
                .err()
        };
        let wire = || -> Option<Arc<dyn SyncTransport>> { Some(place.wire.clone()) };
        let recovery_key = RecoveryKey::generate().unwrap().encode();
        assert_eq!(
            remove(
                place.credential(b"not the master password"),
                wire(),
                confirmed.clone()
            ),
            Some(ObsidianError::WrongCredential)
        );
        assert_eq!(
            remove(
                Credential::RecoveryKey {
                    recovery_key: recovery_key.as_bytes().to_vec().into()
                },
                wire(),
                confirmed.clone()
            ),
            Some(ObsidianError::MasterPasswordRequired)
        );
        assert_eq!(
            remove(place.credential(MASTER_PASSWORD), None, confirmed.clone()),
            Some(ObsidianError::SyncRequired)
        );
        if place.hosted {
            for sign_in in [None, Some(HostedSignIn::for_confirmation().unwrap())] {
                assert_eq!(
                    remove(place.credential(MASTER_PASSWORD), wire(), sign_in),
                    Some(ObsidianError::SignInOver)
                );
            }
            let (entered, _) = entered(&place.wire, place.person);
            place.wire.paths();
            assert_eq!(
                remove(place.credential(MASTER_PASSWORD), wire(), Some(entered)),
                Some(ObsidianError::SignInOver)
            );
            let phone = Phone::new();
            let confirmed = confirmed.clone().unwrap();
            assert_eq!(
                phone.sign_in(
                    &confirmed,
                    &place.created.secret_key,
                    password(),
                    &place.wire
                ),
                Err(ObsidianError::SignInOver)
            );
        } else {
            let sign_in = HostedSignIn::for_confirmation().unwrap();
            assert_eq!(
                remove(place.credential(MASTER_PASSWORD), wire(), Some(sign_in)),
                Some(ObsidianError::InvalidInput)
            );
        }
        assert_eq!(place.wire.paths(), [""; 0]);
        assert!(place.is_active(&device));
        assert!(!place.phone.store.revocation_unfinished().unwrap());

        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
    });
}

#[test]
fn a_confirmation_by_someone_else_is_refused() {
    let place = Place::hosted(sqlite_url);
    let (_, device) = place.paired();
    let sign_in = HostedSignIn::for_confirmation().unwrap();
    let returned = place
        .wire
        .approve(&sign_in.browser_url().unwrap(), person());
    assert_eq!(
        sign_in.finish(returned, place.wire.clone()).err(),
        Some(ObsidianError::HostedAccountMismatch)
    );

    let (other_phone, other) = Phone::with_vault();
    let sub = person();
    place.sign_up(&other_phone, &other, sub);
    let sign_in = HostedSignIn::for_confirmation().unwrap();
    let returned = place.wire.approve(&sign_in.browser_url().unwrap(), sub);
    assert_eq!(
        sign_in.finish(returned, place.wire.clone()),
        Ok(existing(&other))
    );
    place.wire.paths();
    assert_eq!(
        place
            .phone
            .store
            .revoke_device(
                device.clone(),
                place.credential(MASTER_PASSWORD),
                None,
                None,
                None,
                Some(place.wire.clone()),
                Some(sign_in),
            )
            .err(),
        Some(ObsidianError::HostedAccountMismatch)
    );
    assert_eq!(place.wire.paths(), [""; 0]);
    assert!(place.is_active(&device));
}

#[test]
fn a_hardware_key_cannot_remove_a_device_but_keeps_unlocking() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let secret = SymmetricKey::generate().unwrap();
        let key: Arc<dyn WrappingKey> = Arc::new(HardwareKey(secret.derive(Purpose::KeyWrap)));
        let hardware = || DeviceKey::Wrapping { key: key.clone() };
        place
            .phone
            .store
            .enrol_device(
                hardware(),
                Some(place.credential(MASTER_PASSWORD)),
                Some(place.wire.clone()),
            )
            .unwrap();
        let remove = |credential, key| {
            place.rest();
            place.phone.store.revoke_device(
                device.clone(),
                credential,
                key,
                None,
                None,
                Some(place.wire.clone()),
                place.confirmation(),
            )
        };
        assert_eq!(
            remove(Credential::Device { key: hardware() }, Some(hardware())).err(),
            Some(ObsidianError::MasterPasswordRequired)
        );
        assert_eq!(
            remove(place.credential(MASTER_PASSWORD), None).err(),
            Some(ObsidianError::CredentialTooWeak)
        );
        let other = SymmetricKey::generate().unwrap();
        let other = DeviceKey::Wrapping {
            key: Arc::new(HardwareKey(other.derive(Purpose::KeyWrap))),
        };
        assert_eq!(
            remove(place.credential(MASTER_PASSWORD), Some(other)).err(),
            Some(ObsidianError::DeviceKey {
                reason: DeviceKeyError::Invalidated,
            })
        );
        assert!(place.is_active(&device));
        remove(place.credential(MASTER_PASSWORD), Some(hardware())).unwrap();
        assert!(!place.is_active(&device));
        place.phone.store.lock();
        place
            .phone
            .store
            .unlock(Credential::Device { key: hardware() })
            .unwrap();
        place.phone.store.sync_now(place.wire.clone()).unwrap();
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn this_device_the_sign_in_identity_and_strangers_are_told_apart() {
    everywhere(|place| {
        let (_, device) = place.paired();
        place.phone.store.lock();
        let store = place.opened(&place.phone);
        let own = HEXLOWER.encode(&store.device_id().0);
        let sign_in = store
            .devices()
            .into_iter()
            .find(|listed| listed.joined == Some(Via::PasswordCredential))
            .map(|listed| HEXLOWER.encode(&listed.device.0))
            .unwrap();
        drop(store);
        place
            .phone
            .store
            .unlock(place.credential(MASTER_PASSWORD))
            .unwrap();
        for device in [sign_in, device] {
            for (wanted, error) in [
                (&own, ObsidianError::NotAllowed),
                (&"00".repeat(16), ObsidianError::NotFound),
            ] {
                assert_eq!(place.remove(&place.phone, wanted).err(), Some(error));
            }
            assert!(!place.phone.store.revocation_unfinished().unwrap());
            place.remove(&place.phone, &device).unwrap();
            assert!(!place.is_active(&device));
            place.fresh_sign_in().unwrap();
        }
        place.phone.store.lock();
        let last = HEXLOWER.encode(&place.opened(&place.phone).device_id().0);
        place
            .phone
            .store
            .unlock(place.credential(MASTER_PASSWORD))
            .unwrap();
        assert_eq!(
            place.remove(&place.phone, &last).err(),
            Some(ObsidianError::NotAllowed)
        );
        assert!(place.is_active(&last));
    });
}

fn interrupted_at(step: &'static str, older: bool, updated: bool) {
    for reached in [false, true] {
        on(older, |place| {
            let (_, device) = place.paired();
            assert_eq!(
                place
                    .remove_over(&place.phone, &device, place.stopped_at(step, reached))
                    .err(),
                Some(ObsidianError::SyncTransport),
                "{step} {reached}"
            );
            let changes = step.starts_with("/v1/auth/opaque/change");
            let replaces = step == new_keys(older);
            let landed = !place.is_active(&device);
            assert_eq!(landed, (older && changes) || (replaces && reached));
            let password = std::str::from_utf8(MASTER_PASSWORD).unwrap();
            let login = place.log_in(password).unwrap();
            assert!(login.root_key().is_ok());

            place.wire.older.store(older && !updated, Ordering::SeqCst);
            let again = place.restarted();
            let staged = changes || replaces;
            assert_eq!(again.store.revocation_unfinished(), Ok(staged));
            assert_eq!(
                again.store.unfinished_device_removal(),
                Ok(staged.then(|| device.clone()))
            );
            let shown = place.remove(&again, &device).unwrap();
            assert!(!place.is_active(&device));
            assert_eq!(again.store.unfinished_device_removal(), Ok(None));
            let pending = again.store.pending_new_recovery_key().unwrap().unwrap();
            assert_eq!(pending.grouped(), shown.grouped());
            again.store.lock();
            place
                .phone
                .store
                .unlock(place.credential(MASTER_PASSWORD))
                .unwrap();
            let fresh = place.fresh_sign_in().unwrap();
            place.item(&fresh, step);
            assert!(place.titles(&place.phone).contains(&step.to_owned()));
        });
    }
}

#[test]
fn a_removal_interrupted_at_the_login_can_be_repeated() {
    interrupted_at(LOGIN_START, false, false);
    interrupted_at(LOGIN_FINISH, false, false);
}

#[test]
fn a_removal_interrupted_before_the_new_credential_can_be_finished_after_a_restart() {
    interrupted_at(CHANGE_START, false, false);
}

#[test]
fn a_removal_interrupted_at_the_new_keys_can_be_finished_after_a_restart() {
    interrupted_at(KEYS_AT_ONCE, false, false);
}

#[test]
fn a_removal_interrupted_at_the_new_keys_of_an_older_server_can_be_finished() {
    interrupted_at(EPOCHS, true, false);
}

#[test]
fn a_removal_interrupted_before_the_new_credential_of_an_older_server_can_be_finished() {
    interrupted_at(CHANGE_START, true, false);
}

#[test]
fn a_removal_interrupted_at_the_new_credential_of_an_older_server_can_be_finished() {
    interrupted_at(CHANGE_FINISH, true, false);
}

#[test]
fn a_removal_interrupted_at_the_new_keys_finishes_after_the_server_update() {
    interrupted_at(EPOCHS, true, true);
}

#[test]
fn a_removal_interrupted_before_the_new_credential_finishes_after_the_server_update() {
    interrupted_at(CHANGE_START, true, true);
}

#[test]
fn a_removal_interrupted_at_the_new_credential_finishes_after_the_server_update() {
    interrupted_at(CHANGE_FINISH, true, true);
}

#[test]
fn the_password_opens_the_account_after_the_removing_device_is_lost() {
    for (older, reached) in [(false, false), (false, true), (true, true)] {
        on(older, |place| {
            place.item(&place.phone, "before");
            let (_, device) = place.paired();
            let failing = place.stopped_at(new_keys(older), reached);
            assert!(place.remove_over(&place.phone, &device, failing).is_err());
            assert_eq!(place.is_active(&device), !reached);
            place.phone.store.lock();
            let fresh = place.fresh_sign_in();
            assert_eq!(fresh.is_ok(), !older);
            if let Ok(fresh) = fresh {
                place.item(&fresh, "after");
                assert_eq!(
                    place.titles(&place.fresh_sign_in().unwrap()),
                    ["after", "before"]
                );
            }
        });
    }
}

#[test]
fn a_removal_that_only_loses_the_last_read_is_done() {
    for (older, refused) in [(false, false), (false, true), (true, false)] {
        on(older, |place| {
            let last = if older { CHANGE_FINISH } else { KEYS_AT_ONCE };
            let (_, device) = place.paired();
            let mut changed = false;
            let failing = place.between(move |wire, request| {
                if changed {
                    return match refused {
                        true => Ok(SyncResponse {
                            status: 503,
                            body: Vec::new(),
                        }),
                        false => Err(SyncTransportError::Failed),
                    };
                }
                changed = path(wire, &request) == last;
                wire.send(request)
            });
            let shown = place.remove_over(&place.phone, &device, failing).unwrap();
            assert!(!place.is_active(&device));
            assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));
            let pending = place.phone.store.pending_new_recovery_key();
            assert_eq!(pending.unwrap().unwrap().grouped(), shown.grouped());
            place.item(&place.phone, "after");
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn an_unfinished_removal_does_not_hide_the_next_one() {
    everywhere(|place| {
        let (_, first) = place.paired();
        let (_, second) = place.paired();
        place.wire.lose_reply_once(KEYS_AT_ONCE);
        assert_eq!(
            place.remove(&place.phone, &first).err(),
            Some(ObsidianError::SyncTransport)
        );
        let asked = place.remove(&place.phone, &second);
        assert_eq!(place.phone.store.unfinished_device_removal(), Ok(None));
        if place.hosted {
            assert_eq!(asked.err(), Some(ObsidianError::SignInExpired));
            assert!(place.is_active(&second));
            place.remove(&place.phone, &second).unwrap();
        } else {
            asked.unwrap();
        }
        assert!(!place.is_active(&first) && !place.is_active(&second));
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn another_device_that_removes_it_first_wins() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let (other, _) = place.paired();
        let helper = Arc::clone(place);
        let taken = device.clone();
        let shown = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&shown);
        let racing = place.at_once(KEYS_AT_ONCE, move || {
            let removed = helper.remove(&other, &taken).unwrap();
            *kept.lock().unwrap() = Some((other, removed));
        });
        assert_eq!(
            place.remove_over(&place.phone, &device, racing).err(),
            Some(ObsidianError::RecoveryKeyReplacedElsewhere)
        );
        assert!(!place.is_active(&device));
        assert!(!place.phone.store.revocation_unfinished().unwrap());
        assert_eq!(
            place.phone.store.pending_new_recovery_key().err(),
            None,
            "the other device shows the new key"
        );
        let (other, _) = shown.lock().unwrap().take().unwrap();
        place.item(&place.phone, "after");
        assert_eq!(place.titles(&other), ["after"]);
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_device_that_changes_its_identity_meanwhile_is_still_removed() {
    everywhere(|place| {
        let (stolen, device) = place.paired();
        let before = place.added();
        let helper = Arc::clone(place);
        let racing = place.at_once(LOGIN_START, move || helper.learn_password(&stolen));
        let mut asked = place.remove_over(&place.phone, &device, racing).err();
        if place.hosted {
            assert_eq!(asked, Some(ObsidianError::SignInExpired));
            asked = place.remove(&place.phone, &device).err();
        }
        assert_eq!(asked, None);
        assert_eq!(place.added(), before - 1);
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn an_item_written_meanwhile_needs_no_second_login() {
    for older in [false, true] {
        on(older, |place| {
            let (_, device) = place.paired();
            let (other, _) = place.paired();
            let helper = Arc::clone(place);
            let racing = place.at_once(new_keys(older), move || helper.item(&other, "newer"));
            place.remove_over(&place.phone, &device, racing).unwrap();
            assert!(!place.is_active(&device));
            assert_eq!(place.titles(&place.phone), ["newer"]);
            place.fresh_sign_in().unwrap();
        });
    }
}

fn both_removals_finish(when: &'static str, older: bool) {
    on(older, |place| {
        let (_, first) = place.paired();
        let (_, second) = place.paired();
        let (other, _) = place.paired();
        let helper = Arc::clone(place);
        let theirs = second.clone();
        let shown = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&shown);
        let racing = place.at_once(when, move || {
            other.store.sync_now(helper.wire.clone()).unwrap();
            helper.remove(&other, &theirs).unwrap();
            *kept.lock().unwrap() = Some(other);
        });
        let mut asked = place.remove_over(&place.phone, &first, racing).err();
        if place.hosted {
            assert_eq!(asked, Some(ObsidianError::SignInExpired));
            asked = place.remove(&place.phone, &first).err();
        }
        let newest = !older || when == EPOCHS;
        let expected = (!newest).then_some(ObsidianError::RecoveryKeyReplacedElsewhere);
        assert_eq!(asked, expected);
        let shown_here = place.phone.store.pending_new_recovery_key().unwrap();
        assert_eq!(shown_here.is_some(), newest);
        assert!(!place.is_active(&first) && !place.is_active(&second));
        let other = shown.lock().unwrap().take().unwrap();
        place.item(&place.phone, "after");
        assert_eq!(place.titles(&other), ["after"]);
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn two_removals_that_meet_at_the_new_keys_both_finish() {
    both_removals_finish(KEYS_AT_ONCE, false);
    both_removals_finish(EPOCHS, true);
}

#[test]
fn two_removals_that_meet_before_the_new_credential_both_finish() {
    both_removals_finish(CHANGE_START, false);
    both_removals_finish(CHANGE_START, true);
}

#[test]
fn two_removals_that_meet_at_the_new_credential_both_finish() {
    both_removals_finish(CHANGE_FINISH, true);
}

#[test]
fn a_replaced_recovery_key_is_the_one_asked_for_after_an_interruption() {
    let place = Place::own(Harness::sqlite());
    place.phone.store.lock();
    let mut store = place.opened(&place.phone);
    let secret_key = place.secret_key();
    let credential = AccountCredential {
        secret_key: &secret_key,
        password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
    };
    let mut replace = |key: &RecoveryKey| {
        place.rest();
        let mut client = Client::open(&store).unwrap();
        let replaced = Session::new(Raw(place.wire.clone())).change_account_keys(
            &mut client,
            &mut store,
            &KeyChange {
                credential,
                recovery: RotationRecovery::Replace(key),
                device_key: None,
                revoke: None::<DeviceId>,
                ticket: None,
            },
        );
        (
            replaced,
            store.recovery_target().unwrap().1 == key.recovery_id(),
        )
    };
    let (lost, asked) = (
        RecoveryKey::generate().unwrap(),
        RecoveryKey::generate().unwrap(),
    );
    place.wire.lose_reply_once(KEYS_AT_ONCE);
    assert_eq!(replace(&lost), (Err(SessionError::Unreachable), false));
    assert_eq!(replace(&asked), (Ok(()), true));
    drop(store);
    place.fresh_sign_in().unwrap();
}

#[test]
fn a_sign_in_adds_a_device_while_pairing_has_to_wait() {
    everywhere(|place| {
        place.rest();
        let (_, scan, code) = place.matched();
        place.h.rt.block_on(async {
            let db = &place.h.server.state.db;
            let account = "SELECT id FROM sync_accounts";
            let mut key: Vec<u8> = sqlx::query_scalar(account).fetch_one(db).await.unwrap();
            key.push(0);
            let limiter = &place.h.server.state.device_limiter;
            while limiter.allow(db, key.clone()).await.unwrap() {}
        });
        let limited = ObsidianError::SyncHttp { status: 429 };
        assert_eq!(place.confirm(&scan, &code), Err(limited));
        place.sign_in_with(MASTER_PASSWORD).unwrap();
    });
}
