use obsidian_account::{CredentialChange, RegistrationClient, RegistrationOutcome, SessionKey};
use obsidian_crypto::Argon2Profile;
use obsidian_sync::auth::{
    CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
};
use obsidian_sync::cbor::decode_canonical;
use obsidian_sync::{EpochRotation, SyncErrorBody, SyncErrorCode};
use obsidian_vault::{Rotation, RotationPassword};
use serde_bytes::{ByteArray, ByteBuf};

use super::*;

const OLD: &str = "correct horse battery staple";
const LEFT_SESSIONS: &str = "SELECT COUNT(*) FROM pending_auth";
const LAST_EVENT: &str = "SELECT MAX(seq) FROM audit_log";

type Stored = (Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>, Vec<i64>);

struct Started {
    account: AccountId,
    login: [u8; 16],
    session_key: SessionKey,
    outcome: RegistrationOutcome,
}

impl Started {
    fn finish(&self, root: &SymmetricKey, epoch: u64) -> CredentialChangeFinishRequest {
        let slot =
            RootKeySlot::seal_server_password(self.account, epoch, root, &self.outcome.export_key);
        let server_slot = slot.unwrap().to_cbor();
        let mac = CredentialChange {
            account: self.account,
            login: self.login,
            profile: Argon2Profile::Standard,
            upload: &self.outcome.upload,
            server_slot: &server_slot,
        }
        .authenticate(&self.session_key);
        CredentialChangeFinishRequest {
            mac: ByteArray::new(mac),
            login: ByteArray::new(self.login),
            upload: ByteBuf::from(self.outcome.upload.clone()),
            profile: Argon2Profile::Standard.name().to_owned(),
            server_slot: ByteBuf::from(server_slot),
        }
    }
}

struct Staged {
    client: Client,
    store: VaultStore,
    root: SymmetricKey,
    epoch: u64,
}

impl Staged {
    fn sent(&self, place: &Place, credential: CredentialChangeFinishRequest) -> (u16, String) {
        let request =
            EpochRotation::resume(&self.client, &self.store, Some(credential), stamp()).unwrap();
        let answer = Session::new(Raw(place.wire.clone()))
            .send(HttpRequest::from_client(request.request()))
            .unwrap();
        let code = SyncErrorBody::from_cbor(&answer.body)
            .map_or(String::new(), |body| body.error.as_str().to_owned());
        (answer.status, code)
    }
}

impl Place {
    fn staged(&self) -> Staged {
        self.phone.store.lock();
        let mut store = self.opened(&self.phone);
        let mut client = Client::open(&store).unwrap();
        let credential = AccountCredential {
            secret_key: &self.secret_key(),
            password: OLD,
        };
        Session::new(Raw(self.wire.clone()))
            .sync(&mut client, &mut store)
            .unwrap();
        let identity = self.log_in(OLD).unwrap().finished.identity.unwrap();
        let (_, sign_in) = obsidian_vault::sign_in_identity_device(&identity).unwrap();
        let recovery_key = RecoveryKey::generate().unwrap();
        let rotation = Rotation {
            recovery: RotationRecovery::Replace(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Account(credential)),
        };
        EpochRotation::prepare(&client, &mut store, rotation, Some(sign_in), None, stamp())
            .unwrap();
        let (root, epoch) = store.next_account_root_key(credential).unwrap();
        Staged {
            client,
            store,
            root,
            epoch,
        }
    }

    fn started(&self, login: AccountLogin, secret_key: &SecretKey) -> Started {
        let (client, request) = RegistrationClient::start(secret_key, OLD).unwrap();
        let answer = self
            .wire
            .send(SyncRequest {
                method: SyncMethod::Post,
                url: format!("{}{CHANGE_START}", self.wire.server),
                body: encode(&CredentialChangeStartRequest {
                    login: ByteArray::new(login.login),
                    request: ByteBuf::from(request),
                }),
                proof: None,
                mailbox_read_secret: None,
                ticket: None,
                json: false,
            })
            .unwrap();
        assert_eq!(answer.status, 200);
        let answer: CredentialChangeStartResponse = decode_canonical(&answer.body, 1024).unwrap();
        Started {
            account: login.account,
            login: login.login,
            session_key: login.session_key,
            outcome: client
                .finish(login.account, Argon2Profile::Standard, &answer.response)
                .unwrap(),
        }
    }

    fn stored(&self) -> Stored {
        let accounts = self.h.rt.block_on(async {
            sqlx::query_as(
                "SELECT opaque_record, server_slot, recovery_slot FROM accounts ORDER BY id",
            )
            .fetch_all(&self.h.server.state.db)
            .await
            .unwrap()
        });
        let counts = [
            "SELECT COUNT(*) FROM sync_registry_entries",
            "SELECT MAX(registry_seq) FROM sync_accounts",
            "SELECT MAX(used_bytes) FROM sync_accounts",
            "SELECT COUNT(*) FROM sync_epochs",
            "SELECT COUNT(*) FROM sync_epoch_blobs",
            "SELECT COUNT(*) FROM sync_devices WHERE active = 1",
            LAST_EVENT,
        ];
        (accounts, counts.map(|query| self.count(query)).to_vec())
    }

    fn events_after(&self, seq: i64) -> Vec<String> {
        self.h.rt.block_on(async {
            sqlx::query_scalar("SELECT event FROM audit_log WHERE seq > $1 ORDER BY seq")
                .bind(seq)
                .fetch_all(&self.h.server.state.db)
                .await
                .unwrap()
        })
    }
}

#[test]
fn a_refused_credential_leaves_the_keys_alone_and_ends_the_login() {
    everywhere(|place| {
        let staged = place.staged();
        let (root, epoch) = (&staged.root, staged.epoch);
        let started = || place.started(place.log_in(OLD).unwrap(), &place.secret_key());
        let unauthorized = (401, "unauthorized".to_owned());

        let good = started();
        let mut wrong_mac = good.finish(root, epoch);
        wrong_mac.mac[0] ^= 1;
        let before = place.stored();
        assert_eq!(staged.sent(place, wrong_mac), unauthorized);
        assert_eq!(place.stored(), before);
        let spent = staged.sent(place, good.finish(root, epoch));
        assert_eq!(spent, unauthorized, "one login allows one try");
        assert_eq!(place.stored(), before);

        for other in [epoch - 1, epoch + 1] {
            let good = started();
            let before = place.stored();
            let refused = staged.sent(place, good.finish(root, other));
            assert_eq!(refused, (400, "invalid-request".to_owned()));
            assert_eq!(staged.sent(place, good.finish(root, epoch)), unauthorized);
            assert_eq!(place.stored(), before);
        }

        let good = started();
        let mut unknown = good.finish(root, epoch);
        unknown.login = ByteArray::new([9; 16]);
        let before = place.stored();
        assert_eq!(staged.sent(place, unknown), unauthorized);
        assert_eq!(place.stored(), before);

        let (record, slot) = place.credential_row();
        let mut changed = record.clone();
        changed[0] ^= 1;
        place.put_credential((changed, slot.clone()));
        let before = place.stored();
        let outdated = staged.sent(place, good.finish(root, epoch));
        assert_eq!(
            outdated, unauthorized,
            "the password changed after the login"
        );
        assert_eq!(place.stored(), before);
        place.put_credential((record, slot));

        let good = started();
        let done = staged.sent(place, good.finish(root, epoch));
        assert_eq!(done, (200, String::new()));
        let waiting = &place.h.server.state.credential_changes;
        assert_eq!(waiting.take(&good.login), None);
        assert_eq!(place.log_in(OLD).unwrap().root_epoch(), Ok(epoch));
        assert_eq!(place.count("SELECT MAX(epoch) FROM sync_epochs"), 1);
    });
}

#[test]
fn a_login_without_a_started_change_is_not_enough() {
    everywhere(|place| {
        let staged = place.staged();
        let started = place.started(place.log_in(OLD).unwrap(), &place.secret_key());
        let login = place.log_in(OLD).unwrap();
        let skipped = Started {
            account: login.account,
            login: login.login,
            session_key: login.session_key,
            outcome: started.outcome,
        };
        let before = place.stored();
        let refused = staged.sent(place, skipped.finish(&staged.root, staged.epoch));
        assert_eq!(refused, (401, "unauthorized".to_owned()));
        assert_eq!(place.stored(), before);
    });
}

#[test]
fn a_login_of_another_account_is_refused() {
    everywhere(|place| {
        let staged = place.staged();
        let (phone, created) = Phone::with_vault();
        let someone = person();
        place.rest();
        place.sign_up(&phone, &created, someone);
        let account = HEXLOWER.decode(created.account_id.as_bytes()).unwrap();
        let account = AccountId(account.try_into().unwrap());
        let text = std::str::from_utf8(created.secret_key.bytes()).unwrap();
        let secret_key = SecretKey::parse(text, account).unwrap();
        place.rest();
        let login = Session::new(Raw(place.wire.clone()))
            .login(
                place.wire.server,
                account,
                AccountCredential {
                    secret_key: &secret_key,
                    password: OLD,
                },
                place.hosted.then(|| place.ticket_of(someone)).as_ref(),
            )
            .unwrap();
        let theirs = place.started(login, &secret_key);
        let before = place.stored();
        let refused = staged.sent(place, theirs.finish(&staged.root, staged.epoch));
        assert_eq!(refused, (401, "unauthorized".to_owned()));
        assert_eq!(place.stored(), before);
    });
}

#[test]
fn a_conflict_on_the_keys_leaves_the_credential_and_the_login_alone() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let stale = place.staged();
        place.item(&other, "newer");
        let started = place.started(place.log_in(OLD).unwrap(), &place.secret_key());
        for moves_registry in [false, true] {
            if moves_registry {
                place.fresh_sign_in().unwrap();
            }
            let before = place.stored();
            let sessions = place.count(LEFT_SESSIONS);
            let refused = stale.sent(place, started.finish(&stale.root, stale.epoch));
            assert_eq!(refused, (409, "head-moved".to_owned()));
            assert_eq!(place.stored(), before);
            assert_eq!(place.count(LEFT_SESSIONS), sessions);
        }
        let Staged {
            store: mut again, ..
        } = stale;
        again.discard_linked_epoch().unwrap();
        drop(again);
        let fresh = place.staged();
        let done = fresh.sent(place, started.finish(&fresh.root, fresh.epoch));
        assert_eq!(done, (200, String::new()));
        assert_eq!(place.log_in(OLD).unwrap().root_epoch(), Ok(fresh.epoch));
        assert_eq!(place.titles(&other), ["newer"]);
    });
}

#[test]
fn both_orders_end_the_same_logins_and_leave_the_same_audit_trail() {
    everywhere(|place| {
        let trails = [true, false].map(|older| {
            place.wire.older.store(older, Ordering::SeqCst);
            let (_, device) = place.paired();
            let confirmation = place.confirmation();
            let unfinished = place.stopped_at(LOGIN_FINISH, false);
            assert!(place.log_in_over(OLD, unfinished).is_err());
            place.log_in(OLD).unwrap();
            let last = place.count(LAST_EVENT);
            place
                .phone
                .store
                .revoke_device(
                    device,
                    place.credential(MASTER_PASSWORD),
                    None,
                    None,
                    None,
                    Some(place.wire.clone()),
                    confirmation,
                )
                .unwrap();
            assert_eq!(place.count(LEFT_SESSIONS), 0);
            place.events_after(last)
        });
        assert_eq!(trails[0], trails[1]);
        for event in ["login.abandoned", "account.credential.changed"] {
            let times = trails[1].iter().filter(|found| *found == event).count();
            assert_eq!(times, 1, "{event} {:?}", trails[1]);
        }
    });
}

fn answered(status: u16, error: &str) -> Sent {
    let error = error.to_owned();
    Ok(SyncResponse {
        status,
        body: encode(&obsidian_sync::auth::ErrorBody { error }),
    })
}

fn withheld_keys_are_never_given_up(older: bool) {
    on(older, |place| {
        place.item(&place.phone, "before");
        let (_, device) = place.paired();
        let held: Arc<Mutex<Option<SyncRequest>>> = Arc::default();
        let kept = Arc::clone(&held);
        let withholding = place.between(move |wire, request| {
            if path(wire, &request) == new_keys(older) {
                *kept.lock().unwrap() = Some(request);
                return Err(SyncTransportError::Failed);
            }
            wire.send(request)
        });
        assert_eq!(
            place.remove_over(&place.phone, &device, withholding).err(),
            Some(ObsidianError::SyncTransport)
        );
        let lying = place.between(|wire, request| match path(wire, &request).as_str() {
            LOGIN_FINISH => answered(401, "unauthorized"),
            _ => wire.send(request),
        });
        assert_eq!(
            place.remove_over(&place.phone, &device, lying).err(),
            Some(ObsidianError::PasswordChangedElsewhere)
        );
        assert!(!place.is_active(&device));
        let before = place.stored();
        let late = held.lock().unwrap().take().unwrap();
        assert!(place.wire.send(late).unwrap().status >= 400);
        assert_eq!(place.stored(), before);

        let phone = &place.phone.store;
        assert!(phone.pending_new_recovery_key().unwrap().is_some());
        assert_eq!(place.titles(&place.phone), ["before"]);
        assert_eq!(
            place.remove(&place.phone, &device).err(),
            Some(ObsidianError::DeviceAlreadyRemoved)
        );
        assert_eq!(phone.sign_in_behind(), Ok(None));
        assert_eq!(place.titles(&place.fresh_sign_in().unwrap()), ["before"]);
    });
}

#[test]
fn a_withheld_request_and_a_forged_refusal_never_cost_the_new_keys() {
    withheld_keys_are_never_given_up(false);
}

#[test]
fn withheld_keys_and_a_forged_refusal_on_an_older_server_never_cost_them() {
    withheld_keys_are_never_given_up(true);
}

fn proxy_page(status: u16) -> Sent {
    Ok(SyncResponse {
        status,
        body: b"<html>not from the server</html>".to_vec(),
    })
}

impl Place {
    fn unclear(&self, status: u16) -> Arc<dyn SyncTransport> {
        self.between(move |wire, request| match path(wire, &request).as_str() {
            ASKS => proxy_page(status),
            _ => wire.send(request),
        })
    }

    fn refused_without_a_change(&self, device: &str, status: u16) {
        let before = self.stored();
        self.wire.paths();
        assert_eq!(
            self.remove_over(&self.phone, device, self.unclear(status))
                .err(),
            Some(ObsidianError::SyncHttp { status })
        );
        let paths = self.wire.paths();
        for never in [CHANGE_START, KEYS_AT_ONCE, EPOCHS, CHANGE_FINISH] {
            assert!(!paths.iter().any(|sent| sent == never), "{status} {never}");
        }
        assert_eq!(self.stored(), before);
    }
}

#[test]
fn an_unclear_answer_about_the_route_stops_before_anything_is_staged() {
    everywhere(|place| {
        let (_, device) = place.paired();
        let phone = &place.phone.store;
        for status in [429, 500, 502, 503] {
            place.refused_without_a_change(&device, status);
            assert_eq!(phone.revocation_unfinished(), Ok(false));
            assert_eq!(phone.sign_in_behind(), Ok(None));
            assert!(phone.pending_new_recovery_key().unwrap().is_none());
            place.item(&place.phone, &status.to_string());
            phone.sync_now(place.unclear(status)).unwrap();
        }
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        assert_eq!(
            place.titles(&place.fresh_sign_in().unwrap()),
            ["429", "500", "502", "503"]
        );
    });
}

#[test]
fn an_unclear_answer_leaves_waiting_keys_as_they_are() {
    everywhere(|place| {
        let phone = &place.phone.store;
        for reached in [false, true] {
            let (_, device) = place.paired();
            let failing = place.stopped_at(KEYS_AT_ONCE, reached);
            assert_eq!(
                place.remove_over(&place.phone, &device, failing).err(),
                Some(ObsidianError::SyncTransport)
            );
            for status in [429, 503] {
                place.refused_without_a_change(&device, status);
                assert_eq!(phone.revocation_unfinished(), Ok(true));
            }
            place.remove(&place.phone, &device).unwrap();
            assert!(!place.is_active(&device));
            assert_eq!(phone.revocation_unfinished(), Ok(false));
            place.item(&place.phone, "after");
            place.fresh_sign_in().unwrap();
        }
    });
}

#[test]
fn an_older_server_is_asked_but_never_sent_the_new_request() {
    on(true, |place| {
        let (_, device) = place.paired();
        place.wire.paths();
        place.remove(&place.phone, &device).unwrap();
        let paths = place.wire.paths();
        let times = paths.iter().filter(|sent| *sent == KEYS_AT_ONCE).count();
        assert_eq!(times, 1);
    });
}

#[test]
fn a_server_that_only_refuses_the_request_itself_gets_the_old_order() {
    on(true, |place| {
        for status in [404, 405] {
            let (_, device) = place.paired();
            place.wire.paths();
            let late = place.between(move |wire, request| match path(wire, &request).as_str() {
                ASKS => Ok(SyncResponse {
                    status: 401,
                    body: SyncErrorBody {
                        error: SyncErrorCode::Proof,
                        head: None,
                        retry_after: None,
                    }
                    .to_cbor()
                    .unwrap(),
                }),
                KEYS_AT_ONCE => {
                    let answer = wire.send(request)?;
                    assert_eq!(answer.status, 404);
                    Ok(SyncResponse { status, ..answer })
                }
                _ => wire.send(request),
            });
            place.remove_over(&place.phone, &device, late).unwrap();
            assert!(!place.is_active(&device));
            let paths = place.wire.paths();
            for once in [CHANGE_START, KEYS_AT_ONCE, EPOCHS, CHANGE_FINISH] {
                let times = paths.iter().filter(|sent| *sent == once).count();
                assert_eq!(times, 1, "{status} {once}");
            }
            place.fresh_sign_in().unwrap();
        }
    });
}

fn a_proxy_answering_unknown_paths_gets_the_old_order(older: bool) {
    on(older, |place| {
        for status in [200, 302, 400, 401, 403, 501] {
            let (_, device) = place.paired();
            place.wire.paths();
            let strict = place.between(move |wire, request| match path(wire, &request).as_str() {
                ASKS => proxy_page(status),
                KEYS_AT_ONCE => panic!("{status} looked like a new server"),
                _ => wire.send(request),
            });
            place.remove_over(&place.phone, &device, strict).unwrap();
            assert!(!place.is_active(&device));
            let paths = place.wire.paths();
            for once in [CHANGE_START, EPOCHS, CHANGE_FINISH] {
                let times = paths.iter().filter(|sent| *sent == once).count();
                assert_eq!(times, 1, "{status} {once}");
            }
            place.item(&place.phone, "after");
            place.fresh_sign_in().unwrap();
        }
    });
}

#[test]
fn a_strict_proxy_in_front_of_a_new_server_never_blocks_a_removal() {
    a_proxy_answering_unknown_paths_gets_the_old_order(false);
}

#[test]
fn a_strict_proxy_in_front_of_an_older_server_never_blocks_a_removal() {
    a_proxy_answering_unknown_paths_gets_the_old_order(true);
}

#[test]
fn a_third_try_after_two_lost_requests_needs_no_wait() {
    on(false, |place| {
        let (_, device) = place.paired();
        for _ in 0..2 {
            let lost = place.stopped_at(KEYS_AT_ONCE, false);
            assert_eq!(
                place.remove_over(&place.phone, &device, lost).err(),
                Some(ObsidianError::SyncTransport)
            );
        }
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.fresh_sign_in().unwrap();
    });
}
