use obsidian_server::store::sync as db;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{SignInSetup, SyncErrorBody, SyncErrorCode, latest_landing_secs};
use obsidian_vault::relay::RelayRegistry;
use obsidian_vault::{PendingEpoch, VaultError, sign_in_identity_epoch};

use super::posing::naming;
use super::replaced::device_of;
use super::*;
use sqlx::Connection as _;

const UPLOAD: &str = "/v1/sign-in";

impl Place {
    fn waiting(&self) -> Option<DeviceId> {
        self.phone.store.lock();
        let store = self.opened(&self.phone);
        store
            .pending_linked_epoch()
            .unwrap()
            .map(|pending| pending.device())
    }

    fn own_device(&self) -> DeviceId {
        self.phone.store.lock();
        self.opened(&self.phone).device_id()
    }

    fn forget_when_sent(&self) {
        self.phone.store.lock();
        let file = self.phone._dir.0.join("vault.sqlite");
        self.h.rt.block_on(async {
            let options = sqlx::sqlite::SqliteConnectOptions::new().filename(file);
            let mut vault = sqlx::SqliteConnection::connect_with(&options)
                .await
                .unwrap();
            let forgotten = sqlx::query("DELETE FROM slots WHERE name = 'pending-rotation-sent'")
                .execute(&mut vault)
                .await
                .unwrap();
            assert_eq!(forgotten.rows_affected(), 1);
            vault.close().await.unwrap();
        });
    }

    fn never_stored(&self) {
        self.h.rt.block_on(async {
            sqlx::query("UPDATE accounts SET sign_in_identity = NULL, sign_in_recovery = NULL")
                .execute(&self.h.server.state.db)
                .await
                .unwrap()
        });
    }

    fn register_first_entry(&self, account: [u8; 16], waiting: &PendingEpoch) {
        let first = &waiting.entries()[..1];
        self.h.rt.block_on(async {
            let mut tx = self.h.server.state.db.begin().await.unwrap();
            let mut entries = db::registry_entries(&mut *tx, account, None, usize::MAX)
                .await
                .unwrap();
            entries.extend_from_slice(first);
            let registry = RelayRegistry::from_stored(&entries).unwrap();
            db::append_entries(&mut tx, account, waiting.after() + 1, first, false)
                .await
                .unwrap();
            db::set_registry_state(&mut *tx, account, registry.head(), registry.recovery())
                .await
                .unwrap();
            tx.commit().await.unwrap();
        });
    }

    fn sign_up_again(&self, wire: Arc<dyn SyncTransport>) -> Result<(), ObsidianError> {
        self.rest();
        let phone = self.restarted();
        let key = again(&self.created.secret_key);
        let signed_up = if self.hosted {
            let (sign_in, _) = entered(&self.wire, self.person);
            phone.store.sign_up_hosted(sign_in, key, password(), wire)
        } else {
            let server = PUBLIC_URL.to_owned();
            phone
                .store
                .sign_up_server(server, None, key, password(), wire)
        };
        phone.store.lock();
        signed_up.map(drop)
    }

    fn change_or_remove(
        &self,
        device: Option<&str>,
        wire: Arc<dyn SyncTransport>,
    ) -> Result<(), String> {
        match device {
            None => self
                .change_keys_over(wire)
                .map_err(|error| error.to_string()),
            Some(device) => self
                .remove_over(&self.restarted(), device, wire)
                .map(drop)
                .map_err(|error| error.to_string()),
        }
    }

    fn answers_new_keys(
        &self,
        older: bool,
        reached: bool,
        status: u16,
        body: Vec<u8>,
    ) -> Arc<dyn SyncTransport> {
        self.between(move |wire, request| {
            if path(wire, &request) != new_keys(older) {
                return wire.send(request);
            }
            if reached {
                wire.send(request)?;
            }
            Ok(SyncResponse {
                status,
                body: body.clone(),
            })
        })
    }
}

fn refusal(error: SyncErrorCode) -> Vec<u8> {
    let body = SyncErrorBody {
        error,
        head: None,
        retry_after: None,
    };
    body.to_cbor().unwrap()
}

type Answer = fn(Option<Vec<u8>>) -> Option<Vec<u8>>;

fn one_wrong_login_answer_blocks_nothing(removing: bool) {
    let wrong: [Answer; 2] = [|_| None, |stored| Some(naming(&stored.unwrap(), [9; 16]))];
    for older in [false, true] {
        for wrong in wrong {
            on(older, |place| {
                let (_, device) = place.paired();
                let device = removing.then_some(device.as_str());
                let lying = place.logs_in_with(wrong);
                place.change_or_remove(device, lying).unwrap_err();
                let refused = place.waiting().unwrap();
                let next = place.change_or_remove(device, place.wire.clone());
                if older {
                    next.unwrap_err();
                    assert_eq!(place.waiting(), Some(refused));
                    place.fresh_sign_in().unwrap();
                    return;
                }
                next.unwrap();
                assert_eq!(place.waiting(), None);
                assert_ne!(place.own_device(), refused);
                assert!(device.is_none_or(|device| !place.is_active(device)));
                place.change_or_remove(None, place.wire.clone()).unwrap();
                place.fresh_sign_in().unwrap();
            });
        }
    }
}

#[test]
fn a_key_change_succeeds_after_one_wrong_login_answer() {
    one_wrong_login_answer_blocks_nothing(false);
}

#[test]
fn a_removal_succeeds_after_one_wrong_login_answer() {
    one_wrong_login_answer_blocks_nothing(true);
}

#[test]
fn a_key_change_that_may_still_land_is_kept() {
    let answers = [
        (400, b"<html>Bad Request</html>".to_vec()),
        (400, refusal(SyncErrorCode::Conflict)),
        (403, refusal(SyncErrorCode::Unsupported)),
        (413, refusal(SyncErrorCode::QuotaExceeded)),
        (429, refusal(SyncErrorCode::RateLimited)),
        (429, refusal(SyncErrorCode::InvalidRequest)),
        (500, refusal(SyncErrorCode::InvalidRequest)),
        (503, refusal(SyncErrorCode::Maintenance)),
        (504, Vec::new()),
    ];
    for older in [false, true] {
        on(older, |place| {
            let cut = place.stopped_at(new_keys(older), false);
            place.change_keys_over(cut).unwrap_err();
            let waiting = place.waiting().unwrap();
            for (status, body) in &answers {
                let wire = place.answers_new_keys(older, false, *status, body.clone());
                place.change_keys_over(wire).unwrap_err();
                assert_eq!(place.waiting(), Some(waiting), "{status}");
            }
            let cut = place.stopped_at(new_keys(older), false);
            place.change_keys_over(cut).unwrap_err();
            assert_eq!(place.waiting(), Some(waiting));
            place.rest();
            place.phone.store.lock();
            let mut store = place.opened(&place.phone);
            let mut client = Client::open(&store).unwrap();
            let recovery = RecoveryKey::generate().unwrap();
            let secret_key = place.secret_key();
            let seals = store
                .rotation_seals(&obsidian_vault::Rotation {
                    recovery: RotationRecovery::Replace(&recovery),
                    device_key: None,
                    password: Some(obsidian_vault::RotationPassword::Account(
                        AccountCredential {
                            secret_key: &secret_key,
                            password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
                        },
                    )),
                })
                .unwrap();
            let landed = Session::new(Raw(place.wire.clone())).resume_key_rotation(
                &mut client,
                &mut store,
                &seals,
            );
            assert_eq!(landed, Ok(true));
            assert_eq!(store.device_id(), waiting);
        });
    }
}

#[test]
fn a_key_change_that_landed_behind_a_refusal_is_kept() {
    for (older, resent) in [(false, false), (false, true), (true, false), (true, true)] {
        on(older, |place| {
            if resent {
                let cut = place.stopped_at(new_keys(older), false);
                place.change_keys_over(cut).unwrap_err();
            }
            let invalid = refusal(SyncErrorCode::InvalidRequest);
            let lying = place.answers_new_keys(older, true, 400, invalid);
            place.change_keys_over(lying).unwrap_err();
            let landed = place.waiting().unwrap();
            assert!(place.is_active(&HEXLOWER.encode(&landed.0)));
            let again = place.change_keys();
            assert!(again.is_ok() || place.hosted);
            place.change_keys().unwrap();
            assert_eq!(place.waiting(), None);
            assert_eq!(place.warning(), None);
            place.item(&place.restarted(), "after");
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn a_removal_succeeds_while_the_removed_device_writes() {
    for older in [false, true] {
        on(older, |place| {
            let (gone, device) = place.paired();
            let helper = Arc::clone(place);
            let racing = place.at_once(new_keys(older), move || helper.item(&gone, "late"));
            place.remove_over(&place.phone, &device, racing).unwrap();
            assert!(!place.is_active(&device));
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn a_failed_read_after_a_refusal_is_reported() {
    for older in [false, true] {
        for tampered in [false, true] {
            on(older, |place| {
                let mut refused = false;
                let wire = place.between(move |wire, request| {
                    if path(wire, &request) == new_keys(older) {
                        refused = true;
                        return Ok(SyncResponse {
                            status: 400,
                            body: refusal(SyncErrorCode::InvalidRequest),
                        });
                    }
                    if refused && !tampered {
                        return Err(SyncTransportError::Failed);
                    }
                    let mut answer = wire.send(request)?;
                    let middle = answer.body.len() / 2;
                    if refused && let Some(byte) = answer.body.get_mut(middle) {
                        *byte ^= 1;
                    }
                    Ok(answer)
                });
                let error = place.change_keys_over(wire).unwrap_err();
                if tampered {
                    assert_eq!(
                        error,
                        SessionError::Sync(SyncError::Vault(VaultError::Tampered))
                    );
                } else {
                    assert_eq!(error, SessionError::Unreachable);
                }
                assert!(place.waiting().is_some());
                assert_eq!(place.change_keys().is_err(), place.hosted);
                place.change_keys().unwrap();
                assert_eq!(place.waiting(), None);
            });
        }
    }
}

#[test]
fn a_refused_key_change_whose_first_entry_is_registered_is_kept() {
    everywhere(|place| {
        let current = RecoveryKey::generate().unwrap();
        let replaced = RotationRecovery::Replace(&current);
        place
            .change_keys_with(place.wire.clone(), replaced)
            .unwrap();
        place.never_stored();
        let invalid = refusal(SyncErrorCode::InvalidRequest);
        let refusing = place.answers_new_keys(false, false, 400, invalid.clone());
        assert_eq!(
            place.change_keys_with(refusing, RotationRecovery::Entered(&current)),
            Err(SessionError::Refused {
                status: 400,
                code: Some(SyncErrorCode::InvalidRequest),
            })
        );
        let kept = place.waiting();
        let store = place.opened(&place.phone);
        let waiting = store.pending_linked_epoch().unwrap().unwrap();
        let account = Client::open(&store).unwrap().state().account().0;
        drop(store);
        let helper = Arc::clone(place);
        let mut registered = false;
        let wire = place.between(move |wire, request| {
            if path(wire, &request) != new_keys(false) {
                return wire.send(request);
            }
            if !std::mem::replace(&mut registered, true) {
                helper.register_first_entry(account, &waiting);
            }
            Ok(SyncResponse {
                status: 400,
                body: invalid.clone(),
            })
        });
        place
            .change_keys_with(wire, RotationRecovery::Entered(&current))
            .unwrap_err();
        assert_eq!(place.waiting(), kept);
    });
}

#[test]
fn a_key_change_an_older_server_refused_may_still_land() {
    on(true, |place| {
        let cut = place.stopped_at(EPOCHS, false);
        place.change_keys_over(cut).unwrap_err();
        let waiting = place.waiting();
        let held = Held::default();
        let holding = Arc::clone(&held);
        let wire = place.between(move |wire, request| {
            if path(wire, &request) != EPOCHS {
                return wire.send(request);
            }
            *holding.lock().unwrap() = Some(request);
            Ok(SyncResponse {
                status: 400,
                body: refusal(SyncErrorCode::InvalidRequest),
            })
        });
        place.change_keys_over(wire).unwrap_err();
        assert_eq!(place.waiting(), waiting);
        assert_eq!(place.arrives(&held), 200);
        assert_eq!(place.change_keys().is_err(), place.hosted);
        place.change_keys().unwrap();
        assert_eq!(place.waiting(), None);
        place.fresh_sign_in().unwrap();
    });
}

fn lands_late(place: &Place, held: &Held, waiting: DeviceId) {
    assert_eq!(place.waiting(), Some(waiting));
    assert_eq!(place.arrives(held), 200);
    assert!(place.is_active(&HEXLOWER.encode(&waiting.0)));
    assert_eq!(place.change_keys().is_err(), place.hosted);
    place.fresh_sign_in().unwrap();
    place.change_keys().unwrap();
    assert_eq!(place.waiting(), None);
    assert_eq!(place.warning(), None);
    place.item(&place.restarted(), "after");
    place.fresh_sign_in().unwrap();
}

#[test]
fn a_key_change_held_without_the_credential_outlives_a_later_refusal() {
    let longest = latest_landing_secs(MAX_KEY_CHANGE_REQUEST_LEN);
    for ago in [None, Some(0), Some(125), Some(longest - 60)] {
        everywhere(|place| {
            let held = Held::default();
            let holding = Arc::clone(&held);
            let wire = place.between(move |wire, request| match path(wire, &request).as_str() {
                ASKS => Ok(SyncResponse {
                    status: 404,
                    body: Vec::new(),
                }),
                EPOCHS => {
                    *holding.lock().unwrap() = Some(request);
                    Err(SyncTransportError::Failed)
                }
                _ => wire.send(request),
            });
            place.change_keys_over(wire).unwrap_err();
            let waiting = place.waiting().unwrap();
            place.forget_when_sent();
            if let Some(ago) = ago {
                place
                    .opened(&place.phone)
                    .note_linked_epoch_sent_alone(stamp().now_secs - ago)
                    .unwrap();
            }
            for _ in 0..2 {
                let invalid = refusal(SyncErrorCode::InvalidRequest);
                let refusing = place.answers_new_keys(false, false, 400, invalid);
                assert_eq!(
                    place.change_keys_over(refusing),
                    Err(SessionError::Refused {
                        status: 400,
                        code: Some(SyncErrorCode::InvalidRequest),
                    })
                );
            }
            lands_late(place, &held, waiting);
        });
    }
}

#[test]
fn a_key_change_withheld_with_the_credential_outlives_a_later_refusal() {
    everywhere(|place| {
        let held = Held::default();
        let holding = Arc::clone(&held);
        let wire = place.between(move |wire, request| {
            if path(wire, &request) != KEYS_AT_ONCE {
                return wire.send(request);
            }
            *holding.lock().unwrap() = Some(request);
            Err(SyncTransportError::Failed)
        });
        place.change_keys_over(wire).unwrap_err();
        let waiting = place.waiting().unwrap();
        for _ in 0..2 {
            let invalid = refusal(SyncErrorCode::InvalidRequest);
            let refusing = place.answers_new_keys(false, false, 400, invalid);
            place.change_keys_over(refusing).unwrap_err();
        }
        lands_late(place, &held, waiting);
    });
}

#[test]
fn a_key_change_sent_both_ways_at_once_outlives_a_refusal() {
    everywhere(|place| {
        let held = Held::default();
        let holding = Arc::clone(&held);
        let wire = place.between(move |wire, request| match path(wire, &request).as_str() {
            KEYS_AT_ONCE if holding.lock().unwrap().is_none() => Ok(SyncResponse {
                status: 404,
                body: Vec::new(),
            }),
            KEYS_AT_ONCE => Ok(SyncResponse {
                status: 400,
                body: refusal(SyncErrorCode::InvalidRequest),
            }),
            EPOCHS => {
                *holding.lock().unwrap() = Some(request);
                Ok(SyncResponse {
                    status: 409,
                    body: Vec::new(),
                })
            }
            _ => wire.send(request),
        });
        place.change_keys_over(wire).unwrap_err();
        let waiting = place.waiting().unwrap();
        lands_late(place, &held, waiting);
    });
}

#[test]
fn a_key_change_sent_both_ways_outlives_a_full_account() {
    everywhere(|place| {
        let held = Held::default();
        let holding = Arc::clone(&held);
        let wire = place.between(move |wire, request| match path(wire, &request).as_str() {
            KEYS_AT_ONCE => {
                *holding.lock().unwrap() = Some(request);
                Ok(SyncResponse {
                    status: 404,
                    body: Vec::new(),
                })
            }
            EPOCHS => Ok(SyncResponse {
                status: 413,
                body: refusal(SyncErrorCode::QuotaExceeded),
            }),
            _ => wire.send(request),
        });
        place.change_keys_over(wire).unwrap_err();
        let waiting = place.waiting().unwrap();
        lands_late(place, &held, waiting);
    });
}

#[test]
fn a_key_change_sent_long_ago_without_the_credential_does_not_block_the_next_one() {
    let longest = latest_landing_secs(MAX_KEY_CHANGE_REQUEST_LEN).cast_signed();
    for (age, kept) in [
        (-3600, true),
        (125, true),
        (longest - 60, true),
        (longest + 5, false),
    ] {
        on(false, |place| {
            let cut = place.stopped_at(KEYS_AT_ONCE, false);
            place.change_keys_over(cut).unwrap_err();
            let waiting = place.waiting();
            let sent = stamp().now_secs.checked_add_signed(-age).unwrap();
            place
                .opened(&place.phone)
                .reset_linked_epoch_sent_alone(sent)
                .unwrap();
            let mut refused = false;
            let wire = place.between(move |wire, request| {
                if path(wire, &request) != KEYS_AT_ONCE || std::mem::replace(&mut refused, true) {
                    return wire.send(request);
                }
                Ok(SyncResponse {
                    status: 400,
                    body: refusal(SyncErrorCode::InvalidRequest),
                })
            });
            assert_eq!(place.change_keys_over(wire).is_err(), kept, "{age}");
            assert_eq!(place.waiting(), waiting.filter(|_| kept), "{age}");
            let sent = place.opened(&place.phone).linked_epoch_sent_alone();
            assert!(sent.unwrap() <= Some(stamp().now_secs), "{age}");
            assert_eq!(place.change_keys().is_err(), kept && place.hosted, "{age}");
            place.change_keys().unwrap();
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn a_hidden_sign_in_identity_is_told_once_a_device_signed_in_with_it() {
    for refused in [false, true] {
        everywhere(|place| {
            place.fresh_sign_in().unwrap();
            let genuine = device_of(&place.stored_identity());
            if refused {
                let hiding = place.logs_in_with(|_| None);
                place.change_keys_over(hiding).unwrap_err();
            } else {
                place.never_stored();
                place.change_keys().unwrap();
            }
            assert!(place.is_active(&genuine));
            assert_eq!(place.warning(), Some(vec![genuine]));
        });
    }
}

#[test]
fn an_interrupted_first_upload_is_no_hidden_identity() {
    for finished in [false, true] {
        everywhere(|place| {
            place.never_stored();
            let cut = place.stopped_at(UPLOAD, false);
            place.sign_up_again(cut).unwrap_err();
            if finished {
                place.sign_up_again(place.wire.clone()).unwrap();
            }
            place.change_keys().unwrap();
            assert_eq!(place.warning(), None);
            place.sign_up_again(place.wire.clone()).unwrap();
            place.change_keys().unwrap();
            assert_eq!(place.warning(), None);
            place.fresh_sign_in().unwrap();
        });
    }
}

#[test]
fn a_first_upload_that_meets_new_keys_is_sent_again() {
    for (step, uploads) in [(REGISTRY, 1), (UPLOAD, 2)] {
        everywhere(|place| {
            let (other, _) = place.paired();
            let (_, device) = place.paired();
            place.never_stored();
            let meanwhile = place.clone();
            let removed = device.clone();
            let wire = place.at_once(step, move || {
                meanwhile.remove(&other, &removed).unwrap();
                meanwhile.wire.paths();
            });
            place.sign_up_again(wire).unwrap();
            let sent = place.wire.paths();
            assert_eq!(sent.iter().filter(|sent| *sent == UPLOAD).count(), uploads);
            assert!(!place.is_active(&device));
            let stored = place.stored_identity();
            assert_eq!(sign_in_identity_epoch(&stored), Ok(epoch(place)));
            place.change_keys().unwrap();
            assert_eq!(place.warning(), None);
            place.fresh_sign_in().unwrap();
        });
    }
}

fn epoch(place: &Place) -> u64 {
    place.phone.store.lock();
    place.opened(&place.phone).epoch()
}

#[test]
fn a_first_upload_with_outdated_keys_is_refused() {
    everywhere(|place| {
        let (other, _) = place.paired();
        let (_, device) = place.paired();
        place.never_stored();
        place.phone.store.lock();
        let mut store = place.opened(&place.phone);
        let mut client = Client::open(&store).unwrap();
        let mut session = Session::new(Raw(place.wire.clone()));
        session.sync(&mut client, &mut store).unwrap();
        let credential = AccountCredential {
            secret_key: &place.secret_key(),
            password: std::str::from_utf8(MASTER_PASSWORD).unwrap(),
        };
        let setup =
            SignInSetup::prepare(&client, &store, Unlock::Account(credential), stamp()).unwrap();
        let request = HttpRequest::from_client(setup.request());
        let appended = session.send(request).unwrap();
        let upload = setup
            .accept(&mut client, &mut store, &appended.body, stamp())
            .unwrap();
        place.remove(&other, &device).unwrap();
        let upload = HttpRequest::from_client(&upload);
        let late = session.send(signed_again(&store, &upload)).unwrap();
        assert_eq!(late.status, 409);
        let error = SyncErrorBody::from_cbor(&late.body).unwrap().error;
        assert_eq!(error, SyncErrorCode::EpochRequired);
        drop(store);
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        assert!(place.log_in(old).unwrap().finished.identity.is_none());
        assert_eq!(
            place.sign_up_again(place.wire.clone()),
            Err(ObsidianError::SignupKeyMismatch)
        );
        let phone = place.restarted();
        phone.store.sync_now(place.wire.clone()).unwrap();
        phone.store.lock();
        place.sign_up_again(place.wire.clone()).unwrap();
        place.change_keys().unwrap();
        assert_eq!(place.warning(), None);
        place.fresh_sign_in().unwrap();
    });
}
