use obsidian_keys::{EmergencyGrantId, MIN_WAITING_PERIOD_SECS, VaultKey};
use obsidian_server::account::deletion::erase_account;
use obsidian_server::account::operator::{OperatorError, schedule_deletion};
use obsidian_server::audit::Ledger;
use obsidian_server::operator::identity::{
    OperatorIdentityDeleteRequest, OperatorIdentityNotice, OperatorIdentityNoticesResponse,
};
use obsidian_server::operator::keys;
use obsidian_server::store::busy;
use obsidian_server::store::deletion::Erased;
use obsidian_server::store::hosted::{
    NOTICE_KEPT_SECS, NoticeKind, delete_old_notices, notices, record_notice,
};
use obsidian_server::store::operator::OperatorScope;
use obsidian_sync::recovery::{MAX_RECOVERY_CLAIMS, RecoveryClaim, RecoveryClaims};

use super::deletion::{HostedOperator, OperatorClient, decode, on_both_operator, send_signed_sync};
use super::recovery::{Person, START, ready_at};
use super::sessions::{change_with, delete_with};
use super::*;
use crate::emergency::{Identity, create, release_grant, request_access, rewind_requested_at};
use crate::registry_changes::release_path;

const NOTICES: &str = "/operator/v1/identity/notices";
const RELEASES: &str = "/v1/recovery/releases";

fn page(env: &HostedOperator, client: &OperatorClient, query: &str) -> Vec<OperatorIdentityNotice> {
    let (status, body) = env.get(client, &format!("{NOTICES}{query}"));
    assert_eq!(status, 200);
    let page: OperatorIdentityNoticesResponse = decode(&body);
    assert_eq!(page.next_after, page.entries.last().map(|entry| entry.seq));
    page.entries
}

fn kinds(entries: &[OperatorIdentityNotice], sub: [u8; 16]) -> Vec<&str> {
    entries
        .iter()
        .filter(|entry| entry.owner_ref.into_array() == sub)
        .map(|entry| entry.kind.as_str())
        .collect()
}

fn stored(hosted: &Hosted, query: &'static str) -> i64 {
    hosted
        .h
        .rt
        .block_on(sqlx::query_scalar(query).fetch_one(hosted.db()))
        .unwrap()
}

fn run(hosted: &Hosted, statement: &'static str) {
    hosted
        .h
        .rt
        .block_on(sqlx::query(statement).execute(hosted.db()))
        .unwrap();
}

fn granted(owner: &mut Person<'_>, contact: &Person<'_>) -> EmergencyGrantId {
    let id = EmergencyGrantId::generate().unwrap();
    let key = VaultKey::generate(owner.device.vault, 1).unwrap();
    let grant = Identity::of(owner.owner.account.id).seal(
        id,
        &[&key],
        MIN_WAITING_PERIOD_SECS,
        &Identity::of(contact.owner.account.id),
    );
    assert_eq!(
        create(&mut owner.session, &owner.device, &grant).status,
        201
    );
    id
}

fn due(hosted: &Hosted, id: EmergencyGrantId) {
    rewind_requested_at(&hosted.h, id, (MIN_WAITING_PERIOD_SECS + 60) as i64);
}

#[test]
fn every_owner_event_leaves_exactly_one_notice() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let reader = OperatorClient::create(hosted, "mailer", OperatorScope::NoticesRead);
        let mut owner = hosted.recoverable();
        let mut contact = hosted.recoverable();
        let before = now_secs();
        assert!(page(env, &reader, "").is_empty());

        let first = hosted.started(&owner).claim;
        assert_eq!(hosted.started(&owner).claim, first);
        assert_eq!(contact.cancel(first), 404);
        assert_eq!(owner.cancel(first), 204);
        assert_eq!(owner.cancel(first), 404);
        let second = hosted.started(&owner).claim;
        ready_at(&hosted.h, second, 0);
        hosted.released(&owner, second);
        hosted.released(&owner, second);

        let grant = granted(&mut owner, &contact);
        for _ in 0..2 {
            let asked = request_access(&mut contact.session, &contact.device, grant);
            assert_eq!(asked.status, 204);
        }
        due(hosted, grant);
        for _ in 0..2 {
            let opened = release_grant(&mut contact.session, &contact.device, grant);
            assert_eq!(opened.status, 200);
        }

        let ticket = hosted.ticket(&owner, "confirm");
        let login = hosted.log_in(&owner.owner.account, &ticket).unwrap();
        assert_eq!(
            delete_with(hosted, &owner.owner, &owner.device, &login),
            200
        );
        let id = owner.owner.account.id;
        let again = hosted.h.rt.block_on(schedule_deletion(hosted.db(), id));
        assert!(!again.unwrap().added);
        hosted.started(&contact);

        let entries = page(env, &reader, "");
        assert_eq!(
            kinds(&entries, owner.sub),
            [
                "recovery-started",
                "recovery-cancelled",
                "recovery-started",
                "recovery-released",
                "emergency-requested",
                "emergency-released",
                "deletion-scheduled",
            ]
        );
        assert_eq!(kinds(&entries, contact.sub), ["recovery-started"]);
        assert_eq!(entries.len(), 8);
        assert!(entries.windows(2).all(|pair| pair[0].seq < pair[1].seq));
        assert!(
            entries
                .iter()
                .all(|entry| (before..=now_secs()).contains(&entry.at))
        );

        let erased = erase_account(&hosted.h.server.state, id, now_secs() + 8 * 24 * 3600);
        assert_eq!(hosted.h.rt.block_on(erased).unwrap(), Erased::Deleted);
        let after = page(env, &reader, "");
        assert_eq!(kinds(&after, owner.sub), ["account-deleted"]);
        assert_eq!(kinds(&after, contact.sub), ["recovery-started"]);
        assert!(after[1].seq > entries[7].seq);
        hosted.h.rt.block_on(verify_chain(hosted.db())).unwrap();
    });
}

#[test]
fn an_operator_deletion_leaves_one_notice_and_drops_the_older_ones() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let reader = OperatorClient::create(hosted, "mailer", OperatorScope::NoticesRead);
        let writer = OperatorClient::create(hosted, "deleter", OperatorScope::IdentityWrite);
        let owner = hosted.recoverable();
        hosted.started(&owner);
        let request = OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(owner.sub),
            request_id: ByteArray::new(person()),
        };
        for _ in 0..2 {
            let deleted = env.post_cbor(&writer, "/operator/v1/identity/delete", &request);
            assert_eq!(deleted.0, 200);
        }
        assert_eq!(
            kinds(&page(env, &reader, ""), owner.sub),
            ["account-deleted"]
        );
    });
}

#[test]
fn an_event_and_its_notice_are_stored_together_or_not_at_all() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let mut owner = hosted.recoverable();
        let mut contact = hosted.recoverable();
        let grant = granted(&mut owner, &contact);
        let id = owner.owner.account.id;

        let together = |act: &mut dyn FnMut() -> bool| {
            let counts = || {
                (
                    stored(hosted, "SELECT COUNT(*) FROM hosted_notices"),
                    stored(hosted, "SELECT COUNT(*) FROM audit_log"),
                )
            };
            let before = counts();
            run(hosted, "ALTER TABLE audit_log RENAME TO audit_log_away");
            assert!(!act());
            run(hosted, "ALTER TABLE audit_log_away RENAME TO audit_log");
            assert_eq!(counts(), before);
            run(hosted, "ALTER TABLE hosted_notices RENAME TO notices_away");
            assert!(!act());
            run(hosted, "ALTER TABLE notices_away RENAME TO hosted_notices");
            assert_eq!(counts(), before);
            assert!(act());
            assert_eq!(counts().0, before.0 + 1);
        };

        together(&mut || {
            let ticket = hosted.ticket(&owner, "enter");
            hosted.recover(&owner, &owner.key, Some(&ticket), START).0 == 200
        });
        let claim = owner.claims()[0].claim;
        together(&mut || owner.cancel(claim) == 204);
        let claim = hosted.started(&owner).claim;
        ready_at(&hosted.h, claim, 0);
        together(&mut || {
            let ticket = hosted.ticket(&owner, "confirm");
            let path = release_path(claim);
            hosted.recover(&owner, &owner.key, Some(&ticket), &path).0 == 200
        });
        together(&mut || {
            request_access(&mut contact.session, &contact.device, grant).status == 204
        });
        due(hosted, grant);
        together(&mut || release_grant(&mut contact.session, &contact.device, grant).status == 200);
        together(&mut || {
            let scheduled = schedule_deletion(hosted.db(), id);
            hosted.h.rt.block_on(scheduled).is_ok()
        });
    });
}

#[test]
fn a_reader_paging_during_writes_sees_every_notice_once() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let reader = OperatorClient::create(hosted, "mailer", OperatorScope::NoticesRead);
        let people: Vec<_> = (0..12)
            .map(|_| {
                let sub = person();
                (sub, hosted.signed_up(sub).0.id)
            })
            .collect();
        let rt = &hosted.h.rt;

        let mut held = rt.block_on(Ledger::operator(hosted.db())).unwrap();
        let kind = NoticeKind::RecoveryStarted;
        rt.block_on(record_notice(&mut *held.tx, people[0].1, kind, now_secs()))
            .unwrap();
        let pools = [hosted.db().clone(), hosted.second.state.db.clone()];
        let writers: Vec<_> = people
            .iter()
            .enumerate()
            .map(|(index, (_, id))| {
                let (db, id) = (pools[index % 2].clone(), *id);
                rt.spawn(async move {
                    loop {
                        match schedule_deletion(&db, id).await {
                            Err(OperatorError::Database(error)) if busy(&error) => {}
                            done => break done.unwrap(),
                        }
                    }
                })
            })
            .collect();
        rt.block_on(async { tokio::time::sleep(std::time::Duration::from_millis(300)).await });
        let early = rt.block_on(notices(hosted.db(), 0, 100)).unwrap();
        assert!(early.is_empty());
        rt.block_on(held.commit()).unwrap();

        let mut during = Vec::new();
        loop {
            let finished = writers.iter().all(|writer| writer.is_finished());
            let cursor = during.last().map_or(0, |seq| *seq);
            let rows = rt.block_on(notices(hosted.db(), cursor, 2)).unwrap();
            if rows.is_empty() && finished {
                break;
            }
            during.extend(rows.into_iter().map(|notice| notice.seq));
        }
        for writer in writers {
            rt.block_on(writer).unwrap();
        }

        let mut seen: Vec<OperatorIdentityNotice> = Vec::new();
        loop {
            let cursor = seen.last().map_or(0, |entry| entry.seq);
            let entries = page(env, &reader, &format!("?after={cursor}&limit=2"));
            if entries.is_empty() {
                break;
            }
            seen.extend(entries);
        }
        assert_eq!(seen.len(), people.len() + 1);
        assert_eq!(seen, page(env, &reader, ""));
        let numbers: Vec<_> = seen.iter().map(|entry| entry.seq).collect();
        assert_eq!(during, numbers);
        assert_eq!(seen[0].kind, "recovery-started");
        for (sub, _) in people {
            let scheduled = kinds(&seen[1..], sub);
            assert_eq!(scheduled, ["deletion-scheduled"]);
        }
    });
}

#[test]
fn only_a_live_notices_key_reads_the_feed_and_it_reads_nothing_else() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let owner = hosted.recoverable();
        hosted.started(&owner);
        let reader = OperatorClient::create(hosted, "mailer", OperatorScope::NoticesRead);

        for scope in [
            OperatorScope::Identity,
            OperatorScope::IdentityRead,
            OperatorScope::IdentityWrite,
            OperatorScope::PlansRead,
            OperatorScope::PlansWrite,
        ] {
            let other = OperatorClient::create(hosted, scope.name(), scope);
            assert_eq!(env.get(&other, NOTICES).0, 401, "{}", scope.name());
        }
        for path in [
            "/operator/v1/identity/deletions".to_owned(),
            format!(
                "/operator/v1/identity/blockers?owner_ref={}",
                HEXLOWER.encode(&owner.sub)
            ),
            "/operator/v1/plans".to_owned(),
            "/operator/v1/grants?mine".to_owned(),
        ] {
            assert_eq!(env.get(&reader, &path).0, 401, "{path}");
        }
        let delete = OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(owner.sub),
            request_id: ByteArray::new(person()),
        };
        let deleted = env.post_cbor(&reader, "/operator/v1/identity/delete", &delete);
        assert_eq!(deleted.0, 401);
        assert_eq!(hosted.links(owner.sub).len(), 1);
        assert_eq!(
            stored(
                hosted,
                "SELECT COUNT(*) FROM audit_log WHERE event = 'operator.request.refused'"
            ),
            10
        );

        let bare = env.send_on(&env.app, Method::GET, NOTICES, &[], Vec::new());
        assert_eq!(bare.0, 401);
        let public = hosted
            .h
            .server
            .send(Method::GET, NOTICES, common::CLIENT_IP, &[], Vec::new());
        assert_eq!(hosted.h.rt.block_on(public).status.as_u16(), 404);
        for query in [
            "?after=01",
            "?after=-1",
            "?limit=0",
            "?limit=101",
            "?x=1",
            "?",
        ] {
            let path = format!("{NOTICES}{query}");
            assert_eq!(env.get(&reader, &path).0, 400, "{path}");
        }

        assert_eq!(page(env, &reader, "").len(), 1);
        let revoked = keys::revoke(hosted.db(), reader.credential_id, false);
        hosted.h.rt.block_on(revoked).unwrap();
        assert_eq!(env.get(&reader, NOTICES).0, 401);
    });
}

#[test]
fn old_notices_are_removed_and_their_numbers_never_come_back() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let reader = OperatorClient::create(hosted, "mailer", OperatorScope::NoticesRead);
        let owner = hosted.recoverable();
        let id = owner.owner.account.id;
        let now = now_secs();
        let sweep = || {
            let swept = delete_old_notices(hosted.db(), now);
            hosted.h.rt.block_on(swept).unwrap()
        };
        let record = |at| {
            let kind = NoticeKind::RecoveryStarted;
            hosted.h.rt.block_on(async {
                let mut ledger = Ledger::operator(hosted.db()).await.unwrap();
                record_notice(&mut *ledger.tx, id, kind, at).await.unwrap();
                ledger.commit().await.unwrap();
            });
        };
        record(now - NOTICE_KEPT_SECS + 1);
        record(now - NOTICE_KEPT_SECS);
        let entries = page(env, &reader, "");
        assert_eq!(sweep(), 1);
        assert_eq!(page(env, &reader, ""), entries[..1]);

        run(hosted, "UPDATE hosted_notices SET at = 0");
        assert_eq!(sweep(), 1);
        record(now);
        let cursor = entries[1].seq;
        let fresh = page(env, &reader, &format!("?after={cursor}"));
        assert_eq!(kinds(&fresh, owner.sub), ["recovery-started"]);
    });
}

fn releases(hosted: &Hosted, device: &Device) -> Vec<RecoveryClaim> {
    let reply = send_signed_sync(hosted, device, HttpMethod::Get, RELEASES, Vec::new());
    assert_eq!(reply.status, 200);
    RecoveryClaims::from_cbor(&reply.body).unwrap().claims
}

#[test]
fn a_signed_in_device_lists_a_released_recovery_while_a_cancel_can_still_stop_it() {
    on_both(|hosted| {
        let mut owner = hosted.recoverable();
        let outsider = hosted.recoverable();
        let claim = hosted.started(&owner).claim;
        assert!(releases(hosted, &owner.device).is_empty());
        ready_at(&hosted.h, claim, 0);
        let session = hosted.released(&owner, claim);

        assert!(owner.claims().is_empty());
        let listed = releases(hosted, &owner.device);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].claim, claim);
        assert!(releases(hosted, &outsider.device).is_empty());

        assert_eq!(owner.cancel(claim), 204);
        assert!(releases(hosted, &owner.device).is_empty());
        assert_eq!(change_with(hosted, &owner.owner, &session), 401);

        let released = |ago_ms: u64| {
            let id = person();
            let account = owner.account();
            hosted.h.rt.block_on(async {
                sqlx::query(
                    "INSERT INTO recovery_claims \
                     (id, account_id, recovery_id, started_at, ready_at, released_at, state) \
                     VALUES ($1, $2, $3, 0, 0, $4, 'released')",
                )
                .bind(id.to_vec())
                .bind(account.to_vec())
                .bind(vec![7u8; 32])
                .bind(i64::try_from(now_ms() - ago_ms).unwrap())
                .execute(hosted.db())
                .await
                .unwrap();
            });
            id
        };
        for _ in 0..=MAX_RECOVERY_CLAIMS {
            released(62 * 60 * 1000 + 1);
        }
        assert!(releases(hosted, &owner.device).is_empty());
        let late = released(61 * 60 * 1000);
        assert_eq!(releases(hosted, &owner.device)[0].claim, late);
        for _ in 0..=MAX_RECOVERY_CLAIMS {
            released(0);
        }
        assert_eq!(releases(hosted, &owner.device).len(), MAX_RECOVERY_CLAIMS);
    });
}
