use std::time::Duration;

use obsidian_server::audit::Ledger;
use obsidian_server::store::deletion::operations::{
    EXECUTION_WINDOW_SECS, OPERATION_KEPT_SECS, delete_old,
};
use obsidian_server::store::{Dialect, begin_write};
use obsidian_sync::HttpMethod;
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionOperationRequest,
    AccountDeletionState, DELETION_BLOCKED, DELETION_EXPIRED, DELETION_SUPERSEDED,
};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::session::{HttpResponse, Session};
use serde_bytes::ByteArray;
use tokio::task::JoinHandle;

use super::account_deletion::{
    Person, bin, delete_due, deletion_body, exec, hash, id, now, read_status, request_deletion,
    send, status,
};
use super::common::start;
use super::held_requests::signed;
use super::orgs::both;
use super::{Harness, Wire, send_over_http};

const OPERATIONS: &str = "/v1/account/deletion/operations";
const SCHEDULE: AccountDeletionAction = AccountDeletionAction::Schedule;
const CANCEL: AccountDeletionAction = AccountDeletionAction::Cancel;

fn path(operation: [u8; 16]) -> String {
    format!(
        "{OPERATIONS}/{}",
        data_encoding::HEXLOWER.encode(&operation)
    )
}

fn issue_as(
    session: &mut Session<Wire<'_>>,
    person: &Person,
    operation: [u8; 16],
    action: AccountDeletionAction,
) -> HttpResponse {
    let body = encode(&AccountDeletionOperationRequest {
        id: ByteArray::new(operation),
        action,
    });
    session
        .send(signed(&person.device, HttpMethod::Post, OPERATIONS, body))
        .unwrap()
}

fn issue(
    session: &mut Session<Wire<'_>>,
    person: &Person,
    action: AccountDeletionAction,
) -> [u8; 16] {
    let operation = id();
    let issued = read(&issue_as(session, person, operation, action));
    assert_eq!(issued.id.into_array(), operation);
    assert_eq!(issued.action, action);
    assert_eq!(issued.state, AccountDeletionState::Open);
    assert!(issued.expires_at <= now() + EXECUTION_WINDOW_SECS);
    assert!(issued.expires_at > now() + EXECUTION_WINDOW_SECS - 30);
    operation
}

fn execute(
    h: &Harness,
    session: &mut Session<Wire<'_>>,
    person: &Person,
    operation: [u8; 16],
    action: AccountDeletionAction,
) -> AccountDeletionOperation {
    let body = body(h, person, action);
    let request = signed(&person.device, HttpMethod::Post, &path(operation), body);
    read(&session.send(request).unwrap())
}

fn body(h: &Harness, person: &Person, action: AccountDeletionAction) -> Vec<u8> {
    match action {
        AccountDeletionAction::Schedule => deletion_body(h, &person.owner, person.sync_device()),
        AccountDeletionAction::Cancel => Vec::new(),
    }
}

fn look_up_as(
    session: &mut Session<Wire<'_>>,
    person: &Person,
    operation: [u8; 16],
) -> HttpResponse {
    let request = signed(
        &person.device,
        HttpMethod::Get,
        &path(operation),
        Vec::new(),
    );
    session.send(request).unwrap()
}

fn look_up(
    session: &mut Session<Wire<'_>>,
    person: &Person,
    operation: [u8; 16],
) -> AccountDeletionOperation {
    read(&look_up_as(session, person, operation))
}

fn read(response: &HttpResponse) -> AccountDeletionOperation {
    assert_eq!(response.status, 200);
    decode_canonical(&response.body, 1024).unwrap()
}

fn assert_refused(operation: &AccountDeletionOperation, refusal: &str) {
    assert_eq!(operation.state, AccountDeletionState::Refused);
    assert_eq!(operation.refusal.as_deref(), Some(refusal));
    assert_eq!(operation.due_at, None);
}

fn events(h: &Harness, person: &Person) -> Vec<String> {
    h.rt.block_on(
        sqlx::query_scalar(
            "SELECT event FROM audit_log WHERE account_id = $1 \
             AND event LIKE 'account.deletion.%' ORDER BY seq",
        )
        .bind(person.id().0.to_vec())
        .fetch_all(&h.server.state.db),
    )
    .unwrap()
}

fn set_deadline(h: &Harness, operation: [u8; 16], at: u64) {
    h.rt.block_on(async {
        let mut tx = begin_write(&h.server.state.db).await.unwrap();
        sqlx::query("UPDATE account_deletion_operations SET expires_at = $1 WHERE id = $2")
            .bind(i64::try_from(at).unwrap())
            .bind(operation.to_vec())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
}

fn schedule_while_the_writer_is_held(
    h: &Harness,
    session: &mut Session<Wire<'_>>,
    person: &Person,
    operation: [u8; 16],
    during: impl FnOnce(&mut Session<Wire<'_>>),
) -> AccountDeletionOperation {
    let request = signed(
        &person.device,
        HttpMethod::Post,
        &path(operation),
        body(h, person, SCHEDULE),
    );
    let state = &h.server.state;
    let postgres = Dialect::of(&state.db) == Some(Dialect::Postgres);
    let this_process = (!postgres).then(|| state.ledger.try_lock().unwrap());
    let other_replica = postgres.then(|| h.rt.block_on(Ledger::operator(&state.db)).unwrap());
    let app = h.server.app.clone();
    let pending: JoinHandle<HttpResponse> =
        h.rt.spawn(async move { send_over_http(&app, &request).await.unwrap() });
    h.rt.block_on(async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM pending_auth WHERE kind = 'enrolment'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap()
            > 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    during(session);
    assert!(!pending.is_finished());
    drop(this_process);
    if let Some(ledger) = other_replica {
        h.rt.block_on(ledger.commit()).unwrap();
    }
    read(&h.rt.block_on(pending).unwrap())
}

#[test]
fn an_operation_stays_open_until_its_delayed_commit_settles() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let operation = issue(&mut session, &a, SCHEDULE);
        let settled =
            schedule_while_the_writer_is_held(h, &mut session, &a, operation, |session| {
                assert_eq!(read_status(session, &a).due_at, None);
                assert_eq!(
                    look_up(session, &a, operation).state,
                    AccountDeletionState::Open
                );
            });
        assert_eq!(settled.state, AccountDeletionState::Settled);
        assert_eq!(settled.due_at, read_status(&mut session, &a).due_at);
        assert!(settled.due_at.is_some());
        assert_eq!(look_up(&mut session, &a, operation), settled);
        assert_eq!(events(h, &a), ["account.deletion.scheduled"]);
    });
}

#[test]
fn a_deadline_that_passes_while_waiting_for_the_writer_refuses_the_operation() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let operation = issue(&mut session, &a, SCHEDULE);
        let refused = schedule_while_the_writer_is_held(h, &mut session, &a, operation, |_| {
            set_deadline(h, operation, now());
        });
        assert_refused(&refused, DELETION_EXPIRED);
        assert_eq!(look_up(&mut session, &a, operation), refused);
        assert_eq!(read_status(&mut session, &a).due_at, None);
        assert!(events(h, &a).is_empty());
    });
}

#[test]
fn a_lost_reply_is_recovered_from_a_restarted_server() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let operation = id();
        let issued = read(&issue_as(&mut session, &a, operation, SCHEDULE));
        assert_eq!(
            read(&issue_as(&mut session, &a, operation, SCHEDULE)),
            issued
        );
        set_deadline(h, operation, issued.expires_at - 60);
        let recovered = read(&issue_as(&mut session, &a, operation, SCHEDULE));
        assert_eq!(recovered.expires_at, issued.expires_at - 60);

        let settled = execute(h, &mut session, &a, operation, SCHEDULE);
        assert_eq!(settled.state, AccountDeletionState::Settled);
        let restarted = h.rt.block_on(start(h.server.config.clone()));
        let request = signed(&a.device, HttpMethod::Get, &path(operation), Vec::new());
        let found =
            h.rt.block_on(send_over_http(&restarted.app, &request))
                .unwrap();
        assert_eq!(read(&found), settled);
        assert_eq!(
            read(&issue_as(&mut session, &a, operation, SCHEDULE)),
            settled
        );
    });
}

#[test]
fn a_repeated_operation_returns_its_first_outcome_without_another_audit_event() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let first = issue(&mut session, &a, SCHEDULE);
        let settled = execute(h, &mut session, &a, first, SCHEDULE);
        assert_eq!(execute(h, &mut session, &a, first, SCHEDULE), settled);

        let stale = signed(
            &a.device,
            HttpMethod::Post,
            &path(first),
            deletion_body(h, &a.owner, id()),
        );
        assert_eq!(session.send(stale).unwrap().status, 401);
        assert_eq!(issue_as(&mut session, &a, first, CANCEL).status, 409);

        let second = issue(&mut session, &a, CANCEL);
        let cancelled = execute(h, &mut session, &a, second, CANCEL);
        assert_eq!(cancelled.state, AccountDeletionState::Settled);
        assert_eq!(cancelled.due_at, None);
        assert_eq!(execute(h, &mut session, &a, second, CANCEL), cancelled);

        assert_eq!(execute(h, &mut session, &a, first, SCHEDULE), settled);
        assert_eq!(read_status(&mut session, &a).due_at, None);
        assert_eq!(
            events(h, &a),
            ["account.deletion.scheduled", "account.deletion.cancelled"]
        );
    });
}

#[test]
fn a_later_cancellation_supersedes_an_open_schedule() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let b = Person::new(h, &mut session);
        let untouched = issue(&mut session, &b, SCHEDULE);

        let by_operation = issue(&mut session, &a, SCHEDULE);
        let cancel = issue(&mut session, &a, CANCEL);
        assert_eq!(
            execute(h, &mut session, &a, cancel, CANCEL).state,
            AccountDeletionState::Settled
        );
        let by_legacy_cancel = issue(&mut session, &a, SCHEDULE);
        assert_eq!(
            send(&mut session, &a.device, HttpMethod::Delete, Vec::new()).status,
            204
        );
        for operation in [by_operation, by_legacy_cancel] {
            assert_refused(&look_up(&mut session, &a, operation), DELETION_SUPERSEDED);
            assert_refused(
                &execute(h, &mut session, &a, operation, SCHEDULE),
                DELETION_SUPERSEDED,
            );
        }
        assert_eq!(read_status(&mut session, &a).due_at, None);
        assert!(events(h, &a).is_empty());

        let after = issue(&mut session, &a, SCHEDULE);
        assert_eq!(
            execute(h, &mut session, &a, after, SCHEDULE).state,
            AccountDeletionState::Settled
        );
        assert_eq!(
            look_up(&mut session, &b, untouched).state,
            AccountDeletionState::Open
        );
    });
}

#[test]
fn an_operation_after_its_deadline_is_refused_and_its_receipt_is_kept_for_a_month() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let due = status(&request_deletion(h, &mut session, &a)).due_at;
        let executed = issue(&mut session, &a, CANCEL);
        let looked_up = issue(&mut session, &a, CANCEL);
        let expired_at = now() - 1;
        for operation in [executed, looked_up] {
            set_deadline(h, operation, expired_at);
        }
        assert_refused(
            &execute(h, &mut session, &a, executed, CANCEL),
            DELETION_EXPIRED,
        );
        assert_refused(&look_up(&mut session, &a, looked_up), DELETION_EXPIRED);
        set_deadline(h, looked_up, now() + 60);
        assert_refused(
            &execute(h, &mut session, &a, looked_up, CANCEL),
            DELETION_EXPIRED,
        );
        assert_eq!(read_status(&mut session, &a).due_at, due);
        assert_eq!(events(h, &a), ["account.deletion.scheduled"]);

        let db = &h.server.state.db;
        let kept_until = expired_at + OPERATION_KEPT_SECS;
        assert_eq!(h.rt.block_on(delete_old(db, kept_until - 1)).unwrap(), 0);
        assert_eq!(h.rt.block_on(delete_old(db, kept_until)).unwrap(), 1);
        assert_eq!(look_up_as(&mut session, &a, executed).status, 404);
        let late = signed(&a.device, HttpMethod::Post, &path(executed), Vec::new());
        assert_eq!(session.send(late).unwrap().status, 404);
        assert_eq!(read_status(&mut session, &a).due_at, due);
    });
}

#[test]
fn an_operation_blocked_by_an_organization_stays_refused() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let member = h.owner();
        let db = &h.server.state.db;
        let (org, group) = (id(), id());
        h.rt.block_on(async {
            exec(
                db,
                "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
                 policy_seq, created_at) VALUES ($1, $2, $3, $4, $5, 1, 0)",
                vec![
                    bin(&org),
                    bin(&a.sync_account()),
                    hash(),
                    bin(b"roster"),
                    bin(b"policy"),
                ],
            )
            .await;
            exec(
                db,
                "INSERT INTO org_groups (id, org_id, name, created_at) VALUES ($1, $2, 'Team', 0)",
                vec![bin(&group), bin(&org)],
            )
            .await;
            exec(
                db,
                "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
                 VALUES ($1, $2, $3, 0)",
                vec![bin(&org), bin(&group), bin(&member.account.id.0)],
            )
            .await;
        });
        let operation = issue(&mut session, &a, SCHEDULE);
        assert_refused(
            &execute(h, &mut session, &a, operation, SCHEDULE),
            DELETION_BLOCKED,
        );
        assert_eq!(read_status(&mut session, &a).blocking_orgs.len(), 1);
        assert!(events(h, &a).is_empty());
    });
}

#[test]
fn an_operation_is_unknown_to_everyone_but_the_device_that_issued_it() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let b = Person::new(h, &mut session);
        let operation = issue(&mut session, &a, CANCEL);
        assert_eq!(look_up_as(&mut session, &b, operation).status, 404);
        let foreign = signed(&b.device, HttpMethod::Post, &path(operation), Vec::new());
        assert_eq!(session.send(foreign).unwrap().status, 404);
        assert_eq!(look_up_as(&mut session, &a, id()).status, 404);
        assert_eq!(
            look_up(&mut session, &a, operation).state,
            AccountDeletionState::Open
        );
    });
}

#[test]
fn erasing_an_account_removes_its_receipts() {
    both(|h| {
        let mut session = h.session();
        let a = Person::new(h, &mut session);
        let b = Person::new(h, &mut session);
        issue(&mut session, &a, CANCEL);
        let kept = issue(&mut session, &b, SCHEDULE);
        let operation = issue(&mut session, &a, SCHEDULE);
        let due = execute(h, &mut session, &a, operation, SCHEDULE)
            .due_at
            .unwrap();
        assert_eq!(delete_due(h, due), 1);
        let left: Vec<Vec<u8>> =
            h.rt.block_on(
                sqlx::query_scalar("SELECT id FROM account_deletion_operations")
                    .fetch_all(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(left, [kept.to_vec()]);
        assert_eq!(look_up_as(&mut session, &a, operation).status, 410);
        assert_eq!(issue_as(&mut session, &a, id(), SCHEDULE).status, 410);
    });
}
