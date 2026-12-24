use obsidian_server::account::deletion::erase_account;
use obsidian_server::api::wire::ErrorBody;
use obsidian_server::store::deletion::Erased;
use obsidian_sync::cbor::decode_canonical;

use super::*;

const ACCOUNTS: &str = "SELECT COUNT(*) FROM accounts WHERE id = $1";
const SYNC_ACCOUNTS: &str = "SELECT COUNT(*) FROM sync_accounts WHERE owner_id = $1";

#[test]
fn a_person_gets_one_account_and_the_sign_in_ticket_keeps_the_first_expiry() {
    on_both(|hosted| {
        let sub = person();
        let ticket = hosted.create_ticket(sub);
        let expiry = "SELECT expires_at FROM hosted_tickets WHERE owner_ref = $1";
        hosted.h.rt.block_on(async {
            sqlx::query("UPDATE hosted_tickets SET expires_at = expires_at - 100")
                .execute(hosted.db())
                .await
                .unwrap();
        });
        let expires_at = hosted.count(expiry, &sub);
        let started = hosted.start_sign_up(&ticket, None).unwrap();
        let finished = hosted.finish_sign_up(&ticket, &started);
        assert_eq!(finished.status.as_u16(), 201);
        assert_eq!(hosted.count(expiry, &sub), expires_at);
        refused(
            &hosted.start_sign_up(&ticket, None).err().unwrap(),
            401,
            "ticket-invalid",
        );
        let follow_on = finished.decode::<RegisterFinishResponse>().ticket.unwrap();
        let owner = hosted.enrolled(started.account, &follow_on.into_array());
        assert_eq!(hosted.links(sub), [owner.account.id.0.to_vec()]);
        assert_eq!(hosted.signed_in(sub, "enter").state, "new");
        first_device(&hosted.h, &mut hosted.h.session(), &owner);
        let ticket = hosted.login_ticket(sub, "enter", owner.account.id);
        hosted.log_in(&owner.account, &ticket).unwrap();
        assert_eq!(hosted.links(sub), [owner.account.id.0.to_vec()]);
    });
}

#[test]
fn registration_needs_the_ticket_it_started_with_and_takes_no_email() {
    let hosted = Hosted::sqlite();
    let ticket = hosted.create_ticket(person());
    let start = |headers: &[(&str, String)], email: Option<&str>| {
        let sent = start_sign_up(&hosted.h.server, CLIENT_IP, None, email, headers);
        hosted.h.rt.block_on(sent).err().unwrap()
    };
    refused(&start(&[], None), 401, "ticket-invalid");
    for value in [
        "",
        "short",
        &format!("{}=", BASE64URL_NOPAD.encode(&ticket)),
    ] {
        let headers = [(HOSTED_TICKET_HEADER, value.to_owned())];
        refused(&start(&headers, None), 401, "ticket-invalid");
    }
    let ip = next_ip();
    let sent = presented(&ticket);
    let email = Some("someone@example.com");
    let with_email = start_sign_up(&hosted.h.server, &ip, None, email, &sent);
    refused(
        &hosted.h.rt.block_on(with_email).err().unwrap(),
        400,
        "invalid-request",
    );

    let started = hosted.start_sign_up(&ticket, None).unwrap();
    let bare = hosted
        .h
        .rt
        .block_on(hosted.h.server.post(REGISTER_FINISH, &ip, &started.finish));
    refused(&bare, 401, "ticket-invalid");
    assert_eq!(
        hosted.finish_sign_up(&ticket, &started).status.as_u16(),
        201
    );
}

#[test]
fn a_person_cannot_register_onto_an_existing_account() {
    on_both(|hosted| {
        let (victim, attacker) = (person(), person());
        let owner = hosted.owner(victim);
        let id = owner.account.id;
        let ticket = hosted.create_ticket(attacker);
        let started = hosted.start_sign_up(&ticket, Some(id)).unwrap();
        assert_eq!(started.account.id, id);
        refused(
            &hosted.finish_sign_up(&ticket, &started),
            400,
            "invalid-request",
        );
        assert!(hosted.links(attacker).is_empty());
        assert_eq!(hosted.links(victim), [id.0.to_vec()]);
        let ticket = hosted.login_ticket(victim, "enter", id);
        hosted.log_in(&owner.account, &ticket).unwrap();
        assert_eq!(hosted.signed_in(attacker, "enter").state, "new");
    });
}

#[test]
fn a_person_cannot_take_over_a_registration_that_someone_else_started() {
    on_both(|hosted| {
        let (victim, attacker) = (person(), person());
        let victims = hosted.create_ticket(victim);
        let attackers = hosted.create_ticket(attacker);
        let started = hosted.start_sign_up(&victims, None).unwrap();
        let id = started.account.id;
        refused(
            &hosted.finish_sign_up(&attackers, &started),
            400,
            "invalid-request",
        );
        let hijack = hosted.start_sign_up(&attackers, Some(id)).unwrap();
        assert_eq!(
            hosted.finish_sign_up(&victims, &started).status.as_u16(),
            201
        );
        refused(
            &hosted.finish_sign_up(&attackers, &hijack),
            400,
            "invalid-request",
        );
        assert_eq!(hosted.links(victim), [id.0.to_vec()]);
        assert!(hosted.links(attacker).is_empty());
    });
}

#[test]
fn an_account_id_taken_first_by_someone_else_never_links_the_late_person() {
    let hosted = Hosted::sqlite();
    let (victim, attacker) = (person(), person());
    let victims = hosted.create_ticket(victim);
    let attackers = hosted.create_ticket(attacker);
    let started = hosted.start_sign_up(&victims, None).unwrap();
    let id = started.account.id;
    let hijack = hosted.start_sign_up(&attackers, Some(id)).unwrap();
    assert_eq!(
        hosted.finish_sign_up(&attackers, &hijack).status.as_u16(),
        201
    );
    refused(
        &hosted.finish_sign_up(&victims, &started),
        400,
        "invalid-request",
    );
    assert!(hosted.links(victim).is_empty());
    let again = hosted.start_sign_up(&victims, None).unwrap();
    assert_eq!(hosted.finish_sign_up(&victims, &again).status.as_u16(), 201);
    assert_eq!(hosted.links(victim), [again.account.id.0.to_vec()]);
}

#[test]
fn two_registrations_of_one_person_at_once_leave_one_account() {
    on_both(|hosted| {
        for _ in 0..3 {
            let sub = person();
            let tickets = [hosted.create_ticket(sub), hosted.create_ticket(sub)];
            let started = tickets
                .each_ref()
                .map(|ticket| hosted.start_sign_up(ticket, None).unwrap());
            let (one, two) = (next_ip(), next_ip());
            let headers = tickets.each_ref().map(presented);
            let (first, second) = hosted.h.rt.block_on(async {
                tokio::join!(
                    hosted.h.server.post_with(
                        REGISTER_FINISH,
                        &one,
                        &headers[0],
                        &started[0].finish
                    ),
                    hosted
                        .second
                        .post_with(REGISTER_FINISH, &two, &headers[1], &started[1].finish),
                )
            });
            let links = hosted.links(sub);
            assert_eq!(links.len(), 1);
            let mut kept = 0;
            for (reply, started) in [first, second].iter().zip(&started) {
                assert_eq!(reply.status.as_u16(), 201);
                let id = started.account.id;
                let ticket = reply.decode::<RegisterFinishResponse>().ticket.unwrap();
                let ticket = ticket.into_array();
                let login = hosted.log_in(&started.account, &ticket);
                if links[0] == id.0 {
                    kept += 1;
                    assert_eq!(hosted.count(ACCOUNTS, &id.0), 1);
                    assert!(login.is_ok());
                } else {
                    assert_eq!(hosted.count(ACCOUNTS, &id.0), 0);
                    refused(&login.err().unwrap(), 401, "ticket-invalid");
                }
            }
            assert_eq!(kept, 1);
        }
    });
}

#[test]
fn signing_up_again_replaces_an_unfinished_account_completely() {
    on_both(|hosted| {
        let sub = person();
        let old = hosted.unfinished(sub);
        let old_id = old.account.id;
        let enter = hosted.create_ticket(sub);
        let stale = account_creation(&hosted.h, &old);

        let (spare, spare_ticket) = {
            let other = person();
            let (account, ticket) = hosted.signed_up(other);
            let login = hosted.log_in(&account, &ticket).unwrap();
            let next = hosted.create_ticket(other);
            let (again, _) = {
                let started = hosted.start_sign_up(&next, None).unwrap();
                let finished = hosted.finish_sign_up(&next, &started);
                assert_eq!(finished.status.as_u16(), 201);
                (started.account, finished)
            };
            assert_eq!(hosted.links(other), [again.id.0.to_vec()]);
            let key = SigningKey::generate().unwrap();
            let request = common::enrolment_request(
                &account,
                &login,
                &key,
                obsidian_account::DeviceKind::Native,
            );
            let enrolled = hosted.h.rt.block_on(hosted.h.server.post(
                "/v1/auth/devices",
                CLIENT_IP,
                &request,
            ));
            refused(&enrolled, 401, "unauthorized");
            (account, ticket)
        };
        refused(
            &hosted.log_in(&spare, &spare_ticket).err().unwrap(),
            401,
            "ticket-invalid",
        );

        let started = hosted.start_sign_up(&enter, None).unwrap();
        assert_eq!(hosted.finish_sign_up(&enter, &started).status.as_u16(), 201);
        assert_eq!(hosted.links(sub), [started.account.id.0.to_vec()]);
        for id in [old_id, spare.id] {
            for query in [
                ACCOUNTS,
                "SELECT COUNT(*) FROM devices WHERE account_id = $1",
                "SELECT COUNT(*) FROM hosted_links WHERE account_id = $1",
                "SELECT COUNT(*) FROM hosted_tickets WHERE account_id = $1",
                "SELECT COUNT(*) FROM pending_auth WHERE account_id = $1",
                "SELECT COUNT(*) FROM proof_replays WHERE account_id = $1",
            ] {
                assert_eq!(hosted.count(query, &id.0), 0, "{query}");
            }
        }
        let reply = hosted
            .h
            .rt
            .block_on(send_over_http(&hosted.h.server.app, &stale))
            .unwrap();
        assert_eq!(reply.status, 401);
        assert_eq!(owner_heads(&hosted.h, &old).0, 401);
        let gone = "SELECT COUNT(*) FROM account_deletions WHERE account_id = $1";
        assert_eq!(hosted.count(gone, &old_id.0), 0);
        let replaced = "SELECT COUNT(*) FROM audit_log \
                        WHERE event = 'account.sign-up.replaced' AND account_id = $1";
        assert_eq!(hosted.count(replaced, &old_id.0), 1);
        hosted.h.rt.block_on(verify_chain(hosted.db())).unwrap();
    });
}

#[test]
fn an_account_that_holds_anything_is_not_replaced() {
    on_both(|hosted| {
        let sub = person();
        let enter = hosted.create_ticket(sub);
        let owner = hosted.owner(sub);
        let started = hosted.start_sign_up(&enter, None).unwrap();
        refused(
            &hosted.finish_sign_up(&enter, &started),
            409,
            "account-exists",
        );
        assert_eq!(hosted.links(sub), [owner.account.id.0.to_vec()]);
        assert_eq!(hosted.count(ACCOUNTS, &started.account.id.0), 0);

        let sub = person();
        let enter = hosted.create_ticket(sub);
        let admin = hosted.unfinished(sub).account.id;
        let state = &hosted.h.server.state;
        hosted
            .h
            .rt
            .block_on(obsidian_server::admin::operator::grant(
                &state.db,
                &state.sealer,
                admin,
            ))
            .unwrap();
        let started = hosted.start_sign_up(&enter, None).unwrap();
        refused(
            &hosted.finish_sign_up(&enter, &started),
            409,
            "account-exists",
        );
        assert_eq!(hosted.links(sub), [admin.0.to_vec()]);
    });
}

#[test]
fn a_replacing_sign_up_and_the_old_device_never_both_win() {
    on_both(|hosted| {
        let mut wins = [0, 0];
        for round in 0..6 {
            let sub = person();
            let old = hosted.unfinished(sub);
            let ticket = hosted.create_ticket(sub);
            let started = hosted.start_sign_up(&ticket, None).unwrap();
            let creation = account_creation(&hosted.h, &old);
            let ip = next_ip();
            let headers = presented(&ticket);
            let wait = |late: bool| {
                tokio::time::sleep(std::time::Duration::from_millis(u64::from(late) * 300))
            };
            let (created, finished) = hosted.h.rt.block_on(async {
                tokio::join!(
                    async {
                        wait(round == 1).await;
                        send_over_http(&hosted.h.server.app, &creation).await
                    },
                    async {
                        wait(round == 0).await;
                        hosted
                            .second
                            .post_with(REGISTER_FINISH, &ip, &headers, &started.finish)
                            .await
                    },
                )
            });
            let created = created.unwrap();
            let (old_id, new_id) = (old.account.id.0, started.account.id.0);
            let rows = [ACCOUNTS, SYNC_ACCOUNTS]
                .map(|query| [old_id, new_id].map(|id| hosted.count(query, &id)));
            if created.status == 201 {
                refused(&finished, 409, "account-exists");
                assert_eq!(rows, [[1, 0], [1, 0]]);
                assert_eq!(hosted.links(sub), [old_id.to_vec()]);
                wins[0] += 1;
            } else {
                assert_eq!(created.status, 401);
                let error: ErrorBody = decode_canonical(&created.body, 1024).unwrap();
                assert_eq!(error.error, "unauthorized");
                assert_eq!(finished.status.as_u16(), 201);
                assert_eq!(rows, [[0, 1], [0, 0]]);
                assert_eq!(hosted.links(sub), [new_id.to_vec()]);
                assert_eq!(owner_heads(&hosted.h, &old).0, 401);
                wins[1] += 1;
            }
        }
        assert!(wins[0] >= 1 && wins[1] >= 1, "{wins:?}");
    });
}

#[test]
fn erasing_an_account_frees_the_person_to_start_again() {
    on_both(|hosted| {
        let sub = person();
        let owner = hosted.unfinished(sub);
        let device = first_device(&hosted.h, &mut hosted.h.session(), &owner);
        let id = owner.account.id;
        let deleted = || heads(&hosted.h, signed_get(&device, "/v1/heads").to_header());
        hosted.login_ticket(sub, "enter", id);
        hosted.h.rt.block_on(async {
            sqlx::query(
                "INSERT INTO account_deletions (account_id, requested_at, due_at) \
                 VALUES ($1, 0, 0)",
            )
            .bind(id.0.to_vec())
            .execute(hosted.db())
            .await
            .unwrap();
        });
        let erased = erase_account(&hosted.h.server.state, id, now_secs());
        assert_eq!(hosted.h.rt.block_on(erased).unwrap(), Erased::Deleted);
        assert!(hosted.links(sub).is_empty());
        let tickets = "SELECT COUNT(*) FROM hosted_tickets WHERE account_id = $1";
        assert_eq!(hosted.count(tickets, &id.0), 0);
        assert_eq!(deleted(), (410, SyncErrorCode::AccountGone));
        let again = hosted.owner(sub);
        assert_eq!(hosted.links(sub), [again.account.id.0.to_vec()]);
        assert_eq!(deleted().0, 410);
    });
}
