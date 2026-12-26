use obsidian_account::{EXPORT_KEY_LEN, ExportKey, SecretKey, SessionKey};
use obsidian_crypto::RecoveryKey;
use obsidian_server::config::TwoStepMinimum;
use obsidian_sync::recovery::{
    RECOVERY_HOLD_MS, RecoveryClaim, RecoveryClaims, RecoveryRelease, cancel_request,
};

use super::sessions::{change_with, console_with, delete_with, enrol_with};
use super::*;
use crate::registry_changes::{recovery_request, release_path, store_identity, with_recovery_key};

pub(super) const START: &str = "/v1/recovery/claims";
const CLAIMS: &str = "SELECT COUNT(*) FROM recovery_claims WHERE account_id = $1";
const TICKETS: &str = "SELECT COUNT(*) FROM hosted_tickets WHERE owner_ref = $1";

pub(super) struct Person<'h> {
    pub(super) sub: [u8; 16],
    pub(super) owner: Owner,
    pub(super) device: Device,
    pub(super) key: RecoveryKey,
    pub(super) session: Session<Wire<'h>>,
}

impl Person<'_> {
    pub(super) fn account(&self) -> [u8; 16] {
        self.device.client.state().account().0
    }

    pub(super) fn claims(&mut self) -> Vec<RecoveryClaim> {
        self.session
            .recovery_claims(&self.device.client, &self.device.store)
            .unwrap()
    }

    pub(super) fn cancel(&mut self, claim: [u8; 16]) -> u16 {
        let device = &self.device;
        let request = cancel_request(&device.client, &device.store, claim, stamp()).unwrap();
        self.session
            .send(HttpRequest::from_client(&request))
            .unwrap()
            .status
    }
}

async fn send(server: &TestServer, request: HttpRequest) -> (u16, Result<Vec<u8>, String>) {
    let path = request.url.strip_prefix(PUBLIC_URL).unwrap();
    let reply = server
        .send(
            Method::POST,
            path,
            &next_ip(),
            &request.headers,
            request.body,
        )
        .await;
    let status = reply.status.as_u16();
    if status == 200 {
        return (status, Ok(reply.body));
    }
    let error = SyncErrorBody::from_cbor(&reply.body).unwrap().error;
    (status, Err(error.as_str().to_owned()))
}

fn signed(
    account: [u8; 16],
    key: &RecoveryKey,
    ticket: Option<&Ticket>,
    path: &str,
) -> HttpRequest {
    let mut request = recovery_request(account, &key.signing_key(), key.recovery_id(), path);
    request
        .headers
        .extend(ticket.into_iter().flat_map(presented));
    request
}

fn error(status: u16, code: &str) -> (u16, Result<Vec<u8>, String>) {
    (status, Err(code.to_owned()))
}

pub(super) fn ready_at(h: &Harness, claim: [u8; 16], at: u64) {
    h.rt.block_on(
        sqlx::query("UPDATE recovery_claims SET started_at = 0, ready_at = $1 WHERE id = $2")
            .bind(i64::try_from(at).unwrap())
            .bind(claim.to_vec())
            .execute(&h.server.state.db),
    )
    .unwrap();
}

fn released_session(body: &[u8]) -> LogIn {
    let release = RecoveryRelease::from_cbor(body).unwrap();
    LogIn {
        login: release.login,
        session_key: SessionKey::from_bytes(*release.session),
        export_key: ExportKey::from_bytes([0; EXPORT_KEY_LEN]),
        server_slot: release.recovery_slot,
    }
}

impl Hosted {
    pub(super) fn recoverable(&self) -> Person<'_> {
        let sub = person();
        let owner = self.unfinished(sub);
        let (session, device, key) = with_recovery_key(&self.h, &owner);
        store_identity(&self.h, &owner);
        Person {
            sub,
            owner,
            device,
            key,
            session,
        }
    }

    pub(super) fn ticket(&self, person: &Person<'_>, act: &str) -> Ticket {
        self.login_ticket(person.sub, act, person.owner.account.id)
    }

    pub(super) fn recover(
        &self,
        person: &Person<'_>,
        key: &RecoveryKey,
        ticket: Option<&Ticket>,
        path: &str,
    ) -> (u16, Result<Vec<u8>, String>) {
        let request = signed(person.account(), key, ticket, path);
        self.h.rt.block_on(send(&self.h.server, request))
    }

    pub(super) fn started(&self, person: &Person<'_>) -> RecoveryClaim {
        let ticket = self.ticket(person, "enter");
        let (_, body) = self.recover(person, &person.key, Some(&ticket), START);
        RecoveryClaims::from_cbor(&body.unwrap()).unwrap().claims[0]
    }

    pub(super) fn released(&self, person: &Person<'_>, claim: [u8; 16]) -> LogIn {
        let ticket = self.ticket(person, "confirm");
        let path = release_path(claim);
        let (_, body) = self.recover(person, &person.key, Some(&ticket), &path);
        released_session(&body.unwrap())
    }
}

#[test]
fn a_recovery_starts_only_with_a_sign_in_ticket_for_its_own_account() {
    on_both(|hosted| {
        let owner = hosted.recoverable();
        let attacker = hosted.recoverable();
        let start =
            |key: &RecoveryKey, ticket: Option<&Ticket>| hosted.recover(&owner, key, ticket, START);
        let invalid = error(401, "ticket-invalid");

        for ticket in [
            None,
            Some([0; 32]),
            Some(hosted.create_ticket(person())),
            Some(hosted.ticket(&attacker, "enter")),
            Some(hosted.ticket(&attacker, "confirm")),
            Some(hosted.ticket(&owner, "confirm")),
        ] {
            assert_eq!(start(&owner.key, ticket.as_ref()), invalid);
        }
        let ticket = hosted.ticket(&owner, "enter");
        assert_eq!(start(&attacker.key, Some(&ticket)), error(401, "proof"));
        let unknown = signed(person(), &owner.key, Some(&ticket), START);
        let unknown = hosted.h.rt.block_on(send(&hosted.h.server, unknown));
        assert_eq!(unknown, invalid);
        assert_eq!(hosted.count(CLAIMS, &owner.account()), 0);

        assert_eq!(start(&owner.key, Some(&ticket)).0, 200);
        assert_eq!(start(&owner.key, Some(&ticket)), invalid);
        refused(
            &hosted.log_in(&owner.owner.account, &ticket).err().unwrap(),
            401,
            "ticket-invalid",
        );
        assert_eq!(hosted.count(CLAIMS, &owner.account()), 1);
        assert_eq!(hosted.count(CLAIMS, &attacker.account()), 0);
    });
}

#[test]
fn a_ticket_that_expired_or_lost_its_link_starts_no_recovery() {
    on_both(|hosted| {
        let owner = hosted.recoverable();
        let start = |ticket: &Ticket| hosted.recover(&owner, &owner.key, Some(ticket), START);
        let invalid = error(401, "ticket-invalid");

        let late = hosted.ticket(&owner, "enter");
        hosted.h.rt.block_on(async {
            sqlx::query("UPDATE hosted_tickets SET expires_at = $1 WHERE owner_ref = $2")
                .bind(i64::try_from(now_secs()).unwrap())
                .bind(owner.sub.to_vec())
                .execute(hosted.db())
                .await
                .unwrap();
        });
        assert_eq!(start(&late), invalid);

        let moved = hosted.ticket(&owner, "enter");
        hosted.h.rt.block_on(async {
            sqlx::query("UPDATE hosted_links SET owner_ref = $1 WHERE owner_ref = $2")
                .bind(person().to_vec())
                .bind(owner.sub.to_vec())
                .execute(hosted.db())
                .await
                .unwrap();
        });
        assert_eq!(start(&moved), invalid);
        assert_eq!(hosted.count(CLAIMS, &owner.account()), 0);
    });
}

#[test]
fn a_recovery_is_finished_after_the_wait_with_a_confirm_ticket_for_its_own_account() {
    on_both(|hosted| {
        let owner = hosted.recoverable();
        let attacker = hosted.recoverable();
        let claim = hosted.started(&owner);
        assert_eq!(claim.ready_at - claim.started_at, RECOVERY_HOLD_MS);
        let path = release_path(claim.claim);
        let release =
            |key: &RecoveryKey, ticket: Option<&Ticket>| hosted.recover(&owner, key, ticket, &path);
        let (invalid, held) = (error(401, "ticket-invalid"), error(409, "conflict"));

        let ticket = hosted.ticket(&owner, "confirm");
        assert_eq!(release(&owner.key, Some(&ticket)), held);
        ready_at(&hosted.h, claim.claim, now_ms() + 60_000);
        assert_eq!(release(&owner.key, Some(&ticket)), held);
        ready_at(&hosted.h, claim.claim, 0);

        for refused in [
            None,
            Some([0; 32]),
            Some(hosted.create_ticket(person())),
            Some(hosted.ticket(&owner, "enter")),
            Some(hosted.ticket(&attacker, "confirm")),
        ] {
            assert_eq!(release(&owner.key, refused.as_ref()), invalid);
        }
        assert_eq!(release(&attacker.key, Some(&ticket)), error(401, "proof"));
        let own = hosted.ticket(&attacker, "confirm");
        assert_eq!(
            hosted.recover(&attacker, &attacker.key, Some(&own), &path),
            error(404, "not-found")
        );

        assert_eq!(release(&owner.key, Some(&ticket)).0, 200);
        assert_eq!(release(&owner.key, Some(&ticket)), invalid);
    });
}

#[test]
fn a_released_recovery_changes_the_credential_and_nothing_else() {
    on_both(|hosted| {
        let mut owner = hosted.recoverable();
        let claim = hosted.started(&owner).claim;
        ready_at(&hosted.h, claim, 0);
        let state = &hosted.h.server.state;
        let id = owner.owner.account.id;
        let granted = obsidian_server::admin::operator::grant(&state.db, &state.sealer, id);
        let admin = hosted.h.rt.block_on(granted).unwrap();
        let session = || hosted.released(&owner, claim);

        assert_eq!(enrol_with(hosted, &owner.owner, &session()), 401);
        let code = admin.recovery_codes[0].as_str();
        assert_eq!(console_with(hosted, &owner.owner, code, &session()), 401);
        assert_eq!(
            delete_with(hosted, &owner.owner, &owner.device, &session()),
            401
        );

        let session = session();
        owner.owner.account.secret_key =
            SecretKey::from_bytes(obsidian_crypto::random_bytes().unwrap());
        assert_eq!(change_with(hosted, &owner.owner, &session), 204);
        assert_eq!(change_with(hosted, &owner.owner, &session), 401);
        let ticket = hosted.ticket(&owner, "enter");
        let login = hosted.log_in(&owner.owner.account, &ticket).unwrap();
        assert_eq!(enrol_with(hosted, &owner.owner, &login), 201);
    });
}

#[test]
fn a_signed_in_device_cancels_a_hosted_recovery_until_it_is_finished() {
    on_both(|hosted| {
        let mut owner = hosted.recoverable();
        let mut attacker = hosted.recoverable();
        let first = hosted.started(&owner);
        assert!(attacker.claims().is_empty());
        assert_eq!(attacker.cancel(first.claim), 404);
        assert_eq!(owner.claims(), [first]);
        assert_eq!(owner.cancel(first.claim), 204);
        assert!(owner.claims().is_empty());
        ready_at(&hosted.h, first.claim, 0);
        let ticket = hosted.ticket(&owner, "confirm");
        let path = release_path(first.claim);
        assert_eq!(
            hosted.recover(&owner, &owner.key, Some(&ticket), &path),
            error(404, "not-found")
        );

        let second = hosted.started(&owner);
        assert_ne!(second.claim, first.claim);
        ready_at(&hosted.h, second.claim, 0);
        let session = hosted.released(&owner, second.claim);
        assert_eq!(owner.cancel(second.claim), 204);
        assert_eq!(change_with(hosted, &owner.owner, &session), 401);
        let ticket = hosted.ticket(&owner, "enter");
        hosted.log_in(&owner.owner.account, &ticket).unwrap();
    });
}

#[test]
fn a_required_second_factor_covers_both_steps_of_a_recovery() {
    let required = |config: &mut Config| {
        config.pinned_two_step_minimum = Some(TwoStepMinimum::Required);
    };
    on_both_with(required, |hosted| {
        let owner = hosted.recoverable();
        for act in ["enter", "confirm"] {
            let without = IdentityBody {
                mfa: false,
                ..hosted.issuer.claims(owner.sub, act)
            };
            refused(&hosted.present(&without), 403, "second-factor-required");
        }
        assert_eq!(hosted.count(TICKETS, &owner.sub), 0);
        let claim = hosted.started(&owner).claim;
        ready_at(&hosted.h, claim, 0);
        let session = hosted.released(&owner, claim);
        assert_eq!(change_with(hosted, &owner.owner, &session), 204);
    });
}

#[test]
fn one_ticket_sent_to_two_replicas_moves_a_recovery_once() {
    on_both(|hosted| {
        let owner = hosted.recoverable();
        let both = |ticket: &Ticket, path: &str| {
            let request = || signed(owner.account(), &owner.key, Some(ticket), path);
            let (one, two) = hosted.h.rt.block_on(async {
                tokio::join!(
                    send(&hosted.h.server, request()),
                    send(&hosted.second, request()),
                )
            });
            let (won, lost) = if one.0 == 200 { (one, two) } else { (two, one) };
            assert_eq!(lost, error(401, "ticket-invalid"));
            won.1.unwrap()
        };
        let started = both(&hosted.ticket(&owner, "enter"), START);
        let claim = RecoveryClaims::from_cbor(&started).unwrap().claims[0].claim;
        assert_eq!(hosted.count(CLAIMS, &owner.account()), 1);
        ready_at(&hosted.h, claim, 0);
        let released = both(&hosted.ticket(&owner, "confirm"), &release_path(claim));
        let session = released_session(&released);
        assert_eq!(change_with(hosted, &owner.owner, &session), 204);
    });
}

#[test]
fn a_self_hosted_recovery_needs_only_the_recovery_key_and_ignores_tickets() {
    let check = |h: &Harness| {
        let owner = h.owner();
        let (_session, device, key) = with_recovery_key(h, &owner);
        store_identity(h, &owner);
        let account = device.client.state().account().0;
        let recover = |ticket: Option<&Ticket>, path: &str| {
            let request = signed(account, &key, ticket, path);
            h.rt.block_on(send(&h.server, request))
        };
        let started = recover(None, START);
        assert_eq!(started, recover(Some(&[7; 32]), START));
        let started = RecoveryClaims::from_cbor(&started.1.unwrap()).unwrap();
        let claim = started.claims[0].claim;
        let path = release_path(claim);
        assert_eq!(recover(None, &path), error(409, "conflict"));
        ready_at(h, claim, 0);
        for ticket in [None, Some([7; 32])] {
            assert_eq!(recover(ticket.as_ref(), &path).0, 200);
        }
        let notices: i64 =
            h.rt.block_on(
                sqlx::query_scalar("SELECT COUNT(*) FROM hosted_notices")
                    .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(notices, 0);
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}
