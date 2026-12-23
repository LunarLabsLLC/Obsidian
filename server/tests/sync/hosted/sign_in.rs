use obsidian_server::StartError;
use obsidian_server::config::TwoStepMinimum;
use obsidian_server::store::hosted::delete_expired_tickets;

use super::*;

#[test]
fn an_identity_token_works_once_and_a_ticket_ends_after_ten_minutes() {
    on_both(|hosted| {
        let sub = person();
        let token = hosted.issuer.sign(&hosted.issuer.claims(sub, "enter"));
        let before = now_secs();
        let first = hosted.present_token(token.clone());
        assert_eq!(first.status.as_u16(), 200);
        let ticket: HostedSignInResponse = first.decode();
        let ticket = ticket.ticket.into_array();
        refused(&hosted.present_token(token), 401, "unauthorized");

        let stored = hosted.count(
            "SELECT expires_at FROM hosted_tickets WHERE owner_ref = $1",
            &sub,
        );
        let stored = u64::try_from(stored).unwrap();
        assert!((before + 600..=now_secs() + 600).contains(&stored));
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM hosted_tickets WHERE ticket_hash = $1",
                &ticket
            ),
            0
        );

        let started = hosted.start_sign_up(&ticket, None).unwrap();
        hosted.h.rt.block_on(async {
            sqlx::query("UPDATE hosted_tickets SET expires_at = $1")
                .bind(i64::try_from(now_secs()).unwrap())
                .execute(hosted.db())
                .await
                .unwrap();
        });
        refused(
            &hosted.start_sign_up(&ticket, None).err().unwrap(),
            401,
            "ticket-invalid",
        );
        refused(
            &hosted.finish_sign_up(&ticket, &started),
            401,
            "ticket-invalid",
        );
        assert!(hosted.links(sub).is_empty());
        let removed = delete_expired_tickets(hosted.db(), now_secs());
        assert_eq!(hosted.h.rt.block_on(removed).unwrap(), 1);
    });
}

#[test]
fn one_token_sent_to_two_replicas_gives_one_ticket() {
    on_both(|hosted| {
        for _ in 0..5 {
            let token = hosted.issuer.sign(&hosted.issuer.claims(person(), "enter"));
            let body = HostedSignInRequest { token };
            let (one, two) = (next_ip(), next_ip());
            let (first, second) = hosted.h.rt.block_on(async {
                tokio::join!(
                    hosted.h.server.post(SIGN_IN, &one, &body),
                    hosted.second.post(SIGN_IN, &two, &body),
                )
            });
            let mut answers = [first.status.as_u16(), second.status.as_u16()];
            answers.sort_unstable();
            assert_eq!(answers, [200, 401]);
        }
    });
}

#[test]
fn tokens_for_another_server_or_from_another_issuer_are_refused() {
    let hosted = Hosted::sqlite();
    let sub = person();
    let elsewhere = IdentityBody {
        aud: "https://other.example.com".to_owned(),
        ..hosted.issuer.claims(sub, "enter")
    };
    refused(&hosted.present(&elsewhere), 401, "unauthorized");
    let stranger = Issuer::new();
    refused(
        &hosted.present_token(stranger.sign(&stranger.claims(sub, "enter"))),
        401,
        "unauthorized",
    );
    refused(&hosted.present_token(String::new()), 401, "unauthorized");
    let count = "SELECT COUNT(*) FROM hosted_tickets WHERE owner_ref = $1";
    assert_eq!(hosted.count(count, &sub), 0);
}

#[test]
fn confirming_without_an_account_is_refused_and_uses_the_token_up() {
    let hosted = Hosted::sqlite();
    let sub = person();
    let token = hosted.issuer.sign(&hosted.issuer.claims(sub, "confirm"));
    refused(&hosted.present_token(token.clone()), 409, "no-account");
    refused(&hosted.present_token(token), 401, "unauthorized");

    hosted.unfinished(sub);
    refused(
        &hosted.present(&hosted.issuer.claims(sub, "confirm")),
        409,
        "no-account",
    );
}

#[test]
fn a_required_second_factor_is_enforced() {
    let hosted = Hosted::open(
        |dir| Some(sqlite_url(dir)),
        |config| config.pinned_two_step_minimum = Some(TwoStepMinimum::Required),
    )
    .unwrap();
    let without = IdentityBody {
        mfa: false,
        ..hosted.issuer.claims(person(), "enter")
    };
    refused(&hosted.present(&without), 403, "second-factor-required");
    hosted.create_ticket(person());

    let relaxed = Hosted::sqlite();
    let without = IdentityBody {
        mfa: false,
        ..relaxed.issuer.claims(person(), "enter")
    };
    assert_eq!(relaxed.present(&without).status.as_u16(), 200);
}

#[test]
fn the_server_does_not_start_without_usable_hosted_keys() {
    let rt = Runtime::new().unwrap();
    let dir = temp_dir();
    let keys = dir.join("hosted-keys");
    let mut config = config(&dir, sqlite_url(&dir), SignupMode::Closed);
    config.hosted_keys_file = Some(keys.clone());
    let refuses = || {
        matches!(
            rt.block_on(obsidian_server::AppState::open(&config)),
            Err(StartError::KeyFile(..))
        )
    };
    assert!(refuses());
    std::fs::write(&keys, "").unwrap();
    assert!(refuses());
    std::fs::write(&keys, "not a key").unwrap();
    assert!(refuses());
    std::fs::remove_dir_all(&dir).unwrap();
}
