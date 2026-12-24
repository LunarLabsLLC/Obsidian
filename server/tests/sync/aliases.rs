use obsidian_server::alias::{AliasList, AliasView};
use obsidian_server::entitlement::EntitlementSummary;
use obsidian_server::entitlement::operator::{DefinedPlan, define, grant, revoke, set_default};
use obsidian_server::store::aliases::{self, RETENTION_SECS};
use obsidian_server::store::blocks;
use obsidian_sync::cbor::decode_canonical;
use obsidian_sync::{HttpMethod, SyncErrorBody, SyncErrorCode};

use super::common::{CLIENT_IP, proof};
use super::held_requests::signed;
use super::*;

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

fn refusal(response: &obsidian_sync::session::HttpResponse) -> (u16, SyncErrorCode) {
    (
        response.status,
        SyncErrorBody::from_cbor(&response.body).unwrap().error,
    )
}

async fn hosted_free(h: &Harness) {
    define(
        &h.server.state.db,
        DefinedPlan {
            id: "free".to_owned(),
            alias_limit: Some(2),
            attachment_bytes: Some(1024 * 1024),
            attachment_file_bytes: Some(1024 * 1024),
            team_hosting: false,
        },
        h.server.state.default_quota_bytes,
    )
    .await
    .unwrap();
    define(
        &h.server.state.db,
        DefinedPlan {
            id: "plus".to_owned(),
            alias_limit: Some(20),
            attachment_bytes: Some(4 * 1024 * 1024),
            attachment_file_bytes: Some(4 * 1024 * 1024),
            team_hosting: false,
        },
        h.server.state.default_quota_bytes,
    )
    .await
    .unwrap();
    set_default(&h.server.state.db, "free").await.unwrap();
}

fn create_alias(
    session: &mut Session<Wire<'_>>,
    device: &Device,
) -> obsidian_sync::session::HttpResponse {
    session
        .send(signed(device, HttpMethod::Post, "/v1/aliases", Vec::new()))
        .unwrap()
}

fn list_aliases(session: &mut Session<Wire<'_>>, device: &Device) -> AliasList {
    let listed = session
        .send(signed(device, HttpMethod::Get, "/v1/aliases", Vec::new()))
        .unwrap();
    assert_eq!(listed.status, 200);
    decode_canonical(&listed.body, 1 << 16).unwrap()
}

fn entitlements(h: &Harness, owner: &Owner) -> EntitlementSummary {
    let header = proof(
        &owner.key,
        owner.account.id,
        owner.device,
        HttpMethod::Get,
        "/v1/entitlements",
        b"",
        common::now_secs(),
    );
    let reply = h.rt.block_on(h.server.send(
        axum::http::Method::GET,
        "/v1/entitlements",
        CLIENT_IP,
        &[("obsidian-proof", header)],
        Vec::new(),
    ));
    assert_eq!(reply.status, axum::http::StatusCode::OK);
    decode_canonical(&reply.body, 1 << 16).unwrap()
}

#[test]
fn a_self_hosted_instance_creates_aliases_without_a_plan_limit() {
    both(|h| {
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        for _ in 0..3 {
            let created = create_alias(&mut session, &device);
            assert_eq!(created.status, 201);
            let view: AliasView = decode_canonical(&created.body, 1 << 16).unwrap();
            assert!(view.working);
            assert!(view.address.ends_with("@alias.test"));
        }
        let listed = list_aliases(&mut session, &device);
        assert_eq!(listed.aliases.len(), 3);
        assert_eq!(entitlements(h, &owner).alias_count, 3);
        assert_eq!(entitlements(h, &owner).alias_limit, None);
    });
}

#[test]
fn a_free_plan_refuses_a_third_alias() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        assert_eq!(create_alias(&mut session, &device).status, 201);
        assert_eq!(create_alias(&mut session, &device).status, 201);
        assert_eq!(
            refusal(&create_alias(&mut session, &device)),
            (403, SyncErrorCode::PlanLimitAliases)
        );
        let summary = entitlements(h, &owner);
        assert_eq!(summary.alias_count, 2);
        assert_eq!(summary.alias_limit, Some(2));
    });
}

#[test]
fn ending_a_paid_plan_stops_newer_aliases_and_a_new_grant_restores_them() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let granted =
            h.rt.block_on(grant(&h.server.state.db, owner.account.id, "plus", None))
                .unwrap();
        for _ in 0..4 {
            assert_eq!(create_alias(&mut session, &device).status, 201);
        }
        h.rt.block_on(revoke(&h.server.state.db, granted.id))
            .unwrap();
        let listed = list_aliases(&mut session, &device);
        assert_eq!(listed.aliases.len(), 4);
        assert!(listed.aliases[0].working && listed.aliases[1].working);
        assert!(!listed.aliases[2].working && !listed.aliases[3].working);
        assert!(listed.aliases[2].purge_at.is_some());
        h.rt.block_on(async {
            let mut db = h.server.state.db.acquire().await.unwrap();
            assert!(
                aliases::accepts_mail(&mut db, &listed.aliases[0].address, common::now_secs())
                    .await
                    .unwrap()
            );
            assert!(
                !aliases::accepts_mail(&mut db, &listed.aliases[3].address, common::now_secs())
                    .await
                    .unwrap()
            );
        });
        assert_eq!(
            refusal(&create_alias(&mut session, &device)),
            (403, SyncErrorCode::PlanLimitAliases)
        );
        h.rt.block_on(grant(&h.server.state.db, owner.account.id, "plus", None))
            .unwrap();
        let restored = list_aliases(&mut session, &device);
        assert!(restored.aliases.iter().all(|alias| alias.working));
    });
}

#[test]
fn stopped_aliases_are_released_after_thirty_days_and_never_reissued() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let granted =
            h.rt.block_on(grant(&h.server.state.db, owner.account.id, "plus", None))
                .unwrap();
        for _ in 0..3 {
            assert_eq!(create_alias(&mut session, &device).status, 201);
        }
        h.rt.block_on(revoke(&h.server.state.db, granted.id))
            .unwrap();
        let before = list_aliases(&mut session, &device);
        let stopped = before.aliases[2].address.clone();
        let now = common::now_secs();
        h.rt.block_on(
            sqlx::query("UPDATE email_alias_over_limit SET since = $1 WHERE account_id = $2")
                .bind((now - RETENTION_SECS - 1) as i64)
                .bind(owner.account.id.0.to_vec())
                .execute(&h.server.state.db),
        )
        .unwrap();
        let released =
            h.rt.block_on(aliases::release_expired(&h.server.state.db, now))
                .unwrap();
        assert_eq!(released, 1);
        let listed = list_aliases(&mut session, &device);
        assert_eq!(listed.aliases.len(), 2);
        assert!(
            h.rt.block_on(aliases::tombstoned(&h.server.state.db, &stopped))
                .unwrap()
        );
        let insert = h.rt.block_on(
            sqlx::query(
                "INSERT INTO email_aliases (id, account_id, address, created_at) VALUES ($1, $2, $3, $4)",
            )
            .bind(vec![9u8; 16])
            .bind(owner.account.id.0.to_vec())
            .bind(stopped.clone())
            .bind(now as i64)
            .execute(&h.server.state.db),
        );
        assert!(insert.is_err());
        assert!(!h.rt.block_on(async {
            let mut db = h.server.state.db.acquire().await.unwrap();
            aliases::accepts_mail(&mut db, &stopped, now).await.unwrap()
        }));
    });
}

#[test]
fn deleting_a_working_alias_turns_the_oldest_stopped_one_on() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let granted =
            h.rt.block_on(grant(&h.server.state.db, owner.account.id, "plus", None))
                .unwrap();
        for _ in 0..3 {
            assert_eq!(create_alias(&mut session, &device).status, 201);
        }
        h.rt.block_on(revoke(&h.server.state.db, granted.id))
            .unwrap();
        let before = list_aliases(&mut session, &device);
        assert!(before.aliases[0].working && !before.aliases[2].working);
        let deleted = session
            .send(signed(
                &device,
                HttpMethod::Delete,
                &format!("/v1/aliases/{}", before.aliases[0].id),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(deleted.status, 204);
        let listed = list_aliases(&mut session, &device);
        assert_eq!(listed.aliases.len(), 2);
        assert!(listed.aliases.iter().all(|alias| alias.working));
    });
}

#[test]
fn a_blocked_account_cannot_create_or_delete_aliases() {
    both(|h| {
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let created = create_alias(&mut session, &device);
        assert_eq!(created.status, 201);
        let id = decode_canonical::<AliasView>(&created.body, 1 << 16)
            .unwrap()
            .id;
        h.rt.block_on(obsidian_server::account::operator::block_account(
            &h.server.state.db,
            owner.account.id,
            "abuse",
        ))
        .unwrap();
        assert!(
            h.rt.block_on(blocks::is_blocked(&h.server.state.db, owner.account.id))
                .unwrap()
        );
        assert_eq!(
            refusal(&create_alias(&mut session, &device)),
            (403, SyncErrorCode::AccountBlocked)
        );
        let listed = session
            .send(signed(&device, HttpMethod::Get, "/v1/aliases", Vec::new()))
            .unwrap();
        assert_eq!(refusal(&listed), (403, SyncErrorCode::AccountBlocked));
        let deleted = session
            .send(signed(
                &device,
                HttpMethod::Delete,
                &format!("/v1/aliases/{id}"),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(refusal(&deleted), (403, SyncErrorCode::AccountBlocked));
    });
}

#[test]
fn alias_writes_fail_closed_when_the_default_plan_is_missing() {
    both(|h| {
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        h.rt.block_on(
            sqlx::query("DELETE FROM instance_entitlements WHERE id = 1")
                .execute(&h.server.state.db),
        )
        .unwrap();
        let refused = create_alias(&mut session, &device);
        assert_eq!(refused.status, 503);
        assert_eq!(
            SyncErrorBody::from_cbor(&refused.body).unwrap().error,
            SyncErrorCode::Other("busy".to_owned())
        );
    });
}
