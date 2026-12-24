use obsidian_server::entitlement::EntitlementSummary;
use obsidian_server::entitlement::operator::{DefinedPlan, define, grant, set_default};
use obsidian_sync::attachment::AttachmentCreateRequest;
use obsidian_sync::cbor::decode_canonical;
use obsidian_sync::{HttpMethod, SyncErrorBody, SyncErrorCode};
use obsidian_vault::sealed_len;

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

fn create_attachment(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    size: u64,
) -> obsidian_sync::session::HttpResponse {
    session
        .send(signed(
            device,
            HttpMethod::Post,
            "/v1/attachments",
            AttachmentCreateRequest { size }.to_cbor(),
        ))
        .unwrap()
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

async fn hosted_free(h: &Harness) {
    define(
        &h.server.state.db,
        DefinedPlan {
            id: "free".to_owned(),
            alias_limit: Some(2),
            attachment_bytes: Some(sealed_len(1024 * 1024) * 2),
            attachment_file_bytes: Some(1024 * 1024),
            team_hosting: false,
        },
        h.server.state.default_quota_bytes,
    )
    .await
    .unwrap();
    set_default(&h.server.state.db, "free").await.unwrap();
}

#[test]
fn a_self_hosted_instance_never_answers_plan_limit() {
    both(|h| {
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let created = create_attachment(&mut session, &device, sealed_len(1024 * 1024));
        assert_eq!(created.status, 201);
        let summary = entitlements(h, &owner);
        assert_eq!(summary.default_plan, "instance");
        assert_eq!(summary.attachment_bytes_limit, None);
        assert_eq!(summary.attachment_file_bytes, None);
        assert!(summary.team_hosting);
        assert_eq!(summary.attachment_bytes, sealed_len(1024 * 1024));
        assert!(summary.grants.is_empty());
    });
}

#[test]
fn a_free_plan_refuses_paid_attachment_sizes_and_totals() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let too_big = create_attachment(&mut session, &device, sealed_len(1024 * 1024 + 64 * 1024));
        assert_eq!(
            refusal(&too_big),
            (403, SyncErrorCode::PlanLimitAttachmentFile)
        );
        let first = create_attachment(&mut session, &device, sealed_len(1024 * 1024));
        assert_eq!(first.status, 201);
        let second = create_attachment(&mut session, &device, sealed_len(1024 * 1024));
        assert_eq!(second.status, 201);
        let third = create_attachment(&mut session, &device, sealed_len(1));
        assert_eq!(
            refusal(&third),
            (403, SyncErrorCode::PlanLimitAttachmentTotal)
        );
        let summary = entitlements(h, &owner);
        assert_eq!(summary.default_plan, "free");
        assert_eq!(summary.alias_limit, Some(2));
        assert_eq!(summary.attachment_file_bytes, Some(1024 * 1024));
    });
}

#[test]
fn a_grant_raises_the_cap_and_an_ended_grant_does_not() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        h.rt.block_on(define(
            &h.server.state.db,
            DefinedPlan {
                id: "plus".to_owned(),
                alias_limit: Some(20),
                attachment_bytes: Some(sealed_len(4 * 1024 * 1024)),
                attachment_file_bytes: Some(4 * 1024 * 1024),
                team_hosting: false,
            },
            h.server.state.default_quota_bytes,
        ))
        .unwrap();
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let granted =
            h.rt.block_on(grant(
                &h.server.state.db,
                owner.account.id,
                "plus",
                Some(common::now_secs() + 60),
            ))
            .unwrap();
        let created = create_attachment(&mut session, &device, sealed_len(2 * 1024 * 1024));
        assert_eq!(created.status, 201);
        let summary = entitlements(h, &owner);
        assert!(summary.plans.iter().any(|plan| plan == "plus"));
        assert_eq!(summary.grants.len(), 1);
        assert_eq!(summary.grants[0].plan, "plus");
        assert!(summary.grants[0].ends_at.is_some());
        h.rt.block_on(
            sqlx::query("UPDATE plan_grants SET revoked_at = $1 WHERE id = $2")
                .bind(common::now_secs() as i64)
                .bind(granted.id.to_vec())
                .execute(&h.server.state.db),
        )
        .unwrap();
        let refused = create_attachment(&mut session, &device, sealed_len(2 * 1024 * 1024));
        assert_eq!(
            refusal(&refused),
            (403, SyncErrorCode::PlanLimitAttachmentFile)
        );
        let listed = session
            .send(signed(
                &device,
                HttpMethod::Get,
                "/v1/attachments",
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(listed.status, 200);
    });
}

#[test]
fn paid_attachment_writes_fail_closed_when_the_default_plan_is_missing() {
    both(|h| {
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        h.rt.block_on(
            sqlx::query("DELETE FROM instance_entitlements WHERE id = 1")
                .execute(&h.server.state.db),
        )
        .unwrap();
        let refused = create_attachment(&mut session, &device, sealed_len(1));
        assert_eq!(refused.status, 503);
        assert_eq!(
            SyncErrorBody::from_cbor(&refused.body).unwrap().error,
            SyncErrorCode::Other("busy".to_owned())
        );
        let heads = session
            .send(signed(&device, HttpMethod::Get, "/v1/heads", Vec::new()))
            .unwrap();
        assert_eq!(heads.status, 200);
    });
}

#[test]
fn two_uploads_that_together_pass_the_plan_total_cannot_both_succeed() {
    both(|h| {
        h.rt.block_on(hosted_free(h));
        let owner = h.owner();
        let mut session = h.session();
        let device = first_device(h, &mut session, &owner);
        let first = create_attachment(&mut session, &device, sealed_len(1024 * 1024));
        assert_eq!(first.status, 201);
        let size = sealed_len(1024 * 1024);
        let left = signed(
            &device,
            HttpMethod::Post,
            "/v1/attachments",
            AttachmentCreateRequest { size }.to_cbor(),
        );
        let right = signed(
            &device,
            HttpMethod::Post,
            "/v1/attachments",
            AttachmentCreateRequest { size }.to_cbor(),
        );
        let a = session.send(left).unwrap();
        let b = session.send(right).unwrap();
        let statuses = [a.status, b.status];
        assert_eq!(statuses.iter().filter(|status| **status == 201).count(), 1);
        assert_eq!(statuses.iter().filter(|status| **status == 403).count(), 1);
    });
}
