use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use obsidian_crypto::random_bytes;
use obsidian_server::api::cbor::CBOR_MEDIA_TYPE;
use obsidian_server::api::wire::ErrorBody;
use obsidian_server::entitlement::operator::{self as host, DefinedPlan, define, set_default};
use obsidian_server::entitlement::{EntitlementSummary, resolve};
use obsidian_server::operator::plans::{
    MAX_GRANT_SECS, OperatorGrant, OperatorGrantChangeRequest, OperatorGrantConflict,
    OperatorGrantCreateRequest, OperatorGrantResponse, OperatorGrantRevokeRequest,
    OperatorGrantsResponse, OperatorPlansResponse,
};
use obsidian_server::operator::proof::OPERATOR_PROOF_HEADER;
use obsidian_server::store::Dialect;
use obsidian_server::store::operator::{self as credentials, OperatorScope};
use obsidian_server::store::plans::{self as db, Grant, MAX_GRANTS_PAGE};
use obsidian_sync::attachment::AttachmentCreateRequest;
use obsidian_vault::sealed_len;
use tower::ServiceExt;

use super::deletion::{
    HostedOperator, OperatorClient, decode, on_both_operator_with, run_operator_key,
};
use super::*;

const PLANS: &str = "/operator/v1/plans";
const GRANTS: &str = "/operator/v1/grants";
const DAY: u64 = 24 * 3600;

fn self_hosted(config: &mut Config) {
    config.hosted_keys_file = None;
    config.signup = SignupMode::Open;
}

fn on_self_hosted(check: impl Fn(&HostedOperator)) {
    on_both_operator_with(self_hosted, |env| {
        define_plans(&env.hosted);
        check(env);
        env.hosted
            .h
            .rt
            .block_on(verify_chain(env.hosted.db()))
            .unwrap();
    });
}

fn on_hosted(check: impl Fn(&HostedOperator)) {
    on_both_operator_with(
        |_| {},
        |env| {
            define_plans(&env.hosted);
            check(env);
            env.hosted
                .h
                .rt
                .block_on(verify_chain(env.hosted.db()))
                .unwrap();
        },
    );
}

fn define_plans(hosted: &Hosted) {
    hosted.h.rt.block_on(async {
        for (id, aliases, file) in [("free", 2, 1), ("plus", 20, 2), ("team", 30, 3)] {
            define(
                hosted.db(),
                DefinedPlan {
                    id: id.to_owned(),
                    alias_limit: Some(aliases),
                    attachment_bytes: Some(8 * 1024 * 1024),
                    attachment_file_bytes: Some(file * 1024 * 1024),
                    team_hosting: false,
                },
                hosted.h.server.state.default_quota_bytes,
            )
            .await
            .unwrap();
        }
    });
}

fn id16() -> ByteArray<16> {
    ByteArray::new(random_bytes().unwrap())
}

fn for_account(account: AccountId, plan: &str) -> OperatorGrantCreateRequest {
    OperatorGrantCreateRequest {
        plan: plan.to_owned(),
        account: Some(ByteArray::new(account.0)),
        ends_at: now_secs() + 30 * DAY,
        owner_ref: None,
        reference: None,
        request_id: id16(),
    }
}

fn for_owner_ref(owner_ref: [u8; 16], plan: &str) -> OperatorGrantCreateRequest {
    OperatorGrantCreateRequest {
        account: None,
        owner_ref: Some(ByteArray::new(owner_ref)),
        ..for_account(AccountId([0; 16]), plan)
    }
}

fn change_to(plan: &str) -> OperatorGrantChangeRequest {
    OperatorGrantChangeRequest {
        plan: plan.to_owned(),
        ends_at: now_secs() + 60 * DAY,
        reference: None,
        request_id: id16(),
    }
}

fn revocation() -> OperatorGrantRevokeRequest {
    OperatorGrantRevokeRequest { request_id: id16() }
}

fn action(id: &[u8], action: &str) -> String {
    format!("{GRANTS}/{}/{action}", HEXLOWER.encode(id))
}

fn granted(reply: (u16, Vec<u8>)) -> OperatorGrant {
    assert_eq!(reply.0, 201, "{}", String::from_utf8_lossy(&reply.1));
    decode::<OperatorGrantResponse>(&reply.1).grant
}

fn refused_with(reply: (u16, Vec<u8>), status: u16, code: &str) {
    assert_eq!(reply.0, status);
    assert_eq!(decode::<ErrorBody>(&reply.1).error, code);
}

fn listed(env: &HostedOperator, client: &OperatorClient, query: &str) -> OperatorGrantsResponse {
    let (status, body) = env.get(client, &format!("{GRANTS}?{query}"));
    assert_eq!(status, 200);
    decode(&body)
}

fn all_grants(hosted: &Hosted) -> i64 {
    hosted
        .h
        .rt
        .block_on(sqlx::query_scalar("SELECT COUNT(*) FROM plan_grants").fetch_one(hosted.db()))
        .unwrap()
}

type AuditRow = (String, Option<Vec<u8>>, Option<Vec<u8>>);

fn plan_events(hosted: &Hosted) -> Vec<AuditRow> {
    hosted
        .h
        .rt
        .block_on(
            sqlx::query_as(
                "SELECT event, account_id, device_id FROM audit_log \
                 WHERE event LIKE 'plan.grant.%' OR event LIKE 'operator.%' ORDER BY seq",
            )
            .fetch_all(hosted.db()),
        )
        .unwrap()
}

fn refusals(hosted: &Hosted, client: &OperatorClient) -> i64 {
    hosted.count(
        "SELECT COUNT(*) FROM audit_log \
         WHERE event = 'operator.request.refused' AND device_id = $1",
        &client.credential_id,
    )
}

fn entitlements(hosted: &Hosted, owner: &Owner) -> Vec<u8> {
    let header = common::proof(
        &owner.key,
        owner.account.id,
        owner.device,
        HttpMethod::Get,
        "/v1/entitlements",
        b"",
        now_secs(),
    );
    let reply = hosted.h.rt.block_on(hosted.h.server.send(
        Method::GET,
        "/v1/entitlements",
        CLIENT_IP,
        &[("obsidian-proof", header)],
        Vec::new(),
    ));
    assert_eq!(reply.status.as_u16(), 200);
    reply.body
}

fn upload(hosted: &Hosted, device: &Device, size: u64) -> u16 {
    hosted
        .h
        .session()
        .send(crate::held_requests::signed(
            device,
            HttpMethod::Post,
            "/v1/attachments",
            AttachmentCreateRequest { size }.to_cbor(),
        ))
        .unwrap()
        .status
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn signed_post(client: &OperatorClient, path: &str, body: &impl serde::Serialize) -> Request<Body> {
    let bytes = encode(body);
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(
            OPERATOR_PROOF_HEADER,
            client.proof(HttpMethod::Post, path, &bytes, now_secs()),
        )
        .header("content-type", CBOR_MEDIA_TYPE)
        .body(Body::from(bytes))
        .unwrap()
}

async fn answer(app: Router, request: Request<Body>) -> (u16, Vec<u8>) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
}

fn at_once(env: &HostedOperator, left: Request<Body>, right: Request<Body>) -> [(u16, Vec<u8>); 2] {
    env.hosted.h.rt.block_on(async {
        let left = tokio::spawn(answer(env.app.clone(), left));
        let right = tokio::spawn(answer(env.second_app.clone(), right));
        [left.await.unwrap(), right.await.unwrap()]
    })
}

#[test]
fn a_plan_is_granted_changed_and_revoked_through_the_operator_api() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        hosted
            .h
            .rt
            .block_on(set_default(hosted.db(), "free"))
            .unwrap();
        let owner = hosted.h.owner();
        let device = first_device(&hosted.h, &mut hosted.h.session(), &owner);
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let two = sealed_len(2 * 1024 * 1024);
        assert_eq!(upload(hosted, &device, two), 403);

        let reference: [u8; 32] = random_bytes().unwrap();
        let mut request = for_account(owner.account.id, "plus");
        request.reference = Some(ByteArray::new(reference));
        let reply = env.post_cbor(&writer, GRANTS, &request);
        assert!(!contains(&reply.1, &owner.account.id.0));
        let first = granted(reply);
        assert!(first.mine);
        assert_eq!(first.plan, "plus");
        assert_eq!(first.ends_at, Some(request.ends_at));
        assert_eq!(first.reference, Some(ByteArray::new(reference)));
        assert_eq!((first.replaces, first.revoked_at), (None, None));

        let shown = entitlements(hosted, &owner);
        assert!(!contains(&shown, &reference));
        assert!(!contains(&shown, &writer.credential_id));
        let shown: EntitlementSummary = decode(&shown);
        assert_eq!(shown.alias_limit, Some(20));
        assert_eq!(shown.grants.len(), 1);
        assert_eq!(shown.grants[0].ends_at, Some(request.ends_at));
        assert_eq!(upload(hosted, &device, two), 201);

        let second =
            granted(env.post_cbor(&writer, &action(&*first.id, "change"), &change_to("team")));
        assert_eq!(second.replaces, Some(first.id));
        assert_eq!(second.reference, None);
        let shown: EntitlementSummary = decode(&entitlements(hosted, &owner));
        assert_eq!(shown.plans, ["free", "team"]);
        assert_eq!(shown.alias_limit, Some(30));

        for (path, body) in [
            (action(&*first.id, "change"), encode(&change_to("plus"))),
            (action(&*first.id, "revoke"), encode(&revocation())),
        ] {
            let headers = [
                (
                    OPERATOR_PROOF_HEADER,
                    writer.proof(HttpMethod::Post, &path, &body, now_secs()),
                ),
                ("content-type", CBOR_MEDIA_TYPE.to_owned()),
            ];
            let (status, body) = env.send_on(&env.app, Method::POST, &path, &headers, body);
            assert_eq!(status, 409);
            let conflict: OperatorGrantConflict = decode(&body);
            assert_eq!(conflict.error, "conflict");
            assert_eq!(conflict.grants.len(), 1);
            assert_eq!(conflict.grants[0].id, second.id);
        }

        let (status, body) = env.post_cbor(&writer, &action(&*second.id, "revoke"), &revocation());
        assert_eq!(status, 200);
        let ended = decode::<OperatorGrantResponse>(&body).grant;
        assert_eq!(ended.id, second.id);
        assert!(ended.revoked_at.is_some());
        let shown: EntitlementSummary = decode(&entitlements(hosted, &owner));
        assert_eq!(shown.plans, ["free"]);
        assert_eq!(shown.attachment_bytes, two);
        assert_eq!(upload(hosted, &device, two), 403);

        let account = Some(owner.account.id.0.to_vec());
        let credential = Some(writer.credential_id.to_vec());
        let row = |event: &str, account: &Option<Vec<u8>>| {
            (event.to_owned(), account.clone(), credential.clone())
        };
        assert_eq!(
            plan_events(hosted),
            [
                row("operator.credential.added", &None),
                row("plan.grant.created", &account),
                row("plan.grant.changed", &account),
                row("plan.grant.revoked", &account),
            ]
        );
    });
}

#[test]
fn an_ended_grant_no_longer_counts_and_cannot_be_changed() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        hosted
            .h
            .rt
            .block_on(set_default(hosted.db(), "free"))
            .unwrap();
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let now = now_secs();
        let ended = Grant {
            id: random_bytes().unwrap(),
            account: owner.account.id,
            plan_id: "plus".to_owned(),
            credential_id: Some(writer.credential_id),
            reference: None,
            replaces: None,
            starts_at: now - 100,
            ends_at: Some(now - 1),
            revoked_at: None,
        };
        let (before, after) = hosted.h.rt.block_on(async {
            let mut connection = hosted.db().acquire().await.unwrap();
            db::insert_grant(&mut connection, &ended).await.unwrap();
            (
                resolve(&mut connection, ended.account, now - 2)
                    .await
                    .unwrap(),
                resolve(&mut connection, ended.account, now - 1)
                    .await
                    .unwrap(),
            )
        });
        assert_eq!(before.alias_limit, Some(20));
        assert_eq!(after.alias_limit, Some(2));
        assert!(listed(env, &writer, "mine").grants.is_empty());
        for (path, reply) in [
            (
                action(&ended.id, "change"),
                env.post_cbor(&writer, &action(&ended.id, "change"), &change_to("team")),
            ),
            (
                action(&ended.id, "revoke"),
                env.post_cbor(&writer, &action(&ended.id, "revoke"), &revocation()),
            ),
        ] {
            assert_eq!(reply.0, 409, "{path}");
            assert!(decode::<OperatorGrantConflict>(&reply.1).grants.is_empty());
        }
        assert_eq!(all_grants(hosted), 1);
    });
}

#[test]
fn plan_routes_refuse_missing_proofs_and_wrong_scopes() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let grant = granted(env.post_cbor(&writer, GRANTS, &for_account(owner.account.id, "plus")));
        let account_query = format!("{GRANTS}?account={}", HEXLOWER.encode(&owner.account.id.0));
        let reads = [PLANS.to_owned(), format!("{GRANTS}?mine"), account_query];
        let writes = [
            (
                GRANTS.to_owned(),
                encode(&for_account(owner.account.id, "team")),
            ),
            (action(&*grant.id, "change"), encode(&change_to("team"))),
            (action(&*grant.id, "revoke"), encode(&revocation())),
        ];
        let write = |client: &OperatorClient, path: &str, body: &[u8]| {
            let headers = [
                (
                    OPERATOR_PROOF_HEADER,
                    client.proof(HttpMethod::Post, path, body, now_secs()),
                ),
                ("content-type", CBOR_MEDIA_TYPE.to_owned()),
            ];
            env.send_on(&env.app, Method::POST, path, &headers, body.to_vec())
        };

        for path in &reads {
            let missing = env.send_on(&env.app, Method::GET, path, &[], Vec::new());
            refused_with(missing, 401, "unauthorized");
        }
        for (path, body) in &writes {
            let missing = env.send_on(&env.app, Method::POST, path, &[], body.clone());
            refused_with(missing, 401, "unauthorized");
            let as_device = RequestProof::sign(
                &writer.key,
                HttpMethod::Post,
                &format!("{OPERATOR_URL}{path}"),
                now_secs(),
                random_bytes().unwrap(),
                body,
                obsidian_vault::AccountId([0; 16]),
                obsidian_vault::DeviceId(writer.credential_id),
            )
            .unwrap();
            let proof = [(OPERATOR_PROOF_HEADER, as_device.to_header())];
            let device = env.send_on(&env.app, Method::POST, path, &proof, body.clone());
            refused_with(device, 401, "unauthorized");
            let altered = writer.proof(HttpMethod::Post, path, b"other", now_secs());
            let proof = [(OPERATOR_PROOF_HEADER, altered)];
            let altered = env.send_on(&env.app, Method::POST, path, &proof, body.clone());
            refused_with(altered, 401, "unauthorized");
        }
        assert_eq!(refusals(hosted, &writer), 0);

        for (scope, reads_allowed) in [
            (OperatorScope::PlansRead, true),
            (OperatorScope::Identity, false),
            (OperatorScope::IdentityRead, false),
            (OperatorScope::IdentityWrite, false),
        ] {
            let client = OperatorClient::create(hosted, scope.name(), scope);
            for (path, body) in &writes {
                refused_with(write(&client, path, body), 401, "unauthorized");
            }
            for path in &reads {
                let status = env.get(&client, path).0;
                assert_eq!(status, if reads_allowed { 200 } else { 401 }, "{path}");
            }
            assert_eq!(
                refusals(hosted, &client),
                if reads_allowed { 3 } else { 6 },
                "{}",
                scope.name()
            );
        }

        for (path, body) in &writes {
            let public = hosted.h.rt.block_on(hosted.h.server.send(
                Method::POST,
                path,
                CLIENT_IP,
                &[],
                body.clone(),
            ));
            assert_eq!(public.status.as_u16(), 404);
        }
        assert_eq!(all_grants(hosted), 1);
        assert_eq!(listed(env, &writer, "mine").grants, [grant]);

        hosted
            .h
            .rt
            .block_on(obsidian_server::operator::keys::revoke(
                hosted.db(),
                writer.credential_id,
                false,
            ))
            .unwrap();
        for (path, body) in &writes {
            refused_with(write(&writer, path, body), 401, "unauthorized");
        }
        assert_eq!(all_grants(hosted), 1);
    });
}

#[test]
fn a_plans_credential_cannot_use_the_identity_routes() {
    on_hosted(|env| {
        let hosted = &env.hosted;
        let sub = person();
        hosted.owner(sub);
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let delete = obsidian_server::operator::identity::OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(sub),
            request_id: id16(),
        };
        let reply = env.post_cbor(&writer, "/operator/v1/identity/delete", &delete);
        refused_with(reply, 401, "unauthorized");
        let feed = env.get(&writer, "/operator/v1/identity/deletions");
        refused_with(feed, 401, "unauthorized");
        assert_eq!(refusals(hosted, &writer), 2);
        assert_eq!(hosted.links(sub).len(), 1);
    });
}

#[test]
fn a_credential_revoked_while_its_request_waits_grants_nothing() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        if Dialect::of(hosted.db()) == Some(Dialect::Sqlite) {
            return;
        }
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let request = signed_post(&writer, GRANTS, &for_account(owner.account.id, "plus"));
        let reply = hosted.h.rt.block_on(async {
            let mut ledger = hosted.h.server.state.ledger().await.unwrap();
            let waiting = tokio::spawn(answer(env.app.clone(), request));
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            assert!(!waiting.is_finished());
            assert!(
                credentials::revoke_credential(&mut *ledger.tx, writer.credential_id, 1)
                    .await
                    .unwrap()
            );
            ledger.commit().await.unwrap();
            waiting.await.unwrap()
        });
        refused_with(reply, 401, "unauthorized");
        assert_eq!(all_grants(hosted), 0);
    });
}

#[test]
fn grants_outside_the_bounds_are_refused() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let owner = hosted.h.owner();
        let account = owner.account.id;
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let post = |request: &OperatorGrantCreateRequest| env.post_cbor(&writer, GRANTS, request);
        let live = granted(post(&for_account(account, "plus")));
        hosted
            .h
            .rt
            .block_on(host::retire(hosted.db(), "team"))
            .unwrap();

        let now = now_secs();
        for ends_at in [0, now, now + MAX_GRANT_SECS + 60, u64::MAX] {
            let mut request = for_account(account, "plus");
            request.ends_at = ends_at;
            refused_with(post(&request), 400, "invalid-request");
            let mut request = change_to("plus");
            request.ends_at = ends_at;
            let changed = env.post_cbor(&writer, &action(&*live.id, "change"), &request);
            refused_with(changed, 400, "invalid-request");
        }
        for plan in ["team", "missing", "Not A Plan", ""] {
            refused_with(post(&for_account(account, plan)), 400, "invalid-request");
            let changed = env.post_cbor(&writer, &action(&*live.id, "change"), &change_to(plan));
            refused_with(changed, 400, "invalid-request");
        }
        let stranger = AccountId(random_bytes().unwrap());
        refused_with(post(&for_account(stranger, "plus")), 409, "no-account");

        let mut both = for_account(account, "plus");
        both.owner_ref = Some(id16());
        refused_with(post(&both), 400, "invalid-request");
        let mut neither = for_account(account, "plus");
        neither.account = None;
        refused_with(post(&neither), 400, "invalid-request");
        refused_with(
            post(&for_owner_ref(person(), "plus")),
            400,
            "invalid-request",
        );
        let by_ref = format!("{GRANTS}?owner_ref={}", HEXLOWER.encode(&person()));
        refused_with(env.get(&writer, &by_ref), 400, "invalid-request");

        refused_with(
            env.post_cbor(&writer, GRANTS, &change_to("plus")),
            400,
            "invalid-request",
        );
        refused_with(
            env.post_cbor(&writer, GRANTS, &revocation()),
            400,
            "malformed",
        );
        let unknown = action(&[9; 16], "change");
        refused_with(
            env.post_cbor(&writer, &unknown, &change_to("plus")),
            404,
            "not-found",
        );
        for query in [
            "",
            "?",
            "?mine=1",
            "?account=ab",
            "?mine&after=ab",
            "?mine&extra=1",
            "?org=00000000000000000000000000000000",
        ] {
            let reply = env.get(&writer, &format!("{GRANTS}{query}"));
            refused_with(reply, 400, "invalid-request");
        }

        assert_eq!(listed(env, &writer, "mine").grants, [live]);
        assert_eq!(all_grants(hosted), 1);

        let raised = granted(post(&{
            let mut request = for_account(account, "plus");
            request.ends_at = now + MAX_GRANT_SECS;
            request
        }));
        assert_eq!(raised.ends_at, Some(now + MAX_GRANT_SECS));

        hosted
            .h
            .rt
            .block_on(obsidian_server::instance::set_maintenance(
                hosted.db(),
                true,
                "",
            ))
            .unwrap();
        refused_with(post(&for_account(account, "plus")), 503, "maintenance");
        assert_eq!(env.get(&writer, PLANS).0, 200);
        assert_eq!(all_grants(hosted), 2);
    });
}

#[test]
fn a_credential_cannot_touch_host_grants_or_another_credentials_grants() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let other = OperatorClient::create(hosted, "other", OperatorScope::PlansWrite);
        let by_host = hosted
            .h
            .rt
            .block_on(host::grant(hosted.db(), owner.account.id, "plus", None))
            .unwrap();
        let by_other =
            granted(env.post_cbor(&other, GRANTS, &for_account(owner.account.id, "plus")));
        for id in [by_host.id, by_other.id.into_array()] {
            let changed = env.post_cbor(&writer, &action(&id, "change"), &change_to("team"));
            refused_with(changed, 404, "not-found");
            let revoked = env.post_cbor(&writer, &action(&id, "revoke"), &revocation());
            refused_with(revoked, 404, "not-found");
        }
        assert_eq!(refusals(hosted, &writer), 4);
        assert!(listed(env, &writer, "mine").grants.is_empty());
        let query = format!("account={}", HEXLOWER.encode(&owner.account.id.0));
        let seen = listed(env, &writer, &query).grants;
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|grant| !grant.mine));
        assert!(seen.iter().any(|grant| grant.ends_at.is_none()));
    });
}

#[test]
fn a_repeated_request_acts_once_and_an_altered_one_is_refused() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let request = for_account(owner.account.id, "plus");
        let first = env.post_cbor(&writer, GRANTS, &request);
        let again = env.post_cbor_on(&env.second_app, &writer, GRANTS, &request);
        assert_eq!(first, again);
        let grant = granted(first);
        assert_eq!(all_grants(hosted), 1);

        let altered = OperatorGrantCreateRequest {
            plan: "team".to_owned(),
            ..request
        };
        refused_with(env.post_cbor(&writer, GRANTS, &altered), 409, "conflict");
        assert_eq!(refusals(hosted, &writer), 1);

        let second =
            granted(env.post_cbor(&writer, GRANTS, &for_account(owner.account.id, "team")));
        let revoke = revocation();
        let path = action(&*grant.id, "revoke");
        let ended = env.post_cbor(&writer, &path, &revoke);
        assert_eq!(ended.0, 200);
        assert_eq!(env.post_cbor(&writer, &path, &revoke), ended);
        let elsewhere = env.post_cbor(&writer, &action(&*second.id, "revoke"), &revoke);
        refused_with(elsewhere, 409, "conflict");
        assert_eq!(refusals(hosted, &writer), 2);
        assert_eq!(listed(env, &writer, "mine").grants, [second]);

        let other = OperatorClient::create(hosted, "other", OperatorScope::PlansWrite);
        let mut reused = for_account(owner.account.id, "plus");
        reused.request_id = revoke.request_id;
        granted(env.post_cbor(&other, GRANTS, &reused));

        let created = plan_events(hosted)
            .iter()
            .filter(|(event, ..)| event == "plan.grant.created")
            .count();
        assert_eq!(created, 3);
    });
}

#[test]
fn requests_racing_on_two_servers_leave_one_grant() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let request = for_account(owner.account.id, "plus");
        let [left, right] = at_once(
            env,
            signed_post(&writer, GRANTS, &request),
            signed_post(&writer, GRANTS, &request),
        );
        assert_eq!(left, right);
        let grant = granted(left);
        assert_eq!(all_grants(hosted), 1);

        let path = action(&*grant.id, "change");
        let replies = at_once(
            env,
            signed_post(&writer, &path, &change_to("team")),
            signed_post(&writer, &path, &change_to("free")),
        );
        let winner = replies.iter().find(|reply| reply.0 == 201).unwrap();
        let loser = replies.iter().find(|reply| reply.0 == 409).unwrap();
        let winner = decode::<OperatorGrantResponse>(&winner.1).grant;
        assert_eq!(
            decode::<OperatorGrantConflict>(&loser.1).grants[0].id,
            winner.id
        );
        assert_eq!(listed(env, &writer, "mine").grants, [winner]);
        assert_eq!(all_grants(hosted), 2);
    });
}

#[test]
fn plans_and_long_grant_lists_are_readable() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let owner = hosted.h.owner();
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let reader = OperatorClient::create(hosted, "reader", OperatorScope::PlansRead);
        hosted
            .h
            .rt
            .block_on(host::retire(hosted.db(), "team"))
            .unwrap();
        let (status, body) = env.get(&reader, PLANS);
        assert_eq!(status, 200);
        let plans = decode::<OperatorPlansResponse>(&body).plans;
        let named: Vec<_> = plans
            .iter()
            .map(|plan| (plan.id.as_str(), plan.retired, plan.alias_limit))
            .collect();
        assert_eq!(
            named,
            [
                ("free", false, Some(2)),
                ("instance", false, None),
                ("plus", false, Some(20)),
                ("team", true, Some(30)),
            ]
        );

        let now = now_secs();
        hosted.h.rt.block_on(async {
            let mut connection = hosted.db().acquire().await.unwrap();
            for _ in 0..=MAX_GRANTS_PAGE {
                let grant = Grant {
                    id: random_bytes().unwrap(),
                    account: owner.account.id,
                    plan_id: "plus".to_owned(),
                    credential_id: Some(writer.credential_id),
                    reference: None,
                    replaces: None,
                    starts_at: now,
                    ends_at: Some(now + DAY),
                    revoked_at: None,
                };
                db::insert_grant(&mut connection, &grant).await.unwrap();
            }
        });
        let account = format!("account={}", HEXLOWER.encode(&owner.account.id.0));
        for (client, query) in [(&writer, "mine"), (&reader, account.as_str())] {
            let first = listed(env, client, query);
            assert_eq!(first.grants.len(), MAX_GRANTS_PAGE);
            let after = first.next_after.unwrap();
            assert_eq!(after, first.grants[MAX_GRANTS_PAGE - 1].id);
            let rest = listed(
                env,
                client,
                &format!("{query}&after={}", HEXLOWER.encode(&*after)),
            );
            assert_eq!(rest.grants.len(), 1);
            assert_eq!(rest.next_after, None);
            assert!(!first.grants.contains(&rest.grants[0]));
        }
        assert!(listed(env, &reader, "mine").grants.is_empty());
        let stranger = format!("account={}", HEXLOWER.encode(&person()));
        assert!(listed(env, &reader, &stranger).grants.is_empty());
    });
}

#[test]
fn a_linked_person_is_granted_a_plan_by_reference() {
    on_hosted(|env| {
        let hosted = &env.hosted;
        let sub = person();
        let owner = hosted.owner(sub);
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        let reader = OperatorClient::create(hosted, "reader", OperatorScope::PlansRead);

        let reply = env.post_cbor(&writer, GRANTS, &for_owner_ref(sub, "plus"));
        for private in [&owner.account.id.0, &sub] {
            assert!(!contains(&reply.1, private));
        }
        let grant = granted(reply);
        let shown = entitlements(hosted, &owner);
        assert!(!contains(&shown, &sub));
        assert_eq!(decode::<EntitlementSummary>(&shown).alias_limit, None);
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM plan_grants WHERE account_id = $1",
                &owner.account.id.0
            ),
            1
        );
        let query = format!("owner_ref={}", HEXLOWER.encode(&sub));
        let (status, body) = env.get(&reader, &format!("{GRANTS}?{query}"));
        assert_eq!(status, 200);
        assert!(!contains(&body, &owner.account.id.0));
        let seen = decode::<OperatorGrantsResponse>(&body).grants;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, grant.id);

        let stranger = person();
        let unknown = env.post_cbor(&writer, GRANTS, &for_owner_ref(stranger, "plus"));
        refused_with(unknown, 409, "no-account");
        let query = format!("owner_ref={}", HEXLOWER.encode(&stranger));
        assert!(listed(env, &reader, &query).grants.is_empty());

        for id in [sub, stranger] {
            assert_eq!(
                hosted.count(
                    "SELECT COUNT(*) FROM audit_log WHERE account_id = $1 OR device_id = $1",
                    &id
                ),
                0
            );
        }
        let stored: Vec<Vec<u8>> = hosted
            .h
            .rt
            .block_on(
                sqlx::query_scalar("SELECT response FROM operator_requests").fetch_all(hosted.db()),
            )
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert!(!contains(&stored[0], &sub));

        granted(env.post_cbor(&writer, &action(&*grant.id, "change"), &change_to("team")));
        let identity = OperatorClient::create(hosted, "identity", OperatorScope::Identity);
        let delete = obsidian_server::operator::identity::OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(sub),
            request_id: id16(),
        };
        let deleted = env.post_cbor(&identity, "/operator/v1/identity/delete", &delete);
        assert_eq!(deleted.0, 200);
        assert_eq!(all_grants(hosted), 0);
        let gone = env.post_cbor(&writer, GRANTS, &for_owner_ref(sub, "plus"));
        refused_with(gone, 409, "no-account");
    });
}

#[test]
fn an_unfinished_sign_up_gets_no_grant_and_can_still_start_over() {
    on_hosted(|env| {
        let hosted = &env.hosted;
        let sub = person();
        let unfinished = hosted.unfinished(sub);
        let writer = OperatorClient::create(hosted, "writer", OperatorScope::PlansWrite);
        for request in [
            for_owner_ref(sub, "plus"),
            for_account(unfinished.account.id, "plus"),
        ] {
            let refused = env.post_cbor(&writer, GRANTS, &request);
            refused_with(refused, 409, "no-account");
        }
        let from_host = hosted
            .h
            .rt
            .block_on(host::grant(
                hosted.db(),
                unfinished.account.id,
                "plus",
                None,
            ))
            .unwrap_err();
        assert!(matches!(from_host, host::OperatorError::UnfinishedAccount));

        let again = hosted.owner(sub);
        assert_ne!(again.account.id, unfinished.account.id);
        granted(env.post_cbor(&writer, GRANTS, &for_owner_ref(sub, "plus")));
    });
}

#[test]
fn revoking_a_credential_can_end_every_grant_it_made() {
    on_self_hosted(|env| {
        let hosted = &env.hosted;
        let url = &hosted.h.server.config.database_url;
        let owner = hosted.h.owner();
        let account = owner.account.id;
        let leaked = OperatorClient::create(hosted, "leaked", OperatorScope::PlansWrite);
        let other = OperatorClient::create(hosted, "other", OperatorScope::PlansWrite);
        for plan in ["plus", "team"] {
            granted(env.post_cbor(&leaked, GRANTS, &for_account(account, plan)));
        }
        let kept = granted(env.post_cbor(&other, GRANTS, &for_account(account, "plus")));
        hosted
            .h
            .rt
            .block_on(host::grant(hosted.db(), account, "plus", None))
            .unwrap();
        let query = format!("account={}", HEXLOWER.encode(&account.0));
        let id = HEXLOWER.encode(&leaked.credential_id);

        assert!(
            !run_operator_key(url, &["revoke", &id, "--other"])
                .status
                .success()
        );
        assert!(run_operator_key(url, &["revoke", &id]).status.success());
        assert_eq!(listed(env, &other, &query).grants.len(), 4);
        assert!(!run_operator_key(url, &["revoke", &id]).status.success());
        let ended = run_operator_key(url, &["revoke", &id, "--revoke-grants"]);
        assert!(ended.status.success());
        let left = listed(env, &other, &query).grants;
        assert_eq!(left.len(), 2);
        assert!(left.contains(&kept));
        let revoked = (
            "plan.grant.revoked".to_owned(),
            Some(account.0.to_vec()),
            Some(leaked.credential_id.to_vec()),
        );
        let events = plan_events(hosted);
        assert_eq!(events.iter().filter(|event| **event == revoked).count(), 2);
        let again = run_operator_key(url, &["revoke", &id, "--revoke-grants"]);
        assert!(!again.status.success());
    });
}

#[test]
fn a_self_hosted_server_without_the_listener_stays_ungated() {
    let h = Harness::sqlite();
    assert!(h.server.state.operator_url.is_none());
    let app = obsidian_server::operator_router(h.server.state.clone());
    for (method, path) in [(Method::GET, PLANS), (Method::POST, GRANTS)] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let reply = h.rt.block_on(answer(app.clone(), request));
        refused_with(reply, 404, "not-found");
    }
    let resolved = h.rt.block_on(async {
        let mut connection = h.server.state.db.acquire().await.unwrap();
        resolve(&mut connection, AccountId([1; 16]), now_secs())
            .await
            .unwrap()
    });
    assert_eq!(resolved.plans, ["instance"]);
    assert_eq!(resolved.alias_limit, None);
    assert_eq!(resolved.attachment_bytes, None);
    assert_eq!(resolved.attachment_file_bytes, None);
}
