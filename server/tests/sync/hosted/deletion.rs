use std::net::SocketAddr;
use std::process::Output;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use http_body_util::BodyExt;
use obsidian_account::AccountDeletion;
use obsidian_crypto::random_bytes;
use obsidian_server::account::deletion::erase_account;
use obsidian_server::api::cbor::CBOR_MEDIA_TYPE;
use obsidian_server::api::wire::ErrorBody;
use obsidian_server::operator::identity::{
    BLOCKER_ORGANIZATION_OWNER, ERROR_BLOCKED, OperatorIdentityBlockersResponse,
    OperatorIdentityDeleteBlocked, OperatorIdentityDeleteRequest, OperatorIdentityDeleteResponse,
    OperatorIdentityDeletion, OperatorIdentityDeletionsResponse, STATUS_DELETED, STATUS_NOT_FOUND,
};
use obsidian_server::operator::keys;
use obsidian_server::operator::proof::OPERATOR_PROOF_HEADER;
use obsidian_server::store::deletion::Erased;
use obsidian_server::store::operator::{
    OPERATOR_REQUEST_KEPT_SECS, OperatorScope, delete_old_requests,
};
use obsidian_server::{OperatorApiConfig, operator_router};
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionOperationRequest,
    AccountDeletionRequest, AccountDeletionState, AccountDeletionStatus,
};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::{HttpMethod, RequestProof};
use obsidian_vault::DeviceId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_bytes::ByteArray;
use tower::ServiceExt;

use super::*;

const DELETION_PATH: &str = "/v1/account/deletion";
const OPERATIONS_PATH: &str = "/v1/account/deletion/operations";
const OP_DELETE: &str = "/operator/v1/identity/delete";
const OP_DELETIONS: &str = "/operator/v1/identity/deletions";
const OP_BLOCKERS: &str = "/operator/v1/identity/blockers";
const OP_PEER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 42001);

pub(super) struct OperatorClient {
    pub(super) credential_id: [u8; 16],
    pub(super) key: SigningKey,
    url: String,
}

impl OperatorClient {
    pub(super) fn create(hosted: &Hosted, name: &str, scope: OperatorScope) -> Self {
        let key = SigningKey::generate().unwrap();
        let credential_id = hosted
            .h
            .rt
            .block_on(keys::add(hosted.db(), name, key.verifying_key(), scope))
            .unwrap();
        Self {
            credential_id,
            key,
            url: OPERATOR_URL.to_owned(),
        }
    }

    pub(super) fn proof(&self, method: HttpMethod, path: &str, body: &[u8], iat: u64) -> String {
        RequestProof::sign_operator(
            &self.key,
            method,
            &format!("{}{path}", self.url),
            iat,
            random_bytes().unwrap(),
            body,
            DeviceId(self.credential_id),
        )
        .unwrap()
        .to_header()
    }
}

pub(super) struct HostedOperator {
    pub(super) hosted: Hosted,
    pub(super) app: Router,
    pub(super) second_app: Router,
}

impl HostedOperator {
    fn open(
        url: impl FnOnce(&Path) -> Option<String>,
        change: impl FnOnce(&mut Config),
    ) -> Option<Self> {
        let hosted = Hosted::open(url, |config| {
            change(config);
            config.operator_api = Some(OperatorApiConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                url: OPERATOR_URL.to_owned(),
            });
        })?;
        let app = operator_router(hosted.h.server.state.clone()).layer(MockConnectInfo(OP_PEER));
        let second_app =
            operator_router(hosted.second.state.clone()).layer(MockConnectInfo(OP_PEER));
        Some(Self {
            hosted,
            app,
            second_app,
        })
    }

    pub(super) fn send_on(
        &self,
        app: &Router,
        method: Method,
        path: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> (u16, Vec<u8>) {
        let mut builder = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            builder = builder.header(*name, value);
        }
        let request = builder.body(Body::from(body)).unwrap();
        let response = self
            .hosted
            .h
            .rt
            .block_on(app.clone().oneshot(request))
            .unwrap();
        let status = response.status().as_u16();
        let body = self
            .hosted
            .h
            .rt
            .block_on(response.into_body().collect())
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, body)
    }

    pub(super) fn post_cbor(
        &self,
        client: &OperatorClient,
        path: &str,
        body: &impl Serialize,
    ) -> (u16, Vec<u8>) {
        self.post_cbor_on(&self.app, client, path, body)
    }

    pub(super) fn post_cbor_on(
        &self,
        app: &Router,
        client: &OperatorClient,
        path: &str,
        body: &impl Serialize,
    ) -> (u16, Vec<u8>) {
        let bytes = encode(body);
        let proof = client.proof(HttpMethod::Post, path, &bytes, now_secs());
        self.send_on(
            app,
            Method::POST,
            path,
            &[
                (OPERATOR_PROOF_HEADER, proof),
                ("content-type", CBOR_MEDIA_TYPE.to_owned()),
            ],
            bytes,
        )
    }

    pub(super) fn get(&self, client: &OperatorClient, path: &str) -> (u16, Vec<u8>) {
        let proof = client.proof(HttpMethod::Get, path, &[], now_secs());
        self.send_on(
            &self.app,
            Method::GET,
            path,
            &[(OPERATOR_PROOF_HEADER, proof)],
            Vec::new(),
        )
    }
}

pub(super) fn on_both_operator(check: impl Fn(&HostedOperator)) {
    on_both_operator_with(|_| {}, check);
}

pub(super) fn on_both_operator_with(change: fn(&mut Config), check: impl Fn(&HostedOperator)) {
    check(&HostedOperator::open(|dir| Some(sqlite_url(dir)), change).unwrap());
    if let Some(url) = Runtime::new().unwrap().block_on(postgres_url()) {
        check(&HostedOperator::open(|_| Some(url), change).unwrap());
    }
}

pub(super) fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> T {
    decode_canonical(bytes, 1 << 16).unwrap()
}

fn deletion_payload(owner: &Owner, device: &Device, login: &LogIn) -> Vec<u8> {
    let mac = AccountDeletion {
        account: owner.account.id,
        login: login.login,
        device: device.client.state().device().0,
    }
    .authenticate(&login.session_key);
    encode(&AccountDeletionRequest {
        mac: ByteArray::new(mac),
        login: ByteArray::new(login.login),
    })
}

pub(super) fn send_signed_sync(
    hosted: &Hosted,
    device: &Device,
    method: HttpMethod,
    path: &str,
    body: Vec<u8>,
) -> obsidian_sync::session::HttpResponse {
    let proof = signed_proof(device, method, path, &body);
    let mut headers = vec![("obsidian-proof", proof.to_header())];
    if !body.is_empty() {
        headers.push(("content-type", CBOR_MEDIA_TYPE.to_owned()));
    }
    hosted
        .h
        .session()
        .send(HttpRequest {
            method,
            url: format!("{PUBLIC_URL}{path}"),
            headers,
            body,
        })
        .unwrap()
}

fn add_blocking_org(hosted: &Hosted, owner_sync: [u8; 16], member_account: AccountId) -> [u8; 16] {
    let org: [u8; 16] = random_bytes().unwrap();
    let group: [u8; 16] = random_bytes().unwrap();
    hosted.h.rt.block_on(async {
        sqlx::query(
            "INSERT INTO organizations (id, owner_account_id, request_hash, roster, policy, \
             policy_seq, created_at) VALUES ($1, $2, $3, $4, $5, 1, 0)",
        )
        .bind(org.to_vec())
        .bind(owner_sync.to_vec())
        .bind(random_bytes::<32>().unwrap().to_vec())
        .bind(b"secret-org-roster".to_vec())
        .bind(b"secret-org-policy".to_vec())
        .execute(hosted.db())
        .await
        .unwrap();
        sqlx::query("INSERT INTO org_groups (id, org_id, name, created_at) VALUES ($1, $2, $3, 0)")
            .bind(group.to_vec())
            .bind(org.to_vec())
            .bind("Confidential Org Group".to_owned())
            .execute(hosted.db())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO org_group_members (org_id, group_id, account_id, added_at) \
             VALUES ($1, $2, $3, 0)",
        )
        .bind(org.to_vec())
        .bind(group.to_vec())
        .bind(member_account.0.to_vec())
        .execute(hosted.db())
        .await
        .unwrap();
    });
    org
}

fn remove_org_members(hosted: &Hosted, org: [u8; 16]) {
    hosted.h.rt.block_on(async {
        sqlx::query("DELETE FROM org_group_members WHERE org_id = $1")
            .bind(org.to_vec())
            .execute(hosted.db())
            .await
            .unwrap();
        sqlx::query("DELETE FROM org_admin_permissions WHERE org_id = $1")
            .bind(org.to_vec())
            .execute(hosted.db())
            .await
            .unwrap();
    });
}

#[test]
fn hosted_deletion_and_operations_require_a_fresh_confirm_ticket_and_emit_feed() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let sub = person();
        let owner = hosted.unfinished(sub);
        let device = first_device(&hosted.h, &mut hosted.h.session(), &owner);
        let other_sub = person();
        let other = hosted.unfinished(other_sub);
        let other_device = first_device(&hosted.h, &mut hosted.h.session(), &other);

        let login = |sub: [u8; 16], account: &Account, act: &str| {
            let ticket = hosted.login_ticket(sub, act, account.id);
            hosted.log_in(account, &ticket).unwrap()
        };

        let op_id: [u8; 16] = random_bytes().unwrap();
        let op_path = format!("{OPERATIONS_PATH}/{}", HEXLOWER.encode(&op_id));
        let issued = send_signed_sync(
            hosted,
            &device,
            HttpMethod::Post,
            OPERATIONS_PATH,
            encode(&AccountDeletionOperationRequest {
                id: ByteArray::new(op_id),
                action: AccountDeletionAction::Schedule,
            }),
        );
        assert_eq!(issued.status, 200);

        let enter_login = login(sub, &owner.account, "enter");
        let denied_op = send_signed_sync(
            hosted,
            &device,
            HttpMethod::Post,
            &op_path,
            deletion_payload(&owner, &device, &enter_login),
        );
        assert_eq!(denied_op.status, 401);

        let wrong_owner_login = login(other_sub, &other.account, "confirm");
        let denied_wrong_owner = send_signed_sync(
            hosted,
            &device,
            HttpMethod::Post,
            DELETION_PATH,
            deletion_payload(&owner, &device, &wrong_owner_login),
        );
        assert_eq!(denied_wrong_owner.status, 401);

        let stale_confirm = login(sub, &owner.account, "confirm");
        hosted.h.rt.block_on(async {
            sqlx::query("UPDATE hosted_links SET registration = $1 WHERE account_id = $2")
                .bind(random_bytes::<16>().unwrap().to_vec())
                .bind(owner.account.id.0.to_vec())
                .execute(hosted.db())
                .await
                .unwrap();
        });
        let denied_stale = send_signed_sync(
            hosted,
            &device,
            HttpMethod::Post,
            DELETION_PATH,
            deletion_payload(&owner, &device, &stale_confirm),
        );
        assert_eq!(denied_stale.status, 401);

        let confirm_login = login(sub, &owner.account, "confirm");
        let payload = deletion_payload(&owner, &device, &confirm_login);
        let settled =
            send_signed_sync(hosted, &device, HttpMethod::Post, &op_path, payload.clone());
        assert_eq!(settled.status, 200);
        let operation: AccountDeletionOperation = decode(&settled.body);
        assert_eq!(operation.state, AccountDeletionState::Settled);
        let due_at = operation.due_at.unwrap();

        let replayed = send_signed_sync(hosted, &device, HttpMethod::Post, DELETION_PATH, payload);
        assert_eq!(replayed.status, 401);

        let cancelled = send_signed_sync(
            hosted,
            &device,
            HttpMethod::Delete,
            DELETION_PATH,
            Vec::new(),
        );
        assert_eq!(cancelled.status, 204);

        let confirm_again = login(sub, &owner.account, "confirm");
        let scheduled = send_signed_sync(
            hosted,
            &device,
            HttpMethod::Post,
            DELETION_PATH,
            deletion_payload(&owner, &device, &confirm_again),
        );
        assert_eq!(scheduled.status, 200);
        let status: AccountDeletionStatus = decode(&scheduled.body);
        assert!(status.due_at.unwrap() >= due_at);

        let stray_ticket = hosted.login_ticket(sub, "enter", owner.account.id);
        let erased = hosted
            .h
            .rt
            .block_on(erase_account(
                &hosted.h.server.state,
                owner.account.id,
                status.due_at.unwrap(),
            ))
            .unwrap();
        assert_eq!(erased, Erased::Deleted);
        assert!(hosted.links(sub).is_empty());
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM hosted_tickets WHERE owner_ref = $1",
                &sub
            ),
            0
        );
        refused(
            &hosted.log_in(&owner.account, &stray_ticket).err().unwrap(),
            401,
            "ticket-invalid",
        );
        assert_eq!(
            heads(&hosted.h, signed_get(&device, "/v1/heads").to_header()),
            (410, SyncErrorCode::AccountGone)
        );
        assert_eq!(
            send_signed_sync(
                hosted,
                &other_device,
                HttpMethod::Get,
                "/v1/heads",
                Vec::new()
            )
            .status,
            200
        );

        let reader = OperatorClient::create(hosted, "billing-read", OperatorScope::IdentityRead);
        let (code, body) = env.get(&reader, OP_DELETIONS);
        assert_eq!(code, 200);
        let feed: OperatorIdentityDeletionsResponse = decode(&body);
        assert_eq!(
            feed.entries,
            vec![OperatorIdentityDeletion {
                seq: 1,
                owner_ref: ByteArray::new(sub),
                deleted_at: status.due_at.unwrap(),
            }]
        );
        assert_eq!(feed.next_after, Some(1));

        let recreated_ticket = hosted.create_ticket(sub);
        let reuse_old_id = hosted
            .start_sign_up(&recreated_ticket, Some(owner.account.id))
            .unwrap();
        refused(
            &hosted.finish_sign_up(&recreated_ticket, &reuse_old_id),
            400,
            "invalid-request",
        );
        let fresh = hosted.owner(sub);
        assert_ne!(fresh.account.id, owner.account.id);
        assert_eq!(hosted.links(sub), [fresh.account.id.0.to_vec()]);
        hosted.h.rt.block_on(verify_chain(hosted.db())).unwrap();
    });
}

#[test]
fn operator_delete_is_idempotent_checks_blockers_and_feeds_cursor() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let client = OperatorClient::create(hosted, "moonstead-identity", OperatorScope::Identity);

        let missing_sub = person();
        let (code, body) = env.get(
            &client,
            &format!("{OP_BLOCKERS}?owner_ref={}", HEXLOWER.encode(&missing_sub)),
        );
        assert_eq!(code, 200);
        assert_eq!(
            decode::<OperatorIdentityBlockersResponse>(&body),
            OperatorIdentityBlockersResponse {
                blocked: false,
                reasons: Vec::new(),
            }
        );

        let sub_a = person();
        let owner_a = hosted.unfinished(sub_a);
        let device_a = first_device(&hosted.h, &mut hosted.h.session(), &owner_a);
        let sub_b = person();
        let owner_b = hosted.unfinished(sub_b);
        let device_b = first_device(&hosted.h, &mut hosted.h.session(), &owner_b);

        let org = add_blocking_org(
            hosted,
            device_a.client.state().account().0,
            owner_b.account.id,
        );

        let (code, body) = env.get(
            &client,
            &format!("{OP_BLOCKERS}?owner_ref={}", HEXLOWER.encode(&sub_a)),
        );
        assert_eq!(code, 200);
        assert_eq!(
            decode::<OperatorIdentityBlockersResponse>(&body),
            OperatorIdentityBlockersResponse {
                blocked: true,
                reasons: vec![BLOCKER_ORGANIZATION_OWNER.to_owned()],
            }
        );
        assert!(!body.windows(org.len()).any(|window| window == org));
        assert!(
            !body
                .windows(owner_a.account.id.0.len())
                .any(|window| window == owner_a.account.id.0)
        );
        assert!(!String::from_utf8_lossy(&body).contains("Confidential"));

        let req_a: [u8; 16] = random_bytes().unwrap();
        let body_a = OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(sub_a),
            request_id: ByteArray::new(req_a),
        };
        let (code, body) = env.post_cbor(&client, OP_DELETE, &body_a);
        assert_eq!(code, 409);
        assert_eq!(
            decode::<OperatorIdentityDeleteBlocked>(&body),
            OperatorIdentityDeleteBlocked {
                error: ERROR_BLOCKED.to_owned(),
                reasons: vec![BLOCKER_ORGANIZATION_OWNER.to_owned()],
            }
        );
        assert_eq!(hosted.links(sub_a), [owner_a.account.id.0.to_vec()]);

        remove_org_members(hosted, org);
        let (code, body) = env.get(
            &client,
            &format!("{OP_BLOCKERS}?owner_ref={}", HEXLOWER.encode(&sub_a)),
        );
        assert_eq!(code, 200);
        assert!(!decode::<OperatorIdentityBlockersResponse>(&body).blocked);

        let (code, first_body) = env.post_cbor(&client, OP_DELETE, &body_a);
        assert_eq!(code, 200);
        let first_res: OperatorIdentityDeleteResponse = decode(&first_body);
        assert_eq!(first_res.status, STATUS_DELETED);
        let deleted_at_a = first_res.deleted_at.unwrap();
        assert!(hosted.links(sub_a).is_empty());
        assert_eq!(
            heads(&hosted.h, signed_get(&device_a, "/v1/heads").to_header()),
            (410, SyncErrorCode::AccountGone)
        );

        let (code, replay_body) = env.post_cbor_on(&env.second_app, &client, OP_DELETE, &body_a);
        assert_eq!(code, 200);
        assert_eq!(replay_body, first_body);
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM audit_log \
                 WHERE event = 'account.deleted' AND account_id = $1",
                &owner_a.account.id.0
            ),
            1
        );
        let attributed: Option<Vec<u8>> = hosted
            .h
            .rt
            .block_on(
                sqlx::query_scalar(
                    "SELECT device_id FROM audit_log \
                 WHERE event = 'account.deleted' AND account_id = $1",
                )
                .bind(owner_a.account.id.0.to_vec())
                .fetch_one(hosted.db()),
            )
            .unwrap();
        assert_eq!(attributed.as_deref(), Some(client.credential_id.as_slice()));

        let conflict_req = OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(sub_b),
            request_id: ByteArray::new(req_a),
        };
        let (code, body) = env.post_cbor(&client, OP_DELETE, &conflict_req);
        assert_eq!(code, 409);
        assert_eq!(decode::<ErrorBody>(&body).error, "conflict");
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM audit_log \
                 WHERE event = 'operator.request.refused' AND device_id = $1",
                &client.credential_id
            ),
            1
        );

        let (code, body) = env.post_cbor(
            &client,
            OP_DELETE,
            &OperatorIdentityDeleteRequest {
                owner_ref: ByteArray::new(sub_a),
                request_id: ByteArray::new(random_bytes().unwrap()),
            },
        );
        assert_eq!(code, 200);
        assert_eq!(
            decode::<OperatorIdentityDeleteResponse>(&body),
            OperatorIdentityDeleteResponse {
                status: STATUS_NOT_FOUND.to_owned(),
                deleted_at: None,
            }
        );

        let (code, body) = env.post_cbor(
            &client,
            OP_DELETE,
            &OperatorIdentityDeleteRequest {
                owner_ref: ByteArray::new(sub_b),
                request_id: ByteArray::new(random_bytes().unwrap()),
            },
        );
        assert_eq!(code, 200);
        let deleted_at_b = decode::<OperatorIdentityDeleteResponse>(&body)
            .deleted_at
            .unwrap();
        assert_eq!(
            heads(&hosted.h, signed_get(&device_b, "/v1/heads").to_header()),
            (410, SyncErrorCode::AccountGone)
        );

        let sub_unfinished = person();
        let unfinished_owner = hosted.unfinished(sub_unfinished);
        let (code, body) = env.post_cbor(
            &client,
            OP_DELETE,
            &OperatorIdentityDeleteRequest {
                owner_ref: ByteArray::new(sub_unfinished),
                request_id: ByteArray::new(random_bytes().unwrap()),
            },
        );
        assert_eq!(code, 200);
        let deleted_at_unfinished = decode::<OperatorIdentityDeleteResponse>(&body)
            .deleted_at
            .unwrap();
        assert!(hosted.links(sub_unfinished).is_empty());
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM accounts WHERE id = $1",
                &unfinished_owner.account.id.0
            ),
            0
        );

        let (code, page1_body) = env.get(&client, &format!("{OP_DELETIONS}?after=0&limit=1"));
        assert_eq!(code, 200);
        let page1: OperatorIdentityDeletionsResponse = decode(&page1_body);
        assert_eq!(
            page1,
            OperatorIdentityDeletionsResponse {
                entries: vec![OperatorIdentityDeletion {
                    seq: 1,
                    owner_ref: ByteArray::new(sub_a),
                    deleted_at: deleted_at_a,
                }],
                next_after: Some(1),
            }
        );

        let (code, page2_body) = env.get(&client, &format!("{OP_DELETIONS}?after=1&limit=10"));
        assert_eq!(code, 200);
        let page2: OperatorIdentityDeletionsResponse = decode(&page2_body);
        assert_eq!(
            page2,
            OperatorIdentityDeletionsResponse {
                entries: vec![
                    OperatorIdentityDeletion {
                        seq: 2,
                        owner_ref: ByteArray::new(sub_b),
                        deleted_at: deleted_at_b,
                    },
                    OperatorIdentityDeletion {
                        seq: 3,
                        owner_ref: ByteArray::new(sub_unfinished),
                        deleted_at: deleted_at_unfinished,
                    },
                ],
                next_after: Some(3),
            }
        );

        let (code, page3_body) = env.get(&client, &format!("{OP_DELETIONS}?after=3"));
        assert_eq!(code, 200);
        assert_eq!(
            decode::<OperatorIdentityDeletionsResponse>(&page3_body),
            OperatorIdentityDeletionsResponse {
                entries: Vec::new(),
                next_after: None,
            }
        );

        assert_eq!(
            hosted
                .h
                .rt
                .block_on(delete_old_requests(hosted.db(), deleted_at_a))
                .unwrap(),
            0
        );
        assert!(
            hosted
                .h
                .rt
                .block_on(delete_old_requests(
                    hosted.db(),
                    deleted_at_unfinished + OPERATOR_REQUEST_KEPT_SECS + 1
                ))
                .unwrap()
                >= 4
        );

        hosted
            .h
            .rt
            .block_on(obsidian_server::instance::set_maintenance(
                hosted.db(),
                true,
                "maintenance",
            ))
            .unwrap();
        let (code, body) = env.post_cbor(
            &client,
            OP_DELETE,
            &OperatorIdentityDeleteRequest {
                owner_ref: ByteArray::new(person()),
                request_id: ByteArray::new(random_bytes().unwrap()),
            },
        );
        assert_eq!(code, 503);
        assert_eq!(decode::<ErrorBody>(&body).error, "maintenance");
        assert_eq!(env.get(&client, OP_DELETIONS).0, 200);
        assert_eq!(
            env.get(
                &client,
                &format!("{OP_BLOCKERS}?owner_ref={}", HEXLOWER.encode(&sub_a))
            )
            .0,
            200
        );
        hosted.h.rt.block_on(verify_chain(hosted.db())).unwrap();
    });
}

#[test]
fn operator_api_refuses_bad_proofs_replays_wrong_scopes_and_public_port() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let read_only = OperatorClient::create(hosted, "reader", OperatorScope::IdentityRead);
        let write_only = OperatorClient::create(hosted, "writer", OperatorScope::IdentityWrite);
        let sub = person();
        let owner = hosted.unfinished(sub);
        let device = first_device(&hosted.h, &mut hosted.h.session(), &owner);

        for (method, path) in [
            (Method::POST, OP_DELETE),
            (Method::GET, OP_DELETIONS),
            (
                Method::GET,
                &format!("{OP_BLOCKERS}?owner_ref={}", HEXLOWER.encode(&sub)),
            ),
        ] {
            let pub_reply = hosted.h.rt.block_on(hosted.h.server.send(
                method,
                path,
                CLIENT_IP,
                &[],
                Vec::new(),
            ));
            assert_eq!(pub_reply.status.as_u16(), 404);
            assert_eq!(pub_reply.error(), "not-found");
        }

        assert_eq!(
            env.send_on(&env.app, Method::GET, OP_DELETIONS, &[], Vec::new())
                .0,
            401
        );

        let device_proof = RequestProof::sign(
            &read_only.key,
            HttpMethod::Get,
            &format!("{OPERATOR_URL}{OP_DELETIONS}"),
            now_secs(),
            random_bytes().unwrap(),
            &[],
            obsidian_vault::AccountId([0; 16]),
            DeviceId(read_only.credential_id),
        )
        .unwrap()
        .to_header();
        assert_eq!(
            env.send_on(
                &env.app,
                Method::GET,
                OP_DELETIONS,
                &[(OPERATOR_PROOF_HEADER, device_proof)],
                Vec::new(),
            )
            .0,
            401
        );

        let nonzero_account = RequestProof::sign_with(
            HttpMethod::Get,
            &format!("{OPERATOR_URL}{OP_DELETIONS}"),
            now_secs(),
            random_bytes().unwrap(),
            &[],
            obsidian_vault::AccountId([1; 16]),
            DeviceId(read_only.credential_id),
            |body| {
                Ok(read_only
                    .key
                    .sign(&[obsidian_sync::OPERATOR_PROOF_LABEL, body].concat()))
            },
        )
        .unwrap()
        .to_header();
        assert_eq!(
            env.send_on(
                &env.app,
                Method::GET,
                OP_DELETIONS,
                &[(OPERATOR_PROOF_HEADER, nonzero_account)],
                Vec::new(),
            )
            .0,
            401
        );

        let wrong_audience = OperatorClient {
            credential_id: read_only.credential_id,
            key: SigningKey::from_seed(obsidian_crypto::SymmetricKey::generate().unwrap()),
            url: PUBLIC_URL.to_owned(),
        };
        assert_eq!(env.get(&wrong_audience, OP_DELETIONS).0, 401);

        let public_url_proof = RequestProof::sign_operator(
            &read_only.key,
            HttpMethod::Get,
            &format!("{PUBLIC_URL}{OP_DELETIONS}"),
            now_secs(),
            random_bytes().unwrap(),
            &[],
            DeviceId(read_only.credential_id),
        )
        .unwrap()
        .to_header();
        assert_eq!(
            env.send_on(
                &env.app,
                Method::GET,
                OP_DELETIONS,
                &[(OPERATOR_PROOF_HEADER, public_url_proof)],
                Vec::new(),
            )
            .0,
            401
        );

        let op_proof_on_sync = RequestProof::sign_operator(
            &owner.key,
            HttpMethod::Get,
            &format!("{PUBLIC_URL}/v1/heads"),
            now_secs(),
            random_bytes().unwrap(),
            &[],
            DeviceId(device.client.state().device().0),
        )
        .unwrap()
        .to_header();
        assert_eq!(heads(&hosted.h, op_proof_on_sync).0, 401);

        let expired_proof = read_only.proof(HttpMethod::Get, OP_DELETIONS, &[], now_secs() - 120);
        assert_eq!(
            env.send_on(
                &env.app,
                Method::GET,
                OP_DELETIONS,
                &[(OPERATOR_PROOF_HEADER, expired_proof)],
                Vec::new(),
            )
            .0,
            401
        );

        let replayed = read_only.proof(HttpMethod::Get, OP_DELETIONS, &[], now_secs());
        assert_eq!(
            env.send_on(
                &env.app,
                Method::GET,
                OP_DELETIONS,
                &[(OPERATOR_PROOF_HEADER, replayed.clone())],
                Vec::new(),
            )
            .0,
            200
        );
        assert_eq!(
            env.send_on(
                &env.second_app,
                Method::GET,
                OP_DELETIONS,
                &[(OPERATOR_PROOF_HEADER, replayed)],
                Vec::new(),
            )
            .0,
            401
        );

        let delete_req = OperatorIdentityDeleteRequest {
            owner_ref: ByteArray::new(sub),
            request_id: ByteArray::new(random_bytes().unwrap()),
        };
        assert_eq!(env.post_cbor(&read_only, OP_DELETE, &delete_req).0, 401);
        assert_eq!(env.get(&write_only, OP_DELETIONS).0, 401);
        assert_eq!(
            env.get(
                &write_only,
                &format!("{OP_BLOCKERS}?owner_ref={}", HEXLOWER.encode(&sub))
            )
            .0,
            401
        );
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM audit_log \
                 WHERE event = 'operator.request.refused' AND device_id = $1",
                &read_only.credential_id
            ),
            1
        );
        assert_eq!(
            hosted.count(
                "SELECT COUNT(*) FROM audit_log \
                 WHERE event = 'operator.request.refused' AND device_id = $1",
                &write_only.credential_id
            ),
            2
        );

        for bad_query in [
            "/operator/v1/identity/deletions?after=01",
            "/operator/v1/identity/deletions?limit=0",
            "/operator/v1/identity/deletions?limit=101",
            "/operator/v1/identity/deletions?extra=1",
            "/operator/v1/identity/blockers",
            "/operator/v1/identity/blockers?owner_ref=ABC",
            "/operator/v1/identity/blockers?owner_ref=00000000000000000000000000000000&extra=1",
        ] {
            assert_eq!(env.get(&read_only, bad_query).0, 400, "{bad_query}");
        }

        hosted
            .h
            .rt
            .block_on(keys::revoke(hosted.db(), read_only.credential_id, false))
            .unwrap();
        assert_eq!(env.get(&read_only, OP_DELETIONS).0, 401);
        hosted.h.rt.block_on(verify_chain(hosted.db())).unwrap();
    });
}

pub(super) fn run_operator_key(db_url: &str, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
        .env_clear()
        .env("OBSIDIAN_DATABASE_URL", db_url)
        .arg("operator-key")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn operator_key_cli_adds_lists_and_revokes_credentials() {
    on_both_operator(|env| {
        let hosted = &env.hosted;
        let db_url = &hosted.h.server.config.database_url;
        let key = SigningKey::generate().unwrap();
        let pub_hex = HEXLOWER.encode(&key.verifying_key().to_bytes());

        let added = run_operator_key(db_url, &["add", "moonstead", &pub_hex, "identity"]);
        assert!(
            added.status.success(),
            "{}",
            String::from_utf8_lossy(&added.stderr)
        );
        let id_hex = String::from_utf8(added.stdout).unwrap().trim().to_owned();
        assert_eq!(id_hex.len(), 32);

        let duplicate = run_operator_key(db_url, &["add", "dup", &pub_hex, "identity"]);
        assert!(!duplicate.status.success());

        let bad_scope = run_operator_key(db_url, &["add", "bad", &pub_hex, "admin"]);
        assert!(!bad_scope.status.success());

        let listed = run_operator_key(db_url, &["list", "--json"]);
        assert!(listed.status.success());
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&listed.stdout).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], id_hex);
        assert_eq!(rows[0]["name"], "moonstead");
        assert_eq!(rows[0]["scope"], "identity");
        assert!(rows[0]["revoked_at"].is_null());

        let revoked = run_operator_key(db_url, &["revoke", &id_hex]);
        assert!(revoked.status.success());
        let revoke_again = run_operator_key(db_url, &["revoke", &id_hex]);
        assert!(!revoke_again.status.success());

        let listed_after = run_operator_key(db_url, &["list", "--json"]);
        let rows_after: Vec<serde_json::Value> =
            serde_json::from_slice(&listed_after.stdout).unwrap();
        assert!(rows_after[0]["revoked_at"].is_number());
        hosted.h.rt.block_on(verify_chain(hosted.db())).unwrap();
    });
}
