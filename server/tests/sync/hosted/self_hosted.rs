use obsidian_server::api::wire::ErrorBody;
use obsidian_sync::AccountIdentity;

use super::*;

fn read(h: &Harness, method: Method, path: &str) -> Reply {
    let sent = h.server.send(method, path, CLIENT_IP, &[], Vec::new());
    h.rt.block_on(sent)
}

fn recovery(h: &Harness, path: &str) -> (u16, SyncErrorCode) {
    let headers = [("content-type", "application/cbor".to_owned())];
    let sent = h
        .server
        .send(Method::POST, path, CLIENT_IP, &headers, vec![0xa0]);
    let reply = h.rt.block_on(sent);
    let error = SyncErrorBody::from_cbor(&reply.body).unwrap().error;
    (reply.status.as_u16(), error)
}

#[test]
fn the_server_says_which_accounts_it_uses() {
    let hosted = Hosted::sqlite();
    let info = ServerInfo::from_cbor(&read(&hosted.h, Method::GET, "/v1/info").body).unwrap();
    assert_eq!(info.identity, AccountIdentity::Hosted);

    let local = Harness::sqlite();
    let body = read(&local, Method::GET, "/v1/info").body;
    let info = ServerInfo::from_cbor(&body).unwrap();
    assert_eq!(info.identity, AccountIdentity::Local);
    assert!(!body.windows(8).any(|window| window == b"identity"));
}

#[test]
fn hosted_recovery_is_refused_with_its_own_error() {
    let release = format!("/v1/recovery/claims/{}/release", "01".repeat(16));
    let hosted = Hosted::sqlite();
    let local = Harness::sqlite();
    for path in ["/v1/recovery/claims", release.as_str()] {
        assert_eq!(
            recovery(&hosted.h, path),
            (
                403,
                SyncErrorCode::Other("hosted-recovery-unavailable".to_owned())
            )
        );
        assert_eq!(recovery(&local, path).0, 400);
    }
}

#[test]
fn a_self_hosted_server_ignores_tickets_and_has_no_hosted_sign_in() {
    let check = |h: &Harness| {
        let unknown = read(h, Method::POST, "/v1/auth/nothing-here");
        let sign_in = h.rt.block_on(h.server.post(
            SIGN_IN,
            CLIENT_IP,
            &HostedSignInRequest {
                token: Issuer::new().sign(&Issuer::new().claims(person(), "enter")),
            },
        ));
        assert_eq!(sign_in.status.as_u16(), 404);
        assert_eq!(
            (sign_in.status, &sign_in.body),
            (unknown.status, &unknown.body)
        );
        assert_eq!(sign_in.decode::<ErrorBody>().error, "not-found");

        let headers = presented(&[7; 32]);
        let ip = next_ip();
        let email = Some("someone@example.com");
        let started = start_sign_up(&h.server, &ip, None, email, &headers);
        let started = h.rt.block_on(started).unwrap();
        let finished =
            h.rt.block_on(h.server.post(REGISTER_FINISH, &ip, &started.finish));
        assert_eq!(finished.status.as_u16(), 201);
        assert!(finished.decode::<RegisterFinishResponse>().ticket.is_none());
        let login = start_log_in(&h.server, &started.account, &ip, &headers);
        let login = h.rt.block_on(login).unwrap();
        h.rt.block_on(finish_log_in(&h.server, &ip, login)).unwrap();
        for table in [
            "SELECT COUNT(*) FROM hosted_links",
            "SELECT COUNT(*) FROM hosted_tickets",
            "SELECT COUNT(*) FROM pending_auth WHERE account_id IS NOT NULL",
        ] {
            let count: i64 =
                h.rt.block_on(sqlx::query_scalar(table).fetch_one(&h.server.state.db))
                    .unwrap();
            assert_eq!(count, 0, "{table}");
        }
    };
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

#[test]
fn a_closed_self_hosted_server_still_refuses_sign_up() {
    let rt = Runtime::new().unwrap();
    let dir = temp_dir();
    let server = rt.block_on(start(config(&dir, sqlite_url(&dir), SignupMode::Closed)));
    let headers = presented(&[7; 32]);
    let started = start_sign_up(&server, CLIENT_IP, None, None, &headers);
    refused(&rt.block_on(started).err().unwrap(), 403, "signup-closed");
}

#[test]
fn self_hosted_servers_never_expose_operator_identity_routes() {
    use axum::body::Body;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use obsidian_server::{OperatorApiConfig, operator_router};
    use tower::ServiceExt;

    let check = |url: String| {
        let rt = Runtime::new().unwrap();
        let dir = temp_dir();
        let mut cfg = config(&dir, url, SignupMode::Open);
        cfg.operator_api = Some(OperatorApiConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            url: OPERATOR_URL.to_owned(),
        });
        let server = rt.block_on(start(cfg));
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 42000));
        let op_app = operator_router(server.state.clone()).layer(MockConnectInfo(peer));
        let send_op = |method: Method, path: &str| {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let response = rt.block_on(op_app.clone().oneshot(request)).unwrap();
            let status = response.status().as_u16();
            let body = rt
                .block_on(response.into_body().collect())
                .unwrap()
                .to_bytes()
                .to_vec();
            (status, body)
        };
        let unknown = send_op(Method::GET, "/operator/v1/nothing-here");
        assert_eq!(unknown.0, 404);
        for (method, path) in [
            (Method::POST, "/operator/v1/identity/delete"),
            (Method::GET, "/operator/v1/identity/deletions"),
            (
                Method::GET,
                "/operator/v1/identity/blockers?owner_ref=01010101010101010101010101010101",
            ),
        ] {
            let op_reply = send_op(method.clone(), path);
            assert_eq!(op_reply, unknown, "{method} {path}");
            let pub_reply = rt.block_on(server.send(method, path, CLIENT_IP, &[], Vec::new()));
            assert_eq!(pub_reply.status.as_u16(), 404);
            assert_eq!(pub_reply.decode::<ErrorBody>().error, "not-found");
        }
    };
    let dir = temp_dir();
    check(sqlite_url(&dir));
    if let Some(url) = Runtime::new().unwrap().block_on(postgres_url()) {
        check(url);
    }
}
