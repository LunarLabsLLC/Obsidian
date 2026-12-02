#[path = "../common/mod.rs"]
mod common;

use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use common::{CLIENT_IP, sqlite_server};
use obsidian_server::api::client_ip::TrustedProxies;

fn forwarded(values: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

#[test]
fn forwarded_addresses_count_only_from_trusted_proxies() {
    let none = TrustedProxies::parse("none").unwrap();
    let headers = forwarded(&["203.0.113.9"]);
    assert_eq!(none.client_ip(ip("10.0.0.2"), &headers), ip("10.0.0.2"));

    let proxies = TrustedProxies::parse("10.0.0.0/8, 127.0.0.1, fd00::/8").unwrap();
    assert_eq!(
        proxies.client_ip(
            ip("10.0.0.2"),
            &forwarded(&["198.51.100.1, 203.0.113.9, 10.1.1.1"])
        ),
        ip("203.0.113.9")
    );
    assert_eq!(
        proxies.client_ip(ip("10.0.0.2"), &forwarded(&["203.0.113.9", "10.1.1.1"])),
        ip("203.0.113.9")
    );
    assert_eq!(
        proxies.client_ip(ip("192.0.2.4"), &forwarded(&["203.0.113.9"])),
        ip("192.0.2.4")
    );
    assert_eq!(
        proxies.client_ip(ip("::ffff:10.0.0.2"), &forwarded(&["203.0.113.9"])),
        ip("203.0.113.9")
    );
    assert_eq!(
        proxies.client_ip(ip("fd00::1"), &forwarded(&["not-an-address, 10.2.2.2"])),
        ip("10.2.2.2")
    );
    assert_eq!(
        proxies.client_ip(ip("10.0.0.2"), &HeaderMap::new()),
        ip("10.0.0.2")
    );
}

#[test]
fn malformed_proxy_lists_are_refused() {
    for value in [
        "",
        "10.0.0.0/33",
        "::/129",
        "proxy",
        "10.0.0.0/8,",
        "10.0.0.0/x",
    ] {
        assert_eq!(TrustedProxies::parse(value), None, "{value:?}");
    }
}

#[tokio::test]
async fn probes_and_errors_have_fixed_shapes() {
    let server = sqlite_server().await;
    for path in ["/healthz", "/readyz"] {
        let reply = server
            .send(Method::GET, path, CLIENT_IP, &[], Vec::new())
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body, b"ok");
    }
    let missing = server
        .send(Method::GET, "/v1/nothing", CLIENT_IP, &[], Vec::new())
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error(), "not-found");

    let json = server
        .send(
            Method::POST,
            "/v1/auth/opaque/login/start",
            CLIENT_IP,
            &[("content-type", "application/json".to_owned())],
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let not_canonical = server
        .send(
            Method::POST,
            "/v1/auth/opaque/login/start",
            CLIENT_IP,
            &[("content-type", "application/cbor".to_owned())],
            vec![
                0xa2, 0x67, b'r', b'e', b'q', b'u', b'e', b's', b't', 0x40, 0x67, b'a', b'c', b'c',
                b'o', b'u', b'n', b't', 0x40,
            ],
        )
        .await;
    assert_eq!(not_canonical.status, StatusCode::BAD_REQUEST);
    assert_eq!(not_canonical.error(), "malformed");
}
