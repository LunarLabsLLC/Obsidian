#[path = "../common/mod.rs"]
mod common;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::middleware::from_fn;
use axum::routing::{get, post};
use common::{CLIENT_IP, enrol, log_in, proof, sign_up, sqlite_server};
use http_body::{Frame, SizeHint};
use http_body_util::{BodyExt, Empty};
use obsidian_crypto::SigningKey;
use obsidian_server::api::cbor::MAX_BODY_LEN;
use obsidian_server::api::client_ip::TrustedProxies;
use obsidian_server::api::wire::ErrorBody;
use obsidian_server::auth::pending::Rejected;
use obsidian_server::serve::connections::{
    Admitted, CONNECTIONS_PER_ADDRESS, CONNECTIONS_PER_NETWORK, Connections,
};
use obsidian_server::serve::slow_body::{
    IDLE_LIMIT, MIN_BYTES_PER_SEC, RATE_GRACE, START_GRACE, refuse_slow_bodies,
};
use obsidian_server::serve::uploads::{
    Held, SHARED_UPLOAD_BYTES, UPLOAD_BYTES, UPLOAD_BYTES_PER_DEVICE, Uploads, own_share,
};
use obsidian_server::serve::{HEADER_TIMEOUT, serve};
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::cbor::decode_canonical;
use obsidian_sync::{
    HANDLING_GRACE_SECS, HttpMethod, MAX_COMMIT_REQUEST_LEN, MAX_DEVICES_PER_ACCOUNT,
    MAX_EPOCH_REQUEST_LEN, PROOF_CLOCK_WINDOW_SECS, latest_landing_secs,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio::task::yield_now;
use tokio::time::{Instant, Sleep, sleep, timeout};
use tower::ServiceExt;

const GIVE_UP: Duration = Duration::from_secs(3600);

struct Trickle {
    chunk: usize,
    every: Duration,
    left: usize,
    next: Pin<Box<Sleep>>,
}

impl Trickle {
    fn new(total: usize, chunk: usize, every: Duration) -> Self {
        Self {
            chunk,
            every,
            left: total,
            next: Box::pin(sleep(Duration::ZERO)),
        }
    }
}

impl HttpBody for Trickle {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        ready!(self.next.as_mut().poll(context));
        let sent = self.chunk.min(self.left);
        self.left -= sent;
        let next = Instant::now() + self.every;
        self.next.as_mut().reset(next);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![7; sent])))))
    }
}

async fn upload<B>(body: B) -> (StatusCode, Duration)
where
    B: HttpBody<Data = Bytes, Error = std::convert::Infallible> + Send + 'static,
{
    let app = Router::new()
        .route(
            "/",
            post(async |body: Body| match to_bytes(body, usize::MAX).await {
                Ok(_) => StatusCode::OK,
                Err(_) => StatusCode::PAYLOAD_TOO_LARGE,
            }),
        )
        .layer(from_fn(refuse_slow_bodies));
    let began = Instant::now();
    let request = Request::post("/").body(Body::new(body)).unwrap();
    let status = app.oneshot(request).await.unwrap().status();
    (status, began.elapsed())
}

#[tokio::test(start_paused = true)]
async fn a_body_that_never_starts_is_refused_after_the_start_grace() {
    let silent = Empty::new().with_trailers(std::future::pending());
    let (status, took) = upload(silent).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    let late = START_GRACE + Duration::from_secs(1);
    assert!(took >= START_GRACE && took < late, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_small_body_on_a_slow_link_finishes() {
    let body = Trickle::new(MAX_BODY_LEN, 1200, Duration::from_secs(1));
    let (status, took) = upload(body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(took > Duration::from_secs(50), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_body_that_stops_arriving_is_refused_after_the_idle_limit() {
    let gap = IDLE_LIMIT + Duration::from_secs(1);
    let (status, took) = upload(Trickle::new(2 << 16, 1 << 16, gap)).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert!(took >= IDLE_LIMIT && took < gap, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_body_that_arrives_byte_by_byte_is_refused_after_the_start_grace() {
    let (status, took) = upload(Trickle::new(1000, 1, Duration::from_secs(7))).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert!(
        took >= START_GRACE && took < START_GRACE + Duration::from_secs(1),
        "{took:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_body_at_half_the_minimum_rate_is_refused_after_twice_the_grace_period() {
    let half = MIN_BYTES_PER_SEC as usize / 2;
    let body = Trickle::new(MAX_EPOCH_REQUEST_LEN, half, Duration::from_secs(1));
    let (status, took) = upload(body).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    assert!(
        took.abs_diff(RATE_GRACE * 2) <= Duration::from_secs(2),
        "{took:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_largest_body_finishes_at_the_minimum_rate() {
    let rate = MIN_BYTES_PER_SEC as usize;
    let body = Trickle::new(MAX_EPOCH_REQUEST_LEN, rate, Duration::from_secs(1));
    let (status, took) = upload(body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(took > Duration::from_secs(1000), "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn the_slowest_accepted_body_ends_before_its_request_counts_as_lost() {
    let rate = MIN_BYTES_PER_SEC as usize;
    for size in [MAX_COMMIT_REQUEST_LEN, MAX_KEY_CHANGE_REQUEST_LEN] {
        let seconds = size.div_ceil(rate) as u32;
        let longest = RATE_GRACE + Duration::from_secs(seconds.into());
        let known = 2 * PROOF_CLOCK_WINDOW_SECS + HANDLING_GRACE_SECS;
        let allowed = Duration::from_secs(latest_landing_secs(size) - known);
        let slowest = (longest - Duration::from_secs(1)) / (seconds + 1);
        let (status, took) = upload(Trickle::new(size, rate, slowest)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(took <= allowed && took.abs_diff(allowed) < Duration::from_secs(5));
        let slower = (longest + Duration::from_secs(3)) / seconds;
        let (status, took) = upload(Trickle::new(size, rate, slower)).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert!(took <= allowed, "{took:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_upload_with_pauses_shorter_than_the_idle_limit_finishes() {
    let pause = IDLE_LIMIT - Duration::from_secs(1);
    let (status, _) = upload(Trickle::new(1 << 20, 1 << 19, pause)).await;
    assert_eq!(status, StatusCode::OK);
}

struct Buffer(Vec<u8>, #[expect(dead_code)] Arc<()>);

impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

struct Crumbs {
    left: usize,
    alive: Arc<()>,
    most: usize,
    told: Option<oneshot::Sender<usize>>,
}

impl HttpBody for Crumbs {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.most = self.most.max(Arc::strong_count(&self.alive) - 1);
        if self.left == 0 {
            let most = self.most;
            self.told.take().unwrap().send(most).unwrap();
            return Poll::Ready(None);
        }
        self.left -= 1;
        let buffer = Buffer(vec![self.left as u8; 8192], self.alive.clone());
        let crumb = Bytes::from_owner(buffer).slice(..1);
        Poll::Ready(Some(Ok(Frame::data(crumb))))
    }
}

#[tokio::test]
async fn a_body_in_small_pieces_does_not_keep_the_buffers_it_arrived_in() {
    let app = Router::new()
        .route("/", post(async |body: Body| body))
        .layer(from_fn(refuse_slow_bodies));
    let (told, most) = oneshot::channel();
    let sent = 100_000;
    let body = Crumbs {
        left: sent,
        alive: Arc::new(()),
        most: 0,
        told: Some(told),
    };
    let request = Request::post("/").body(Body::new(body)).unwrap();
    let mut body = app.oneshot(request).await.unwrap().into_body();
    let mut pieces = Vec::new();
    while let Some(frame) = body.frame().await {
        pieces.push(frame.unwrap().into_data().unwrap());
    }
    let expected: Vec<u8> = (0..sent).rev().map(|left| left as u8).collect();
    assert_eq!(pieces.concat(), expected);
    assert!(pieces.len() <= 2, "{}", pieces.len());
    assert!(most.await.unwrap() <= 1);
}

struct Sized(u64);

impl HttpBody for Sized {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Poll::Pending
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0)
    }
}

fn take(uploads: &Uploads, owner: u8, bytes: u64) -> Result<Option<Held>, Rejected> {
    uploads.hold((vec![owner], vec![]), 60, &Body::new(Sized(bytes)), 100)
}

#[test]
fn owners_that_hold_many_bytes_leave_room_for_the_others() {
    let uploads = Uploads::new(100, 60, 0);
    let first = take(&uploads, 1, 50).unwrap();
    assert_eq!(take(&uploads, 1, 1).err(), Some(Rejected::Crowded));
    assert!(take(&uploads, 1, 0).unwrap().is_none());
    let second = take(&uploads, 2, 25).unwrap();
    assert_eq!(take(&uploads, 2, 1).err(), Some(Rejected::Crowded));
    let third = take(&uploads, 3, 12).unwrap();
    assert!(first.is_some() && second.is_some() && third.is_some());
    assert!(take(&uploads, 4, 13).unwrap().is_some());
    drop((first, second));
    assert!(take(&uploads, 1, 40).unwrap().is_some());
}

#[test]
fn every_device_keeps_a_share_that_the_others_cannot_take() {
    for devices in 1..=MAX_DEVICES_PER_ACCOUNT {
        let uploads = Uploads::new(UPLOAD_BYTES, UPLOAD_BYTES_PER_DEVICE, SHARED_UPLOAD_BYTES);
        let share = own_share(devices);
        let hold = |device: usize, bytes: usize| {
            let sender = (vec![1], vec![device as u8]);
            uploads.hold(sender, share, &Body::new(Sized(bytes as u64)), bytes)
        };
        let mut held = Vec::new();
        for device in 1..devices {
            for bytes in (0..25).rev().map(|bit| 1 << bit) {
                while let Ok(upload) = hold(device, bytes) {
                    held.push(upload);
                }
            }
            assert_eq!(hold(device, 1).err(), Some(Rejected::OverQuota));
        }
        assert!(share >= MAX_COMMIT_REQUEST_LEN);
        assert!(devices > 6 || share == MAX_KEY_CHANGE_REQUEST_LEN);
        assert!(hold(0, share).is_ok(), "{devices} devices");
    }
}

#[tokio::test]
async fn every_route_that_reads_a_body_refuses_one_that_stalls() {
    let server = sqlite_server().await;
    let account = sign_up(&server, CLIENT_IP).await;
    let session = log_in(&server, &account, CLIENT_IP).await;
    let key = SigningKey::generate().unwrap();
    let device = enrol(&server, &account, &session, &key).await;
    let id = "01".repeat(16);
    for (method, path, signed) in [
        ("POST", "/v1/auth/opaque/register/start", None),
        ("POST", "/v1/auth/opaque/register/finish", None),
        ("POST", "/v1/auth/opaque/login/start", None),
        ("POST", "/v1/auth/opaque/login/finish", None),
        ("POST", "/v1/auth/opaque/change/start", None),
        ("POST", "/v1/auth/opaque/change/finish", None),
        ("POST", "/v1/auth/devices", None),
        ("GET", &format!("/v1/mailboxes/{id}"), None),
        ("POST", &format!("/v1/pairing/reveals/{id}"), None),
        ("POST", "/v1/recovery/claims", None),
        ("POST", &format!("/v1/recovery/claims/{id}/release"), None),
        ("GET", "/v1/devices", Some(HttpMethod::Get)),
        ("POST", "/v1/accounts", Some(HttpMethod::Post)),
    ] {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-forwarded-for", CLIENT_IP)
            .header("content-type", "application/cbor");
        if let Some(method) = signed {
            let now = common::now_secs();
            request = request.header(
                "obsidian-proof",
                proof(&key, account.id, device, method, path, b"", now),
            );
        }
        let stalled = Empty::<Bytes>::new().with_trailers(async {
            tokio::time::pause();
            std::future::pending().await
        });
        let request = request.body(Body::new(stalled)).unwrap();
        let response = timeout(GIVE_UP, server.app.clone().oneshot(request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::REQUEST_TIMEOUT,
            "{method} {path}"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: ErrorBody = decode_canonical(&body, body.len()).unwrap();
        assert_eq!(body.error, "request-timeout");
        tokio::time::resume();
    }
}

fn untrusting() -> Connections {
    Connections::new(TrustedProxies::default(), 10)
}

async fn listen(
    router: Router,
    connections: Connections,
) -> (SocketAddr, oneshot::Sender<()>, impl Future<Output = ()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let server = tokio::spawn(serve(listener, router, connections, async {
        stopped.await.unwrap();
    }));
    (address, stop, async { server.await.unwrap() })
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_never_finishes_its_headers_is_closed() {
    let (address, _stop, _server) =
        listen(Router::new().route("/", get(|| async {})), untrusting()).await;
    for sent in [
        "",
        "GET / HTTP/1.1\r\nhost:",
        "GET / HTTP/1.1\r\nhost: x\r\n\r\n",
    ] {
        let mut client = TcpStream::connect(address).await.unwrap();
        let began = Instant::now();
        let real_began = std::time::Instant::now();
        client.write_all(sent.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        loop {
            match timeout(GIVE_UP, client.read_to_end(&mut answer)).await {
                Ok(Ok(_)) => break,
                Ok(Err(error)) => panic!("{error}"),
                Err(_) => continue,
            }
        }
        assert!(began.elapsed() >= HEADER_TIMEOUT, "{sent:?}");
        assert!(real_began.elapsed() < Duration::from_secs(120), "{sent:?}");
        assert_eq!(
            answer.starts_with(b"HTTP/1.1 200"),
            sent.ends_with("\r\n\r\n")
        );
    }
}

#[tokio::test]
async fn a_connection_does_not_buffer_more_than_a_generous_header() {
    let router = Router::new().route("/", get(|| async {}));
    let (address, _stop, _server) = listen(router, untrusting()).await;
    for (header, status) in [(32 * 1024, "200"), (256 * 1024, "431")] {
        let mut client = TcpStream::connect(address).await.unwrap();
        let request = format!(
            "GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\nx: {}\r\n\r\n",
            "7".repeat(header)
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = [0; 12];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, format!("HTTP/1.1 {status}").as_bytes());
    }
}

#[tokio::test]
async fn a_request_in_progress_is_answered_before_the_server_stops() {
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
    let (entered, mut working) = tokio::sync::mpsc::channel(1);
    let finish = Arc::new(Notify::new());
    let finishing = Arc::clone(&finish);
    let router = Router::new().route(
        "/",
        get(async move |ConnectInfo(peer): ConnectInfo<SocketAddr>| {
            entered.send(()).await.unwrap();
            finishing.notified().await;
            peer.to_string()
        }),
    );
    let (address, stop, server) = listen(router, untrusting()).await;
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(REQUEST).await.unwrap();
    working.recv().await.unwrap();
    stop.send(()).unwrap();
    yield_now().await;
    let late = async {
        let mut late = TcpStream::connect(address).await?;
        late.write_all(REQUEST).await?;
        late.read(&mut [0]).await
    };
    tokio::select! {
        ended = timeout(Duration::from_secs(10), late) => {
            assert!(ended.is_ok(), "the port stayed open while the server was stopping");
        }
        _ = working.recv() => panic!("a request was taken while the server was stopping"),
    }
    finish.notify_one();
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with(&client.local_addr().unwrap().to_string()));
    server.await;
    assert_eq!(working.recv().await, None);
}

fn hold(connections: &Connections, peer: &str, count: usize) -> Vec<Option<Admitted>> {
    let peer = peer.parse().unwrap();
    (0..count)
        .map(|_| connections.admit(peer).unwrap())
        .collect()
}

fn refusal(connections: &Connections, peer: &str) -> Option<Rejected> {
    connections.admit(peer.parse().unwrap()).err()
}

#[test]
fn one_address_cannot_take_the_connections_of_another() {
    let connections = Connections::new(TrustedProxies::default(), 10_000);
    let mut held = hold(&connections, "198.51.100.7", CONNECTIONS_PER_ADDRESS);
    let over = Some(Rejected::OverQuota);
    assert_eq!(refusal(&connections, "198.51.100.7"), over);
    assert_eq!(refusal(&connections, "::ffff:198.51.100.7"), over);
    assert_eq!(refusal(&connections, "198.51.100.8"), None);
    held.pop();
    assert_eq!(refusal(&connections, "198.51.100.7"), None);
}

#[test]
fn addresses_of_one_ipv6_network_share_a_limit() {
    let connections = Connections::new(TrustedProxies::default(), 10_000);
    let held: Vec<_> = (0..CONNECTIONS_PER_NETWORK / CONNECTIONS_PER_ADDRESS)
        .map(|subnet| {
            let peer = format!("2001:db8:1:{subnet:x}::1");
            let held = hold(&connections, &peer, CONNECTIONS_PER_ADDRESS);
            assert_eq!(
                refusal(&connections, &format!("2001:db8:1:{subnet:x}::2")),
                Some(Rejected::OverQuota)
            );
            held
        })
        .collect();
    assert_eq!(
        refusal(&connections, "2001:db8:1:ffff::1"),
        Some(Rejected::OverQuota)
    );
    assert_eq!(refusal(&connections, "2001:db8:2::1"), None);
    drop(held);
    assert_eq!(refusal(&connections, "2001:db8:1:ffff::1"), None);
}

#[test]
fn the_users_of_a_trusted_proxy_are_not_counted_as_one_address() {
    let proxies = TrustedProxies::parse("172.30.90.10").unwrap();
    let connections = Connections::new(proxies, 2 * CONNECTIONS_PER_NETWORK);
    let _held = hold(&connections, "172.30.90.10", 2 * CONNECTIONS_PER_NETWORK);
    assert_eq!(refusal(&connections, "172.30.90.10"), Some(Rejected::Full));
}

#[test]
fn a_full_server_still_takes_local_health_checks() {
    let connections = Connections::new(TrustedProxies::default(), 2);
    let _held = hold(&connections, "198.51.100.7", 2);
    assert_eq!(refusal(&connections, "203.0.113.9"), Some(Rejected::Full));
    for local in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        assert_eq!(refusal(&connections, local), None);
    }
}

#[tokio::test]
async fn a_closed_connection_makes_room_for_the_next() {
    let proxies = TrustedProxies::parse("127.0.0.1").unwrap();
    let router = Router::new().route("/", get(|| async {}));
    let (address, _stop, _server) = listen(router, Connections::new(proxies, 1)).await;
    let request = async |client: &mut TcpStream| {
        let mut status = [0; 12];
        let _ = client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await;
        client.read_exact(&mut status).await.map(|_| status)
    };
    let mut first = TcpStream::connect(address).await.unwrap();
    assert_eq!(&request(&mut first).await.unwrap(), b"HTTP/1.1 200");
    let mut refused = TcpStream::connect(address).await.unwrap();
    assert!(request(&mut refused).await.is_err());
    drop(first);
    let reconnected = async {
        loop {
            let mut next = TcpStream::connect(address).await.unwrap();
            if request(&mut next).await.is_ok() {
                break;
            }
        }
    };
    timeout(Duration::from_secs(10), reconnected).await.unwrap();
}

#[tokio::test]
async fn healthcheck_checks_healthz_maps_unspecified_bind_and_reports_failures() {
    let proxies = TrustedProxies::parse("127.0.0.1").unwrap();
    let ok_router = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
    let (ok_addr, _ok_stop, _ok_server) =
        listen(ok_router, Connections::new(proxies.clone(), 8)).await;

    let run_healthcheck = |listen_addr: String| {
        std::process::Command::new(env!("CARGO_BIN_EXE_obsidian-server"))
            .env_clear()
            .env("OBSIDIAN_PUBLIC_URL", common::PUBLIC_URL)
            .env("OBSIDIAN_DATABASE_URL", "sqlite::memory:")
            .env("OBSIDIAN_OPAQUE_SETUP_FILE", "/tmp/unused-setup.bin")
            .env("OBSIDIAN_LISTEN", listen_addr)
            .arg("healthcheck")
            .output()
            .unwrap()
    };

    let ok_out = tokio::task::spawn_blocking(move || run_healthcheck(ok_addr.to_string()))
        .await
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(ok_out.stdout.is_empty());

    let unspec_addr = format!("0.0.0.0:{}", ok_addr.port());
    let unspec_out = tokio::task::spawn_blocking(move || run_healthcheck(unspec_addr))
        .await
        .unwrap();
    assert!(
        unspec_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&unspec_out.stderr)
    );

    let fail_router = Router::new().route(
        "/healthz",
        get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    );
    let (fail_addr, _fail_stop, _fail_server) =
        listen(fail_router, Connections::new(proxies, 8)).await;
    let fail_out = tokio::task::spawn_blocking(move || run_healthcheck(fail_addr.to_string()))
        .await
        .unwrap();
    assert!(!fail_out.status.success());
    let fail_err = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        fail_err.contains("unhealthy: HTTP/1.1 503"),
        "unexpected stderr: {fail_err}"
    );

    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let closed_out = tokio::task::spawn_blocking(move || run_healthcheck(closed_addr.to_string()))
        .await
        .unwrap();
    assert!(!closed_out.status.success());
    assert!(String::from_utf8_lossy(&closed_out.stderr).contains("unhealthy:"));
}
