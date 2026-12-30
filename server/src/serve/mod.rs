pub mod connections;
pub mod slow_body;
pub mod uploads;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::time::Instant;
use tower::Layer;

use connections::Connections;

pub const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const READ_BUFFER_LEN: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const UNREAD_RESPONSE_LIMIT_MS: u32 = 30_000;
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

pub async fn serve(
    mut listener: TcpListener,
    router: Router,
    connections: Connections,
    shutdown: impl Future<Output = ()>,
) {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(READ_BUFFER_LEN);
    let serving = GracefulShutdown::new();
    let mut next_refusal_log = Instant::now();
    let mut shutdown = pin!(shutdown);
    loop {
        let (stream, peer): (_, SocketAddr) = tokio::select! {
            accepted = Listener::accept(&mut listener) => accepted,
            () = &mut shutdown => break,
        };
        let admitted = match connections.admit(peer.ip()) {
            Ok(admitted) => admitted,
            Err(reason) => {
                if Instant::now() >= next_refusal_log {
                    tracing::warn!(?reason, "refusing connections over the limit");
                    next_refusal_log = Instant::now() + REFUSAL_LOG_INTERVAL;
                }
                continue;
            }
        };
        #[cfg(target_os = "linux")]
        if let Err(error) =
            rustix::net::sockopt::set_tcp_user_timeout(&stream, UNREAD_RESPONSE_LIMIT_MS)
        {
            tracing::debug!(%error, "could not limit unread responses");
        }
        let service = TowerToHyperService::new(Extension(ConnectInfo(peer)).layer(router.clone()));
        let connection = serving.watch(http.serve_connection(TokioIo::new(stream), service));
        tokio::spawn(async move {
            let _admitted = admitted;
            let _ = connection.await;
        });
    }
    drop(listener);
    serving.shutdown().await;
}
