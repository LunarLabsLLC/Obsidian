use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body::{Frame, SizeHint};
use obsidian_sync::{BODY_GRACE_SECS, MIN_BODY_BYTES_PER_SEC};
use tokio::time::{Instant, Sleep, sleep_until};

use crate::api::error::ApiError;

pub const IDLE_LIMIT: Duration = Duration::from_secs(30);
pub const RATE_GRACE: Duration = Duration::from_secs(BODY_GRACE_SECS);
pub const MIN_BYTES_PER_SEC: u64 = MIN_BODY_BYTES_PER_SEC;

struct Pace {
    opened: Instant,
    received: u64,
    deadline: Pin<Box<Sleep>>,
}

impl Pace {
    fn start() -> Self {
        let opened = Instant::now();
        Self {
            opened,
            received: 0,
            deadline: Box::pin(sleep_until(opened + IDLE_LIMIT)),
        }
    }

    fn received(&mut self, bytes: usize) {
        self.received = self.received.saturating_add(bytes as u64);
        let earned = Duration::from_secs(self.received / MIN_BYTES_PER_SEC);
        let idle = Instant::now() + IDLE_LIMIT;
        self.deadline
            .as_mut()
            .reset(idle.min(self.opened + RATE_GRACE + earned));
    }
}

struct PacedBody {
    body: Body,
    pace: Option<Pace>,
    timed_out: Arc<AtomicBool>,
}

impl HttpBody for PacedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = &mut *self;
        let pace = this.pace.get_or_insert_with(Pace::start);
        if let Poll::Ready(read) = Pin::new(&mut this.body).poll_frame(context) {
            if let Some(Ok(frame)) = &read {
                pace.received(frame.data_ref().map_or(0, Bytes::len));
            }
            return Poll::Ready(read);
        }
        ready!(pace.deadline.as_mut().poll(context));
        this.timed_out.store(true, Ordering::Relaxed);
        Poll::Ready(Some(Err(axum::Error::new(std::io::Error::from(
            std::io::ErrorKind::TimedOut,
        )))))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub async fn refuse_slow_bodies(request: Request, next: Next) -> Response {
    let timed_out = Arc::new(AtomicBool::new(false));
    let request = request.map(|body| {
        Body::new(PacedBody {
            body,
            pace: None,
            timed_out: timed_out.clone(),
        })
    });
    let response = next.run(request).await;
    if timed_out.load(Ordering::Relaxed) {
        return ApiError::RequestTimeout.into_response();
    }
    response
}
