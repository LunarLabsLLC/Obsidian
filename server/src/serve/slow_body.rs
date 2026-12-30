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
pub const START_GRACE: Duration = Duration::from_secs(10);
pub const MIN_BYTES_PER_SEC_FROM_START: u64 = 1024;
const PIECE_LEN: usize = 64 * 1024;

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
            deadline: Box::pin(sleep_until(opened + START_GRACE)),
        }
    }

    fn received(&mut self, bytes: usize) {
        self.received = self.received.saturating_add(bytes as u64);
        let until = |grace, rate| self.opened + grace + Duration::from_secs(self.received / rate);
        let deadline = (Instant::now() + IDLE_LIMIT)
            .min(until(START_GRACE, MIN_BYTES_PER_SEC_FROM_START))
            .min(until(RATE_GRACE, MIN_BYTES_PER_SEC));
        self.deadline.as_mut().reset(deadline);
    }
}

struct PacedBody {
    body: Body,
    pace: Option<Pace>,
    piece: Vec<u8>,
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
        while let Poll::Ready(read) = Pin::new(&mut this.body).poll_frame(context) {
            match read.transpose()? {
                Some(frame) => {
                    let data = frame.into_data().unwrap_or_default();
                    pace.received(data.len());
                    this.piece.extend_from_slice(&data);
                    if this.piece.len() < PIECE_LEN {
                        continue;
                    }
                }
                None if this.piece.is_empty() => return Poll::Ready(None),
                None => this.body = Body::empty(),
            }
            let piece = std::mem::take(&mut this.piece).into_boxed_slice();
            return Poll::Ready(Some(Ok(Frame::data(piece.into()))));
        }
        ready!(pace.deadline.as_mut().poll(context));
        this.timed_out.store(true, Ordering::Relaxed);
        Poll::Ready(Some(Err(axum::Error::new(std::io::Error::from(
            std::io::ErrorKind::TimedOut,
        )))))
    }

    fn is_end_stream(&self) -> bool {
        self.piece.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.piece.is_empty() {
            self.body.size_hint()
        } else {
            SizeHint::default()
        }
    }
}

pub async fn refuse_slow_bodies(request: Request, next: Next) -> Response {
    let timed_out = Arc::new(AtomicBool::new(false));
    let request = request.map(|body| {
        Body::new(PacedBody {
            body,
            pace: None,
            piece: Vec::new(),
            timed_out: timed_out.clone(),
        })
    });
    let response = next.run(request).await;
    if timed_out.load(Ordering::Relaxed) {
        return ApiError::RequestTimeout.into_response();
    }
    response
}
