use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, HttpBody};
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{MAX_COMMIT_REQUEST_LEN, MAX_DEVICES_PER_ACCOUNT};

use super::connections::CONNECTIONS_PER_ADDRESS;
use crate::AppState;
use crate::api::cbor::MAX_BODY_LEN;
use crate::api::client_ip::{ClientIp, source_key};
use crate::api::error::ApiError;
use crate::auth::pending::Rejected;
use crate::sync::error::SyncFailure;

pub const UPLOAD_BYTES: usize = 256 * 1024 * 1024;
pub const UPLOAD_BYTES_PER_DEVICE: usize = MAX_KEY_CHANGE_REQUEST_LEN + 2 * MAX_COMMIT_REQUEST_LEN;
pub const SHARED_UPLOAD_BYTES: usize = MAX_KEY_CHANGE_REQUEST_LEN;
pub const SMALL_UPLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const OPEN_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
pub const OPEN_UPLOAD_BYTES_PER_SOURCE: usize = CONNECTIONS_PER_ADDRESS * MAX_BODY_LEN;
const IPV6_NETWORK_LEN: usize = 6;

pub fn own_share(devices: usize) -> usize {
    let equal = MAX_DEVICES_PER_ACCOUNT * MAX_COMMIT_REQUEST_LEN / devices.max(1);
    equal.min(MAX_KEY_CHANGE_REQUEST_LEN)
}

struct Sender {
    held: usize,
    share: usize,
}

impl Sender {
    fn beyond(&self, share: usize) -> usize {
        self.held.saturating_sub(self.share.min(share))
    }
}

#[derive(Default)]
struct Room {
    held: usize,
    owners: HashMap<Vec<u8>, HashMap<Vec<u8>, Sender>>,
}

pub struct Uploads {
    total: usize,
    per_sender: usize,
    shared: usize,
    room: Arc<Mutex<Room>>,
}

pub struct Held {
    room: Arc<Mutex<Room>>,
    owner: Vec<u8>,
    sender: Vec<u8>,
    bytes: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut room = self.room.lock().unwrap_or_else(PoisonError::into_inner);
        room.held -= self.bytes;
        let Some(senders) = room.owners.get_mut(&self.owner) else {
            return;
        };
        if let Some(sender) = senders.get_mut(&self.sender) {
            sender.held -= self.bytes;
        }
        senders.retain(|_, sender| sender.held > 0);
        if senders.is_empty() {
            room.owners.remove(&self.owner);
        }
    }
}

impl Uploads {
    pub fn new(total: usize, per_sender: usize, shared: usize) -> Self {
        Self {
            total,
            per_sender,
            shared,
            room: Arc::default(),
        }
    }

    pub fn hold(
        &self,
        (owner, sender): (Vec<u8>, Vec<u8>),
        share: usize,
        body: &Body,
        limit: usize,
    ) -> Result<Option<Held>, Rejected> {
        let declared = body.size_hint().upper().unwrap_or(u64::MAX);
        let bytes = usize::try_from(declared).unwrap_or(limit).min(limit);
        if bytes == 0 {
            return Ok(None);
        }
        let mut room = self.room.lock().unwrap_or_else(PoisonError::into_inner);
        let mut mine = Sender { held: bytes, share };
        let (mut held, mut shared) = (bytes, 0);
        for (other, one) in room.owners.get(&owner).into_iter().flatten() {
            held += one.held;
            if *other == sender {
                mine.held += one.held;
            } else {
                shared += one.beyond(share);
            }
        }
        let beyond = mine.beyond(share);
        if mine.held > self.per_sender || beyond > 0 && shared + beyond > self.shared {
            return Err(Rejected::OverQuota);
        }
        if held > self.total - room.held {
            return Err(Rejected::Crowded);
        }
        let senders = room.owners.entry(owner.clone()).or_default();
        senders.insert(sender.clone(), mine);
        room.held += bytes;
        Ok(Some(Held {
            room: self.room.clone(),
            owner,
            sender,
            bytes,
        }))
    }
}

pub async fn hold_open_upload(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let mut source = source_key(ip);
    source.truncate(IPV6_NETWORK_LEN);
    let _held = state
        .open_uploads
        .hold(
            (source, Vec::new()),
            OPEN_UPLOAD_BYTES_PER_SOURCE,
            request.body(),
            MAX_BODY_LEN,
        )
        .map_err(|_| ApiError::Busy)?;
    Ok(next.run(request).await)
}

pub async fn hold_open_sync_upload(
    state: State<AppState>,
    ip: ClientIp,
    request: Request,
    next: Next,
) -> Result<Response, SyncFailure> {
    Ok(hold_open_upload(state, ip, request, next).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finished_uploads_leave_no_entries_behind() {
        let uploads = Uploads::new(100, 100, 0);
        let hold = |owner, sender| {
            let sender = (vec![owner], vec![sender]);
            uploads.hold(sender, 100, &Body::from("7"), 1).unwrap()
        };
        let entries = || {
            let room = uploads.room.lock().unwrap();
            let senders = room.owners.values().map(HashMap::len).sum::<usize>();
            (room.held, room.owners.len(), senders)
        };
        let (first, second, other) = (hold(1, 1), hold(1, 2), hold(2, 1));
        assert_eq!(entries(), (3, 2, 3));
        drop(first);
        assert_eq!(entries(), (2, 2, 2));
        drop(second);
        assert_eq!(entries(), (1, 1, 1));
        drop(other);
        assert_eq!(entries(), (0, 0, 0));
    }
}
