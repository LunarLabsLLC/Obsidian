use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use axum::body::{Body, HttpBody};
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;
use obsidian_sync::{MAX_COMMIT_REQUEST_LEN, MAX_DEVICES_PER_ACCOUNT};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::connections::CONNECTIONS_PER_ADDRESS;
use crate::AppState;
use crate::api::cbor::MAX_BODY_LEN;
use crate::api::client_ip::{ClientIp, source_key};
use crate::api::error::ApiError;
use crate::auth::pending::Rejected;
use crate::sync::error::SyncFailure;

pub const UPLOAD_BYTES: usize = 256 * 1024 * 1024;
pub const UPLOAD_BYTES_PER_ACCOUNT: usize =
    MAX_DEVICES_PER_ACCOUNT * MAX_COMMIT_REQUEST_LEN + MAX_KEY_CHANGE_REQUEST_LEN;
pub const OPEN_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
pub const OPEN_UPLOAD_BYTES_PER_SOURCE: usize = CONNECTIONS_PER_ADDRESS * MAX_BODY_LEN;
const IPV6_NETWORK_LEN: usize = 6;

pub struct Uploads {
    room: Arc<Semaphore>,
    per_owner: usize,
    owners: Mutex<HashMap<Vec<u8>, Weak<Semaphore>>>,
}

pub struct Held {
    _room: OwnedSemaphorePermit,
    _owner: OwnedSemaphorePermit,
}

impl Uploads {
    pub fn new(total: usize, per_owner: usize) -> Self {
        Self {
            room: Arc::new(Semaphore::new(total)),
            per_owner,
            owners: Mutex::default(),
        }
    }

    pub fn hold(
        &self,
        owner: Vec<u8>,
        body: &Body,
        limit: usize,
    ) -> Result<Option<Held>, Rejected> {
        let declared = body.size_hint().upper().unwrap_or(u64::MAX);
        let bytes = usize::try_from(declared).unwrap_or(limit).min(limit);
        if bytes == 0 {
            return Ok(None);
        }
        let permits = u32::try_from(bytes).map_err(|_| Rejected::OverQuota)?;
        let mut owners = self.owners.lock().unwrap_or_else(PoisonError::into_inner);
        owners.retain(|_, held| held.strong_count() > 0);
        let held = owners
            .get(&owner)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| Arc::new(Semaphore::new(self.per_owner)));
        if self.per_owner - held.available_permits() + bytes > self.room.available_permits() {
            return Err(Rejected::Crowded);
        }
        owners.insert(owner, Arc::downgrade(&held));
        Ok(Some(Held {
            _owner: held
                .try_acquire_many_owned(permits)
                .map_err(|_| Rejected::OverQuota)?,
            _room: self
                .room
                .clone()
                .try_acquire_many_owned(permits)
                .map_err(|_| Rejected::Full)?,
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
        .hold(source, request.body(), MAX_BODY_LEN)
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
