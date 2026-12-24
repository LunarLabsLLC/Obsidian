use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use obsidian_sync::attachment::{
    AttachmentCreateRequest, AttachmentList, AttachmentStatus, part_from_cbor, part_to_cbor,
};
use obsidian_vault::{AttachmentId, sealed_len};

use super::error::SyncFailure;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, require_cbor, require_empty, route_id};
use crate::AppState;
use crate::audit::Event;
use crate::store::blobs::{self, AttachmentError};

impl From<AttachmentError> for SyncFailure {
    fn from(error: AttachmentError) -> Self {
        match error {
            AttachmentError::NotFound => Self::not_found(),
            AttachmentError::Invalid => Self::invalid(),
            AttachmentError::Conflict => Self::conflict(),
            AttachmentError::Maintenance => crate::api::error::ApiError::Maintenance.into(),
            AttachmentError::Quota | AttachmentError::TooMany => Self::quota_exceeded(),
            AttachmentError::PlanFile => Self::plan_limit_attachment_file(),
            AttachmentError::PlanTotal => Self::plan_limit_attachment_total(),
            AttachmentError::PlanUnavailable => Self::busy(),
            AttachmentError::Database(error) => error.into(),
            AttachmentError::Blob(error) => {
                tracing::error!(%error, "attachment storage failed");
                Self::internal()
            }
        }
    }
}

pub(super) async fn admit(
    state: &AppState,
    principal: &SyncPrincipal,
    query: Option<String>,
) -> Result<(), SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    if !state
        .attachment_limiter
        .allow_for(state, principal.account.to_vec())
        .await?
    {
        return Err(SyncFailure::rate_limited());
    }
    Ok(())
}

pub(super) fn part_number(value: &str) -> Result<u64, SyncFailure> {
    if value.is_empty() || value.len() > 8 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(SyncFailure::invalid());
    }
    value.parse().map_err(|_| SyncFailure::invalid())
}

async fn status(
    state: &AppState,
    principal: &SyncPrincipal,
    id: AttachmentId,
) -> Result<AttachmentStatus, SyncFailure> {
    let stored = blobs::lookup(&state.db, principal.account, id)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    Ok(AttachmentStatus {
        id,
        size: stored.size,
        received: stored.received,
    })
}

async fn record(
    state: &AppState,
    principal: &SyncPrincipal,
    event: Event,
) -> Result<(), SyncFailure> {
    let mut ledger = state.ledger().await?;
    ledger
        .append(event, Some(principal.owner), Some(principal.device))
        .await?;
    ledger.commit().await?;
    Ok(())
}

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    crate::instance::require_writable(&state.db).await?;
    require_cbor(&headers)?;
    let request = AttachmentCreateRequest::from_cbor(&body)?;
    if request.size > sealed_len(state.max_attachment_bytes) {
        return Err(SyncFailure::too_large());
    }
    let id = blobs::reserve(&state.db, principal.account, request.size).await?;
    let body = AttachmentStatus {
        id,
        size: request.size,
        received: Vec::new(),
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::CREATED, body))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    require_empty(&body)?;
    let body = AttachmentList {
        attachments: blobs::list(&state.db, principal.account).await?,
    }
    .to_cbor()?;
    Ok(cbor(StatusCode::OK, body))
}

pub async fn read(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    require_empty(&body)?;
    let status = status(&state, &principal, AttachmentId(route_id(&id)?)).await?;
    Ok(cbor(StatusCode::OK, status.to_cbor()?))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    admit(&state, &principal, query).await?;
    crate::instance::require_writable(&state.db).await?;
    require_empty(&body)?;
    let id = AttachmentId(route_id(&id)?);
    blobs::remove(&state.db, &state.blobs, principal.account, id).await?;
    record(&state, &principal, Event::AttachmentDeleted).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn upload(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, part)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    crate::instance::require_writable(&state.db).await?;
    require_cbor(&headers)?;
    let id = AttachmentId(route_id(&id)?);
    let part = part_number(&part)?;
    let bytes = part_from_cbor(&body)?;
    let completed =
        blobs::store_part(&state.db, &state.blobs, principal.account, id, part, bytes).await?;
    if completed {
        record(&state, &principal, Event::AttachmentStored).await?;
    }
    let status = status(&state, &principal, id).await?;
    Ok(cbor(StatusCode::OK, status.to_cbor()?))
}

pub async fn download(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, part)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    admit(&state, &principal, query).await?;
    require_empty(&body)?;
    let id = AttachmentId(route_id(&id)?);
    let bytes = blobs::read_part(
        &state.db,
        &state.blobs,
        principal.account,
        id,
        part_number(&part)?,
    )
    .await?;
    Ok(cbor(StatusCode::OK, part_to_cbor(&bytes)))
}
