use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::Response;
use obsidian_sync::cbor::encode;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::audit::Event;
use crate::state::now_secs;
use crate::store::aliases::{self, AliasState, CreateError};
use crate::store::begin_write;
use crate::sync::error::SyncFailure;
use crate::sync::proof::SyncPrincipal;
use crate::sync::receipt::{cbor, require_empty, route_id};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasView {
    pub id: String,
    pub address: String,
    pub working: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge_at: Option<u64>,
    pub created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasList {
    pub aliases: Vec<AliasView>,
}

impl AliasView {
    fn from_state(state: AliasState) -> Self {
        Self {
            id: data_encoding::HEXLOWER.encode(&state.alias.id),
            address: state.alias.address,
            working: state.working,
            purge_at: state.purge_at,
            created_at: state.alias.created_at,
        }
    }
}

impl From<CreateError> for SyncFailure {
    fn from(error: CreateError) -> Self {
        match error {
            CreateError::PlanLimit => Self::plan_limit_aliases(),
            CreateError::Unavailable => Self::busy(),
            CreateError::Conflict => Self::conflict(),
            CreateError::Database(error) => error.into(),
        }
    }
}

fn no_query(query: Option<String>) -> Result<(), SyncFailure> {
    if query.is_some() {
        Err(SyncFailure::invalid())
    } else {
        Ok(())
    }
}

pub async fn list(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    no_query(query)?;
    require_empty(&body)?;
    let now = now_secs();
    let mut tx = begin_write(&state.db).await?;
    let aliases = aliases::states(&mut tx, principal.owner, now)
        .await?
        .into_iter()
        .map(AliasView::from_state)
        .collect();
    tx.commit().await?;
    Ok(cbor(StatusCode::OK, encode(&AliasList { aliases })))
}

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    no_query(query)?;
    require_empty(&body)?;
    let domain = state
        .alias_domain
        .as_deref()
        .ok_or_else(SyncFailure::unsupported)?;
    let now = now_secs();
    let mut ledger = state.writable_ledger().await?;
    let created = aliases::create(&mut ledger.tx, principal.owner, domain, now).await?;
    ledger
        .append(
            Event::AliasCreated,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(
        StatusCode::CREATED,
        encode(&AliasView::from_state(created)),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    no_query(query)?;
    require_empty(&body)?;
    let id = route_id(&id)?;
    let now = now_secs();
    let mut ledger = state.writable_ledger().await?;
    if !aliases::release(&mut ledger.tx, principal.owner, id, now).await? {
        return Err(SyncFailure::not_found());
    }
    ledger
        .append(
            Event::AliasDeleted,
            Some(principal.owner),
            Some(principal.device),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
