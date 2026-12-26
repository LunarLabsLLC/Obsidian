use std::collections::{BTreeMap, HashSet};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use obsidian_account::AccountId;
use obsidian_crypto::sha256;
use obsidian_keys::{KeyError, OrgCreation, OrgId, OrgPolicy, OrgRoster, ShareGrant};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::org::{
    MAX_ORG_GROUP_MEMBERS, MAX_ORG_GROUP_VAULTS, MAX_ORG_GROUPS, OrgGroup, OrgGroupCreateRequest,
    OrgGroupId, OrgGroupList, OrgGroupPendingMembers, OrgGroupVaultList,
};
use serde::{Deserialize, Serialize};
use sqlx::{Any, AnyConnection, Executor};

use super::error::SyncFailure;
use super::membership::replay;
use super::org_recovery::supersede_stale_policy;
use super::proof::SyncPrincipal;
use super::receipt::{cbor, cursor, require_cbor, require_empty, route_id, vault_id};
use crate::AppState;
use crate::audit::{self, Event};
use crate::state::now_secs;
use crate::store::begin_read;
use crate::store::membership as membership_db;
use crate::store::orgs::{self as db, StoredOrg};
use crate::store::sync::SyncAccountId;

pub const MAX_OWNED_ORGS: u64 = 16;
pub const MAX_ORG_ADMINS: u64 = 64;
const MAX_ADMIN_GRANT_LEN: usize = 256;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum OrgPermission {
    #[serde(rename = "audit.read")]
    AuditRead,
}

impl OrgPermission {
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuditRead => "audit.read",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGrant {
    pub permissions: Vec<OrgPermission>,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let creation = OrgCreation::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if creation.roster().owner() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let request_hash = sha256(&body);
    let mut ledger = state.writable_ledger().await?;
    if let Some(existing) = db::find(&mut *ledger.tx, creation.roster().org()).await? {
        if existing.owner != principal.account || existing.request_hash != request_hash {
            return Err(SyncFailure::conflict());
        }
        return Ok(cbor(StatusCode::OK, existing.roster));
    }
    if db::owned(&mut *ledger.tx, principal.account).await? >= MAX_OWNED_ORGS {
        return Err(SyncFailure::quota_exceeded());
    }
    db::insert(
        &mut *ledger.tx,
        principal.account,
        &creation,
        request_hash,
        now_secs(),
    )
    .await?;
    ledger
        .append_for_org(
            Event::OrgCreated,
            creation.roster().org(),
            Some(principal.owner),
            Some(principal.device),
            None,
        )
        .await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::CREATED, creation.roster().to_cbor()))
}

pub async fn roster(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let org = member_of(&state, &principal, &id, query, &body).await?;
    Ok(cbor(StatusCode::OK, org.roster))
}

pub async fn policy(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let org = member_of(&state, &principal, &id, query, &body).await?;
    Ok(cbor(StatusCode::OK, org.policy))
}

pub async fn update_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let org_id = OrgId(route_id(&id)?);
    let next = OrgPolicy::from_cbor(&body).map_err(|_| SyncFailure::invalid())?;
    if next.org() != org_id {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.writable_ledger().await?;
    let Some(stored) = db::find(&mut *ledger.tx, org_id)
        .await?
        .filter(|org| org.owner == principal.account)
    else {
        return Err(SyncFailure::not_found());
    };
    let roster = OrgRoster::from_cbor(&stored.roster).map_err(|_| SyncFailure::internal())?;
    if roster.owner() != principal.owner {
        return Err(SyncFailure::forbidden());
    }
    let current = OrgPolicy::from_cbor(&stored.policy).map_err(|_| SyncFailure::internal())?;
    if next.hash() == current.hash() {
        supersede_stale_policy(&mut ledger, &principal, &current).await?;
        ledger.commit().await?;
        return Ok(cbor(StatusCode::OK, stored.policy));
    }
    match roster.admits_policy_update(&current, &next) {
        Ok(()) => {}
        Err(KeyError::StalePolicy | KeyError::PolicyOutOfOrder) => {
            return Err(SyncFailure::conflict());
        }
        Err(KeyError::WrongSender) => return Err(SyncFailure::forbidden()),
        Err(_) => return Err(SyncFailure::invalid()),
    }
    refuse_replaced_owner_key(&state, &mut ledger.tx, principal.account, &roster).await?;
    if !db::update_policy(&mut *ledger.tx, org_id, current.seq(), &next).await? {
        return Err(SyncFailure::conflict());
    }
    ledger
        .append_for_org(
            Event::OrgPolicyUpdated,
            org_id,
            Some(principal.owner),
            Some(principal.device),
            None,
        )
        .await?;
    supersede_stale_policy(&mut ledger, &principal, &next).await?;
    ledger.commit().await?;
    Ok(cbor(StatusCode::OK, next.to_cbor()))
}

pub(super) async fn refuse_replaced_owner_key(
    state: &AppState,
    db: &mut AnyConnection,
    owner: SyncAccountId,
    roster: &OrgRoster,
) -> Result<(), SyncFailure> {
    let registry = state.registry_cache.current(db, owner).await?;
    if registry.replaced_identity(roster.owner_key().fingerprint()) {
        return Err(SyncFailure::forbidden());
    }
    Ok(())
}

pub async fn audit(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let after = audit_after(query.as_deref())?;
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let stored = db::find(&state.db, org)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if stored.owner != principal.account
        && !db::admin_permissions(&state.db, org, principal.owner)
            .await?
            .iter()
            .any(|held| held == OrgPermission::AuditRead.name())
    {
        return Err(SyncFailure::not_found());
    }
    let page = audit::org_entries(&state.db, org, after).await?;
    Ok(cbor(StatusCode::OK, encode(&page)))
}

fn audit_after(query: Option<&str>) -> Result<i64, SyncFailure> {
    match query {
        None => Ok(0),
        Some(query) => i64::try_from(cursor(
            query
                .strip_prefix("after=")
                .ok_or_else(SyncFailure::invalid)?,
        )?)
        .map_err(|_| SyncFailure::invalid()),
    }
}

const AUDIT_REPORT_MEDIA_TYPE: &str = "application/x-ndjson";

pub async fn audit_report(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    let after = audit_after(query.as_deref())?;
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let stored = db::find(&state.db, org)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if stored.owner != principal.account
        && !db::admin_permissions(&state.db, org, principal.owner)
            .await?
            .iter()
            .any(|held| held == OrgPermission::AuditRead.name())
    {
        return Err(SyncFailure::forbidden());
    }
    let report = audit::export_org_json_lines(&state.db, org, state.audit_check())
        .await
        .map_err(|_| SyncFailure::internal())?;
    let page = audit::page_json_lines(&report, after, audit::MAX_ORG_AUDIT_PAGE)
        .map_err(|_| SyncFailure::internal())?;
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, AUDIT_REPORT_MEDIA_TYPE),
            (CACHE_CONTROL, "no-store"),
        ],
        page,
    )
        .into_response())
}

pub(super) async fn member_of(
    state: &AppState,
    principal: &SyncPrincipal,
    id: &str,
    query: Option<String>,
    body: &[u8],
) -> Result<StoredOrg, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(body)?;
    let org = OrgId(route_id(id)?);
    let mut tx = begin_read(&state.db).await?;
    let stored = joined_by(&mut tx, principal, org).await?;
    tx.commit().await?;
    Ok(stored)
}

pub(super) async fn joined_by(
    db: &mut AnyConnection,
    principal: &SyncPrincipal,
    org: OrgId,
) -> Result<StoredOrg, SyncFailure> {
    let stored = db::find(&mut *db, org)
        .await?
        .ok_or_else(SyncFailure::not_found)?;
    if stored.owner != principal.account
        && !db::is_org_member(&mut *db, org, principal.owner).await?
    {
        return Err(SyncFailure::not_found());
    }
    Ok(stored)
}

pub(super) async fn owned_by<'e>(
    db: impl Executor<'e, Database = Any>,
    principal: &SyncPrincipal,
    org: OrgId,
) -> Result<StoredOrg, SyncFailure> {
    db::find(db, org)
        .await?
        .filter(|org| org.owner == principal.account)
        .ok_or_else(SyncFailure::not_found)
}

pub async fn put_admin(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, account)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let org = OrgId(route_id(&id)?);
    let account = AccountId(route_id(&account)?);
    let grant: AdminGrant =
        decode_canonical(&body, MAX_ADMIN_GRANT_LEN).map_err(|_| SyncFailure::invalid())?;
    let mut requested: Vec<&str> = grant.permissions.iter().map(|p| p.name()).collect();
    requested.sort_unstable();
    requested.dedup();
    if requested.is_empty() || requested.len() != grant.permissions.len() {
        return Err(SyncFailure::invalid());
    }
    let mut ledger = state.writable_ledger().await?;
    owned_by(&mut *ledger.tx, &principal, org).await?;
    if account == principal.owner {
        return Err(SyncFailure::invalid());
    }
    let mut current = db::admin_permissions(&mut *ledger.tx, org, account).await?;
    current.sort_unstable();
    if current
        .iter()
        .map(String::as_str)
        .eq(requested.iter().copied())
    {
        return Ok(StatusCode::NO_CONTENT);
    }
    if current.is_empty()
        && db::other_admins(&mut *ledger.tx, org, account).await? >= MAX_ORG_ADMINS
    {
        return Err(SyncFailure::quota_exceeded());
    }
    db::remove_admin(&mut *ledger.tx, org, account).await?;
    let now = now_secs();
    for permission in requested {
        db::grant_admin_permission(&mut *ledger.tx, org, account, permission, now).await?;
    }
    ledger
        .append_for_org(
            Event::OrgAdminGranted,
            org,
            Some(principal.owner),
            Some(principal.device),
            Some(account),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_admin(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, account)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let account = AccountId(route_id(&account)?);
    let mut ledger = state.writable_ledger().await?;
    owned_by(&mut *ledger.tx, &principal, org).await?;
    if !db::remove_admin(&mut *ledger.tx, org, account).await? {
        return Err(SyncFailure::not_found());
    }
    ledger
        .append_for_org(
            Event::OrgAdminRemoved,
            org,
            Some(principal.owner),
            Some(principal.device),
            Some(account),
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn require_group_owner<'e>(
    db: impl Executor<'e, Database = Any>,
    principal: &SyncPrincipal,
    org: OrgId,
) -> Result<StoredOrg, SyncFailure> {
    db::find(db, org)
        .await?
        .filter(|org| org.owner == principal.account)
        .ok_or_else(SyncFailure::forbidden)
}

pub async fn create_group(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_cbor(&headers)?;
    let org = OrgId(route_id(&id)?);
    let request = OrgGroupCreateRequest::from_cbor(&body)?;
    let mut ledger = state.writable_ledger().await?;
    require_group_owner(&mut *ledger.tx, &principal, org).await?;
    if let Some(existing) = db::find_group(&mut *ledger.tx, request.id).await? {
        if existing.org != org || existing.name != request.name {
            return Err(SyncFailure::conflict());
        }
        let members = db::group_members(&mut *ledger.tx, org, existing.id).await?;
        let payload = OrgGroup {
            id: existing.id,
            name: existing.name,
            created_at: existing.created_at,
            members,
        }
        .to_cbor()
        .map_err(|_| SyncFailure::internal())?;
        return Ok(cbor(StatusCode::OK, payload));
    }
    if db::group_count(&mut *ledger.tx, org).await? >= MAX_ORG_GROUPS as u64 {
        return Err(SyncFailure::quota_exceeded());
    }
    let now = now_secs();
    db::insert_group(&mut *ledger.tx, org, request.id, &request.name, now).await?;
    ledger
        .append_for_org(
            Event::OrgGroupCreated,
            org,
            Some(principal.owner),
            Some(principal.device),
            None,
        )
        .await?;
    ledger.commit().await?;
    let payload = OrgGroup {
        id: request.id,
        name: request.name,
        created_at: now,
        members: Vec::new(),
    }
    .to_cbor()
    .map_err(|_| SyncFailure::internal())?;
    Ok(cbor(StatusCode::CREATED, payload))
}

pub async fn list_groups(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let mut tx = begin_read(&state.db).await?;
    require_group_owner(&mut *tx, &principal, org).await?;
    let stored_groups = db::list_groups(&mut *tx, org).await?;
    let stored_members = db::list_org_group_members(&mut *tx, org).await?;
    tx.commit().await?;
    let mut members_by_group: BTreeMap<OrgGroupId, Vec<AccountId>> = BTreeMap::new();
    for (group_id, account_id) in stored_members {
        members_by_group
            .entry(group_id)
            .or_default()
            .push(account_id);
    }
    let groups = stored_groups
        .into_iter()
        .map(|group| OrgGroup {
            id: group.id,
            name: group.name,
            created_at: group.created_at,
            members: members_by_group.remove(&group.id).unwrap_or_default(),
        })
        .collect();
    let payload = OrgGroupList { groups }
        .to_cbor()
        .map_err(|_| SyncFailure::internal())?;
    Ok(cbor(StatusCode::OK, payload))
}

pub async fn delete_group(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let mut ledger = state.writable_ledger().await?;
    require_group_owner(&mut *ledger.tx, &principal, org).await?;
    if !db::delete_group(&mut *ledger.tx, org, group).await? {
        return Err(SyncFailure::not_found());
    }
    ledger
        .append_for_org(
            Event::OrgGroupDeleted,
            org,
            Some(principal.owner),
            Some(principal.device),
            None,
        )
        .await?;
    ledger.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn add_group_member(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group, account)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let account = AccountId(route_id(&account)?);
    let mut ledger = state.writable_ledger().await?;
    require_group_owner(&mut *ledger.tx, &principal, org).await?;
    if !db::group_exists_in_org(&mut *ledger.tx, org, group).await? {
        return Err(SyncFailure::not_found());
    }
    if db::is_group_member(&mut *ledger.tx, org, group, account).await? {
        return Ok(StatusCode::NO_CONTENT);
    }
    if db::group_member_count(&mut *ledger.tx, org, group).await? >= MAX_ORG_GROUP_MEMBERS as u64 {
        return Err(SyncFailure::quota_exceeded());
    }
    if db::add_group_member(&mut *ledger.tx, org, group, account, now_secs()).await? {
        ledger
            .append_for_org(
                Event::OrgGroupMemberAdded,
                org,
                Some(principal.owner),
                Some(principal.device),
                Some(account),
            )
            .await?;
        ledger.commit().await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_group_member(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group, account)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let account = AccountId(route_id(&account)?);
    let mut ledger = state.writable_ledger().await?;
    require_group_owner(&mut *ledger.tx, &principal, org).await?;
    if !db::group_exists_in_org(&mut *ledger.tx, org, group).await? {
        return Err(SyncFailure::not_found());
    }
    if db::remove_group_member(&mut *ledger.tx, org, group, account).await? {
        ledger
            .append_for_org(
                Event::OrgGroupMemberRemoved,
                org,
                Some(principal.owner),
                Some(principal.device),
                Some(account),
            )
            .await?;
        ledger.commit().await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_group_vaults(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let mut tx = begin_read(&state.db).await?;
    require_group_owner(&mut *tx, &principal, org).await?;
    if !db::group_exists_in_org(&mut *tx, org, group).await? {
        return Err(SyncFailure::not_found());
    }
    let vaults = db::group_vaults(&mut *tx, org, group).await?;
    tx.commit().await?;
    let payload = OrgGroupVaultList { vaults }
        .to_cbor()
        .map_err(|_| SyncFailure::internal())?;
    Ok(cbor(StatusCode::OK, payload))
}

pub async fn bind_group_vault(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group, vault)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let vault = vault_id(&vault)?;
    let mut ledger = state.writable_ledger().await?;
    require_group_owner(&mut *ledger.tx, &principal, org).await?;
    if !db::group_exists_in_org(&mut *ledger.tx, org, group).await? {
        return Err(SyncFailure::not_found());
    }
    if db::is_group_vault_bound(&mut *ledger.tx, org, group, vault).await? {
        return Ok(StatusCode::NO_CONTENT);
    }
    if !db::owner_vault_exists(&mut *ledger.tx, principal.account, vault).await? {
        return Err(SyncFailure::not_found());
    }
    if db::group_vault_count(&mut *ledger.tx, org, group).await? >= MAX_ORG_GROUP_VAULTS as u64 {
        return Err(SyncFailure::quota_exceeded());
    }
    if db::bind_group_vault(&mut *ledger.tx, org, group, vault, now_secs()).await? {
        ledger
            .append_for_org(
                Event::OrgGroupVaultBound,
                org,
                Some(principal.owner),
                Some(principal.device),
                None,
            )
            .await?;
        ledger.commit().await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn group_vault_pending(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group, vault)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let vault = vault_id(&vault)?;
    let mut tx = begin_read(&state.db).await?;
    require_group_owner(&mut *tx, &principal, org).await?;
    if !db::is_group_vault_bound(&mut *tx, org, group, vault).await? {
        return Err(SyncFailure::not_found());
    }
    let members = db::group_members(&mut *tx, org, group).await?;
    let log = replay(&membership_db::entries(&mut *tx, vault).await?)?;
    let grants = membership_db::grants(&mut *tx, vault).await?;
    tx.commit().await?;
    let granted: HashSet<AccountId> = log
        .map(|log| {
            let head = log.head();
            grants
                .iter()
                .filter_map(|bytes| ShareGrant::from_cbor(bytes).ok())
                .filter(|grant| log.check_grant(grant, &head).is_ok())
                .map(|grant| grant.recipient())
                .collect()
        })
        .unwrap_or_default();
    let payload = OrgGroupPendingMembers {
        members: members
            .into_iter()
            .filter(|member| !granted.contains(member))
            .collect(),
    }
    .to_cbor()
    .map_err(|_| SyncFailure::internal())?;
    Ok(cbor(StatusCode::OK, payload))
}

pub async fn unbind_group_vault(
    State(state): State<AppState>,
    Extension(principal): Extension<SyncPrincipal>,
    Path((id, group, vault)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<StatusCode, SyncFailure> {
    if query.is_some() {
        return Err(SyncFailure::invalid());
    }
    require_empty(&body)?;
    let org = OrgId(route_id(&id)?);
    let group = OrgGroupId(route_id(&group)?);
    let vault = vault_id(&vault)?;
    let mut ledger = state.writable_ledger().await?;
    require_group_owner(&mut *ledger.tx, &principal, org).await?;
    if !db::group_exists_in_org(&mut *ledger.tx, org, group).await? {
        return Err(SyncFailure::not_found());
    }
    if db::unbind_group_vault(&mut *ledger.tx, org, group, vault).await? {
        ledger
            .append_for_org(
                Event::OrgGroupVaultUnbound,
                org,
                Some(principal.owner),
                Some(principal.device),
                None,
            )
            .await?;
        ledger.commit().await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
