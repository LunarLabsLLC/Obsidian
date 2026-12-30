pub mod account;
mod attachment;
pub mod cache;
mod emergency;
mod epoch;
pub mod error;
mod link;
mod mailbox;
mod membership;
mod org;
mod org_owner;
mod org_recovery;
pub mod proof;
pub(crate) mod receipt;
mod recovery;
mod registry;
mod service_account;
mod vault;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post, put};
use obsidian_sync::MAX_COMMIT_REQUEST_LEN;
use obsidian_sync::auth::MAX_KEY_CHANGE_REQUEST_LEN;

use crate::AppState;
use crate::auth::proof::require_account_proof;
use crate::serve::uploads::hold_open_sync_upload;

pub fn routes(state: &AppState, key_changes: bool) -> Router<AppState> {
    let signed_writes = Router::new()
        .route("/v1/registry", post(registry::append))
        .route("/v1/mailboxes", post(mailbox::create))
        .route("/v1/mailboxes/{id}", delete(mailbox::delete))
        .route("/v1/links/{id}", delete(link::revoke))
        .route("/v1/orgs", post(org::create))
        .route("/v1/orgs/{id}/policy/server", put(org::update_policy))
        .route("/v1/orgs/{id}/owner-key", put(org_owner::hand_over))
        .route("/v1/orgs/{id}/owner-restart", put(org_owner::restart))
        .route(
            "/v1/orgs/{id}/admins/{account}",
            put(org::put_admin).delete(org::remove_admin),
        )
        .route("/v1/orgs/{id}/groups", post(org::create_group))
        .route("/v1/orgs/{id}/groups/{group}", delete(org::delete_group))
        .route(
            "/v1/orgs/{id}/groups/{group}/members/{account}",
            put(org::add_group_member).delete(org::remove_group_member),
        )
        .route(
            "/v1/orgs/{id}/groups/{group}/vaults/{vault}",
            put(org::bind_group_vault).delete(org::unbind_group_vault),
        )
        .route("/v1/orgs/{id}/recovery/key", put(org_recovery::set_key))
        .route(
            "/v1/orgs/{id}/recovery/enrolments",
            post(org_recovery::enrol),
        )
        .route(
            "/v1/orgs/{id}/recovery/enrolments/{enrolment}/revoke",
            post(org_recovery::revoke),
        )
        .route("/v1/emergency/grants", post(emergency::create))
        .route(
            "/v1/emergency/grants/{id}/request",
            post(emergency::request),
        )
        .route("/v1/emergency/grants/{id}/deny", post(emergency::deny))
        .route("/v1/emergency/grants/{id}/revoke", post(emergency::revoke))
        .route("/v1/service-accounts/grants", post(service_account::create))
        .route(
            "/v1/service-accounts/grants/{id}/revoke",
            post(service_account::revoke),
        )
        .route(
            "/v1/service-accounts/grants/{id}/writes",
            post(service_account::store_write),
        )
        .route(
            "/v1/service-accounts/writes/settled",
            post(service_account::settle_writes),
        )
        .route("/v1/vaults/{vault}/membership", post(membership::append))
        .route("/v1/vaults/{vault}/grants", post(membership::store_grants))
        .route(
            "/v1/sign-in",
            post(crate::auth::opaque::store_sign_in_identity),
        )
        .route("/v1/account/email", put(crate::account::set_email))
        .route(
            "/v1/account/recovery-confirmation",
            put(crate::account::recovery_confirmation::store),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::instance::writable_sync,
        ));
    let mut signed = Router::new();
    if key_changes {
        signed = signed.route("/v1/account/synced-devices", get(vault::synced_devices));
    }
    let signed = signed
        .route("/v1/heads", get(vault::heads))
        .route("/v1/registry", get(registry::read))
        .route(
            "/v1/vaults/{vault}/commits",
            get(vault::read).post(vault::write),
        )
        .route("/v1/vaults/{vault}/snapshot", get(vault::snapshot))
        .route("/v1/vaults/{vault}/membership", get(membership::read))
        .route("/v1/vaults/{vault}/grant", get(membership::read_grant))
        .route("/v1/epochs/{epoch}", get(epoch::read))
        .route("/v1/pairing/reveals/{id}", get(mailbox::read_reveal))
        .route(
            "/v1/auth/opaque/check",
            post(crate::auth::opaque::check_password),
        )
        .route(
            "/v1/aliases",
            get(crate::alias::list).post(crate::alias::create),
        )
        .route("/v1/aliases/{id}", delete(crate::alias::delete))
        .route(
            "/v1/attachments",
            get(attachment::list).post(attachment::create),
        )
        .route(
            "/v1/attachments/{id}",
            get(attachment::read).delete(attachment::delete),
        )
        .route(
            "/v1/attachments/{id}/parts/{part}",
            get(attachment::download).post(attachment::upload),
        )
        .route("/v1/links", get(link::list).post(link::create))
        .route("/v1/orgs", get(org_owner::list))
        .route("/v1/orgs/{id}/members", get(org::roster))
        .route("/v1/orgs/{id}/audit", get(org::audit))
        .route("/v1/orgs/{id}/audit/report", get(org::audit_report))
        .route("/v1/orgs/{id}/groups", get(org::list_groups))
        .route(
            "/v1/orgs/{id}/groups/{group}/vaults",
            get(org::list_group_vaults),
        )
        .route(
            "/v1/orgs/{id}/groups/{group}/vaults/{vault}/pending",
            get(org::group_vault_pending),
        )
        .route("/v1/orgs/{id}/recovery/enrolments", get(org_recovery::list))
        .route("/v1/orgs/{id}/recovery/key", get(org_recovery::key))
        .route("/v1/orgs/{id}/policy/server", get(org::policy))
        .route("/v1/emergency/requests", get(emergency::requests))
        .route("/v1/emergency/grants/{id}/release", get(emergency::release))
        .route(
            "/v1/emergency/grants/{id}/registry",
            get(emergency::read_registry),
        )
        .route(
            "/v1/emergency/grants/{id}/vaults/{vault}/snapshot",
            get(emergency::read_snapshot),
        )
        .route(
            "/v1/service-accounts/grants/{id}",
            get(service_account::read),
        )
        .route(
            "/v1/service-accounts/grants/{id}/registry",
            get(service_account::read_registry),
        )
        .route(
            "/v1/service-accounts/grants/{id}/vaults/{vault}/snapshot",
            get(service_account::read_snapshot),
        )
        .route(
            "/v1/service-accounts/writes",
            get(service_account::list_writes),
        )
        .route("/v1/recovery/claims", get(recovery::list))
        .route("/v1/recovery/releases", get(recovery::released))
        .route(
            "/v1/account/recovery-confirmation",
            get(crate::account::recovery_confirmation::read),
        )
        .route("/v1/recovery/claims/{id}", delete(recovery::cancel))
        .merge(signed_writes)
        .route_layer(from_fn_with_state(state.clone(), proof::require_sync_proof))
        .layer(DefaultBodyLimit::max(MAX_COMMIT_REQUEST_LEN));
    let deletion_writes = Router::new()
        .route(
            "/v1/account/deletion",
            post(crate::account::deletion::schedule).delete(crate::account::deletion::cancel),
        )
        .route(
            "/v1/account/deletion/operations",
            post(crate::account::deletion::operations::issue),
        )
        .route(
            "/v1/account/deletion/operations/{id}",
            post(crate::account::deletion::operations::execute),
        )
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::instance::writable_sync,
        ));
    let deletion = Router::new()
        .route(
            "/v1/account/deletion",
            get(crate::account::deletion::status),
        )
        .route(
            "/v1/account/deletion/operations/{id}",
            get(crate::account::deletion::operations::lookup),
        )
        .merge(deletion_writes)
        .route_layer(from_fn_with_state(
            state.clone(),
            proof::require_deletion_proof,
        ))
        .layer(DefaultBodyLimit::max(MAX_COMMIT_REQUEST_LEN));
    let mut rotation = Router::new().route("/v1/epochs", post(epoch::write));
    if key_changes {
        rotation = rotation.route("/v1/key-changes", post(epoch::write_with_credential));
    }
    let rotation = rotation
        .route_layer(from_fn_with_state(
            state.clone(),
            proof::require_epoch_proof,
        ))
        .layer(DefaultBodyLimit::max(MAX_KEY_CHANGE_REQUEST_LEN));
    let enrolled = Router::new()
        .route("/v1/accounts", post(account::create))
        .route_layer(from_fn_with_state(
            state.clone(),
            crate::instance::writable_sync,
        ))
        .route_layer(from_fn_with_state(state.clone(), require_account_proof))
        .layer(DefaultBodyLimit::max(MAX_COMMIT_REQUEST_LEN));
    Router::new()
        .route("/v1/info", get(account::info))
        .route("/v1/mailboxes/{id}", get(mailbox::read))
        .route("/v1/pairing/reveals/{id}", post(mailbox::post_reveal))
        .route("/v1/links/{id}", get(link::status))
        .route("/v1/links/{id}/views", post(link::view))
        .route("/v1/links/{id}/files/{file}/parts/{part}", get(link::file))
        .route("/v1/recovery/claims", post(recovery::start))
        .route("/v1/recovery/claims/{id}/release", post(recovery::release))
        .route_layer(from_fn_with_state(state.clone(), hold_open_sync_upload))
        .merge(signed)
        .merge(deletion)
        .merge(rotation)
        .merge(enrolled)
}
