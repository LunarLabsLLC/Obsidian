pub mod cbor;
pub mod client_ip;
pub mod error;
pub(crate) mod observe;
pub mod wire;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{get, post};

use crate::AppState;
use crate::auth::{device, hosted, opaque, proof};
use crate::instance;
use crate::serve::slow_body::refuse_slow_bodies;
use crate::serve::uploads::hold_open_upload;

pub fn router(state: AppState) -> Router {
    #[cfg(debug_assertions)]
    if std::env::var_os("OBSIDIAN_DEBUG_OLDER_ROUTES").is_some() {
        return older_router(state);
    }
    with_routes(state, true)
}

#[cfg(debug_assertions)]
pub fn older_router(state: AppState) -> Router {
    with_routes(state, false)
}

fn with_routes(state: AppState, key_changes: bool) -> Router {
    let signed = Router::new()
        .route("/v1/devices", get(device::list))
        .route("/v1/entitlements", get(crate::entitlement::read))
        .route("/v1/instance/settings", get(instance::settings))
        .route_layer(from_fn_with_state(state.clone(), proof::require_proof));
    let writes = Router::new()
        .route(
            "/v1/auth/opaque/register/finish",
            post(opaque::register_finish),
        )
        .route(
            "/v1/auth/opaque/change/start",
            post(opaque::credential_change_start),
        )
        .route(
            "/v1/auth/opaque/change/finish",
            post(opaque::credential_change_finish),
        )
        .route("/v1/auth/devices", post(device::enrol))
        .route_layer(from_fn_with_state(state.clone(), instance::writable_api));
    let router = Router::new()
        .route("/healthz", get(observe::healthz))
        .route("/readyz", get(observe::readyz))
        .route("/v1/instance/maintenance", get(instance::maintenance))
        .route(
            "/v1/auth/opaque/register/start",
            post(opaque::register_start),
        )
        .route("/v1/auth/opaque/login/start", post(opaque::login_start))
        .route("/v1/auth/opaque/login/finish", post(opaque::login_finish))
        .merge(writes);
    let router = if state.hosted.is_some() {
        router.route("/v1/auth/hosted", post(hosted::sign_in))
    } else {
        router
    };
    let router = router
        .route_layer(from_fn_with_state(state.clone(), hold_open_upload))
        .merge(signed)
        .merge(crate::admin::routes(&state))
        .merge(crate::sync::routes(&state, key_changes))
        .fallback(error::not_found);
    #[cfg(debug_assertions)]
    let router = router.layer(from_fn(observe::debug_panic));
    router
        .layer(from_fn(refuse_slow_bodies))
        .layer(from_fn(observe::log_request))
        .layer(DefaultBodyLimit::max(cbor::MAX_BODY_LEN))
        .with_state(state)
}
