pub mod identity;
pub mod keys;
pub mod proof;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{get, post};

use crate::AppState;
use crate::api::{error, observe};
use crate::instance;
use crate::serve::slow_body::refuse_slow_bodies;

pub fn router(state: AppState) -> Router {
    let router = Router::new().fallback(error::not_found);
    let router = if state.hosted.is_some() && state.operator_url.is_some() {
        let writes = Router::new()
            .route("/operator/v1/identity/delete", post(identity::delete))
            .route_layer(from_fn_with_state(state.clone(), instance::writable_api));
        let identity = Router::new()
            .route("/operator/v1/identity/deletions", get(identity::deletions))
            .route("/operator/v1/identity/blockers", get(identity::blockers))
            .merge(writes)
            .route_layer(from_fn_with_state(
                state.clone(),
                proof::require_operator_proof,
            ));
        router.merge(identity)
    } else {
        router
    };
    #[cfg(debug_assertions)]
    let router = router.layer(from_fn(observe::debug_panic));
    router
        .layer(from_fn(refuse_slow_bodies))
        .layer(from_fn(observe::log_request))
        .layer(DefaultBodyLimit::max(proof::MAX_OPERATOR_BODY_LEN))
        .with_state(state)
}
