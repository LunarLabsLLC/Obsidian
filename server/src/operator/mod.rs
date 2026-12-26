pub mod identity;
pub mod keys;
pub mod plans;
pub mod proof;
pub mod request;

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
    let router = if state.operator_url.is_some() {
        let mut reads = Router::new()
            .route("/operator/v1/plans", get(plans::list_plans))
            .route("/operator/v1/grants", get(plans::list_grants));
        let mut writes = Router::new()
            .route("/operator/v1/grants", post(plans::create))
            .route("/operator/v1/grants/{id}/change", post(plans::change))
            .route("/operator/v1/grants/{id}/revoke", post(plans::revoke));
        if state.hosted.is_some() {
            reads = reads
                .route("/operator/v1/identity/deletions", get(identity::deletions))
                .route("/operator/v1/identity/notices", get(identity::notices))
                .route("/operator/v1/identity/blockers", get(identity::blockers));
            writes = writes.route("/operator/v1/identity/delete", post(identity::delete));
        }
        let writes = writes.route_layer(from_fn_with_state(state.clone(), instance::writable_api));
        router.merge(reads.merge(writes).route_layer(from_fn_with_state(
            state.clone(),
            proof::require_operator_proof,
        )))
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
