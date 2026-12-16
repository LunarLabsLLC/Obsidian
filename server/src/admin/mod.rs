pub mod factor;
pub mod operator;
pub mod session;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};

use crate::AppState;
use crate::auth::proof;

pub fn routes(state: &AppState) -> Router<AppState> {
    let console = Router::new()
        .route("/v1/admin/session", get(session::status))
        .route_layer(from_fn_with_state(state.clone(), session::require_console));
    Router::new()
        .route(
            "/v1/admin/session",
            post(session::start).delete(session::end),
        )
        .merge(console)
        .route_layer(from_fn_with_state(state.clone(), proof::require_proof))
}
