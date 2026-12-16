pub mod console;
pub mod factor;
pub mod operator;
pub mod session;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post, put};

use crate::AppState;
use crate::auth::proof;

pub fn routes(state: &AppState) -> Router<AppState> {
    let console = Router::new()
        .route("/v1/admin/session", get(session::status))
        .route("/v1/admin/health", get(console::health))
        .route("/v1/admin/maintenance", put(console::set_maintenance))
        .route_layer(from_fn_with_state(state.clone(), session::require_console));
    Router::new()
        .route(
            "/v1/admin/session",
            post(session::start).delete(session::end),
        )
        .merge(console)
        .route_layer(from_fn_with_state(state.clone(), proof::require_proof))
}
