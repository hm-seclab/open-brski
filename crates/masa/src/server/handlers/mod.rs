mod requestauditlog;
mod requestvoucher;
#[cfg(test)]
mod spec_vectors;
use axum::{routing::post, Router};

use super::server::ServerState;

#[tracing::instrument(target = "MASA")]
pub(crate) fn brski_routes() -> Router<ServerState> {
    Router::new()
        .route(
            "/requestvoucher",
            post(requestvoucher::handle_requestvoucher),
        )
        .route(
            "/requestauditlog",
            post(requestauditlog::handle_requestauditlog),
        )
}
