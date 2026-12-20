use core::time::Duration;

use std::sync::Arc;

use crate::{audit_log::AuditLog, parsed_config::ParsedConfig};
use axum::Router;
use common::error::AppError;
use tower_http::{classify::ServerErrorsFailureClass, trace::TraceLayer};
use tracing::{error, Span};

use super::handlers::brski_routes;

#[derive(Clone)]
pub struct ServerState {
    pub config: ParsedConfig,
    /// Kept in memory only, see `audit_log`.
    pub(crate) audit_log: Arc<AuditLog>,
}

pub async fn get_app(config: &ParsedConfig) -> anyhow::Result<Router<()>, AppError> {
    let state = ServerState {
        config: config.clone(),
        audit_log: Arc::default(),
    };

    let routes = Router::new()
        .nest("/.well-known/brski", brski_routes())
        .layer(TraceLayer::new_for_http().on_failure(
            |_error: ServerErrorsFailureClass, _latency: Duration, _span: &Span| {
                let _ = _span.enter();
                error!("Request failed: {}", _error.to_string());
            },
        ))
        .layer(axum::middleware::from_fn(
            common::middleware::log_request_size,
        ));

    let app = routes.with_state(state);

    Ok(common::middleware::limit_requests(app))
}
