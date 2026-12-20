use crate::parsed_config::ParsedConfig;
use axum::Router;
use common::error::AppError;
use tower_http::trace::TraceLayer;

use super::handlers::brski_routes;

#[derive(Clone)]
pub struct ServerState {
    pub config: ParsedConfig,
    pub client: reqwest::Client,
}

pub async fn get_app(config: &ParsedConfig) -> anyhow::Result<Router<()>, AppError> {
    let client = config.masa_client.clone();

    let state = ServerState {
        config: config.clone(),
        client: client.clone(),
    };

    let routes = Router::new().nest("/.well-known/brski", brski_routes());

    let app = routes
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(
            common::middleware::log_request_size,
        ));

    Ok(common::middleware::limit_requests(app))
}
