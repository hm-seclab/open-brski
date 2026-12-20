use crate::{
    parsed_config::ParsedConfig,
    pledge_communicator::{http_communicator::HTTPCommunicator, PledgeCommunicator},
};
use axum::Router;
use common::error::AppError;
use tower_http::trace::TraceLayer;

use super::handlers::brski_routes;

#[derive(Clone)]
pub struct ServerState {
    pub config: ParsedConfig,
    /// Client for the registrar (mTLS).
    pub client: reqwest::Client,
    pub communicator: Box<dyn PledgeCommunicator>,
}

fn get_server_state(config: &ParsedConfig) -> anyhow::Result<ServerState, AppError> {
    Ok(ServerState {
        config: config.clone(),
        client: config.registrar_client.clone(),
        communicator: Box::new(HTTPCommunicator::new(config.pledge_client.clone())),
    })
}

pub fn get_state(
    config: &ParsedConfig,
    communicator: Box<dyn PledgeCommunicator>,
) -> anyhow::Result<ServerState, AppError> {
    Ok(ServerState {
        config: config.clone(),
        client: config.registrar_client.clone(),
        communicator,
    })
}

pub async fn get_app(config: &ParsedConfig) -> anyhow::Result<Router<()>, AppError> {
    let state = get_server_state(config)?;

    let routes = Router::new().nest("/.well-known/brski", brski_routes());

    let app = routes
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(
            common::middleware::log_request_size,
        ));

    Ok(common::middleware::limit_requests(app))
}
