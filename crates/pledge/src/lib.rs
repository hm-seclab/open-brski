mod handlers;
mod parsed_config;
mod server;

use parsed_config::parse_config;

use cli::config::PledgeConfig;
use common::error::AppError;
use tokio::task::JoinHandle;
use tracing::{event, Level};
mod util;

#[tracing::instrument(skip(config), target = "Pledge", name = "Pledge::start")]
pub async fn start(config: PledgeConfig) -> anyhow::Result<JoinHandle<()>, AppError> {
    // BRSKI-PRM: the pledge serves plain HTTP; everything it sends and accepts is signed.
    let address = common::tls::listen_address(&config.bind_address, &config.port)?;

    event!(Level::DEBUG, "Received config: {:?}", config);

    let parsed_config = parse_config(config)?;

    event!(Level::DEBUG, "Parsed config: {:?}", parsed_config);

    let app = server::get_app(&parsed_config).await?;

    let listener = tokio::net::TcpListener::bind(address).await?;

    event!(Level::INFO, "Starting Server on {}", address);

    let server_handle = tokio::spawn(async {
        if let Err(e) = axum::serve(listener, app).await {
            event!(Level::ERROR, "Pledge server stopped: {e}");
        }
    });

    Ok(server_handle)
}
