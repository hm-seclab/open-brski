mod audit_log;
mod parsed_config;
mod server;

use cli::config::MasaConfig;
use common::error::AppError;
use parsed_config::parse_config;
use tokio::task::JoinHandle;
use tracing::{event, Level};

#[tracing::instrument(target = "MASA", skip(config), name = "MASA::start")]
pub async fn start(config: MasaConfig) -> anyhow::Result<JoinHandle<()>, AppError> {
    let address = common::tls::listen_address(&config.bind_address, &config.port)?;

    event!(Level::DEBUG, "Received config {:?}", config);
    event!(Level::INFO, "Starting server on {}", address);

    let parsed_config = parse_config(config)?;

    let app = server::get_app(&parsed_config).await?;

    let tls = parsed_config
        .tls_server
        .clone()
        .ok_or_else(|| anyhow::anyhow!("MASA has no TLS configuration"))?;
    let server_handle = tokio::spawn(async move {
        if let Err(e) = common::tls::serve_tls(address, app, tls).await {
            event!(Level::ERROR, "MASA server stopped: {e}");
        }
    });

    Ok(server_handle)
}
