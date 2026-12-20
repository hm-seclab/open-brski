mod audit_log;
mod client;
mod masa_url;
mod parsed_config;
mod server;
mod sign_cert;

use cli::config::RegistrarConfig;
use common::error::AppError;
use parsed_config::parse_config;
use tokio::task::JoinHandle;
use tracing::{event, Level};

#[tracing::instrument(target = "Registrar", skip(config), name = "Registrar::start")]
pub async fn start(config: RegistrarConfig) -> anyhow::Result<JoinHandle<()>, AppError> {
    let address = common::tls::listen_address(&config.bind_address, &config.port)?;

    event!(Level::DEBUG, "Received config {:?}", config);

    event!(Level::INFO, "Starting server on {}", address);

    let parsed_config = parse_config(config)?;

    event!(Level::INFO, "Parsed config");
    event!(Level::DEBUG, "Parsed Registrar Config: {:?}", parsed_config);

    let app = server::get_app(&parsed_config).await?;

    let tls = parsed_config
        .tls_server
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Registrar has no TLS configuration"))?;
    let server_handle = tokio::spawn(async move {
        if let Err(e) = common::tls::serve_tls(address, app, tls).await {
            event!(Level::ERROR, "Registrar server stopped: {e}");
        }
    });

    Ok(server_handle)
}
