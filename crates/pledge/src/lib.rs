mod handlers;
pub mod mdns;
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

    // BRSKI-PRM section 6.1.2: advertise once the port is bound, for as long as the server runs.
    let advertisement = mdns::advertise_if_enabled(
        parsed_config.config.mdns_advertise,
        &parsed_config.config.idev_id,
        listener.local_addr()?,
    );

    let server_handle = tokio::spawn(async move {
        let _advertisement = advertisement;
        if let Err(e) = common::tls::serve(listener, app).await {
            event!(Level::ERROR, "Pledge server stopped: {e}");
        }
    });

    Ok(server_handle)
}
