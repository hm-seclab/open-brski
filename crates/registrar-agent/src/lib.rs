mod client;
pub mod mdns;
mod parsed_config;
mod pledge_communicator;
mod server;

use cli::config::RegistrarAgentConfig;
use common::error::AppError;
use parsed_config::parse_config;
use tokio::task::JoinHandle;
use tracing::{event, Level};

pub use client::*;
pub use parsed_config::*;
pub use pledge_communicator::{DiscoveredPledge, PledgeCommunicator, PledgeCtx};
pub use server::{
    bootstrap_pledge,
    server::{get_state, ServerState},
};

#[tracing::instrument(
    skip(config),
    target = "RegistrarAgent",
    name = "RegistrarAgent::start"
)]
pub async fn start(config: RegistrarAgentConfig) -> anyhow::Result<JoinHandle<()>, AppError> {
    // The agent's own endpoint only triggers bootstrapping; it is meant for the operator.
    let address = common::tls::listen_address(&config.bind_address, &config.port)?;

    event!(Level::DEBUG, "Received config {:?}", config);

    let parsed_config = parse_config(config)?;

    event!(Level::INFO, "Parsed config");
    event!(
        Level::DEBUG,
        "Registrar Agent Parsed Config: {:?}",
        parsed_config
    );

    let app = server::get_app(&parsed_config).await?;

    let listener = tokio::net::TcpListener::bind(address).await?;

    event!(Level::INFO, "Starting Server on {:?}", address);

    let server_handle = tokio::spawn(async {
        if let Err(e) = common::tls::serve(listener, app).await {
            event!(Level::ERROR, "Registrar-agent server stopped: {e}");
        }
    });

    Ok(server_handle)
}
