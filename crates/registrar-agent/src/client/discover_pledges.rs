use common::server_error::ServerError;

use crate::{parsed_config::ParsedConfig, pledge_communicator::DiscoveredPledge};

/// Discovery over mDNS is not implemented: the agent bootstraps the pledge at `pledge_url`, which
/// must have one of the configured `bootstrap_serials`.
pub async fn discover_pledges(config: &ParsedConfig) -> Result<Vec<DiscoveredPledge>, ServerError> {
    Ok(config
        .config
        .bootstrap_serials
        .iter()
        .map(|serial| DiscoveredPledge {
            serial: serial.clone(),
            url: config.config.pledge_url.clone(),
        })
        .collect())
}
