use std::time::Duration;

use common::server_error::ServerError;
use tracing::{event, Level};

use crate::{mdns, parsed_config::ParsedConfig, pledge_communicator::DiscoveredPledge};

/// With `autodiscover`, pledges are discovered over mDNS (BRSKI-PRM section 6.1.2). Without it,
/// or if discovery finds nothing, the agent bootstraps the pledge at `pledge_url`, which must
/// have one of the configured `bootstrap_serials`.
pub async fn discover_pledges(config: &ParsedConfig) -> Result<Vec<DiscoveredPledge>, ServerError> {
    if config.config.autodiscover {
        let timeout = Duration::from_millis(config.config.autodiscover_timeout_ms);
        let max = config.config.autodiscover_max_pledges;
        match mdns::discover(&config.config.bootstrap_serials, timeout, max).await {
            Ok(pledges) if !pledges.is_empty() => return Ok(pledges),
            Ok(_) => event!(
                Level::WARN,
                "No pledge found via mDNS, falling back to pledge_url"
            ),
            Err(e) => event!(
                Level::WARN,
                "mDNS discovery failed, falling back to pledge_url: {e:#}"
            ),
        }
    }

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
