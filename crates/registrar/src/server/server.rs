use crate::parsed_config::ParsedConfig;
use axum::Router;
use common::error::AppError;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};
use tower_http::trace::TraceLayer;

use super::handlers::brski_routes;

#[derive(Clone)]
pub struct ServerState {
    pub config: ParsedConfig,
    pub client: reqwest::Client,
    /// Serial numbers of pledges whose PVR this registrar accepted and got a voucher for.
    /// Only these may enroll or report status (BRSKI-PRM sections 7.4, 7.9, 7.10). Kept in
    /// memory: after a restart, a pledge has to go through voucher bootstrapping again.
    pub accepted: Arc<Mutex<HashSet<String>>>,
}

impl ServerState {
    pub fn accept(&self, serial: String) {
        self.accepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(serial);
    }

    pub fn is_accepted(&self, serial: &str) -> bool {
        self.accepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(serial)
    }
}

pub async fn get_app(config: &ParsedConfig) -> anyhow::Result<Router<()>, AppError> {
    let client = config.masa_client.clone();

    let state = ServerState {
        config: config.clone(),
        client: client.clone(),
        accepted: Default::default(),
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

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use example_certs::OpensslTestCerts;

    /// A registrar state built from freshly generated test certificates.
    pub(crate) fn state(certs: &OpensslTestCerts) -> ServerState {
        ServerState {
            config: ParsedConfig {
                config: Default::default(),
                ca_certificate: certs.registrar_ca.0.clone(),
                ca_key: certs.registrar_ca.1.private_key_to_pkcs8().unwrap(),
                registrar_certificate: certs.registrar.0.clone(),
                registrar_key: certs.registrar.1.private_key_to_pkcs8().unwrap(),
                reg_agt_ee_certs: vec![certs.registrar_agent.0.clone()],
                idevid_ca_certificate: certs.vendor_ca.0.clone(),
                tls_server: None,
                masa_client: reqwest::Client::new(),
                masa: crate::masa_url::MasaPolicy::from_config(&Default::default()).unwrap(),
            },
            client: reqwest::Client::new(),
            accepted: Default::default(),
        }
    }
}
