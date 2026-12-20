use std::{fmt::Debug, sync::Arc};

use crate::parsed_config::ParsedConfig;
use axum::{response::Response, Router};
use brski_prm_artifacts::{ietf_voucher::pki::X509, status::pledge::status::BootstrapStatus};
use common::error::AppError;
use tower_http::trace::TraceLayer;
use tracing::{event, Level, Span};

use super::handlers::brski_routes;

use tokio::{
    sync::RwLock,
    time::{self, Duration, Instant},
};

#[derive(Clone)]
pub struct State {
    pub config: ParsedConfig,
    pub cacerts: Option<Vec<X509>>,
    pub ldevid_cert: Option<X509>,
    pub trust_anchor: Option<X509>,
    /// The nonce of the last voucher request, until a voucher with it was accepted.
    pub pending_nonce: Option<Vec<u8>>,
    /// The registrar certificate from the last PVR trigger; it must have signed the voucher.
    pub pending_registrar_cert: Option<X509>,
    /// The created-on of the last PVR, the time source for the PER of a pledge without
    /// synchronized time (BRSKI-PRM section 7.2.2.2).
    pub last_known_time: Option<pledge_lib::time::LastKnownTime>,
    /// How far bootstrapping got, as reported by qps.
    pub bootstrap: BootstrapStatus,
}

impl State {
    /// The installed domain trust anchors: the pinned-domain-cert of the accepted voucher and the
    /// CA certificates from scac. Empty before a voucher was accepted.
    pub fn domain_trust_anchors(&self) -> Vec<X509> {
        self.trust_anchor
            .iter()
            .chain(self.cacerts.iter().flatten())
            .cloned()
            .collect()
    }
}

impl Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ServerState {{ bootstrap: {:?}, cacerts: {:?}, ldevid_cert: {:?}, trust_anchor: {:?} }}",
            self.bootstrap, self.cacerts, self.ldevid_cert, self.trust_anchor
        )
    }
}

pub type ServerState = Arc<RwLock<State>>;
pub async fn get_app(config: &ParsedConfig) -> anyhow::Result<Router<()>, AppError> {
    let state = State {
        config: config.clone(),
        cacerts: None,
        ldevid_cert: None,
        trust_anchor: None,
        pending_nonce: None,
        pending_registrar_cert: None,
        last_known_time: None,
        bootstrap: BootstrapStatus::FactoryDefault,
    };

    let server_state = Arc::new(RwLock::new(state));

    let routes = Router::new().nest("/.well-known/brski", brski_routes());

    let app = routes
        .with_state(Arc::clone(&server_state))
        .layer(axum::middleware::from_fn(
            common::middleware::log_request_size,
        ))
        .layer(TraceLayer::new_for_http().on_response(
            |response: &Response, _latency: Duration, _span: &Span| {
                let _ = _span.enter();
                event!(Level::INFO, "Response: {:?}", response);
            },
        ));
    let app = common::middleware::limit_requests(app);

    tokio::spawn(async move {
        let sleep = time::sleep(Duration::from_millis(10));
        tokio::pin!(sleep);

        loop {
            tokio::select! {
                () = &mut sleep => {
                    println!("timer elapsed");
                    sleep.as_mut().reset(Instant::now() + Duration::from_secs(30));
                    event!(Level::INFO, "Server State: {:?}", server_state.read().await);
                },
            }
        }
    });

    Ok(app)
}
