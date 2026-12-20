mod dif;
mod pi;
mod qps;
mod scac;
mod ser;
mod svr;
mod tper;
mod tpvr;
use axum::{
    http::HeaderMap,
    routing::{get, post},
    Router,
};
use brski_prm_artifacts::token_type::PlainTokenType;
use common::{server_error::ServerError, util::accepted};

use crate::server::ServerState;

/// The format the client asks for a signed response in (Accept), given the pledge's own one.
/// Without Accept, the pledge assumes its own format and proceeds (BRSKI-PRM sections 7.1,
/// 7.2); a type it cannot sign in is 406.
pub(crate) fn requested_token_type(
    headers: &HeaderMap,
    own: &PlainTokenType,
) -> Result<PlainTokenType, ServerError> {
    let offers = match own {
        PlainTokenType::JOSE => [PlainTokenType::JOSE, PlainTokenType::COSE],
        PlainTokenType::COSE => [PlainTokenType::COSE, PlainTokenType::JOSE],
    }
    .map(|t| t.as_content_type());
    PlainTokenType::from_content_type(accepted(headers, &offers)?).ok_or(ServerError::NotAcceptible)
}

#[tracing::instrument(target = "Pledge")]
pub(crate) fn brski_routes() -> Router<ServerState> {
    Router::new()
        .route("/tpvr", post(tpvr::handle_tpvr))
        .route("/tper", post(tper::handle_tper))
        .route("/svr", post(svr::handle_svr))
        .route("/scac", post(scac::handle_scac))
        .route("/ser", post(ser::handle_ser))
        .route("/qps", post(qps::handle_qps))
        .route("/dif", get(dif::handle_dif))
        .route("/pi", get(pi::handle_pi))
}
