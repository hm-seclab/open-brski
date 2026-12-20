use anyhow::anyhow;
use axum::{
    body::Body,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap},
    response::Response,
};
use brski_prm_artifacts::token_type::{DataInterchangeFormat, CBOR, JSON};
use common::{server_error::ServerError, util::accepted};
use tracing::info;

use crate::server::ServerState;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Pledge", skip(state, headers))]
pub async fn handle_pi(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Response, ServerError> {
    info!("Received PI request");
    let pledge_info = state.read().await.config.pledge_info.clone();
    // open-brski extension, not in BRSKI-PRM. Without Accept, the pledge's own format.
    let offers = match pledge_info.data_interchance_format {
        DataInterchangeFormat::JSON => [JSON, CBOR],
        DataInterchangeFormat::CBOR => [CBOR, JSON],
    };
    let accept = accepted(&headers, &offers)?;

    info!("Client has requested PI in format: {}", accept);

    let serialized = match accept {
        JSON => serde_json::to_vec(&pledge_info)?,
        CBOR => {
            let mut buf = vec![];
            ciborium::into_writer(&pledge_info, &mut buf).map_err(|e| anyhow!(e))?;
            buf
        }
        _ => return Err(ServerError::NotAcceptible),
    };

    info!("Returning PI {:?} in format: {}", pledge_info, accept);

    let body = Body::from(serialized);
    let res = Response::builder()
        .header(CONTENT_TYPE, accept)
        .body(body)
        .map_err(|e| anyhow!(e))?;

    info!("PI response built");
    Ok(res)
}
