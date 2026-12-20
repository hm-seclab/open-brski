use axum::{
    body::Bytes,
    extract::State,
    http::{
        header::{ACCEPT, CONTENT_TYPE},
        HeaderMap,
    },
};
use brski_prm_artifacts::token_type::PlainTokenType;
use common::server_error::ServerError;
use pledge_lib::scac::ScacError;
use tracing::{event, Level};

use crate::server::ServerState;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Pledge", skip(state, headers, bytes))]
pub async fn handle_scac(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<(), ServerError> {
    event!(tracing::Level::INFO, "Received scac request");
    event!(tracing::Level::DEBUG, "Headers: {:#?}", headers);

    // TODO make sure content type and accept match
    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    let _accept = headers
        .get(ACCEPT)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    // The CA certificates must come from the domain the accepted voucher pinned.
    let domain_trust_anchor =
        state
            .read()
            .await
            .trust_anchor
            .clone()
            .ok_or(ServerError::Forbidden(
                "No voucher accepted yet, so no domain to trust".to_string(),
            ))?;
    let token_type =
        PlainTokenType::from_content_type(content_type).ok_or(ServerError::UnsupportedMediaType)?;

    // BRSKI-PRM section 7.7: the registrar's signature and every CA certificate must verify
    // against the pinned domain certificate before the CA certificates become trust anchors.
    let ca_certs = pledge_lib::scac::transform_scac(pledge_lib::scac::TransformScacArgs {
        token_type,
        raw_cacerts: bytes.to_vec(),
        pinned_domain_cert: domain_trust_anchor,
    })
    .map_err(|e| match e {
        ScacError::BadRequest(e) => ServerError::BadRequestWithReason(e.to_string()),
        ScacError::Forbidden(e) => ServerError::Forbidden(e.to_string()),
    })?;

    event!(Level::INFO, "Installing {} CA certificates", ca_certs.len());
    state.write().await.cacerts = Some(ca_certs);

    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use brski_prm_artifacts::token_type::JOSE;
    use tower::ServiceExt;

    use super::*;
    use crate::util::get_test_app;

    #[tokio::test]
    async fn refuses_cacerts_before_a_voucher_was_accepted() {
        let response = get_test_app()
            .await
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/scac")
                    .header(CONTENT_TYPE, JOSE)
                    .header(ACCEPT, JOSE)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
    }
}
