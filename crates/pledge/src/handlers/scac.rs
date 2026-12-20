use axum::{
    body::Bytes,
    extract::State,
    http::{
        header::{ACCEPT, CONTENT_TYPE},
        HeaderMap,
    },
    Json,
};
use brski_prm_artifacts::{cacerts::response_payload::CaCerts, token_type::PlainTokenType};
use common::server_error::ServerError;
use signeable_payload::{signeable::raw_signed::RawSigned, DefaultSignerVerifyer};
use tracing::{event, Level};

use crate::{parsed_config::ParsedConfig, server::ServerState};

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

    let accept = headers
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

    let signed_cacerts: RawSigned<CaCerts> = RawSigned::new(bytes.to_vec());
    event!(Level::INFO, "Decoding WrappedCaCerts");

    let verifier = token_type.signature_type().get_sv::<CaCerts>()?;

    let decoded = signed_cacerts
        .into_verifyable_boxed(verifier)
        .verify(Default::default())?;

    let ca_certs = decoded.payload().clone().x5bag;

    let chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "cacerts carry no x5c certificate chain".to_string(),
            ))?;
    let anchor = pledge_lib::trust::parse(&domain_trust_anchor)?;
    pledge_lib::trust::verify_chain(&anchor, &chain)
        .map_err(|e| ServerError::Forbidden(e.to_string()))?;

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
