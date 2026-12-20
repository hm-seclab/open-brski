use axum::{extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    cacerts::{response::CaCertsResponse, response_payload::CaCerts},
    token_type::PlainTokenType,
};
use common::{server_error::ServerError, util::accepted};
use signeable_payload::signeable::{
    signed::Signed, signing_context::BasicSigningContext, unsigned::Unsigned,
};
use tracing::{event, Level};

use crate::server::server::ServerState;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Registrar", skip(state, headers))]
pub async fn handle_wrappedcacerts(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<Signed<CaCerts>, ServerError> {
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    event!(Level::INFO, "Received wrappedcacerts request");

    let ca_certificates = &state.config.ca_certificate;
    let registrar_ldevid_certs = &state.config.registrar_certificate;
    let registrar_ldevid_key = &state.config.registrar_key;

    // Section 7.5: Accept SHOULD be application/jose+json, which is the default without one.
    let accept = accepted(
        &headers,
        &[
            PlainTokenType::JOSE.as_content_type(),
            PlainTokenType::COSE.as_content_type(),
        ],
    )?;

    event!(Level::INFO, "Building wrappedcacerts x5bag");

    let response_payload = CaCerts {
        x5bag: vec![ca_certificates.clone().into()],
    };

    let requested_signature_type =
        PlainTokenType::from_content_type(accept).ok_or(ServerError::NotAcceptible)?;
    let response = CaCertsResponse::new(
        response_payload,
        [registrar_ldevid_certs.clone()],
        requested_signature_type,
    );

    let unsigned_response: Unsigned<CaCerts> = response.try_into()?;

    let requested_token_type =
        PlainTokenType::from_content_type(accept).ok_or(ServerError::NotAcceptible)?;

    let signer = requested_token_type.signature_type().get_sv::<CaCerts>()?;

    let signed = unsigned_response
        .into_signeable_boxed(signer)
        .sign(registrar_ldevid_key, BasicSigningContext::new())?;

    event!(Level::DEBUG, "Encoded wrappedcacerts: {:#?}", signed.data());
    event!(Level::DEBUG, "Sending back wrappedcacerts");

    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::ACCEPT;

    async fn get(accept: Option<&str>) -> Result<Signed<CaCerts>, ServerError> {
        let certs: example_certs::OpensslTestCerts = example_certs::generate_certs().into();
        let state = crate::server::server::test_support::state(&certs);
        let mut headers = HeaderMap::new();
        if let Some(accept) = accept {
            headers.insert(ACCEPT, accept.parse().unwrap());
        }
        handle_wrappedcacerts(State(state), headers).await
    }

    /// Section 7.5: Accept SHOULD be application/jose+json; without one that is assumed.
    #[tokio::test]
    async fn accept_is_optional_and_negotiated() {
        assert!(get(None).await.is_ok());
        assert!(get(Some("application/cose+cbor;q=0.3, */*;q=0.1"))
            .await
            .is_ok());
        assert!(get(Some("Application/JOSE+JSON")).await.is_ok());
        assert!(matches!(
            get(Some("application/json")).await,
            Err(ServerError::NotAcceptible)
        ));
    }
}
