use brski_prm_artifacts::{
    per::response_payload::PledgeEnrollRequest, rer, token_type::PKCS7_CERTS_ONLY,
};
use common::{server_error::ServerError, util::is_pkcs7_certs_only};
use signeable_payload::signeable::raw_signed::RawSigned;
use tracing::event;

use crate::{parsed_config::ParsedConfig, PledgeCtx};

use reqwest::{
    header::{ACCEPT, CONTENT_TYPE},
    Client,
};

#[tracing::instrument(
    skip(client, parsed_config, per),
    target = "RegistrarAgent",
    name = "send_per_to_registrar"
)]
pub async fn send_per_to_registrar(
    parsed_config: &ParsedConfig,
    per: RawSigned<PledgeEnrollRequest>,
    client: &Client,
    ctx: &PledgeCtx,
) -> Result<rer::response::RegistrarEnrollRequestResponse, ServerError> {
    let data = per.data();

    let request_enroll_registrar_url = format!(
        "{}/.well-known/brski/requestenroll",
        parsed_config.config.registrar_url
    );

    event!(
        tracing::Level::INFO,
        "Sending PER to registrar at: {}",
        request_enroll_registrar_url
    );

    let response = client
        .post(request_enroll_registrar_url)
        .header(ACCEPT, PKCS7_CERTS_ONLY)
        .header(
            CONTENT_TYPE,
            ctx.pledge_info.supported_token_type.as_content_type(),
        )
        .body(data)
        .send()
        .await?;

    event!(tracing::Level::INFO, "Received PER response");

    event!(tracing::Level::INFO, "Verifying PER response");

    if !response.status().is_success() {
        return Err(ServerError::BadResponse(
            "Sending PER to registrar failed".to_string(),
        ));
    }

    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .ok_or_else(|| ServerError::BadResponse("No content type in response".to_string()))?;
    if !content_type.to_str().is_ok_and(is_pkcs7_certs_only) {
        return Err(ServerError::BadResponse(format!(
            "Wrong content type in response - Expected: {PKCS7_CERTS_ONLY}, Actual: {content_type:?}"
        )));
    }

    let response_data = common::util::read_body(response).await?;

    event!(
        tracing::Level::INFO,
        "Received PER response_data - Issued Certificate"
    );
    event!(
        tracing::Level::DEBUG,
        "PER Response Data: Bytes with length {}",
        response_data.len()
    );

    // Section 7.4.1 forbids changing it, so it goes to the pledge as received. Parsing it here
    // only catches a broken response before the pledge sees it.
    let res = rer::response::RegistrarEnrollRequestResponse(response_data);
    let certificates = res
        .certificates()
        .map_err(|e| ServerError::BadResponse(e.to_string()))?;

    event!(tracing::Level::INFO, "Parsed PER Response Data");
    event!(
        tracing::Level::DEBUG,
        "PER Response Data: {} certificate(s)",
        certificates.len()
    );

    Ok(res)
}
