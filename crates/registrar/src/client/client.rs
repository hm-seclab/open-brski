use brski_prm_artifacts::{
    ietf_voucher::{artifact::VoucherArtifact, VoucherRequest},
    token_type::VoucherTokenType,
};
use common::server_error::ServerError;
use reqwest::header::CONTENT_TYPE;
use signeable_payload::signeable::{raw_signed::RawSigned, signed::Signed};
use tracing::{event, Level};

use crate::masa_url::MasaUrl;

use reqwest::{header::ACCEPT, Client};

/// `token_type` is the format of the RVR, which the voucher must come in too (BRSKI-PRM
/// section 7.3.1). It is passed explicitly: the `cty` header of the RVR describes its payload,
/// not the media type of the request.
#[tracing::instrument(target = "Registrar", skip(rvr, client))]
pub async fn get_voucher_from_masa(
    masa_url: &MasaUrl,
    rvr: Signed<VoucherRequest>,
    token_type: VoucherTokenType,
    client: &Client,
) -> Result<RawSigned<VoucherArtifact>, ServerError> {
    event!(Level::DEBUG, "PVR to be sent: {:#?}", rvr);

    let requestvoucher_masa_url = format!("{}/.well-known/brski/requestvoucher", masa_url.base());

    let rvr_content_type = token_type.as_content_type();
    let requested_voucher_content_type = rvr_content_type;

    event!(
        Level::INFO,
        "Sending RVR to MASA at {:?}",
        requestvoucher_masa_url
    );

    let response = client
        .post(requestvoucher_masa_url)
        .header(ACCEPT, requested_voucher_content_type)
        .header(CONTENT_TYPE, rvr_content_type)
        .body(rvr.data())
        .send()
        .await?;

    event!(Level::INFO, "Received response from MASA");

    if !response.status().is_success() {
        return Err(ServerError::BadResponse(format!(
            "Sending RVR to MASA failed with Status: {}",
            response.status()
        )));
    }

    if response.headers().get(CONTENT_TYPE).is_none() {
        return Err(ServerError::BadResponse(
            "No content type in response".to_string(),
        ));
    }

    if let Some(content_type) = response.headers().get(CONTENT_TYPE) {
        if content_type != requested_voucher_content_type {
            return Err(ServerError::BadResponse(
                "Wrong content type in response".to_string(),
            ));
        }
    }

    let response_data = response.bytes().await?;
    event!(Level::INFO, "Received issued voucher response data");
    event!(Level::INFO, "Parsing response data as raw signed voucher");
    let raw_signed_voucher_artifact: RawSigned<VoucherArtifact> =
        RawSigned::from(response_data.to_vec().to_vec());

    Ok(raw_signed_voucher_artifact)
}

/// RFC 8995 section 5.8: posts the signed RVR, as sent for the voucher, to the MASA's
/// requestauditlog endpoint and returns the JSON audit-log.
#[tracing::instrument(target = "Registrar", skip(signed_rvr, client))]
pub async fn get_audit_log_from_masa(
    masa_url: &MasaUrl,
    signed_rvr: Vec<u8>,
    rvr_content_type: &str,
    client: &Client,
) -> Result<Vec<u8>, ServerError> {
    let url = format!("{}/.well-known/brski/requestauditlog", masa_url.base());
    event!(Level::INFO, "Requesting audit-log from MASA at {:?}", url);
    let response = client
        .post(url)
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, rvr_content_type)
        .body(signed_rvr)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(ServerError::BadResponse(format!(
            "Requesting the audit-log from the MASA failed with Status: {}",
            response.status()
        )));
    }
    Ok(response.bytes().await?.to_vec())
}
