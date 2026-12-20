use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap},
    response::{IntoResponse, Response},
};
use brski_prm_artifacts::{
    ietf_voucher::VoucherRequest,
    token_type::{TokenType, VoucherTokenType},
};
use common::{pki::domain_id, server_error::ServerError, util::signature_error};
use signeable_payload::signeable::raw_signed::RawSigned;
use tracing::{event, Level};

use super::requestvoucher::check_rvr;
use crate::server::server::ServerState;

/// RFC 8995 section 5.8: the registrar posts the same signed RVR it used for the voucher and
/// gets the device's audit-log, if its domain ever owned the device.
#[tracing::instrument(target = "MASA", skip(state, headers, bytes))]
pub async fn handle_requestauditlog(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, ServerError> {
    event!(Level::INFO, "Received requestauditlog request");

    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;
    let token_type = TokenType::Voucher(
        VoucherTokenType::from_content_type(content_type)
            .ok_or(ServerError::UnsupportedMediaType)?,
    );

    // The request is checked exactly like a voucher request.
    let verified = RawSigned::<VoucherRequest>::new(bytes.to_vec())
        .into_verifyable_boxed(token_type.signature_type().get_sv::<VoucherRequest>()?)
        .verify(None)
        .map_err(signature_error)?;
    let rvr_chain =
        verified
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "RVR carries no x5c certificate chain".to_string(),
            ))?;
    let (pvr, domain_ca) = check_rvr(&state.config, &token_type, verified.payload(), &rvr_chain)?;

    let log = state
        .audit_log
        .response(&pvr.details.serial_number, &domain_id(&domain_ca)?)
        .ok_or_else(|| ServerError::NotFound("No audit log for this device".to_string()))?;

    event!(Level::INFO, "Returning audit-log");
    Ok((
        [(CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&log)?,
    )
        .into_response())
}
