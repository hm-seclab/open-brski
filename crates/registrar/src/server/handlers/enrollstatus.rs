use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap},
};
use brski_prm_artifacts::{status::enroll::status::PledgeEnrollStatus, token_type::PlainTokenType};
use common::{
    pki::{subject_serial_number, verify_chain},
    server_error::ServerError,
};
use signeable_payload::signeable::raw_signed::RawSigned;
use tracing::{event, Level};

use crate::server::server::ServerState;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Registrar", skip(state, headers, bytes))]
pub async fn handle_enrollstatus(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<(), ServerError> {
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    event!(Level::INFO, "Received enrollstatus request");

    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    let token_type =
        PlainTokenType::from_content_type(content_type).ok_or(ServerError::UnsupportedMediaType)?;

    let verifier = token_type.signature_type().get_sv::<PledgeEnrollStatus>()?;

    event!(Level::INFO, "Parsing Enroll Status from body");
    let enroll_status: RawSigned<PledgeEnrollStatus> = RawSigned::new(bytes.to_vec());

    let decoded = enroll_status.into_verifyable_boxed(verifier).verify(None)?;

    // BRSKI-PRM section 7.10: the eStatus is signed with the new LDevID, or with the IDevID
    // when enrollment failed; only an accepted pledge may report.
    let chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "Status carries no x5c certificate chain".to_string(),
            ))?;
    let signer = verify_chain(
        &[
            state.config.ca_certificate.clone(),
            state.config.idevid_ca_certificate.clone(),
        ],
        &chain,
    )?;
    if !state.is_accepted(&subject_serial_number(&signer)?) {
        return Err(ServerError::Forbidden(
            "Status from a pledge that was not accepted".to_string(),
        ));
    }

    let status = decoded.payload();

    event!(Level::INFO, "Enroll Status from Voucher: {:#?}", status);

    Ok(())
}
