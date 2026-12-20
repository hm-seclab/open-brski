use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{
        header::{ACCEPT, CONTENT_TYPE},
        HeaderMap, Response,
    },
};

use brski_prm_artifacts::{
    ietf_voucher::pki::X509Req,
    per::{response::PledgeEnrollRequestResponse, response_payload::PledgeEnrollRequest},
    rer::response::RegistrarEnrollRequestResponse,
    token_type::{PlainTokenType, PKCS7},
};
use signeable_payload::{
    signeable::{raw_signed::RawSigned, verified::Verified},
    DefaultSignerVerifyer,
};

use common::{
    pki::{subject_serial_number, verify_chain},
    server_error::ServerError,
    util::is_pkcs7,
};
use tracing::{event, Level};

use crate::{client, server::server::ServerState, sign_cert};

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Registrar", skip(state, headers, bytes))]
pub async fn handle_requestenroll(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response<Body>, ServerError> {
    event!(Level::INFO, "Received requestenroll request");
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    let token_type =
        PlainTokenType::from_content_type(content_type).ok_or(ServerError::UnsupportedMediaType)?;

    let accept = headers
        .get(ACCEPT)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    is_pkcs7(accept)?;

    // TODO check if accept and content type match

    event!(Level::INFO, "Parsing raw signed PER from body");
    let signed_per = RawSigned::new(bytes.to_vec());

    let verifyer = token_type
        .signature_type()
        .get_sv::<PledgeEnrollRequest>()?;

    let decoded: Verified<PledgeEnrollRequest> =
        signed_per.into_verifyable_boxed(verifyer).verify(None)?;

    // The PER must come from a pledge with a trusted IDevID; its serial goes into the LDevID.
    let per_chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "PER carries no x5c certificate chain".to_string(),
            ))?;
    let idevid = verify_chain(&[state.config.idevid_ca_certificate.clone()], &per_chain)?;
    let serial = subject_serial_number(&idevid)?;

    let csr: X509Req = decoded.payload().csr.p10_csr.clone();

    // Proof of possession: the CSR is signed with the key it asks a certificate for.
    let csr_key = csr.public_key()?;
    if !csr.verify(&csr_key)? {
        return Err(ServerError::Forbidden(
            "CSR signature does not match its public key".to_string(),
        ));
    }

    let ca_key = openssl::pkey::PKey::private_key_from_pkcs8(&state.config.ca_key)?;

    event!(Level::INFO, "Signing certificate");
    let signed_cert =
        sign_cert::mk_ca_signed_cert(&state.config.ca_certificate, &ca_key, &csr, &serial)?;

    event!(Level::INFO, "Created certificate for pledge");
    event!(Level::DEBUG, "Signed certificate: {:#?}", signed_cert);

    let response = RegistrarEnrollRequestResponse(signed_cert.into());

    let res: Response<Body> = axum::response::Response::builder()
        .header(CONTENT_TYPE, PKCS7)
        .body(response.0.to_der().unwrap().into())
        .unwrap();

    event!(Level::INFO, "Returning signed certificate in response");
    event!(Level::DEBUG, "Response: {:#?}", response);

    Ok(res)
}
