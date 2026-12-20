use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap},
};
use brski_prm_artifacts::{status::voucher::status::VoucherStatus, token_type::PlainTokenType};
use common::{
    pki::{subject_serial_number, verify_chain},
    server_error::ServerError,
};
use signeable_payload::signeable::raw_signed::RawSigned;
use tracing::{event, Level};

use crate::server::server::ServerState;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Registrar", skip(state, headers, bytes))]
pub async fn handle_voucher_status(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<(), ServerError> {
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    event!(Level::INFO, "Received voucher_status request");

    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    event!(Level::INFO, "Parsing Voucher Status from body");

    let signed_vstatus: RawSigned<VoucherStatus> = RawSigned::new(bytes.to_vec());

    let token_type =
        PlainTokenType::from_content_type(content_type).ok_or(ServerError::UnsupportedMediaType)?;

    let verifier = token_type.signature_type().get_sv::<VoucherStatus>()?;

    let decoded = signed_vstatus
        .into_verifyable_boxed(verifier)
        .verify(None)?;

    // BRSKI-PRM section 7.9: the vStatus is signed with the pledge's IDevID, and only an
    // accepted pledge may report.
    let chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "Status carries no x5c certificate chain".to_string(),
            ))?;
    let signer = verify_chain(
        std::slice::from_ref(&state.config.idevid_ca_certificate),
        &chain,
    )?;
    if !state.is_accepted(&subject_serial_number(&signer)?) {
        return Err(ServerError::Forbidden(
            "Status from a pledge that was not accepted".to_string(),
        ));
    }

    let status = decoded.payload();

    event!(Level::INFO, "Voucher Status: {:#?}", status);

    Ok(())
}

#[cfg(test)]
mod tests {
    //! GHSA-h9gx-8hf8-6phv: status reports only from accepted pledges with a trusted IDevID.
    use super::*;
    use crate::server::server::test_support;
    use brski_prm_artifacts::status::voucher::response::VoucherStatusResponse;
    use example_certs::OpensslTestCerts;
    use openssl::{
        pkey::{PKey, Private},
        x509::X509,
    };
    use signeable_payload::signeable::{signing_context::BasicSigningContext, unsigned::Unsigned};

    const SERIAL: &str = "00-D0-E5-F2-00-02";

    fn vstatus(pledge: &(X509, PKey<Private>)) -> Bytes {
        let unsigned: Unsigned<VoucherStatus> = VoucherStatusResponse::new(
            VoucherStatus::default(),
            [pledge.0.clone()],
            PlainTokenType::COSE,
        )
        .try_into()
        .unwrap();
        unsigned
            .into_signeable_boxed(PlainTokenType::COSE.signature_type().get_sv().unwrap())
            .sign(
                pledge.1.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap()
            .data()
            .into()
    }

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            PlainTokenType::COSE.as_content_type().parse().unwrap(),
        );
        h
    }

    #[tokio::test]
    async fn accepts_status_only_from_an_accepted_trusted_pledge() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let attacker: OpensslTestCerts = example_certs::generate_certs().into();
        let state = test_support::state(&certs);

        let not_accepted =
            handle_voucher_status(State(state.clone()), headers(), vstatus(&certs.pledge)).await;
        assert!(matches!(not_accepted, Err(ServerError::Forbidden(_))));

        state.accept(SERIAL.to_string());
        // Same serial number, but an IDevID from a CA the registrar does not trust.
        let forged =
            handle_voucher_status(State(state.clone()), headers(), vstatus(&attacker.pledge)).await;
        assert!(forged.is_err());

        let genuine = handle_voucher_status(State(state), headers(), vstatus(&certs.pledge)).await;
        assert!(genuine.is_ok());
    }
}
