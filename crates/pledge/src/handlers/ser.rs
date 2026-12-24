use axum::{body::Body, extract::State, http::HeaderMap};
use brski_prm_artifacts::status::{
    enroll::status::PledgeEnrollStatus, pledge::status::BootstrapStatus,
};
use common::{
    server_error::ServerError,
    util::{content_type, is_pkcs7},
};
use pledge_lib::ser::{transform_ser, TransformSerArgs};
use signeable_payload::signeable::signed::Signed;
use tracing::{event, Level};

use super::requested_token_type;
use crate::server::ServerState;
// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Pledge", skip(state, headers, body))]
pub async fn handle_ser(
    State(state): State<ServerState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Signed<PledgeEnrollStatus>, ServerError> {
    event!(tracing::Level::INFO, "Received ser request");
    event!(tracing::Level::DEBUG, "Headers: {:#?}", headers);
    event!(tracing::Level::DEBUG, "Body: {:#?}", body);

    // Section 7.8: application/pkcs7-mime; smime-type=certs-only.
    is_pkcs7(content_type(&headers)?)?;

    let requested_token_type = requested_token_type(
        &headers,
        &state.read().await.config.pledge_info.supported_token_type,
    )?;

    event!(Level::INFO, "Parsing received LDEVID certificate");

    let body_bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map_err(|_| ServerError::BadRequest)?;

    let (config, domain_trust_anchors) = {
        let state = state.read().await;
        (state.config.clone(), state.domain_trust_anchors())
    };

    // BRSKI-PRM section 7.8: the LDevID must chain to the installed trust anchors. A rejected one
    // is reported in the eStatus, signed with the IDevID.
    let args: TransformSerArgs = TransformSerArgs {
        domain_trust_anchors: domain_trust_anchors.clone(),
        serial_number: config.config.idev_id.clone(),
        requested_token_type,
        raw_ldevid_cert: body_bytes.to_vec(),
        pledge_idevid_chain: vec![config.idevid_certificate.into()],
        pledge_idevid_key: config.idevid_privkey,
    };

    let transformed = transform_ser(args)?;
    {
        let mut state = state.write().await;
        // A voucher of another domain may have been accepted since the anchors were read.
        if state.domain_trust_anchors() != domain_trust_anchors {
            return Err(ServerError::Forbidden(
                "The domain changed while the certificate was checked".to_string(),
            ));
        }
        match transformed.ldevid_cert {
            Some(ldevid) => {
                state.ldevid_cert = Some(ldevid);
                state.bootstrap = BootstrapStatus::EnrollSuccess;
            }
            // Only a pledge waiting for its LDevID records the failure: a rejected
            // Enroll-Response must not undo an enrollment or report one before a voucher.
            None if matches!(
                state.bootstrap,
                BootstrapStatus::VoucherSuccess | BootstrapStatus::EnrollError
            ) =>
            {
                state.bootstrap = BootstrapStatus::EnrollError;
            }
            None => {}
        }
    }

    Ok(transformed.signed_enroll_status)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{
            header::{ACCEPT, CONTENT_TYPE},
            Request,
        },
    };
    use brski_prm_artifacts::token_type::{PlainTokenType, JOSE, PKCS7};
    use signeable_payload::signeable::raw_signed::RawSigned;
    use tower::ServiceExt;

    use super::*;
    use crate::util::get_test_app;

    #[tokio::test]
    async fn enroll_response_before_voucher_gets_a_signed_failure_status() {
        let response = get_test_app()
            .await
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/ser")
                    .header(CONTENT_TYPE, PKCS7)
                    .header(ACCEPT, JOSE)
                    .body(Body::from("not a certificate"))
                    .unwrap(),
            )
            .await
            .unwrap();
        // BRSKI-PRM section 7.8: the eStatus comes in a 200 OK, failure or not.
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let verified = RawSigned::<PledgeEnrollStatus>::new(body.to_vec())
            .into_verifyable_boxed(PlainTokenType::JOSE.signature_type().get_sv().unwrap())
            .verify(None)
            .unwrap();
        assert!(!verified.payload().status);
    }
}
