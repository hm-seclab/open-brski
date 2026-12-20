use axum::{
    body::Body,
    extract::State,
    http::{
        header::{ACCEPT, CONTENT_TYPE},
        HeaderMap,
    },
};
use brski_prm_artifacts::{
    status::{enroll::status::PledgeEnrollStatus, pledge::status::BootstrapStatus},
    token_type::PlainTokenType,
};
use common::{server_error::ServerError, util::is_pkcs7};
use pledge_lib::ser::{transform_ser, TransformSerArgs};
use signeable_payload::signeable::signed::Signed;
use tracing::{event, Level};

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

    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    is_pkcs7(content_type)?;

    let accept = headers
        .get(ACCEPT)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;
    // Verification needs to be taking place later

    let requested_token_type =
        PlainTokenType::from_content_type(accept).ok_or(ServerError::NotAcceptible)?;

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
        domain_trust_anchors,
        serial_number: config.config.idev_id.clone(),
        requested_token_type,
        raw_ldevid_cert: body_bytes.to_vec(),
        pledge_idevid_chain: vec![config.idevid_certificate.into()],
        pledge_idevid_key: config.idevid_privkey,
    };

    let transformed = transform_ser(args)?;
    {
        let mut state = state.write().await;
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
    use axum::{body::Body, http::Request};
    use brski_prm_artifacts::token_type::{JOSE, PKCS7};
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
