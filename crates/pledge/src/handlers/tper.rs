use axum::{body::Bytes, extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    per::{response_payload::PledgeEnrollRequest, trigger::EnrollTrigger},
    token_type::DataInterchangeFormat,
};
use common::{media_type::same_essence, server_error::ServerError, util::content_type};
use pledge_lib::tper::TransformPerArgs;
use tracing::{event, info, Level};

use signeable_payload::signeable::signed::Signed;

use super::requested_token_type;
use crate::server::ServerState;

#[tracing::instrument(target = "Pledge", skip(state, headers, bytes))]
// We don't trust client's to supply just any base64 encoded data, so we parse it.
pub async fn handle_tper(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Signed<PledgeEnrollRequest>, ServerError> {
    event!(Level::INFO, "Received tPER request");
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    let content_type = content_type(&headers)?;

    let cloned_state = state.read().await.clone();

    if !same_essence(
        content_type,
        cloned_state
            .config
            .pledge_info
            .data_interchance_format
            .as_content_type(),
    ) {
        return Err(ServerError::UnsupportedMediaType);
    }

    // Section 7.2: without Accept the pledge assumes its own format.
    let requested_token_type = requested_token_type(
        &headers,
        &cloned_state.config.pledge_info.supported_token_type,
    )?;

    let cloned_state = state.read().await.clone();

    let payload: EnrollTrigger = match cloned_state.config.pledge_info.data_interchance_format {
        DataInterchangeFormat::JSON => serde_json::from_slice(&bytes)?,
        DataInterchangeFormat::CBOR => ciborium::from_reader(&bytes[..])
            .map_err(|e| ServerError::InternalError(anyhow::anyhow!(e)))?,
    };

    // brski servers can currently only accept one value
    if payload != brski_prm_artifacts::per::trigger::EnrollTrigger::default() {
        return Err(ServerError::BadRequest);
    }

    info!("Drawing private key from state");

    let private_key = state.read().await.config.idevid_privkey.clone();

    info!("Building tPER response payload");

    let csr = pledge_lib::csr::create_csr(&private_key)?;

    let x509 = brski_prm_artifacts::ietf_voucher::pki::X509::from(
        state.read().await.config.idevid_certificate.clone(),
    );

    let args: TransformPerArgs = TransformPerArgs {
        x509_req: csr,
        signature_type: requested_token_type,
        pledge_idevid_key: private_key,
        pledge_idevid_chain: vec![x509],
        last_known_time: state.read().await.last_known_time,
    };

    let signed = pledge_lib::tper::transform_per(args)?;

    Ok(signed)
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
    use brski_prm_artifacts::token_type::{JOSE, JSON};

    use crate::util::get_test_app;
    use tower::util::ServiceExt;

    #[tokio::test]
    async fn test_illegal_content_type() {
        let app = get_test_app().await.unwrap();

        let per = brski_prm_artifacts::per::trigger::EnrollTrigger::default();

        let per = serde_json::to_string(&per).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/tper")
                    .header(CONTENT_TYPE, "application/text")
                    .body(Body::from(per))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }

    #[tokio::test]
    async fn test_invalid_accept() {
        let app = get_test_app().await.unwrap();

        let per = brski_prm_artifacts::per::trigger::EnrollTrigger::default();

        let per = serde_json::to_string(&per).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/tper")
                    .header(CONTENT_TYPE, JSON)
                    .header(ACCEPT, "application/text")
                    .body(Body::from(per))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::NOT_ACCEPTABLE);
    }

    #[tokio::test]
    async fn test_valid_json() {
        let app = get_test_app().await.unwrap();

        let per = brski_prm_artifacts::per::trigger::EnrollTrigger::default();

        let per = serde_json::to_string(&per).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/tper")
                    .header(CONTENT_TYPE, JSON)
                    .header(ACCEPT, JOSE)
                    .body(Body::from(per))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    /// Section 7.2: without Accept the pledge assumes its format and proceeds.
    #[tokio::test]
    async fn missing_accept_assumes_the_default() {
        let per =
            serde_json::to_string(&brski_prm_artifacts::per::trigger::EnrollTrigger::default())
                .unwrap();
        let response = get_test_app()
            .await
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/tper")
                    .header(CONTENT_TYPE, "Application/JSON; charset=utf-8")
                    .body(Body::from(per))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], JOSE);
    }
}
