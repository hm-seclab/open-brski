use axum::{body::Bytes, extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    ietf_voucher::VoucherRequest,
    token_type::{DataInterchangeFormat, VoucherTokenType},
};
use common::{
    media_type::same_essence,
    server_error::ServerError,
    util::{accepted, content_type},
};
use signeable_payload::signeable::signed::Signed;
use tracing::info;

use crate::server::ServerState;
use pledge_lib::tpvr::{transform_tpvr, TransformTpvrArgs};
// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Pledge", skip(state, headers, bytes))]
pub async fn handle_tpvr(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Signed<VoucherRequest>, ServerError> {
    info!("Received tPVR request");

    let content_type = content_type(&headers)?;

    let cloned_state = state.read().await.clone();

    let expected_content_type = cloned_state
        .config
        .pledge_info
        .data_interchance_format
        .as_content_type();

    if !same_essence(content_type, expected_content_type) {
        info!(
            "Unsupported content type: Expected {}, Got {}",
            content_type, expected_content_type
        );
        return Err(ServerError::UnsupportedMediaType);
    }

    // Section 7.1: without Accept the pledge assumes its voucher-request format; another
    // type is 406.
    let accept = accepted(
        &headers,
        &[cloned_state
            .config
            .pledge_info
            .supported_voucher_type
            .as_content_type()],
    )?;

    let payload: brski_prm_artifacts::pvr::trigger::VoucherRequestTrigger =
        match cloned_state.config.pledge_info.data_interchance_format {
            DataInterchangeFormat::JSON => serde_json::from_slice(&bytes)?,
            DataInterchangeFormat::CBOR => ciborium::from_reader(&bytes[..])
                .map_err(|e| ServerError::InternalError(anyhow::anyhow!(e)))?,
        };

    // at this point in time, we can not verify the PVR Trigger. We also can not verify the agent-signed-data in the PVR Trigger.

    info!("Building tPVR response");

    let registrar_cert = payload.agent_provided_proximity_registrar_cert.clone();
    let args: TransformTpvrArgs = TransformTpvrArgs {
        trigger: payload,
        serial_number: cloned_state.config.config.idev_id.clone(),
        requested_token_type: VoucherTokenType::from_content_type(accept)
            .ok_or(ServerError::NotAcceptible)?,
        pledge_idevid_chain: [state.read().await.config.idevid_certificate.clone().into()].to_vec(),
        pledge_idevid_key: cloned_state.config.idevid_privkey.clone(),
    };

    let result = transform_tpvr(args).map_err(ServerError::InternalError)?;
    {
        let mut state = state.write().await;
        state.pending_nonce = Some(result.nonce);
        state.pending_registrar_cert = Some(registrar_cert);
        state.last_known_time = Some(result.last_known_time);
    }
    Ok(result.signed_pvr)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{
            header::{ACCEPT, CONTENT_TYPE},
            Request, StatusCode,
        },
        response::Response,
    };
    use signeable_payload::signeable::raw_signed::RawSigned;
    use tower::util::ServiceExt;

    use crate::util::get_test_app;

    /// The test pledge speaks JSON with JWS. The pledge checks neither field of the trigger.
    async fn tpvr(content_type: &str, accept: Option<&str>) -> Response {
        let cert: example_certs::OpensslTestCerts = example_certs::generate_certs().into();
        let trigger = brski_prm_artifacts::pvr::trigger::VoucherRequestTrigger {
            agent_provided_proximity_registrar_cert: cert.registrar.0.into(),
            agent_signed_data: RawSigned::new(b"{}".to_vec()),
        };
        let trigger = serde_json::to_string(&trigger).unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri("/.well-known/brski/tpvr")
            .header(CONTENT_TYPE, content_type);
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        get_test_app()
            .await
            .unwrap()
            .oneshot(request.body(Body::from(trigger)).unwrap())
            .await
            .unwrap()
    }

    /// Section 7.1: "If the Accept header was not provided ..., the pledge assumes that the
    /// accepted response format is application/voucher-jws+json and proceeds processing."
    #[tokio::test]
    async fn missing_accept_assumes_the_default() {
        let response = tpvr("application/json", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/voucher-jws+json"
        );
    }

    #[tokio::test]
    async fn accept_list_case_and_parameters() {
        for accept in [
            "Application/Voucher-JWS+JSON",
            "application/voucher+cose;q=0.9, application/voucher-jws+json",
            "*/*",
        ] {
            let response = tpvr("application/json; charset=utf-8", Some(accept)).await;
            assert_eq!(response.status(), StatusCode::OK, "{accept}");
        }
    }

    /// Section 7.1: an unsupported Accept is 406, an unsupported Content-Type 415.
    #[tokio::test]
    async fn wrong_accept_is_406_wrong_content_type_415() {
        let response = tpvr("application/json", Some("application/voucher+cose")).await;
        assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
        let response = tpvr("application/cbor", None).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}
