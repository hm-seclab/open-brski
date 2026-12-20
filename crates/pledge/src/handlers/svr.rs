use axum::{
    body::Bytes,
    extract::State,
    http::{
        header::{ACCEPT, CONTENT_TYPE},
        HeaderMap,
    },
};
use brski_prm_artifacts::{
    ietf_voucher::pki::X509,
    status::{pledge::status::BootstrapStatus, voucher::status::VoucherStatus},
    token_type::{PlainTokenType, VoucherTokenType},
};
use common::server_error::ServerError;
use pledge_lib::svr::{
    voucher_success_status, SvrError, TransformSvrArgs, TransformVoucherStatusArgs, VoucherFailure,
};
use signeable_payload::signeable::signed::Signed;
use tracing::{event, Level};

use crate::server::ServerState;
// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Pledge", skip(state, headers, bytes))]
pub async fn handle_svr(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Signed<VoucherStatus>, ServerError> {
    event!(tracing::Level::INFO, "Received svr request");
    event!(tracing::Level::DEBUG, "Headers: {:#?}", headers);

    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    let token_type = VoucherTokenType::from_content_type(content_type)
        .ok_or(ServerError::UnsupportedMediaType)?;

    let accept = headers
        .get(ACCEPT)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequest)?;

    let requested_token_type =
        PlainTokenType::from_content_type(accept).ok_or(ServerError::NotAcceptible)?;

    // BRSKI-PRM section 7.6: a voucher the pledge can not verify is answered with a vStatus
    // reporting the failure, signed like every vStatus with the IDevID, in a 200 OK.
    let status = match accept_voucher(&state, token_type, bytes.to_vec()).await {
        Ok(()) => voucher_success_status(),
        Err(e) => {
            event!(Level::WARN, "Rejecting voucher: {e}");
            e.failure.status()
        }
    };

    let config = state.read().await.config.clone();
    event!(Level::INFO, "Building voucher response");
    let args: TransformVoucherStatusArgs = TransformVoucherStatusArgs {
        status,
        pledge_idevid_chain: vec![X509::from(config.idevid_certificate)],
        pledge_idevid_key: config.idevid_privkey,
        requested_token_type,
    };

    let transformed = pledge_lib::svr::transform_voucher_status(args)?;

    Ok(transformed)
}

/// Verifies the voucher and, if it is good, installs its pinned-domain-cert as the domain trust
/// anchor.
async fn accept_voucher(
    state: &ServerState,
    token_type: VoucherTokenType,
    raw_voucher: Vec<u8>,
) -> Result<(), SvrError> {
    let (config, nonce, registrar_cert) = {
        let state = state.read().await;
        (
            state.config.clone(),
            state.pending_nonce.clone(),
            state.pending_registrar_cert.clone(),
        )
    };
    let Some(nonce) = nonce else {
        // Without a request of ours this is no voucher for us; the state stays as it is.
        return Err(SvrError {
            failure: VoucherFailure::NoRequest,
            cause: anyhow::anyhow!("No voucher request outstanding"),
        });
    };
    let args: TransformSvrArgs = TransformSvrArgs {
        token_type,
        raw_issued_voucher: raw_voucher,
        vendor_trust_anchor: config.vendor_ca_certificate.into(),
        serial_number: config.config.idev_id,
        nonce: Some(nonce.clone()),
        registrar_cert,
        idevid_certificate: config.idevid_certificate.clone().into(),
    };

    let voucher = match pledge_lib::svr::transform_svr(args) {
        Ok(voucher) => voucher,
        Err(e) => {
            state.write().await.bootstrap = BootstrapStatus::VoucherError;
            return Err(e);
        }
    };

    // transform_svr made sure it is there.
    let Some(trust_anchor) = voucher.details.pinned_domain_cert else {
        return Err(SvrError {
            failure: VoucherFailure::Voucher,
            cause: anyhow::anyhow!("Voucher has no pinned-domain-cert"),
        });
    };

    event!(Level::INFO, "Drawing trust anchor from received voucher");
    // Only a voucher from our manufacturer's MASA gets here, so its pinned cert is the domain.
    let mut state = state.write().await;
    // A concurrent request may have used up the nonce since we read it.
    if state.pending_nonce.as_ref() != Some(&nonce) {
        return Err(SvrError {
            failure: VoucherFailure::NoRequest,
            cause: anyhow::anyhow!("Voucher request was answered meanwhile"),
        });
    }
    state.trust_anchor = Some(trust_anchor);
    // A new domain: CA certificates and LDevID of an earlier one no longer apply.
    state.cacerts = None;
    state.ldevid_cert = None;
    state.bootstrap = BootstrapStatus::VoucherSuccess;
    // The nonce is used up: the same voucher must not be accepted twice.
    state.pending_nonce = None;
    state.pending_registrar_cert = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use brski_prm_artifacts::token_type::{JOSE, JWS_VOUCHER};
    use signeable_payload::signeable::raw_signed::RawSigned;
    use tower::ServiceExt;

    use super::*;
    use crate::util::get_test_app;

    #[tokio::test]
    async fn unverifiable_voucher_gets_a_signed_failure_status() {
        let response = get_test_app()
            .await
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/svr")
                    .header(CONTENT_TYPE, JWS_VOUCHER)
                    .header(ACCEPT, JOSE)
                    .body(Body::from("not a voucher"))
                    .unwrap(),
            )
            .await
            .unwrap();
        // BRSKI-PRM section 7.6: the vStatus comes in a 200 OK, failure or not.
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let verified = RawSigned::<VoucherStatus>::new(body.to_vec())
            .into_verifyable_boxed(PlainTokenType::JOSE.signature_type().get_sv().unwrap())
            .verify(None)
            .unwrap();
        let status = verified.payload();
        assert!(!status.status);
        assert_eq!(status.reason_context.pvs_details, "no-request");
    }
}
