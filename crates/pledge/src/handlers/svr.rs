use axum::{body::Bytes, extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    ietf_voucher::pki::X509,
    status::{pledge::status::BootstrapStatus, voucher::status::VoucherStatus},
    token_type::VoucherTokenType,
};
use common::{server_error::ServerError, util::content_type};
use pledge_lib::svr::{
    voucher_success_status, SvrError, TransformSvrArgs, TransformVoucherStatusArgs, VoucherFailure,
};
use signeable_payload::signeable::signed::Signed;
use tracing::{event, Level};

use super::requested_token_type;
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

    let token_type = VoucherTokenType::from_content_type(content_type(&headers)?)
        .ok_or(ServerError::UnsupportedMediaType)?;
    // The pledge takes vouchers in the format of its own voucher request only. The sender must
    // not pick the format, and with it the checks: only JWS vouchers are countersigned.
    let supported = state.read().await.config.pledge_info.supported_voucher_type;
    if token_type.as_content_type() != supported.as_content_type() {
        return Err(ServerError::UnsupportedMediaType);
    }

    // Checked before the voucher is processed: a 406 must not leave it half accepted.
    let requested_token_type = requested_token_type(
        &headers,
        &state.read().await.config.pledge_info.supported_token_type,
    )?;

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
            // Only a pledge without a domain records the failure: a rejected voucher, which
            // anyone can send, must not undo a bootstrap.
            let mut state = state.write().await;
            if matches!(
                state.bootstrap,
                BootstrapStatus::FactoryDefault | BootstrapStatus::VoucherError
            ) {
                state.bootstrap = BootstrapStatus::VoucherError;
            }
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
    use axum::{
        body::Body,
        http::{
            header::{ACCEPT, CONTENT_TYPE},
            Request,
        },
    };
    use brski_prm_artifacts::token_type::{PlainTokenType, COSE_VOUCHER, JOSE, JWS_VOUCHER};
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

    #[tokio::test]
    async fn voucher_in_another_format_than_the_pledges_is_415() {
        // The test pledge speaks JWS. A COSE voucher would skip the countersignature check.
        let response = get_test_app()
            .await
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/svr")
                    .header(CONTENT_TYPE, COSE_VOUCHER)
                    .header(ACCEPT, JOSE)
                    .body(Body::from("not a voucher"))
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
    async fn rejected_voucher_does_not_undo_an_enrollment() {
        let state = |bootstrap| {
            std::sync::Arc::new(tokio::sync::RwLock::new(crate::server::State {
                config: crate::util::test_config().unwrap(),
                cacerts: None,
                ldevid_cert: None,
                trust_anchor: None,
                pending_nonce: Some(b"nonce".to_vec()),
                pending_registrar_cert: None,
                last_known_time: None,
                bootstrap,
            }))
        };
        for (before, after) in [
            (
                BootstrapStatus::FactoryDefault,
                BootstrapStatus::VoucherError,
            ),
            (
                BootstrapStatus::EnrollSuccess,
                BootstrapStatus::EnrollSuccess,
            ),
            (
                BootstrapStatus::VoucherSuccess,
                BootstrapStatus::VoucherSuccess,
            ),
        ] {
            let state = state(before);
            let garbage = b"not a voucher".to_vec();
            assert!(accept_voucher(&state, VoucherTokenType::JWS, garbage)
                .await
                .is_err());
            assert_eq!(state.read().await.bootstrap, after);
        }
    }
}
