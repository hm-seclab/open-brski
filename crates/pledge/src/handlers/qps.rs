use axum::{body::Bytes, extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    status::pledge::status::{BootstrapStatus, PledgeStatus},
    token_type::PlainTokenType,
};
use common::{
    server_error::ServerError,
    util::{accepted, content_type},
};
use pledge_lib::qps::QpsError;
use signeable_payload::signeable::signed::Signed;
use tracing::{event, Level};

use crate::server::ServerState;

#[tracing::instrument(target = "Pledge", skip(state, headers, bytes))]
// We don't trust client's to supply just any base64 encoded data, so we parse it.
pub async fn handle_qps(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Signed<PledgeStatus>, ServerError> {
    event!(Level::INFO, "Received qps request");
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    let token_type = PlainTokenType::from_content_type(content_type(&headers)?)
        .ok_or(ServerError::UnsupportedMediaType)?;

    // The status is signed in the request's format, so that is the only one we can answer in;
    // it is also the default without Accept.
    accepted(&headers, &[token_type.as_content_type()])?;

    let args = {
        let state = state.read().await;
        // BRSKI-PRM section 7.11.2.1: only enroll-success is signed with the LDevID.
        let sign_chain = match (&state.ldevid_cert, state.bootstrap) {
            (Some(ldevid), BootstrapStatus::EnrollSuccess) => vec![ldevid.clone()],
            _ => vec![state.config.idevid_certificate.clone().into()],
        };
        pledge_lib::qps::TransformQpsArgs {
            token_type,
            raw_status_query: bytes.to_vec(),
            serial_number: state.config.config.idev_id.clone(),
            domain_trust_anchors: state.domain_trust_anchors(),
            bootstrap_status: state.bootstrap,
            sign_chain,
            sign_key: state.config.idevid_privkey.clone(),
        }
    };

    pledge_lib::qps::transform_qps(args).map_err(|e| {
        // The details stay in the log; the response names only the failed check.
        event!(Level::WARN, "Rejecting tStatus: {e:#}");
        match e {
            QpsError::BadRequest(_) => {
                ServerError::BadRequestWithReason("Unsupported or malformed tStatus".to_string())
            }
            QpsError::Forbidden(_) => {
                ServerError::Forbidden("tStatus does not verify against the domain".to_string())
            }
            QpsError::Internal(e) => ServerError::InternalError(e),
        }
    })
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
    use brski_prm_artifacts::token_type::JOSE;

    use super::*;
    use crate::util::get_test_app;
    use tower::util::ServiceExt;

    #[tokio::test]
    async fn factory_default_pledge_reports_its_state() {
        use brski_prm_artifacts::status::pledge::status::{PledgeStatusQuery, StatusType};
        use signeable_payload::{
            header::HeaderSet, signeable::raw_signed::RawSigned, BasicSigningContext, Unsigned,
        };

        let agent = example_certs::generate_certs().registrar_agent;
        let query = PledgeStatusQuery {
            version: 1,
            serial_number: cli::config::PledgeConfig::default().idev_id,
            created_on: chrono::Utc::now(),
            status_type: StatusType::Bootstrap,
        };
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[agent.0.der().to_vec()], true);
        let tstatus = Unsigned::new(query, header)
            .into_signeable_boxed(PlainTokenType::JOSE.signature_type().get_sv().unwrap())
            .sign(agent.1.serialize_der(), BasicSigningContext::new())
            .unwrap()
            .data();

        let response = get_test_app()
            .await
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/qps")
                    .header(CONTENT_TYPE, JOSE)
                    .header(ACCEPT, JOSE)
                    .body(Body::from(tstatus))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let verified = RawSigned::<PledgeStatus>::new(body.to_vec())
            .into_verifyable_boxed(PlainTokenType::JOSE.signature_type().get_sv().unwrap())
            .verify(None)
            .unwrap();
        assert_eq!(
            verified.payload(),
            &PledgeStatus::bootstrap(BootstrapStatus::FactoryDefault)
        );
    }

    /// Section 7.11: a tStatus whose signature does not verify is 403; neither it nor a
    /// malformed one reveals the internal error.
    #[tokio::test]
    async fn bad_signature_is_403_and_errors_do_not_leak() {
        use brski_prm_artifacts::status::pledge::status::{PledgeStatusQuery, StatusType};
        use signeable_payload::{header::HeaderSet, BasicSigningContext, Unsigned};

        let agent = example_certs::generate_certs().registrar_agent;
        let evil = example_certs::generate_certs().registrar_agent;
        let query = PledgeStatusQuery {
            version: 1,
            serial_number: cli::config::PledgeConfig::default().idev_id,
            created_on: chrono::Utc::now(),
            status_type: StatusType::Bootstrap,
        };
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[agent.0.der().to_vec()], true);
        let forged = Unsigned::new(query, header)
            .into_signeable_boxed(PlainTokenType::JOSE.signature_type().get_sv().unwrap())
            .sign(evil.1.serialize_der(), BasicSigningContext::new())
            .unwrap()
            .data();

        for (body, status, reason) in [
            (
                forged,
                axum::http::StatusCode::FORBIDDEN,
                "Forbidden: tStatus does not verify against the domain",
            ),
            (
                b"{}".to_vec(),
                axum::http::StatusCode::BAD_REQUEST,
                "Bad Request: Unsupported or malformed tStatus",
            ),
        ] {
            let response = get_test_app()
                .await
                .unwrap()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/.well-known/brski/qps")
                        .header(CONTENT_TYPE, JOSE)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&body).trim_end(), reason);
        }
    }

    #[tokio::test]
    async fn test_illegal_content_type() {
        let app = get_test_app().await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/qps")
                    .header(CONTENT_TYPE, "application/text")
                    .body(Body::empty())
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
    async fn test_invalid_jws() {
        let app = get_test_app().await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/qps")
                    .header(CONTENT_TYPE, JOSE)
                    .header(ACCEPT, JOSE)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_invalid_accept() {
        let app = get_test_app().await.unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/brski/qps")
                    .header(CONTENT_TYPE, JOSE)
                    .header(ACCEPT, "application/text")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::NOT_ACCEPTABLE);
    }
}
