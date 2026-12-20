use axum::{
    http::{
        header::{ToStrError, CONTENT_TYPE},
        StatusCode,
    },
    response::{IntoResponse, Response},
};
use core::error::Error;
use signeable_payload::error::SigneableError;
use thiserror::Error;
use tracing::{event, info};
#[derive(Error, Debug)]
pub enum ServerError {
    #[error("Bad Request")]
    BadRequest,

    #[error("Bad Request - Reason: {0}")]
    BadRequestWithReason(String),

    #[error("Bad Response - Reason: {0}")]
    BadResponse(String),
    #[error(transparent)]
    OpensslError(#[from] openssl::error::ErrorStack),
    #[error(transparent)]
    JWSError(#[from] josekit::JoseError),

    //#[error("Internal crate error. Please report this issue.")]
    #[error(transparent)]
    InternalError(#[from] anyhow::Error),
    //#[error("Internal BRSKI crate error")]
    #[error(transparent)]
    BRSKIError(#[from] brski_prm_artifacts::error::BRSKIPRMError),

    #[error("Forbidden - Reason: {0}")]
    Forbidden(String),

    #[error("Not Found - Reason: {0}")]
    NotFound(String),

    /// An upstream server (MASA) did not give a usable response.
    #[error("Bad Gateway - Reason: {0}")]
    BadGateway(String),

    /// An upstream server (MASA) did not answer in time.
    #[error("Gateway Timeout - Reason: {0}")]
    GatewayTimeout(String),

    #[error("Not Acceptible")]
    NotAcceptible,

    #[error("Unsupported Media Type")]
    UnsupportedMediaType,

    #[error(transparent)]
    ReqwestError(#[from] reqwest::Error),

    #[error(transparent)]
    IoError(#[from] std::io::Error),

    #[error(transparent)]
    ToStrError(#[from] ToStrError),

    #[error(transparent)]
    SerdeError(#[from] serde_json::Error),

    #[error(transparent)]
    SigneableError(#[from] SigneableError),
}

impl ServerError {
    fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest
            | Self::BadRequestWithReason(_)
            | Self::ToStrError(_)
            | Self::SerdeError(_)
            | Self::SigneableError(_) => StatusCode::BAD_REQUEST,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
            Self::GatewayTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::NotAcceptible => StatusCode::NOT_ACCEPTABLE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The human-readable text for the response body (RFC 8995 section 5.6). Only the reasons
    /// our own checks give go out; internal errors are logged, never sent.
    fn public_message(&self) -> String {
        match self {
            Self::BadRequestWithReason(reason) => format!("Bad Request: {reason}"),
            Self::Forbidden(reason) => format!("Forbidden: {reason}"),
            Self::BadRequest | Self::ToStrError(_) => "Bad Request".to_string(),
            Self::SerdeError(_) => "Bad Request: malformed message".to_string(),
            Self::SigneableError(_) => {
                "Bad Request: signed message can not be parsed or verified".to_string()
            }
            Self::NotFound(_) => "Not Found".to_string(),
            Self::BadGateway(_) => "Bad Gateway: the MASA gave no usable response".to_string(),
            Self::GatewayTimeout(_) => "Gateway Timeout: the MASA did not answer".to_string(),
            Self::NotAcceptible => "Not Acceptable: unsupported Accept media type".to_string(),
            Self::UnsupportedMediaType => "Unsupported Media Type".to_string(),
            Self::BadResponse(_) | Self::ReqwestError(_) => {
                "Internal Server Error: an upstream request failed".to_string()
            }
            _ => "Internal Server Error".to_string(),
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        // Errors quote what peers sent. Escaped, so a line break in it starts no log line of
        // its own.
        event!(tracing::Level::ERROR, error = %self.to_string().escape_debug());
        if let Some(e) = self.source() {
            info!("Caused by: {}", e.to_string().escape_debug());
        }

        let mut body = self.public_message();
        body.push('\n');
        (
            self.status(),
            [(CONTENT_TYPE, "text/plain; charset=utf-8")],
            body,
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn answer(e: ServerError) -> (StatusCode, String, String) {
        let r = e.into_response();
        let status = r.status();
        let ct = r.headers()[CONTENT_TYPE].to_str().unwrap().to_string();
        let body = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        (status, ct, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn every_error_has_a_plain_text_body() {
        for e in [
            ServerError::BadRequest,
            ServerError::NotAcceptible,
            ServerError::UnsupportedMediaType,
            ServerError::NotFound("unknown device".to_string()),
            ServerError::Forbidden("RVR has no agent-sign-cert".to_string()),
        ] {
            let (status, ct, body) = answer(e).await;
            assert!(status.is_client_error());
            assert_eq!(ct, "text/plain; charset=utf-8");
            assert!(!body.trim().is_empty());
        }
        let (status, _, body) =
            answer(ServerError::Forbidden("RVR has no agent-sign-cert".into())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("RVR has no agent-sign-cert"));
    }

    #[tokio::test]
    async fn internal_details_stay_out_of_the_body() {
        let secret = "/etc/brski/masa.key: -----BEGIN PRIVATE KEY----- MIGHAgEA";
        let cases = [
            ServerError::InternalError(anyhow::anyhow!("{secret}")),
            ServerError::IoError(std::io::Error::other(secret)),
            ServerError::BadResponse(secret.to_string()),
            ServerError::SerdeError(serde_json::from_str::<u8>(secret).unwrap_err()),
        ];
        for e in cases {
            let debug = format!("{e:?}");
            let (_, ct, body) = answer(e).await;
            assert_eq!(ct, "text/plain; charset=utf-8");
            assert!(!body.contains("/etc/brski"), "{body}");
            assert!(!body.contains("PRIVATE KEY"), "{body}");
            assert!(!body.contains(&debug), "{body}");
        }
    }
}
