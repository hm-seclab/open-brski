use axum::{extract::State, http::HeaderMap};
use common::{server_error::ServerError, util::accepted};
use tracing::{event, Level};

use crate::server::ServerState;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Pledge", skip(state, headers))]
pub async fn handle_dif(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> Result<String, ServerError> {
    event!(Level::INFO, "Received DIF request");
    // open-brski extension, not in BRSKI-PRM: the answer is text/plain only.
    accepted(&headers, &["text/plain"])?;

    let cloned_state = state.read().await.clone();
    let res = cloned_state
        .config
        .pledge_info
        .data_interchance_format
        .as_content_type();

    Ok(res.to_string())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{header::ACCEPT, Request, StatusCode},
    };
    use tower::util::ServiceExt;

    use crate::util::get_test_app;

    async fn dif(accept: Option<&str>) -> StatusCode {
        let mut request = Request::builder().uri("/.well-known/brski/dif");
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        get_test_app()
            .await
            .unwrap()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn accept_is_optional_and_negotiated() {
        assert_eq!(dif(None).await, StatusCode::OK);
        assert_eq!(dif(Some("text/*")).await, StatusCode::OK);
        assert_eq!(
            dif(Some("application/json")).await,
            StatusCode::NOT_ACCEPTABLE
        );
    }
}
