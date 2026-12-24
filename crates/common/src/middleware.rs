use std::time::Duration;

use axum::{
    error_handling::HandleErrorLayer, extract::DefaultBodyLimit, http::StatusCode, BoxError, Router,
};
use tower::{limit::GlobalConcurrencyLimitLayer, load_shed::LoadShedLayer, ServiceBuilder};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

/// BRSKI artifacts are certificates and signed JSON or CBOR, a few KiB each.
pub const MAX_BODY_SIZE: usize = 256 * 1024;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_CONCURRENT_REQUESTS: usize = 64;

/// Bounds body size, duration and number of requests in flight, so that no peer can exhaust
/// a service. Apply it last, so it wraps every route.
pub fn limit_requests(router: Router) -> Router {
    router
        // DefaultBodyLimit covers axum's extractors, RequestBodyLimitLayer also handlers that
        // read the raw body.
        .layer(DefaultBodyLimit::max(MAX_BODY_SIZE))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_SIZE))
        .layer(
            ServiceBuilder::new()
                // Requests over the limit are refused at once rather than queued without bound.
                .layer(HandleErrorLayer::new(|_: BoxError| async {
                    StatusCode::SERVICE_UNAVAILABLE
                }))
                .layer(LoadShedLayer::new())
                .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
                // Inside the concurrency limit, so a slow request frees its slot in time.
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::SERVICE_UNAVAILABLE,
                    REQUEST_TIMEOUT,
                )),
        )
}

pub async fn log_request_size(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> impl axum::response::IntoResponse {
    // Extract the content length from the request headers if available
    if let Some(content_length) = request.headers().get(axum::http::header::CONTENT_LENGTH) {
        if let Ok(size) = content_length.to_str() {
            let uri = request.uri();
            tracing::info!("Requested {} - Payload size: {} bytes", uri, size);
        }
    } else {
        tracing::info!("Request size: unknown (no Content-Length header)");
    }

    // Proceed to the next layer
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request, routing::post};
    use tower::ServiceExt;

    use super::*;

    fn app() -> Router {
        limit_requests(Router::new().route(
            "/",
            post(|body: axum::body::Bytes| async move { body.len().to_string() }),
        ))
    }

    // Without a Content-Length header the limit can only apply while reading the body.
    fn request(len: usize, with_length: bool) -> Request<Body> {
        let mut builder = Request::post("/");
        if with_length {
            builder = builder.header("content-length", len);
        }
        builder.body(Body::from(vec![0u8; len])).unwrap()
    }

    #[tokio::test]
    async fn oversized_body_is_rejected_with_413() {
        for with_length in [true, false] {
            let res = app()
                .oneshot(request(MAX_BODY_SIZE + 1, with_length))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    #[tokio::test]
    async fn body_within_limit_is_accepted() {
        let res = app().oneshot(request(MAX_BODY_SIZE, true)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
