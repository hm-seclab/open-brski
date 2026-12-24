use axum::http::{
    header::{ACCEPT, CONTENT_TYPE},
    HeaderMap,
};
use brski_prm_artifacts::token_type::PKCS7;
use signeable_payload::error::SigneableError;

use crate::{
    media_type::{negotiate, MediaType},
    server_error::ServerError,
};

/// Whether a media type is a certs-only PKCS#7 (RFC 5273 section 3). A missing smime-type
/// parameter is tolerated: the type then still names a CMS object, which the parser checks.
pub fn is_pkcs7_certs_only(content_type: &str) -> bool {
    MediaType::parse(content_type).is_some_and(|m| {
        m.essence == PKCS7
            && m.param("smime-type")
                .is_none_or(|t| t.eq_ignore_ascii_case("certs-only"))
    })
}

/// 415 unless the media type is a certs-only PKCS#7.
pub fn is_pkcs7(content_type: &str) -> Result<(), ServerError> {
    if is_pkcs7_certs_only(content_type) {
        Ok(())
    } else {
        Err(ServerError::UnsupportedMediaType)
    }
}

/// The Content-Type of a request. Without one the content is application/octet-stream at best
/// (RFC 9110 section 8.3), which no BRSKI endpoint takes: 415. A value that is not visible
/// ASCII is malformed: 400.
pub fn content_type(headers: &HeaderMap) -> Result<&str, ServerError> {
    headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::UnsupportedMediaType)?
        .to_str()
        .map_err(|_| ServerError::BadRequestWithReason("Unreadable Content-Type".to_string()))
}

/// The response media type: the one of `offers` the request's Accept field prefers. The first
/// offer is the default, taken when the request has no Accept field (BRSKI-PRM: the recipient
/// "assumes" the default "and proceeds processing"). 406 if none is acceptable.
pub fn accepted<'a>(headers: &HeaderMap, offers: &[&'a str]) -> Result<&'a str, ServerError> {
    // Several Accept lines form one comma-separated list (RFC 9110 section 5.3).
    let values = headers
        .get_all(ACCEPT)
        .iter()
        .map(|v| v.to_str())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ServerError::BadRequestWithReason("Unreadable Accept".to_string()))?;
    let accept = (!values.is_empty()).then(|| values.join(","));
    negotiate(accept.as_deref(), offers).ok_or(ServerError::NotAcceptible)
}

/// Reads a response body of at most [`MAX_BODY_SIZE`](crate::middleware::MAX_BODY_SIZE)
/// bytes. The peers are a pledge nobody authenticated yet, or a server that may be
/// compromised; none of them may fill this process's memory.
pub async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, ServerError> {
    let max = crate::middleware::MAX_BODY_SIZE;
    let too_large = || ServerError::BadResponse("Response body is too large".to_string());
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > max {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A signature that does not verify is 403 (RFC 8995 section 5.6, BRSKI-PRM sections 7.3.1 and
/// 7.4: "not signed correctly", "signature ... cannot be verified"); other errors stay 400.
pub fn signature_error(e: SigneableError) -> ServerError {
    if e.is_signature_failure() {
        // The verifier's error stays in the log.
        tracing::event!(tracing::Level::WARN, "Signature does not verify: {e}");
        ServerError::Forbidden("Signature does not verify".to_string())
    } else {
        e.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    const JOSE: &str = "application/jose+json";
    const COSE: &str = "application/cose+cbor";

    #[tokio::test]
    async fn read_body_stops_at_the_size_limit() {
        use axum::{routing::get, Router};
        const MAX: usize = crate::middleware::MAX_BODY_SIZE;
        let app = Router::new()
            .route("/fits", get(|| async { vec![0u8; MAX] }))
            .route("/long", get(|| async { vec![0u8; MAX + 1] }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(crate::tls::serve(listener, app));

        let client = crate::tls::plain_http_client().unwrap();
        let get = |url: String| {
            let request = client.get(url);
            async move { read_body(request.send().await.unwrap()).await }
        };
        let fits = get(format!("http://{address}/fits")).await;
        assert_eq!(fits.unwrap().len(), MAX);
        let long = get(format!("http://{address}/long")).await;
        assert!(matches!(long, Err(ServerError::BadResponse(_))));

        // A peer that announces no length and never stops sending.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let endless = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = endless.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut peer, _) = endless.accept().await.unwrap();
            let _ = peer.read(&mut [0u8; 1024]).await;
            let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
            let _ = peer.write_all(head.as_bytes()).await;
            let chunk = [b"400\r\n".as_slice(), &[0u8; 1024], b"\r\n"].concat();
            while peer.write_all(&chunk).await.is_ok() {}
        });
        let endless = get(format!("http://{address}/")).await;
        assert!(matches!(endless, Err(ServerError::BadResponse(_))));
    }

    fn headers(accept: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for a in accept {
            h.append(ACCEPT, HeaderValue::from_str(a).unwrap());
        }
        h
    }

    #[test]
    fn pkcs7_parameters_and_case() {
        for ok in [
            "application/pkcs7-mime",
            "application/pkcs7-mime; smime-type=certs-only",
            "Application/PKCS7-MIME;smime-type=\"CERTS-ONLY\"",
            "application/pkcs7-mime; name=cert.p7c; smime-type=certs-only",
        ] {
            assert!(is_pkcs7(ok).is_ok(), "{ok}");
        }
        for bad in [
            "application/pkcs7-mime; smime-type=CMC-request",
            "application/pkcs7-signature",
            "application/jose+json",
            "",
        ] {
            assert!(
                matches!(is_pkcs7(bad), Err(ServerError::UnsupportedMediaType)),
                "{bad}"
            );
        }
    }

    #[test]
    fn missing_accept_takes_the_default() {
        assert_eq!(accepted(&headers(&[]), &[COSE, JOSE]).unwrap(), COSE);
    }

    #[test]
    fn accept_over_several_lines() {
        let h = headers(&["application/cose+cbor;q=0.2", JOSE]);
        assert_eq!(accepted(&h, &[COSE, JOSE]).unwrap(), JOSE);
    }

    #[test]
    fn unacceptable_is_406() {
        let h = headers(&["text/plain"]);
        assert!(matches!(
            accepted(&h, &[COSE, JOSE]),
            Err(ServerError::NotAcceptible)
        ));
    }

    #[test]
    fn missing_content_type_is_415() {
        assert!(matches!(
            content_type(&HeaderMap::new()),
            Err(ServerError::UnsupportedMediaType)
        ));
    }

    /// A JWS and a COSE signature by another key than the x5c names: 403, not 400.
    #[test]
    fn failed_signature_is_403() {
        use signeable_payload::{
            header::HeaderSet,
            signeable::{
                raw_signed::RawSigned, signing_context::BasicSigningContext, unsigned::Unsigned,
            },
            SignatureType,
        };
        let certs = example_certs::generate_certs();
        let other = example_certs::generate_certs();
        let key =
            openssl::pkey::PKey::private_key_from_pem(other.pledge.1.serialize_pem().as_bytes())
                .unwrap()
                .private_key_to_pkcs8()
                .unwrap();
        for (name, new) in [
            ("JWS", (|| SignatureType::JWS) as fn() -> SignatureType),
            ("COSE", || SignatureType::COSE),
        ] {
            let mut header = HeaderSet::new();
            header.set_algorithm("ES256", true);
            header.set_x509_certificate_chain(&[certs.pledge.0.der().to_vec()], true);
            let sv = new().get_sv::<String>().unwrap();
            let signed = Unsigned::new("payload".to_string(), header)
                .into_signeable_boxed(sv)
                .sign(key.clone(), BasicSigningContext::new())
                .unwrap()
                .data();
            let err = RawSigned::<String>::new(signed)
                .into_verifyable_boxed(new().get_sv::<String>().unwrap())
                .verify(None)
                .err()
                .unwrap();
            assert!(
                matches!(signature_error(err), ServerError::Forbidden(_)),
                "{name}"
            );
        }
        // Garbage is a malformed request, not a failed signature.
        let err = RawSigned::<String>::new(b"{".to_vec())
            .into_verifyable_boxed(SignatureType::JWS.get_sv::<String>().unwrap())
            .verify(None)
            .err()
            .unwrap();
        assert!(!matches!(signature_error(err), ServerError::Forbidden(_)));
    }
}
