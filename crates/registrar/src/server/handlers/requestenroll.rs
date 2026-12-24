use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap, Response},
};

use brski_prm_artifacts::{
    ietf_voucher::pki::X509Req,
    per::response_payload::PledgeEnrollRequest,
    rer::response::RegistrarEnrollRequestResponse,
    token_type::{PlainTokenType, PKCS7_CERTS_ONLY},
};
use signeable_payload::signeable::{raw_signed::RawSigned, verified::Verified};

use common::{
    pki::{subject_serial_number, verify_chain},
    server_error::ServerError,
    util::{accepted, content_type, signature_error},
};
use tracing::{event, Level};

use crate::{server::server::ServerState, sign_cert};

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Registrar", skip(state, headers, bytes))]
pub async fn handle_requestenroll(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response<Body>, ServerError> {
    event!(Level::INFO, "Received requestenroll request");
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    let content_type = content_type(&headers)?;
    let token_type =
        PlainTokenType::from_content_type(content_type).ok_or(ServerError::UnsupportedMediaType)?;

    // The answer is always the certs-only PKCS#7 of section 7.4. Section 7.4 also says the
    // Accept field SHOULD be application/jose+json, the PER's type, so that is acceptable too.
    accepted(&headers, &[PKCS7_CERTS_ONLY, content_type])?;

    event!(Level::INFO, "Parsing raw signed PER from body");
    let signed_per = RawSigned::new(bytes.to_vec());

    let verifyer = token_type
        .signature_type()
        .get_sv::<PledgeEnrollRequest>()?;

    let decoded: Verified<PledgeEnrollRequest> = signed_per
        .into_verifyable_boxed(verifyer)
        .verify(None)
        .map_err(signature_error)?;

    // The PER must come from a pledge with a trusted IDevID; its serial goes into the LDevID.
    let per_chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "PER carries no x5c certificate chain".to_string(),
            ))?;
    let idevid = verify_chain(
        std::slice::from_ref(&state.config.idevid_ca_certificate),
        &per_chain,
    )?;
    let serial = subject_serial_number(&idevid)?;
    // BRSKI-PRM section 7.4: only a pledge whose PVR was accepted gets a domain certificate.
    if !state.is_accepted(&serial) {
        return Err(ServerError::Forbidden(
            "No accepted voucher request for this pledge".to_string(),
        ));
    }

    let csr: X509Req = decoded.payload().csr.p10_csr.clone();

    // Proof of possession: the CSR is signed with the key it asks a certificate for.
    let csr_key = csr.public_key()?;
    if !csr.verify(&csr_key)? {
        return Err(ServerError::Forbidden(
            "CSR signature does not match its public key".to_string(),
        ));
    }

    // Key policy: ECDSA on P-256, the only algorithm the BRSKI-PRM artifacts here use. A CSR
    // must not get the domain CA to certify a weak key.
    let p256 = csr_key
        .ec_key()
        .is_ok_and(|key| key.group().curve_name() == Some(openssl::nid::Nid::X9_62_PRIME256V1));
    if !p256 {
        return Err(ServerError::Forbidden(
            "CSR key is not an ECDSA P-256 key".to_string(),
        ));
    }

    let ca_key = openssl::pkey::PKey::private_key_from_pkcs8(&state.config.ca_key)?;

    event!(Level::INFO, "Signing certificate");
    let signed_cert =
        sign_cert::mk_ca_signed_cert(&state.config.ca_certificate, &ca_key, &csr, &serial)?;

    event!(
        Level::INFO,
        "Issued LDevID {} to pledge {:?}",
        signed_cert
            .serial_number()
            .to_bn()
            .and_then(|n| n.to_hex_str().map(|hex| hex.to_string()))?,
        serial
    );
    event!(Level::DEBUG, "Signed certificate: {:#?}", signed_cert);

    let response = RegistrarEnrollRequestResponse::from_certificate(&signed_cert.to_der()?)?;

    let res: Response<Body> = axum::response::Response::builder()
        .header(CONTENT_TYPE, PKCS7_CERTS_ONLY)
        .body(response.0.clone().into())
        .map_err(|e| ServerError::InternalError(e.into()))?;

    event!(Level::INFO, "Returning signed certificate in response");
    event!(Level::DEBUG, "Response: {:#?}", response);

    Ok(res)
}

#[cfg(test)]
mod tests {
    //! GHSA-h9gx-8hf8-6phv: no domain certificate for a pledge without an accepted voucher.
    use super::*;
    use crate::server::server::test_support;
    use axum::http::{header::ACCEPT, StatusCode};
    use brski_prm_artifacts::{per::response::PledgeEnrollRequestResponse, token_type::PKCS7};
    use example_certs::OpensslTestCerts;
    use openssl::{hash::MessageDigest, x509::X509ReqBuilder};
    use signeable_payload::signeable::{signing_context::BasicSigningContext, unsigned::Unsigned};

    const SERIAL: &str = "00-D0-E5-F2-00-02";

    fn per(certs: &OpensslTestCerts) -> Bytes {
        per_for_key(certs, &certs.pledge.1)
    }

    /// A PER of the pledge that asks for a certificate for `csr_key`.
    fn per_for_key(
        certs: &OpensslTestCerts,
        csr_key: &openssl::pkey::PKey<openssl::pkey::Private>,
    ) -> Bytes {
        let key = &certs.pledge.1;
        let mut csr = X509ReqBuilder::new().unwrap();
        csr.set_pubkey(csr_key).unwrap();
        csr.sign(csr_key, MessageDigest::sha256()).unwrap();
        let payload = PledgeEnrollRequest::new(csr.build().into());
        let unsigned: Unsigned<PledgeEnrollRequest> = PledgeEnrollRequestResponse::new(
            payload,
            [certs.pledge.0.clone()],
            PlainTokenType::COSE,
        )
        .try_into()
        .unwrap();
        let signed = unsigned
            .into_signeable_boxed(PlainTokenType::COSE.signature_type().get_sv().unwrap())
            .sign(
                key.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap();
        signed.data().into()
    }

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            PlainTokenType::COSE.as_content_type().parse().unwrap(),
        );
        h.insert(ACCEPT, PKCS7.parse().unwrap());
        h
    }

    #[tokio::test]
    async fn enrolls_only_an_accepted_pledge() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let state = test_support::state(&certs);

        let refused = handle_requestenroll(State(state.clone()), headers(), per(&certs)).await;
        assert!(matches!(refused, Err(ServerError::Forbidden(_))));

        state.accept(SERIAL.to_string());
        let enrolled = handle_requestenroll(State(state), headers(), per(&certs)).await;
        assert!(enrolled.is_ok());
    }

    async fn enroll(
        certs: &OpensslTestCerts,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Response<Body>, ServerError> {
        let state = test_support::state(certs);
        state.accept(SERIAL.to_string());
        handle_requestenroll(State(state), headers, body).await
    }

    fn with(content_type: &str, accept: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, content_type.parse().unwrap());
        if let Some(accept) = accept {
            h.insert(ACCEPT, accept.parse().unwrap());
        }
        h
    }

    /// BRSKI-PRM section 7.4: the SHOULD for Accept is application/jose+json, the PER's own
    /// type, while the response is PKCS#7. Both, and no Accept at all, must work.
    #[tokio::test]
    async fn accepts_pkcs7_the_per_type_or_no_accept() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let cose = PlainTokenType::COSE.as_content_type();
        for accept in [
            None,
            Some(PKCS7),
            Some("application/pkcs7-mime; smime-type=certs-only"),
            Some(cose),
            Some("*/*"),
            Some("application/jose+json, application/pkcs7-mime;q=0.5"),
        ] {
            let res = enroll(&certs, with(cose, accept), per(&certs)).await;
            assert!(res.is_ok(), "Accept {accept:?}: {res:?}");
        }
        // Parameters and case in Content-Type do not change the artifact.
        let res = enroll(
            &certs,
            with("Application/COSE+CBOR; x=1", None),
            per(&certs),
        )
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn refuses_unacceptable_accept_and_unknown_content_type() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let cose = PlainTokenType::COSE.as_content_type();
        let res = enroll(&certs, with(cose, Some("text/plain")), per(&certs)).await;
        assert!(matches!(res, Err(ServerError::NotAcceptible)));
        let res = enroll(&certs, with("application/json", None), per(&certs)).await;
        assert!(matches!(res, Err(ServerError::UnsupportedMediaType)));
    }

    #[tokio::test]
    async fn refuses_a_csr_key_that_is_not_p256() {
        use openssl::{ec, nid::Nid, pkey::PKey, rsa::Rsa};
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let p384 = ec::EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        for key in [
            PKey::from_ec_key(ec::EcKey::generate(&p384).unwrap()).unwrap(),
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
        ] {
            let res = enroll(&certs, headers(), per_for_key(&certs, &key)).await;
            assert!(matches!(res, Err(ServerError::Forbidden(_))), "{res:?}");
        }
    }

    /// Section 7.4: "403 Forbidden: if the signature of the PER cannot be verified."
    #[tokio::test]
    async fn bad_per_signature_is_403() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let mut per = per(&certs).to_vec();
        let last = per.len() - 1;
        per[last] ^= 1; // the signature is the last field of a COSE_Sign1
        let res = enroll(&certs, headers(), per.into()).await;
        assert!(matches!(res, Err(ServerError::Forbidden(_))), "{res:?}");
    }

    /// The Enroll-Resp is a certs-only PKCS#7 the pledge (pledge-lib, without OpenSSL) accepts.
    #[tokio::test]
    async fn enroll_response_is_certs_only_pkcs7_the_pledge_accepts() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let res = enroll(&certs, headers(), per(&certs)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()[CONTENT_TYPE],
            "application/pkcs7-mime; smime-type=certs-only"
        );
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();

        // An independent parser (OpenSSL) reads it as PKCS#7 SignedData with the certificate.
        use base64::prelude::*;
        let der = BASE64_STANDARD.decode(&body).unwrap();
        let p7 = openssl::pkcs7::Pkcs7::from_der(&der).unwrap();
        let p7_certs = p7.signed().unwrap().certificates().unwrap();
        assert_eq!(p7_certs.len(), 1);

        let result = pledge_lib::ser::transform_ser(pledge_lib::ser::TransformSerArgs {
            requested_token_type: PlainTokenType::COSE,
            raw_ldevid_cert: body,
            pledge_idevid_chain: vec![certs.pledge.0.clone().into()],
            pledge_idevid_key: certs.pledge.1.private_key_to_pkcs8().unwrap(),
            domain_trust_anchors: vec![certs.registrar_ca.0.clone().into()],
            serial_number: SERIAL.to_string(),
        })
        .unwrap();
        assert_eq!(
            result
                .ldevid_cert
                .expect("LDevID accepted")
                .to_der()
                .unwrap(),
            p7_certs.get(0).unwrap().to_der().unwrap()
        );
    }
}
