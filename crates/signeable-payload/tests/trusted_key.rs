//! A key passed in the verifying context must be the only key used for verification, so that
//! a signer can not substitute its own certificate in the x5c header (GHSA-h9gx-8hf8-6phv).

use signeable_payload::{
    header::HeaderSet,
    signeable::{
        signing_context::BasicSigningContext, unsigned::Unsigned,
        verifying_context::BasicVeryingContext,
    },
    SignatureType,
};

const PAYLOAD: &str = "hello";

/// Sign with the attacker's key and put the attacker's own certificate in x5c.
fn sign_as_attacker(sig: SignatureType) -> Vec<u8> {
    let certs = example_certs::generate_certs();
    let (cert, key) = certs.registrar_agent;
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[cert.der().to_vec()], true);
    Unsigned::new(PAYLOAD.to_string(), header)
        .into_signeable_boxed(sig.get_sv().unwrap())
        .sign(key.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .data()
}

fn verify(sig: SignatureType, data: Vec<u8>, pub_key: Option<Vec<u8>>) -> bool {
    let raw = signeable_payload::signeable::raw_signed::RawSigned::<String>::new(data);
    raw.into_verifyable_boxed(sig.get_sv().unwrap())
        .verify(Some(BasicVeryingContext { pub_key }))
        .is_ok()
}

fn check(sig: SignatureType) {
    let data = sign_as_attacker(sig.clone());
    let trusted =
        rcgen::PublicKeyData::subject_public_key_info(&example_certs::generate_certs().pledge.1);

    // Without a trusted key the x5c key is used and the signature "verifies": callers must then
    // validate the returned chain themselves.
    assert!(verify(sig.clone(), data.clone(), None));
    // With a trusted key, the attacker's x5c is ignored and verification fails.
    assert!(!verify(sig, data, Some(trusted)));
}

#[test]
fn cose_ignores_x5c_when_key_is_given() {
    check(SignatureType::COSE);
}

#[test]
fn jws_ignores_x5c_when_key_is_given() {
    check(SignatureType::JWS);
}

#[test]
fn cose_garbage_is_an_error_not_a_panic() {
    assert!(!verify(
        SignatureType::COSE,
        vec![0x84, 0x40, 0xa0, 0xf6, 0x40],
        None
    ));
}

#[test]
fn cose_odd_headers_are_an_error_not_a_panic() {
    use coset::{iana, CborSerializable, CoseSign1Builder, HeaderBuilder};
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ES256)
        .content_format(iana::CoapContentFormat::Cbor)
        .value(
            iana::HeaderParameter::X5Chain as i64,
            ciborium::Value::Array(vec![ciborium::Value::Integer(1.into())]),
        )
        .build();
    let data = CoseSign1Builder::new()
        .protected(protected)
        .payload(b"x".to_vec())
        .signature(vec![0; 64])
        .build()
        .to_vec()
        .unwrap();
    assert!(!verify(SignatureType::COSE, data, None));

    let unknown_alg = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .build();
    let data = CoseSign1Builder::new()
        .protected(unknown_alg)
        .payload(b"x".to_vec())
        .build()
        .to_vec()
        .unwrap();
    assert!(!verify(SignatureType::COSE, data, None));
}

#[test]
fn jws_empty_x5c_is_an_error_not_a_panic() {
    let (_, key) = example_certs::generate_certs().registrar_agent;
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[] as &[Vec<u8>], true);
    let data = Unsigned::new(PAYLOAD.to_string(), header)
        .into_signeable_boxed(SignatureType::JWS.get_sv().unwrap())
        .sign(key.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .data();
    assert!(!verify(SignatureType::JWS, data, None));
}

/// A JWS whose claims come from outside the signature: josekit merges the unprotected header
/// into the one it returns. BRSKI artifacts carry protected headers only.
#[test]
fn jws_with_unprotected_header_or_too_much_is_refused() {
    let good = sign_as_attacker(SignatureType::JWS);
    assert!(verify(SignatureType::JWS, good.clone(), None));
    let parsed: serde_json::Value = serde_json::from_slice(&good).unwrap();
    let altered = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut jws = parsed.clone();
        change(&mut jws);
        serde_json::to_vec(&jws).unwrap()
    };

    let unprotected = serde_json::json!({ "kid": "someone else" });
    let per_signature = altered(&|jws| jws["signatures"][0]["header"] = unprotected.clone());
    assert!(!verify(SignatureType::JWS, per_signature, None));
    let shared = altered(&|jws| jws["header"] = unprotected.clone());
    assert!(!verify(SignatureType::JWS, shared, None));

    let many_signatures = altered(&|jws| {
        let signature = jws["signatures"][0].clone();
        jws["signatures"] = vec![signature; 5].into();
    });
    assert!(!verify(SignatureType::JWS, many_signatures, None));

    // 17 certificates in x5c, validly signed.
    let certs = example_certs::generate_certs();
    let (cert, key) = certs.registrar_agent;
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&vec![cert.der().to_vec(); 17], true);
    let many_certificates = Unsigned::new(PAYLOAD.to_string(), header)
        .into_signeable_boxed(SignatureType::JWS.get_sv().unwrap())
        .sign(key.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .data();
    assert!(!verify(SignatureType::JWS, many_certificates, None));
}
