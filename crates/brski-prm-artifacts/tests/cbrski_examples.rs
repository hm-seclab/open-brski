//! Interop evidence: the COSE-signed examples of draft-ietf-anima-constrained-voucher-32
//! Appendix C (fixtures/constrained-voucher-32) are verified with the draft's certificates,
//! decoded with the SIDs of rfc8366bis-39, and re-encoded byte for byte.

use ciborium::Value;
use ietf_voucher::{artifact::VoucherArtifact, assertion::Assertion, VoucherRequest};
use signeable_payload::{
    cose::CoseSignerVerifyer,
    error::SigneableError,
    signeable::{
        raw_signed::RawSigned, verified::Verified, verifying_context::BasicVeryingContext,
    },
};

fn verify<T: serde::de::DeserializeOwned + serde::Serialize + 'static>(
    data: &[u8],
    ctx: Option<BasicVeryingContext>,
) -> Result<Verified<T>, SigneableError> {
    RawSigned::<T>::new(data.to_vec())
        .into_verifyable(CoseSignerVerifyer::new())
        .verify(ctx)
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/constrained-voucher-32/{name}.hex",
        env!("CARGO_MANIFEST_DIR")
    );
    let hex = std::fs::read_to_string(path).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The SubjectPublicKeyInfo of a DER certificate, as a trusted key for verification.
fn trusted_key(cert: &str) -> Option<BasicVeryingContext> {
    use x509_cert::der::{Decode, Encode};
    let cert = x509_cert::Certificate::from_der(&fixture(cert)).unwrap();
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    Some(BasicVeryingContext {
        pub_key: Some(spki),
    })
}

/// The COSE_Sign1 array (tag 18) and its payload byte string.
fn sign1(data: &[u8]) -> (Vec<Value>, Vec<u8>) {
    let Value::Tag(18, array) = ciborium::from_reader::<Value, _>(data).unwrap() else {
        panic!("not a tagged COSE_Sign1");
    };
    let array = array.into_array().unwrap();
    let payload = array[2].as_bytes().unwrap().clone();
    (array, payload)
}

fn cbor<T: serde::Serialize>(value: &T) -> Vec<u8> {
    let mut buf = vec![];
    ciborium::into_writer(value, &mut buf).unwrap();
    buf
}

fn tampered(mut data: Vec<u8>) -> Vec<u8> {
    let last = data.len() - 1;
    data[last] ^= 1;
    data
}

#[test]
fn c3_pledge_voucher_request() {
    let data = fixture("signed_pvr");
    let verified = verify::<VoucherRequest>(&data, trusted_key("pledge_idevid_cert"))
        .expect("C.3 PVR verifies with the C.2.1 IDevID");
    let pvr = verified.payload().clone();
    assert_eq!(pvr.details.assertion, Some(Assertion::Proximity));
    assert_eq!(pvr.details.serial_number, "JADA123456789");
    assert_eq!(
        pvr.details.nonce.as_deref(),
        Some(&[0x23, 0xBF, 0xBB, 0xC9, 0xC2, 0xBC, 0xF2, 0x13][..])
    );
    assert!(pvr.details.proximity_registrar_pubk.is_some());
    assert_eq!(pvr.details.created_on, None);

    let (array, payload) = sign1(&data);
    assert_eq!(array[0], Value::Bytes(vec![0xA1, 0x01, 0x26]), "{{1: -7}}");
    assert_eq!(array[1], Value::Map(vec![]));
    assert_eq!(cbor(&pvr), payload, "re-encoding gives the draft's bytes");

    let red = verify::<VoucherRequest>(&tampered(data), trusted_key("pledge_idevid_cert"));
    assert!(red.is_err());
}

#[test]
fn c4_registrar_voucher_request() {
    let data = fixture("signed_rvr");
    // No key: the signer is found in the unprotected x5bag (section 9.2.1).
    let verified = verify::<VoucherRequest>(&data, None)
        .expect("C.4 RVR verifies with a certificate of its x5bag");
    let (array, payload) = sign1(&data);
    let Value::Map(unprotected) = &array[1] else {
        panic!()
    };
    assert_eq!(unprotected[0].0, Value::Integer(32.into()), "x5bag");
    let chain = verified.headers().x509_certificate_chain().unwrap();
    assert!(!chain.is_empty());

    let rvr = verified.payload().clone();
    assert_eq!(rvr.details.assertion, Some(Assertion::Proximity));
    assert_eq!(rvr.details.serial_number, "JADA123456789");
    assert!(rvr.details.created_on.is_some());
    assert!(rvr.details.idevid_issuer.is_some());
    assert!(rvr.details.prior_signed_voucher_request.is_some());
    assert_eq!(cbor(&rvr), payload, "re-encoding gives the draft's bytes");

    let red = verify::<VoucherRequest>(&tampered(data), None);
    assert!(red.is_err());
}

#[test]
fn c5_voucher() {
    let data = fixture("signed_voucher");
    let verified = verify::<VoucherArtifact>(&data, trusted_key("masa_cert"))
        .expect("C.5 voucher verifies with the C.2.4 MASA key");
    let voucher = verified.payload().clone();
    assert_eq!(voucher.details.assertion, Some(Assertion::Proximity));
    assert_eq!(voucher.details.serial_number, "JADA123456789");
    assert_eq!(
        voucher.details.created_on,
        Some("2022-12-06T20:23:30.708Z".parse().unwrap())
    );
    assert_eq!(voucher.details.domain_cert_revocation_checks, Some(false));
    assert!(voucher.details.nonce.is_some());
    assert!(voucher.details.pinned_domain_cert.is_some());

    let (_, payload) = sign1(&data);
    assert_eq!(
        cbor(&voucher),
        payload,
        "re-encoding gives the draft's bytes"
    );

    let red = verify::<VoucherArtifact>(&tampered(data), trusted_key("masa_cert"));
    assert!(red.is_err());
}
