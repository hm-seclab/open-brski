//! Attacks from GHSA-h9gx-8hf8-6phv findings 4 and 5: the pledge must not install a domain
//! trust anchor or an LDevID that it can not trace back to its configured anchors. Also: a
//! voucher must answer the pledge's current request (nonce), so an old one can not be replayed.

use brski_prm_artifacts::{
    ietf_voucher::{
        artifact::{VoucherArtifact, VoucherArtifactDetails},
        pki::X509,
    },
    status::enroll::status::PledgeEnrollStatus,
    token_type::{PlainTokenType, VoucherTokenType},
};
use pledge_lib::{
    ser::{transform_ser, TransformSerArgs},
    svr::{transform_svr, TransformSvrArgs},
    trust,
};
use rcgen::{CertificateParams, DnType, KeyPair};
use signeable_payload::{header::HeaderSet, BasicSigningContext, Unsigned};

const SERIAL: &str = "00-D0-E5-F2-00-02";
const NONCE: &[u8] = b"current-request-nonce";

fn x509(cert: &rcgen::Certificate) -> X509 {
    X509::try_from(cert.der().to_vec()).unwrap()
}

/// A voucher for `serial`, signed by `masa` and pinning `domain`.
fn voucher(
    masa: &(rcgen::Certificate, KeyPair),
    serial: &str,
    domain: &rcgen::Certificate,
) -> Vec<u8> {
    voucher_with_nonce(masa, serial, domain, Some(NONCE))
}

fn voucher_with_nonce(
    masa: &(rcgen::Certificate, KeyPair),
    serial: &str,
    domain: &rcgen::Certificate,
    nonce: Option<&[u8]>,
) -> Vec<u8> {
    let details = VoucherArtifactDetails {
        serial_number: serial.to_string(),
        pinned_domain_cert: Some(x509(domain)),
        nonce: nonce.map(<[u8]>::to_vec),
        ..Default::default()
    };
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[masa.0.der().to_vec()], true);
    Unsigned::new(VoucherArtifact { details }, header)
        .into_signeable_boxed(VoucherTokenType::COSE.signature_type().get_sv().unwrap())
        .sign(masa.1.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .data()
}

fn svr(raw: Vec<u8>, vendor_ca: &rcgen::Certificate) -> anyhow::Result<VoucherArtifact> {
    transform_svr(TransformSvrArgs {
        raw_issued_voucher: raw,
        token_type: VoucherTokenType::COSE,
        vendor_trust_anchor: x509(vendor_ca),
        serial_number: SERIAL.to_string(),
        nonce: Some(NONCE.to_vec()),
    })
}

#[test]
fn accepts_voucher_from_own_masa() {
    let c = example_certs::generate_certs();
    let v = svr(
        voucher(&c.vendor, SERIAL, &c.registrar_ca.0),
        &c.vendor_ca.0,
    )
    .unwrap();
    assert_eq!(v.details.serial_number, SERIAL);
}

#[test]
fn rejects_voucher_from_foreign_masa() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    // A complete fake vendor: its own MASA certificate in x5c, pinning the attacker's domain.
    assert!(svr(
        voucher(&evil.vendor, SERIAL, &evil.registrar_ca.0),
        &c.vendor_ca.0
    )
    .is_err());
}

#[test]
fn rejects_voucher_for_other_pledge() {
    let c = example_certs::generate_certs();
    assert!(svr(
        voucher(&c.vendor, "other", &c.registrar_ca.0),
        &c.vendor_ca.0
    )
    .is_err());
}

#[test]
fn rejects_voucher_for_an_earlier_request() {
    let c = example_certs::generate_certs();
    let old = voucher_with_nonce(&c.vendor, SERIAL, &c.registrar_ca.0, Some(b"old-nonce"));
    assert!(svr(old, &c.vendor_ca.0).is_err());
}

#[test]
fn rejects_nonceless_voucher_when_a_nonce_was_sent() {
    let c = example_certs::generate_certs();
    let nonceless = voucher_with_nonce(&c.vendor, SERIAL, &c.registrar_ca.0, None);
    assert!(svr(nonceless, &c.vendor_ca.0).is_err());
}

/// An LDevID for `key` with `serial`, issued by `ca`.
fn ldevid(key: &KeyPair, serial: &str, ca: &(rcgen::Certificate, KeyPair)) -> Vec<u8> {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params.distinguished_name.push(DnType::CommonName, "pledge");
    params
        .distinguished_name
        .push(DnType::from_oid(&[2, 5, 4, 5]), serial);
    params
        .signed_by(
            key,
            &rcgen::Issuer::from_ca_cert_der(ca.0.der(), &ca.1).unwrap(),
        )
        .unwrap()
        .der()
        .to_vec()
}

fn ser(raw: Vec<u8>, pledge_key: &KeyPair, domain: &rcgen::Certificate) -> anyhow::Result<()> {
    transform_ser(TransformSerArgs {
        requested_token_type: PlainTokenType::COSE,
        raw_ldevid_cert: raw,
        enroll_status: PledgeEnrollStatus::default(),
        pledge_idevid_chain: vec![],
        pledge_idevid_key: pledge_key.serialize_der(),
        domain_trust_anchor: x509(domain),
        serial_number: SERIAL.to_string(),
    })
    .map(|_| ())
}

#[test]
fn accepts_ldevid_from_pinned_domain() {
    let c = example_certs::generate_certs();
    ser(
        ldevid(&c.pledge.1, SERIAL, &c.registrar_ca),
        &c.pledge.1,
        &c.registrar_ca.0,
    )
    .unwrap();
}

#[test]
fn rejects_ldevid_from_other_domain() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let raw = ldevid(&c.pledge.1, SERIAL, &evil.registrar_ca);
    assert!(ser(raw, &c.pledge.1, &c.registrar_ca.0).is_err());
}

#[test]
fn rejects_ldevid_for_other_key_or_serial() {
    let c = example_certs::generate_certs();
    let other_key = KeyPair::generate().unwrap();
    let raw = ldevid(&other_key, SERIAL, &c.registrar_ca);
    assert!(ser(raw, &c.pledge.1, &c.registrar_ca.0).is_err());
    let raw = ldevid(&c.pledge.1, "other", &c.registrar_ca);
    assert!(ser(raw, &c.pledge.1, &c.registrar_ca.0).is_err());
}

#[test]
fn serial_number_is_read_from_subject() {
    let c = example_certs::generate_certs();
    let idevid = trust::parse(c.pledge.0.der()).unwrap();
    assert_eq!(trust::subject_serial_number(&idevid).unwrap(), SERIAL);
}
