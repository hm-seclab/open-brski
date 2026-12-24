//! Attacks from GHSA-h9gx-8hf8-6phv findings 4 and 5: the pledge must not install a domain
//! trust anchor or an LDevID that it can not trace back to its configured anchors. Also: a
//! voucher must answer the pledge's current request (nonce), so an old one can not be replayed.

use brski_prm_artifacts::{
    ietf_voucher::{
        artifact::{VoucherArtifact, VoucherArtifactDetails},
        pki::X509,
    },
    token_type::{PlainTokenType, VoucherTokenType},
};
use pledge_lib::{
    ser::{transform_ser, TransformSerArgs},
    svr::{transform_svr, SvrError, TransformSvrArgs, VoucherFailure},
    trust,
};
use rcgen::{CertificateParams, DnType, KeyPair};
use signeable_payload::{
    header::HeaderSet, raw_signed::RawSigned, BasicSigningContext, SignatureType, Unsigned,
};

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
    sign_voucher(masa, details)
}

/// A voucher for the pledge of `c` that carries `idevid_issuer`.
fn voucher_with_issuer(c: &example_certs::TestCerts, idevid_issuer: Vec<u8>) -> Vec<u8> {
    let details = VoucherArtifactDetails {
        serial_number: SERIAL.to_string(),
        pinned_domain_cert: Some(x509(&c.registrar_ca.0)),
        nonce: Some(NONCE.to_vec()),
        idevid_issuer: Some(idevid_issuer),
        ..Default::default()
    };
    sign_voucher(&c.vendor, details)
}

fn sign_voucher(masa: &(rcgen::Certificate, KeyPair), details: VoucherArtifactDetails) -> Vec<u8> {
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[masa.0.der().to_vec()], true);
    Unsigned::new(VoucherArtifact { details }, header)
        .into_signeable_boxed(VoucherTokenType::COSE.signature_type().get_sv().unwrap())
        .sign(masa.1.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .data()
}

fn svr(raw: Vec<u8>, c: &example_certs::TestCerts) -> Result<VoucherArtifact, SvrError> {
    transform_svr(TransformSvrArgs {
        raw_issued_voucher: raw,
        token_type: VoucherTokenType::COSE,
        vendor_trust_anchor: x509(&c.masa_ca.0),
        serial_number: SERIAL.to_string(),
        nonce: Some(NONCE.to_vec()),
        registrar_cert: None,
        idevid_certificate: x509(&c.pledge.0),
    })
}

#[test]
fn accepts_voucher_from_own_masa() {
    let c = example_certs::generate_certs();
    let v = svr(voucher(&c.vendor, SERIAL, &c.registrar_ca.0), &c).unwrap();
    assert_eq!(v.details.serial_number, SERIAL);
}

/// A voucher for the pledge of `c` with the right serial number and nonce, pinning an attacker's
/// domain, signed by `signer` and checked against `anchor`.
fn svr_signed_by(
    signer: &(rcgen::Certificate, KeyPair),
    anchor: &rcgen::Certificate,
    c: &example_certs::TestCerts,
) -> Result<VoucherArtifact, SvrError> {
    let evil = example_certs::generate_certs();
    transform_svr(TransformSvrArgs {
        raw_issued_voucher: voucher(signer, SERIAL, &evil.registrar_ca.0),
        token_type: VoucherTokenType::COSE,
        vendor_trust_anchor: x509(anchor),
        serial_number: SERIAL.to_string(),
        nonce: Some(NONCE.to_vec()),
        registrar_cert: None,
        idevid_certificate: x509(&c.pledge.0),
    })
}

#[test]
fn rejects_voucher_signed_by_another_idevid() {
    // RFC 8995 section 5.6.1: only the MASA signs vouchers. The key of any other device of the
    // manufacturer must not do, or one extracted IDevID key takes over every pledge.
    let c = example_certs::generate_certs();
    let other =
        example_certs::generate_idevid_cert("other-device", None, &c.vendor_ca.0, &c.vendor_ca.1);
    let err = svr_signed_by(&other, &c.masa_ca.0, &c).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Masa);
}

#[test]
fn rejects_voucher_signer_that_is_an_idevid() {
    // A manufacturer with one CA for the MASA and the IDevIDs (as in the jws-voucher examples):
    // the signer's subject serialNumber tells a device from the MASA (RFC 8995 section 2.3.1).
    let c = example_certs::generate_certs();
    let other =
        example_certs::generate_idevid_cert("other-device", None, &c.vendor_ca.0, &c.vendor_ca.1);
    let err = svr_signed_by(&other, &c.vendor_ca.0, &c).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Masa);
    // Such an anchor is what the pledge warns about at start.
    let idevid = trust::parse(c.pledge.0.der()).unwrap();
    assert!(trust::issues_idevid(
        &trust::parse(c.vendor_ca.0.der()).unwrap(),
        &idevid
    ));
    assert!(!trust::issues_idevid(
        &trust::parse(c.masa_ca.0.der()).unwrap(),
        &idevid
    ));
}

#[test]
fn rejects_cose_voucher_pinning_another_domain_than_the_trigger_showed() {
    // BRSKI-PRM section 7.6, step 3, needs no countersignature, so it holds for COSE too.
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let args = |shown: &rcgen::Certificate| TransformSvrArgs {
        raw_issued_voucher: voucher(&c.vendor, SERIAL, &c.registrar_ca.0),
        token_type: VoucherTokenType::COSE,
        vendor_trust_anchor: x509(&c.masa_ca.0),
        serial_number: SERIAL.to_string(),
        nonce: Some(NONCE.to_vec()),
        registrar_cert: Some(x509(shown)),
        idevid_certificate: x509(&c.pledge.0),
    };
    transform_svr(args(&c.registrar.0)).unwrap();
    let err = transform_svr(args(&evil.registrar.0)).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar);
}

#[test]
fn accepts_voucher_naming_the_pledges_idevid_issuer() {
    let c = example_certs::generate_certs();
    let own = trust::idevid_issuer(&trust::parse(c.pledge.0.der()).unwrap()).unwrap();
    let v = svr(voucher_with_issuer(&c, own.clone()), &c).unwrap();
    assert_eq!(v.details.idevid_issuer, Some(own.clone()));
    // The AuthorityKeyIdentifier without its OCTET STRING header, as some MASAs send it.
    assert!(svr(voucher_with_issuer(&c, own[2..].to_vec()), &c).is_ok());
    assert!(svr(voucher_with_issuer(&c, own[1..].to_vec()), &c).is_err());
}

#[test]
fn rejects_voucher_naming_another_idevid_issuer() {
    let c = example_certs::generate_certs();
    // Same serial number, but an IDevID from another issuing CA.
    let evil = example_certs::generate_certs();
    let other = trust::idevid_issuer(&trust::parse(evil.pledge.0.der()).unwrap()).unwrap();
    assert!(svr(voucher_with_issuer(&c, other), &c).is_err());
}

#[test]
fn idevid_issuer_is_the_full_aki_extension() {
    let c = example_certs::generate_certs();
    let issuer = trust::idevid_issuer(&trust::parse(c.pledge.0.der()).unwrap()).unwrap();
    // SEQUENCE { [0] keyIdentifier }, the keyIdentifier being the vendor CA's SKI.
    let ca = trust::parse(c.vendor_ca.0.der()).unwrap();
    let (_, ski) = ca
        .tbs_certificate()
        .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
        .unwrap()
        .unwrap();
    // OCTET STRING { SEQUENCE { [0] keyIdentifier } }, as in the example of rfc8366bis 8.3.
    assert_eq!(issuer[0], 0x04);
    assert_eq!(usize::from(issuer[1]), issuer.len() - 2);
    assert_eq!(issuer[2], 0x30);
    assert!(issuer.ends_with(ski.0.as_bytes()));
}

#[test]
fn rejects_voucher_from_foreign_masa() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    // A complete fake vendor: its own MASA certificate in x5c, pinning the attacker's domain.
    let err = svr(voucher(&evil.vendor, SERIAL, &evil.registrar_ca.0), &c).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Masa);
}

#[test]
fn rejects_voucher_for_other_pledge() {
    let c = example_certs::generate_certs();
    let err = svr(voucher(&c.vendor, "other", &c.registrar_ca.0), &c).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Voucher);
}

#[test]
fn rejects_voucher_for_an_earlier_request() {
    let c = example_certs::generate_certs();
    let old = voucher_with_nonce(&c.vendor, SERIAL, &c.registrar_ca.0, Some(b"old-nonce"));
    assert!(svr(old, &c).is_err());
}

#[test]
fn rejects_nonceless_voucher_when_a_nonce_was_sent() {
    let c = example_certs::generate_certs();
    let nonceless = voucher_with_nonce(&c.vendor, SERIAL, &c.registrar_ca.0, None);
    assert!(svr(nonceless, &c).is_err());
}

/// A JWS voucher signed by `masa` and countersigned by `registrar`, as the registrar sends it.
fn jws_voucher(
    masa: &(rcgen::Certificate, KeyPair),
    registrar: &(rcgen::Certificate, KeyPair),
    domain: &rcgen::Certificate,
) -> Vec<u8> {
    let details = VoucherArtifactDetails {
        serial_number: SERIAL.to_string(),
        pinned_domain_cert: Some(x509(domain)),
        nonce: Some(NONCE.to_vec()),
        ..Default::default()
    };
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[masa.0.der().to_vec()], true);
    let masa_signed = Unsigned::new(VoucherArtifact { details }, header)
        .into_signeable_boxed(SignatureType::JWS.get_sv().unwrap())
        .sign(masa.1.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .data();

    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[registrar.0.der().to_vec()], true);
    RawSigned::<VoucherArtifact>::new(masa_signed)
        .add_signature_boxed(
            header,
            registrar.1.serialize_der(),
            SignatureType::JWS.get_sigadder().unwrap(),
            BasicSigningContext::new(),
        )
        .unwrap()
        .data()
}

fn jws_svr(
    raw: Vec<u8>,
    c: &example_certs::TestCerts,
    registrar: &rcgen::Certificate,
) -> Result<VoucherArtifact, SvrError> {
    transform_svr(TransformSvrArgs {
        raw_issued_voucher: raw,
        token_type: VoucherTokenType::JWS,
        vendor_trust_anchor: x509(&c.masa_ca.0),
        serial_number: SERIAL.to_string(),
        nonce: Some(NONCE.to_vec()),
        registrar_cert: Some(x509(registrar)),
        idevid_certificate: x509(&c.pledge.0),
    })
}

#[test]
fn accepts_jws_voucher_countersigned_by_pinned_domain() {
    let c = example_certs::generate_certs();
    let raw = jws_voucher(&c.vendor, &c.registrar, &c.registrar_ca.0);
    jws_svr(raw, &c, &c.registrar.0).unwrap();
}

#[test]
fn rejects_jws_voucher_countersigned_by_other_domain() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    // The agent hands the pledge a registrar of another domain, which also countersigns.
    let raw = jws_voucher(&c.vendor, &evil.registrar, &c.registrar_ca.0);
    let err = jws_svr(raw, &c, &evil.registrar.0).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar);
}

#[test]
fn accepts_jws_voucher_countersigned_by_another_registrar_of_the_domain() {
    // BRSKI-PRM section 7.6: the signature is checked with the pinned domain certificate, so the
    // registrar that countersigns need not be the one from the trigger.
    let c = example_certs::generate_certs();
    let second = example_certs::generate_owner_cert(
        "registrar-2.example.com",
        &c.registrar_ca.0,
        &c.registrar_ca.1,
    );
    let raw = jws_voucher(&c.vendor, &second, &c.registrar_ca.0);
    jws_svr(raw, &c, &c.registrar.0).unwrap();
}

#[test]
fn rejects_jws_voucher_countersigned_by_a_domain_certificate_that_is_no_registrar() {
    // The agent's certificate is from the domain CA too, but lacks id-kp-cmcRA.
    let c = example_certs::generate_certs();
    let raw = jws_voucher(&c.vendor, &c.registrar_agent, &c.registrar_ca.0);
    let err = jws_svr(raw, &c, &c.registrar.0).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar);
}

#[test]
fn rejects_jws_voucher_when_the_trigger_showed_another_domain() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let raw = jws_voucher(&c.vendor, &c.registrar, &c.registrar_ca.0);
    let err = jws_svr(raw, &c, &evil.registrar.0).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar);
}

#[test]
fn rejects_jws_voucher_without_registrar_signature() {
    let c = example_certs::generate_certs();
    let raw = jws_voucher(&c.vendor, &c.registrar, &c.registrar_ca.0);
    // Drop the registrar's entry from the signatures array.
    let mut jws: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    jws["signatures"].as_array_mut().unwrap().truncate(1);
    let raw = serde_json::to_vec(&jws).unwrap();
    assert!(jws_svr(raw, &c, &c.registrar.0).is_err());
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

/// Whether the pledge accepts the LDevID `ldevid` from `domain`, wrapped as the registrar sends
/// it.
fn ser(ldevid: Vec<u8>, pledge_key: &KeyPair, domain: &rcgen::Certificate) -> Result<(), ()> {
    let enroll_response =
        brski_prm_artifacts::rer::response::RegistrarEnrollRequestResponse::from_certificate(
            &ldevid,
        )
        .unwrap();
    let result = transform_ser(TransformSerArgs {
        requested_token_type: PlainTokenType::COSE,
        raw_ldevid_cert: enroll_response.0,
        pledge_idevid_chain: vec![],
        pledge_idevid_key: pledge_key.serialize_der(),
        domain_trust_anchors: vec![x509(domain)],
        serial_number: SERIAL.to_string(),
    })
    .unwrap();
    result.ldevid_cert.map(|_| ()).ok_or(())
}

#[test]
fn rejects_certificates_issued_by_an_end_entity() {
    let c = example_certs::generate_certs();
    // The registrar's EE certificate belongs to the domain but is not a CA: what it signs must
    // not chain to the domain CA.
    let pledge_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let forged = ldevid(&pledge_key, SERIAL, &c.registrar);
    let chain = [forged, c.registrar.0.der().to_vec()];
    assert!(trust::verify_chain(&trust::parse(c.registrar_ca.0.der()).unwrap(), &chain).is_err());
}

/// A certificate for a fresh key, issued by `issuer`.
fn issue(
    params: CertificateParams,
    issuer: &(rcgen::Certificate, KeyPair),
) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_der(issuer.0.der(), &issuer.1).unwrap();
    (params.signed_by(&key, &issuer).unwrap(), key)
}

fn ca_params(path_len: Option<u8>) -> CertificateParams {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params.distinguished_name.push(DnType::CommonName, "ca");
    params.is_ca = rcgen::IsCa::Ca(match path_len {
        Some(n) => rcgen::BasicConstraints::Constrained(n),
        None => rcgen::BasicConstraints::Unconstrained,
    });
    params
}

#[test]
fn enforces_the_path_length_of_a_ca() {
    // RFC 5280 section 4.2.1.9: a CA with pathLenConstraint 0 issues end entities only.
    let c = example_certs::generate_certs();
    let anchor = trust::parse(c.registrar_ca.0.der()).unwrap();
    let constrained = issue(ca_params(Some(0)), &c.registrar_ca);
    let below = issue(ca_params(None), &constrained);
    let ee = |ca| issue(CertificateParams::new(vec![]).unwrap(), ca).0;
    let der = |cert: &rcgen::Certificate| cert.der().to_vec();

    let direct = [der(&ee(&constrained)), der(&constrained.0)];
    trust::verify_chain(&anchor, &direct).unwrap();
    let too_deep = [der(&ee(&below)), der(&below.0), der(&constrained.0)];
    assert!(trust::verify_chain(&anchor, &too_deep).is_err());
}

#[test]
fn rejects_unknown_critical_extension() {
    // RFC 5280 section 4.2. Name constraints (2.5.29.30) are among the unsupported ones.
    let c = example_certs::generate_certs();
    let anchor = trust::parse(c.registrar_ca.0.der()).unwrap();
    for critical in [false, true] {
        let mut params = CertificateParams::new(vec![]).unwrap();
        let mut extension =
            rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 30], vec![0x30, 0x00]);
        extension.set_criticality(critical);
        params.custom_extensions.push(extension);
        let chain = [issue(params, &c.registrar_ca).0.der().to_vec()];
        assert_eq!(trust::verify_chain(&anchor, &chain).is_err(), critical);
    }
}

#[test]
fn rejects_overlong_chain() {
    let c = example_certs::generate_certs();
    let anchor = trust::parse(c.registrar_ca.0.der()).unwrap();
    let chain = vec![c.registrar.0.der().to_vec(); 9];
    let err = trust::verify_chain(&anchor, &chain).unwrap_err();
    assert!(err.to_string().contains("too long"), "{err}");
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
