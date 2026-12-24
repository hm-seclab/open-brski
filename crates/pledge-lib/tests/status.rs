//! Status reporting and CA installation of the pledge (BRSKI-PRM sections 7.6 to 7.11): failure
//! statuses are signed, the eStatus names the LDevID, caCerts must chain to the pinned domain
//! certificate, and qps answers per bootstrapping state only to the domain's agents.

use brski_prm_artifacts::{
    cacerts::response_payload::CaCerts,
    ietf_voucher::pki::X509,
    status::{
        enroll::status::PledgeEnrollStatus,
        pledge::status::{
            BootstrapStatus, PledgeStatus, PledgeStatusQuery, StatusContext, StatusType,
        },
        voucher::status::VoucherStatus,
    },
    token_type::PlainTokenType,
};
use pledge_lib::{
    qps::{transform_qps, QpsError, TransformQpsArgs},
    scac::{transform_scac, ScacError, TransformScacArgs},
    ser::{transform_ser, TransformSerArgs},
    svr::{
        transform_voucher_status, voucher_success_status, TransformVoucherStatusArgs,
        VoucherFailure,
    },
};
use rcgen::{CertificateParams, DnType, IsCa, KeyPair};
use signeable_payload::{header::HeaderSet, BasicSigningContext, RawSigned, Signed, Unsigned};

const SERIAL: &str = "00-D0-E5-F2-00-02";
const TOKEN: PlainTokenType = PlainTokenType::COSE;

fn x509(cert: &rcgen::Certificate) -> X509 {
    X509::try_from(cert.der().to_vec()).unwrap()
}

// Macros, as the payload bounds are serde traits this crate does not depend on.
macro_rules! sign {
    ($payload:expr, $signer:expr) => {{
        let signer: &(rcgen::Certificate, KeyPair) = $signer;
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[signer.0.der().to_vec()], true);
        Unsigned::new($payload, header)
            .into_signeable_boxed(TOKEN.signature_type().get_sv().unwrap())
            .sign(signer.1.serialize_der(), BasicSigningContext::new())
            .unwrap()
            .data()
    }};
}

/// Signs with `key` but names `cert` in x5c, so the signature does not verify.
macro_rules! forge {
    ($payload:expr, $cert:expr, $key:expr) => {{
        let cert: &rcgen::Certificate = $cert;
        let key: &KeyPair = $key;
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[cert.der().to_vec()], true);
        Unsigned::new($payload, header)
            .into_signeable_boxed(TOKEN.signature_type().get_sv().unwrap())
            .sign(key.serialize_der(), BasicSigningContext::new())
            .unwrap()
            .data()
    }};
}

/// Verifies a status against its own x5c and returns payload and x5c.
macro_rules! open {
    ($ty:ty, $signed:expr) => {{
        let signed: Signed<$ty> = $signed;
        let verified = RawSigned::<$ty>::new(signed.data())
            .into_verifyable_boxed(TOKEN.signature_type().get_sv().unwrap())
            .verify(None)
            .unwrap();
        (
            verified.payload().clone(),
            verified.headers().x509_certificate_chain().unwrap(),
        )
    }};
}

// --- vStatus (A15) ---

#[test]
fn failure_vstatus_is_signed_with_idevid_and_carries_reason() {
    let c = example_certs::generate_certs();
    let signed = transform_voucher_status(TransformVoucherStatusArgs {
        status: VoucherFailure::Masa.status(),
        pledge_idevid_chain: vec![x509(&c.pledge.0)],
        pledge_idevid_key: c.pledge.1.serialize_der(),
        requested_token_type: TOKEN,
    })
    .unwrap();
    let (status, x5c) = open!(VoucherStatus, signed);
    assert!(!status.status);
    assert_eq!(
        status.reason.as_deref(),
        Some("Failed to authenticate MASA signature.")
    );
    assert_eq!(x5c, vec![c.pledge.0.der().to_vec()]);
    let json = serde_json::to_value(&status).unwrap();
    assert_eq!(json["reason-context"]["pvs-details"], "masa-signature");
}

#[test]
fn success_vstatus_reports_success() {
    let status = voucher_success_status();
    assert!(status.status);
    assert!(!status.reason_context.pvs_details.is_empty());
}

// --- eStatus (A15, A16, A17) ---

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

fn ser(raw: Vec<u8>, anchors: Vec<X509>) -> pledge_lib::ser::TransformSerResult {
    let c = example_certs::generate_certs();
    ser_for(&c, raw, anchors)
}

fn ser_for(
    c: &example_certs::TestCerts,
    raw: Vec<u8>,
    anchors: Vec<X509>,
) -> pledge_lib::ser::TransformSerResult {
    transform_ser(TransformSerArgs {
        requested_token_type: TOKEN,
        // Wrapped as the registrar sends it; bytes that are no certificate go in as they are.
        raw_ldevid_cert:
            brski_prm_artifacts::rer::response::RegistrarEnrollRequestResponse::from_certificate(
                &raw,
            )
            .map(|r| r.0)
            .unwrap_or_else(|_| raw.clone()),
        pledge_idevid_chain: vec![x509(&c.pledge.0)],
        pledge_idevid_key: c.pledge.1.serialize_der(),
        domain_trust_anchors: anchors,
        serial_number: SERIAL.to_string(),
    })
    .unwrap()
}

#[test]
fn success_estatus_is_signed_with_the_ldevid() {
    let c = example_certs::generate_certs();
    let raw = ldevid(&c.pledge.1, SERIAL, &c.registrar_ca);
    let result = ser_for(&c, raw.clone(), vec![x509(&c.registrar_ca.0)]);
    assert!(result.ldevid_cert.is_some());
    let (status, x5c) = open!(PledgeEnrollStatus, result.signed_enroll_status);
    assert!(status.status);
    assert_eq!(x5c, vec![raw]);
}

#[test]
fn failure_estatus_is_signed_with_the_idevid() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let raw = ldevid(&c.pledge.1, SERIAL, &evil.registrar_ca);
    let result = ser_for(&c, raw, vec![x509(&c.registrar_ca.0)]);
    assert!(result.ldevid_cert.is_none());
    let (status, x5c) = open!(PledgeEnrollStatus, result.signed_enroll_status);
    assert!(!status.status);
    assert_eq!(
        status.reason_context.pes_details,
        "No matching trust anchor"
    );
    assert_eq!(x5c, vec![c.pledge.0.der().to_vec()]);
}

#[test]
fn estatus_fails_without_trust_anchor() {
    let c = example_certs::generate_certs();
    let raw = ldevid(&c.pledge.1, SERIAL, &c.registrar_ca);
    let result = ser_for(&c, raw, vec![]);
    assert!(result.ldevid_cert.is_none());
    let (status, _) = open!(PledgeEnrollStatus, result.signed_enroll_status);
    assert!(!status.status);
}

#[test]
fn garbage_ldevid_yields_failure_estatus() {
    let c = example_certs::generate_certs();
    let result = ser(b"not a certificate".to_vec(), vec![x509(&c.registrar_ca.0)]);
    assert!(result.ldevid_cert.is_none());
}

/// A sub-CA below `ca`.
fn sub_ca(ca: &(rcgen::Certificate, KeyPair)) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec![]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "registrar-ca.example.com Issuing CA");
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params
        .signed_by(
            &key,
            &rcgen::Issuer::from_ca_cert_der(ca.0.der(), &ca.1).unwrap(),
        )
        .unwrap();
    (cert, key)
}

#[test]
fn ldevid_from_installed_intermediate_is_accepted() {
    let c = example_certs::generate_certs();
    let issuing = sub_ca(&c.registrar_ca);
    let raw = ldevid(&c.pledge.1, SERIAL, &issuing);
    // Only the pinned root: the LDevID's issuer is unknown.
    assert!(ser_for(&c, raw.clone(), vec![x509(&c.registrar_ca.0)])
        .ldevid_cert
        .is_none());
    // After scac installed the issuing CA.
    let anchors = vec![x509(&c.registrar_ca.0), x509(&issuing.0)];
    assert!(ser_for(&c, raw, anchors).ldevid_cert.is_some());
}

// --- scac (A17) ---

fn scac(
    bag: &[&rcgen::Certificate],
    signer: &(rcgen::Certificate, KeyPair),
    pinned: &rcgen::Certificate,
) -> Result<Vec<X509>, ScacError> {
    let cacerts = CaCerts {
        x5bag: bag.iter().map(|c| x509(c)).collect(),
    };
    transform_scac(TransformScacArgs {
        token_type: TOKEN,
        raw_cacerts: sign!(cacerts, signer),
        pinned_domain_cert: x509(pinned),
    })
}

#[test]
fn scac_installs_pinned_ca_and_intermediates() {
    let c = example_certs::generate_certs();
    let issuing = sub_ca(&c.registrar_ca);
    let installed = scac(
        &[&c.registrar_ca.0, &issuing.0],
        &c.registrar,
        &c.registrar_ca.0,
    )
    .unwrap();
    assert_eq!(installed.len(), 2);
}

#[test]
fn scac_installs_issuer_of_a_pinned_registrar_certificate() {
    let c = example_certs::generate_certs();
    // The MASA may pin the registrar's EE certificate; its CA then comes with cacerts.
    scac(&[&c.registrar_ca.0], &c.registrar, &c.registrar.0).unwrap();
}

#[test]
fn scac_rejects_ca_that_does_not_chain_to_pinned_cert() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let result = scac(
        &[&c.registrar_ca.0, &evil.registrar_ca.0],
        &c.registrar,
        &c.registrar_ca.0,
    );
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
    let result = scac(
        &[&sub_ca(&evil.registrar_ca).0],
        &c.registrar,
        &c.registrar_ca.0,
    );
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
}

fn ca_params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
}

/// A CA certificate with the subject `common_name` of the self-signed `cert` and a public key under which
/// `cert`'s signature verifies, although nobody holds its private key: the second point ECDSA
/// key recovery yields. Issued by `evil`.
fn forged_issuer(
    cert: &rcgen::Certificate,
    common_name: &str,
    evil: &(rcgen::Certificate, KeyPair),
) -> rcgen::Certificate {
    use p256::{
        ecdsa::{RecoveryId, Signature, VerifyingKey},
        pkcs8::EncodePublicKey,
    };
    use sha2::{Digest, Sha256};
    use x509_cert::der::{Decode, Encode};

    let parsed = x509_cert::Certificate::from_der(cert.der()).unwrap();
    let prehash = Sha256::digest(parsed.tbs_certificate().to_der().unwrap());
    let signature = Signature::from_der(parsed.signature().raw_bytes()).unwrap();
    let own_key = parsed
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    let forged_key = (0..2)
        .filter_map(|id| {
            let id = RecoveryId::from_byte(id).unwrap();
            VerifyingKey::recover_from_prehash(&prehash, &signature, id).ok()
        })
        .map(|key| key.to_public_key_der().unwrap().into_vec())
        .find(|key| *key != own_key)
        .unwrap();

    ca_params(common_name)
        .signed_by(
            &rcgen::SubjectPublicKeyInfo::from_der(&forged_key).unwrap(),
            &rcgen::Issuer::from_ca_cert_der(evil.0.der(), &evil.1).unwrap(),
        )
        .unwrap()
}

#[test]
fn scac_rejects_forged_issuer_of_the_pinned_certificate() {
    // "The pinned certificate's signature verifies with this CA's key" proves nothing about
    // that CA: such a key can be computed. It must not link a foreign CA to the pinned domain.
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let root = (ca_params("Domain Root").self_signed(&key).unwrap(), key);
    let registrar = example_certs::generate_owner_cert("registrar", &root.0, &root.1);
    let evil = example_certs::generate_certs();
    let forged = forged_issuer(&root.0, "Domain Root", &evil.registrar_ca);
    // The honest bag is fine; the forged issuer and its CA are not.
    scac(&[&root.0], &registrar, &root.0).unwrap();
    let result = scac(
        &[&root.0, &forged, &evil.registrar_ca.0],
        &registrar,
        &root.0,
    );
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
}

#[test]
fn scac_rejects_signer_that_is_no_registrar() {
    // BRSKI-PRM section 7.7: the registrar signs caCerts. The agent's certificate is from the
    // domain CA too, as is every LDevID, but none of them may replace the trust anchors.
    let c = example_certs::generate_certs();
    let result = scac(&[&c.registrar_ca.0], &c.registrar_agent, &c.registrar_ca.0);
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
}

#[test]
fn scac_rejects_oversized_bag() {
    let c = example_certs::generate_certs();
    let bag = vec![&c.registrar_ca.0; 17];
    let result = scac(&bag, &c.registrar, &c.registrar_ca.0);
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
}

#[test]
fn scac_rejects_end_entity_in_bag() {
    let c = example_certs::generate_certs();
    let result = scac(
        &[&c.registrar_ca.0, &c.registrar_agent.0],
        &c.registrar,
        &c.registrar_ca.0,
    );
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
}

#[test]
fn scac_rejects_cacerts_signed_by_other_domain() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let result = scac(&[&c.registrar_ca.0], &evil.registrar, &c.registrar_ca.0);
    assert!(matches!(result, Err(ScacError::Forbidden(_))));
}

/// Section 7.7: a registrar signature that does not verify is 403, a malformed artifact 400.
#[test]
fn scac_bad_signature_is_forbidden_garbage_bad_request() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let cacerts = CaCerts {
        x5bag: vec![x509(&c.registrar_ca.0)],
    };
    let result = transform_scac(TransformScacArgs {
        token_type: TOKEN,
        raw_cacerts: forge!(cacerts, &c.registrar.0, &evil.registrar.1),
        pinned_domain_cert: x509(&c.registrar_ca.0),
    });
    assert!(matches!(result, Err(ScacError::Forbidden(_))), "{result:?}");
    let result = transform_scac(TransformScacArgs {
        token_type: TOKEN,
        raw_cacerts: b"garbage".to_vec(),
        pinned_domain_cert: x509(&c.registrar_ca.0),
    });
    assert!(
        matches!(result, Err(ScacError::BadRequest(_))),
        "{result:?}"
    );
}

// --- qps (A18) ---

fn trigger(serial: &str, status_type: StatusType) -> PledgeStatusQuery {
    PledgeStatusQuery {
        version: 1,
        serial_number: serial.to_string(),
        created_on: chrono::DateTime::from_timestamp(1_736_649_459, 0).unwrap(),
        status_type,
    }
}

fn qps(
    c: &example_certs::TestCerts,
    query: PledgeStatusQuery,
    agent: &(rcgen::Certificate, KeyPair),
    anchors: Vec<X509>,
    bootstrap_status: BootstrapStatus,
) -> Result<(PledgeStatus, Vec<Vec<u8>>), QpsError> {
    transform_qps(TransformQpsArgs {
        token_type: TOKEN,
        raw_status_query: sign!(query, agent),
        serial_number: SERIAL.to_string(),
        domain_trust_anchors: anchors,
        bootstrap_status,
        sign_chain: vec![x509(&c.pledge.0)],
        sign_key: c.pledge.1.serialize_der(),
    })
    .map(|signed| open!(PledgeStatus, signed))
}

#[test]
fn qps_answers_per_bootstrap_state() {
    let c = example_certs::generate_certs();
    for (state, success) in [
        (BootstrapStatus::FactoryDefault, true),
        (BootstrapStatus::VoucherSuccess, true),
        (BootstrapStatus::VoucherError, false),
        (BootstrapStatus::EnrollSuccess, true),
        (BootstrapStatus::EnrollError, false),
    ] {
        let anchors = if state == BootstrapStatus::FactoryDefault {
            vec![]
        } else {
            vec![x509(&c.registrar_ca.0)]
        };
        let (status, x5c) = qps(
            &c,
            trigger(SERIAL, StatusType::Bootstrap),
            &c.registrar_agent,
            anchors,
            state,
        )
        .unwrap();
        assert_eq!(status.status, success, "{state:?}");
        assert_eq!(
            status.reason_context,
            StatusContext {
                pbs_details: Some(state),
                pos_details: None
            }
        );
        assert_eq!(x5c, vec![c.pledge.0.der().to_vec()]);
    }
}

#[test]
fn pstatus_matches_figure_50() {
    let json =
        serde_json::to_value(PledgeStatus::bootstrap(BootstrapStatus::EnrollSuccess)).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["status"], true);
    assert_eq!(json["reason-context"]["pbs-details"], "enroll-success");
    assert!(json["reason-context"].get("pos-details").is_none());
}

#[test]
fn tstatus_matches_figure_46() {
    let json: serde_json::Value = serde_json::from_str(
        r#"{"version": 1, "created-on": "2025-01-12T02:37:39.235Z",
            "serial-number": "vendor-pledge4711", "status-type": "bootstrap"}"#,
    )
    .unwrap();
    let query: PledgeStatusQuery = serde_json::from_value(json).unwrap();
    assert_eq!(query.status_type, StatusType::Bootstrap);
    assert_eq!(query.serial_number, "vendor-pledge4711");
}

#[test]
fn qps_rejects_unanchored_tstatus_after_bootstrapping() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    let result = qps(
        &c,
        trigger(SERIAL, StatusType::Bootstrap),
        &evil.registrar_agent,
        vec![x509(&c.registrar_ca.0)],
        BootstrapStatus::EnrollSuccess,
    );
    assert!(matches!(result, Err(QpsError::Forbidden(_))));
}

#[test]
fn qps_skips_anchor_check_before_bootstrapping() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    qps(
        &c,
        trigger(SERIAL, StatusType::Bootstrap),
        &evil.registrar_agent,
        vec![],
        BootstrapStatus::FactoryDefault,
    )
    .unwrap();
}

#[test]
fn qps_rejects_tstatus_for_other_pledge_or_operation() {
    let c = example_certs::generate_certs();
    let anchors = vec![x509(&c.registrar_ca.0)];
    let result = qps(
        &c,
        trigger("other", StatusType::Bootstrap),
        &c.registrar_agent,
        anchors.clone(),
        BootstrapStatus::VoucherSuccess,
    );
    assert!(matches!(result, Err(QpsError::BadRequest(_))));
    let result = qps(
        &c,
        trigger(SERIAL, StatusType::Operation),
        &c.registrar_agent,
        anchors,
        BootstrapStatus::EnrollSuccess,
    );
    assert!(matches!(result, Err(QpsError::BadRequest(_))));
}

/// Section 7.11: a Registrar-Agent signature that does not verify is 403, also before a trust
/// anchor is installed.
#[test]
fn qps_bad_signature_is_forbidden() {
    let c = example_certs::generate_certs();
    let evil = example_certs::generate_certs();
    for anchors in [vec![], vec![x509(&c.registrar_ca.0)]] {
        let result = transform_qps(TransformQpsArgs {
            token_type: TOKEN,
            raw_status_query: forge!(
                trigger(SERIAL, StatusType::Bootstrap),
                &c.registrar_agent.0,
                &evil.registrar_agent.1
            ),
            serial_number: SERIAL.to_string(),
            domain_trust_anchors: anchors,
            bootstrap_status: BootstrapStatus::EnrollSuccess,
            sign_chain: vec![x509(&c.pledge.0)],
            sign_key: c.pledge.1.serialize_der(),
        });
        assert!(matches!(result, Err(QpsError::Forbidden(_))), "{result:?}");
    }
}
