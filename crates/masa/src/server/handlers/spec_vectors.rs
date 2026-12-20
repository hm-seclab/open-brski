//! The example RVRs of draft-ietf-anima-brski-prm-23 (Figure 54) and
//! draft-ietf-anima-jws-voucher-16 (Figure 5) through the MASA's checks. Fixtures and their
//! sources: crates/brski-prm-artifacts/tests/vectors/README.md.

use brski_prm_artifacts::{
    ietf_voucher::{agent_signed_data::AgentSignedData, VoucherRequest},
    token_type::{TokenType, VoucherTokenType},
};
use common::server_error::ServerError;
use openssl::x509::X509;
use signeable_payload::{
    signeable::{raw_signed::RawSigned, verifying_context::BasicVeryingContext},
    SignatureType,
};

use super::requestvoucher::check_rvr;
use crate::parsed_config::ParsedConfig;

const JWS: TokenType = TokenType::Voucher(VoucherTokenType::JWS);

fn vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../brski-prm-artifacts/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn pem(name: &str) -> X509 {
    X509::from_pem(&vector(&format!("certs/{name}"))).unwrap()
}

/// A General JWS JSON object verified with the key of its x5c leaf: payload and x5c chain.
fn verify(raw: &[u8]) -> (VoucherRequest, Vec<Vec<u8>>) {
    let verified = RawSigned::<VoucherRequest>::new(raw.to_vec())
        .into_verifyable_boxed(SignatureType::JWS.get_sv().unwrap())
        .verify(None)
        .unwrap();
    let chain = verified.headers().x509_certificate_chain().unwrap();
    (verified.payload().clone(), chain)
}

/// A MASA whose manufacturer trust anchor is `idevid_anchor`. No private key: the checks do
/// not sign.
fn config(idevid_anchor: X509, masa: X509) -> ParsedConfig {
    ParsedConfig {
        ca_certificate: idevid_anchor,
        masa_certificate: masa,
        masa_key: vec![],
        tls_server: None,
    }
}

fn forbidden(result: Result<(VoucherRequest, X509), ServerError>) -> String {
    match result {
        Err(ServerError::Forbidden(reason)) => reason,
        other => panic!("expected 403, got {other:?}"),
    }
}

/// The MASA of Figures 53 to 56, which pins the IDevID: its issuer "JingJingTestCA" is not
/// published.
fn prm_config() -> ParsedConfig {
    let (_, pvr_chain) = verify(&vector("prm23-fig53-pvr.json"));
    let voucher = RawSigned::<brski_prm_artifacts::ietf_voucher::artifact::VoucherArtifact>::new(
        vector("prm23-fig55-voucher.json"),
    )
    .into_verifyable_boxed(SignatureType::JWS.get_sv().unwrap())
    .verify(None)
    .unwrap();
    let masa = voucher
        .headers()
        .x509_certificate_chain()
        .unwrap()
        .remove(0);
    config(
        X509::from_der(&pvr_chain[0]).unwrap(),
        X509::from_der(&masa).unwrap(),
    )
}

/// Figure 54 passes the PVR, serial number, nonce, idevid-issuer, proximity and registrar
/// checks once the domain CA (TestCA) is added to its x5c; it stops at agent-sign-cert, whose
/// certificate expired on 2025-09-05 and whose chain lacks TestPushModelCA.
#[test]
fn masa_checks_rvr_figure_54() {
    let config = prm_config();
    let (rvr, chain) = verify(&vector("prm23-fig54-rvr.json"));
    assert_eq!(
        chain.len(),
        1,
        "x5c carries only the RVR signing certificate"
    );

    // As published, the MASA has no domain CA and so can not relate the RVR signer to the
    // registrar shown to the pledge.
    let reason = forbidden(check_rvr(&config, &JWS, &rvr, &chain));
    assert!(reason.contains("not in the domain"), "{reason}");

    // With TestCA, everything up to the agent passes.
    let test_ca = pem("prm05-testca.pem");
    let full_chain = [chain[0].clone(), test_ca.to_der().unwrap()];
    let reason = forbidden(check_rvr(&config, &JWS, &rvr, &full_chain));
    assert_eq!(reason, "agent-sign-cert is not from the registrar's domain");

    // Completing the agent chain does not help today: the agent certificate has expired.
    let push_ca = pem("prm05-testpushmodelca.pem");
    let mut completed = rvr.clone();
    let agent = completed.details.agent_sign_cert.as_ref().unwrap()[0].clone();
    completed.details.agent_sign_cert = Some(vec![
        agent.clone(),
        brski_prm_artifacts::ietf_voucher::pki::X509::try_from(push_ca.to_der().unwrap()).unwrap(),
    ]);
    let reason = forbidden(check_rvr(&config, &JWS, &completed, &full_chain));
    assert_eq!(reason, "agent-sign-cert is not from the registrar's domain");
    let agent_chain = [agent.as_ref().to_vec(), push_ca.to_der().unwrap()];
    let err = common::pki::verify_chain(std::slice::from_ref(&test_ca), &agent_chain)
        .unwrap_err()
        .to_string();
    assert!(err.contains("expired"), "{err}");

    // At the time of Figure 54 the completed chain verifies, and the agent-signed-data of the
    // embedded PVR verifies with the agent-sign-cert key, as the MASA checks it.
    let at = chrono::DateTime::parse_from_rfc3339("2024-06-24T09:02:15Z")
        .unwrap()
        .timestamp();
    assert!(chain_valid_at(&test_ca, &agent_chain, at));
    assert!(!chain_valid_at(&test_ca, &agent_chain[..1], at));
    let (pvr, _) = verify(&rvr.details.prior_signed_voucher_request.clone().unwrap());
    let key = X509::from_der(agent.as_ref())
        .unwrap()
        .public_key()
        .unwrap()
        .public_key_to_der()
        .unwrap();
    let asd = pvr
        .details
        .agent_signed_data
        .unwrap()
        .into_verifyable_boxed(SignatureType::JWS.get_sv::<AgentSignedData>().unwrap())
        .verify(Some(BasicVeryingContext { pub_key: Some(key) }))
        .unwrap();
    assert_eq!(asd.payload().data.serial_number, rvr.details.serial_number);
}

/// openssl chain verification at a fixed time, which `common::pki::verify_chain` does not offer.
fn chain_valid_at(anchor: &X509, chain: &[Vec<u8>], at: i64) -> bool {
    use openssl::{
        stack::Stack,
        x509::{store::X509StoreBuilder, verify::X509VerifyParam, X509StoreContext},
    };
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(anchor.clone()).unwrap();
    let mut param = X509VerifyParam::new().unwrap();
    param.set_time(at);
    store.set_param(&param).unwrap();
    let store = store.build();
    let ee = X509::from_der(&chain[0]).unwrap();
    let mut untrusted = Stack::new().unwrap();
    for c in &chain[1..] {
        untrusted.push(X509::from_der(c).unwrap()).unwrap();
    }
    X509StoreContext::new()
        .unwrap()
        .init(&store, &ee, &untrusted, |c| c.verify_cert())
        .unwrap()
}

/// jws-voucher-16 Figure 5, a BRSKI RVR: PVR, IDevID chain to ManufacturerCA, serial number,
/// nonce and the OCTET STRING wrapped idevid-issuer pass; then the MASA asks for the
/// BRSKI-PRM proximity the PVR does not carry.
#[test]
fn masa_checks_jws_voucher_rvr_figure_5_up_to_agent_proximity() {
    let voucher_chain =
        RawSigned::<brski_prm_artifacts::ietf_voucher::artifact::VoucherArtifact>::new(vector(
            "jws16-fig6-voucher.json",
        ))
        .into_verifyable_boxed(SignatureType::JWS.get_sv().unwrap())
        .verify(None)
        .unwrap()
        .headers()
        .x509_certificate_chain()
        .unwrap();
    let config = config(
        pem("jws16-manufacturerca.pem"),
        X509::from_der(&voucher_chain[0]).unwrap(),
    );
    let (rvr, chain) = verify(&vector("jws16-fig5-rvr.json"));
    let full_chain = [
        chain[0].clone(),
        pem("jws16-mysiteca.pem").to_der().unwrap(),
    ];
    let reason = forbidden(check_rvr(&config, &JWS, &rvr, &full_chain));
    assert_eq!(reason, "PVR has no agent-provided-proximity-registrar-cert");

    // Red check: an idevid-issuer of another IDevID is still refused.
    let mut other = rvr.clone();
    other.details.idevid_issuer = Some(vec![0x04, 0x02, 0x30, 0x00]);
    let reason = forbidden(check_rvr(&config, &JWS, &other, &full_chain));
    assert_eq!(reason, "RVR idevid-issuer does not match the IDevID");
}
