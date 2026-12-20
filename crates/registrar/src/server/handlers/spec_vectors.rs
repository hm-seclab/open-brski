//! The example artifacts of draft-ietf-anima-brski-prm-23 (Appendix A) and
//! draft-ietf-anima-jws-voucher-16 (section 8) through the registrar's PVR checks, and the RVR
//! the registrar builds compared with Figure 54. Fixtures and their sources:
//! crates/brski-prm-artifacts/tests/vectors/README.md.

use base64::{engine::general_purpose::STANDARD, Engine};
use brski_prm_artifacts::{
    ietf_voucher::VoucherRequest, rvr::response::RegistrarVoucherRequestResponse,
    token_type::VoucherTokenType,
};
use common::server_error::ServerError;
use openssl::x509::X509;
use serde_json::{Map, Value};
use signeable_payload::{
    signeable::{raw_signed::RawSigned, signing_context::BasicSigningContext, unsigned::Unsigned},
    SignatureType,
};

use super::requestvoucher::{build_rvr, check_pvr};
use crate::parsed_config::ParsedConfig;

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

fn der(cert: &brski_prm_artifacts::ietf_voucher::pki::X509) -> X509 {
    X509::from_der(cert.as_ref()).unwrap()
}

/// A registrar configured as the examples imply: `registrar` is its EE certificate, `agent`
/// the registrar-agent's, `idevid_anchor` the manufacturer trust anchor. No private keys: the
/// checks do not sign.
fn config(registrar: X509, agent: X509, idevid_anchor: X509, ca: X509) -> ParsedConfig {
    ParsedConfig {
        config: Default::default(),
        ca_certificate: ca,
        ca_key: vec![],
        registrar_certificate: registrar,
        registrar_key: vec![],
        reg_agt_ee_certs: vec![agent],
        idevid_ca_certificate: idevid_anchor,
        tls_server: None,
        masa_client: reqwest::Client::new(),
        masa: crate::masa_url::MasaPolicy::from_config(&Default::default()).unwrap(),
    }
}

/// Figure 53 as the registrar sees it, with the configuration the examples imply: registrar
/// EE certificate = the one shown to the pledge (it also countersigns Figure 56), agent =
/// agent-sign-cert of Figure 54, manufacturer anchor = the pinned IDevID (its issuer
/// "JingJingTestCA" is not published).
fn prm_setup() -> (ParsedConfig, VoucherRequest, Vec<Vec<u8>>) {
    let (pvr, chain) = verify(&vector("prm23-fig53-pvr.json"));
    let (rvr, _) = verify(&vector("prm23-fig54-rvr.json"));
    let agent = der(&rvr.details.agent_sign_cert.unwrap()[0]);
    let registrar = der(pvr
        .details
        .agent_provided_proximity_registrar_cert
        .as_ref()
        .unwrap());
    let idevid = X509::from_der(&chain[0]).unwrap();
    let config = config(registrar, agent, idevid, pem("prm05-testca.pem"));
    (config, pvr, chain)
}

/// The created-on of Figure 54: when the registrar checked Figure 53.
fn rvr_time() -> chrono::DateTime<chrono::Utc> {
    "2024-06-24T09:02:15.573Z".parse().unwrap()
}

#[test]
fn registrar_accepts_pvr_figure_53() {
    let (config, pvr, chain) = prm_setup();
    let jws = VoucherTokenType::JWS;
    check_pvr(&config, &jws, &pvr, &chain, rvr_time()).unwrap();

    // Red checks: another agent, another domain, a clock before the agent signed.
    let (_, rvr_chain) = verify(&vector("prm23-fig54-rvr.json"));
    let rvr_signer = X509::from_der(&rvr_chain[0]).unwrap();
    let mut other = prm_setup().0;
    other.reg_agt_ee_certs = vec![rvr_signer];
    assert!(check_pvr(&other, &jws, &pvr, &chain, rvr_time()).is_err());
    let mut other = prm_setup().0;
    other.ca_certificate = pem("jws16-mysiteca.pem");
    assert!(check_pvr(&other, &jws, &pvr, &chain, rvr_time()).is_err());
    let before: chrono::DateTime<chrono::Utc> = "2022-09-22T05:00:00Z".parse().unwrap();
    assert!(check_pvr(&config, &jws, &pvr, &chain, before).is_err());
}

/// jws-voucher-16 Figure 4 is a BRSKI PVR: the IDevID chains to ManufacturerCA and the serial
/// number matches; the registrar then asks for the BRSKI-PRM proximity it does not carry.
#[test]
fn registrar_checks_jws_voucher_pvr_figure_4_up_to_agent_proximity() {
    let (pvr, chain) = verify(&vector("jws16-fig4-pvr.json"));
    let registrar = der(pvr.details.proximity_registrar_cert.as_ref().unwrap());
    let site = pem("jws16-mysiteca.pem");
    let config = config(
        registrar,
        site.clone(),
        pem("jws16-manufacturerca.pem"),
        site,
    );
    let now = "2024-11-29T09:34:16.580Z".parse().unwrap();
    let err = check_pvr(&config, &VoucherTokenType::JWS, &pvr, &chain, now).unwrap_err();
    assert!(
        matches!(&err, ServerError::Forbidden(m) if m == "PVR has no agent-provided-proximity-registrar-cert"),
        "{err:?}"
    );
    // The chain check before it is real: another manufacturer anchor fails earlier.
    let mut other = config;
    other.idevid_ca_certificate = pem("jws16-mysiteca.pem");
    let err = check_pvr(&other, &VoucherTokenType::JWS, &pvr, &chain, now).unwrap_err();
    assert!(
        !matches!(&err, ServerError::Forbidden(m) if m.contains("proximity")),
        "{err:?}"
    );
}

fn shape(map: &Map<String, Value>) -> std::collections::BTreeMap<String, &'static str> {
    map.iter()
        .map(|(k, v)| {
            let t = match v {
                Value::Null => "null",
                Value::Bool(_) => "bool",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            (k.clone(), t)
        })
        .collect()
}

fn b64url_json(s: &Value) -> Value {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.as_str().unwrap())
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

/// The single module-qualified member of a payload: its name and contents.
fn module(value: &Value) -> (String, Map<String, Value>) {
    let map = value.as_object().unwrap();
    assert_eq!(map.len(), 1);
    let (name, inner) = map.iter().next().unwrap();
    (name.clone(), inner.as_object().unwrap().clone())
}

/// The RVR open-brski builds from Figure 53 has the members and header of Figure 54.
#[test]
fn built_rvr_has_the_shape_of_figure_54() {
    let certs: example_certs::OpensslTestCerts = example_certs::generate_certs().into();
    let config = crate::server::server::test_support::state(&certs).config;
    let raw_pvr = vector("prm23-fig53-pvr.json");
    let (pvr, chain) = verify(&raw_pvr);
    let rvr = build_rvr(
        &config,
        &pvr,
        raw_pvr.clone(),
        &chain,
        &config.reg_agt_ee_certs[0],
    )
    .unwrap();
    let unsigned: Unsigned<VoucherRequest> = RegistrarVoucherRequestResponse::new(
        rvr,
        [
            config.registrar_certificate.clone(),
            config.ca_certificate.clone(),
        ],
        VoucherTokenType::JWS,
    )
    .try_into()
    .unwrap();
    let signed = unsigned
        .into_signeable_boxed(SignatureType::JWS.get_sv().unwrap())
        .sign(config.registrar_key.clone(), BasicSigningContext::new())
        .unwrap();
    let ours: Value = serde_json::from_slice(&signed.data()).unwrap();
    let theirs: Value = serde_json::from_slice(&vector("prm23-fig54-rvr.json")).unwrap();

    // JWS members and protected header (alg, typ, x5c).
    let keys = |v: &Value| shape(v.as_object().unwrap());
    assert_eq!(keys(&ours), keys(&theirs));
    assert_eq!(keys(&ours["signatures"][0]), keys(&theirs["signatures"][0]));
    let header = |v: &Value| b64url_json(&v["signatures"][0]["protected"]);
    assert_eq!(keys(&header(&ours)), keys(&header(&theirs)));

    // Module name as in the normative Figure 21; Figure 54 uses the erratum name.
    let (name, members) = module(&b64url_json(&ours["payload"]));
    let (fig54_name, fig54) = module(&b64url_json(&theirs["payload"]));
    let fig21: Value = serde_json::from_slice(&vector("prm23-fig21-rvr-data.json")).unwrap();
    let (fig21_name, fig21) = module(&fig21);
    assert_eq!(name, fig21_name);
    assert_eq!(fig54_name, "ietf-voucher-request-prm:voucher");

    // The members of Figures 54 and 21, plus agent-provided-proximity-registrar-cert, which
    // open-brski copies from the PVR into the RVR.
    let mut ours_shape = shape(&members);
    assert_eq!(
        ours_shape.remove("agent-provided-proximity-registrar-cert"),
        Some("string")
    );
    assert_eq!(ours_shape, shape(&fig54));
    assert_eq!(ours_shape, shape(&fig21));
    for m in [&members, &fig54] {
        for key in ["nonce", "idevid-issuer", "prior-signed-voucher-request"] {
            assert!(STANDARD.decode(m[key].as_str().unwrap()).is_ok(), "{key}");
        }
        for cert in m["agent-sign-cert"].as_array().unwrap() {
            assert!(STANDARD.decode(cert.as_str().unwrap()).is_ok());
        }
    }
    // The same PVR goes in as prior-signed-voucher-request; idevid-issuer differs only by the
    // OCTET STRING header (04 18) that Figure 54 puts in front (rfc8366bis section 6.3).
    let decode = |m: &Map<String, Value>, k: &str| STANDARD.decode(m[k].as_str().unwrap()).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&decode(&members, "prior-signed-voucher-request")).unwrap(),
        serde_json::from_slice::<Value>(&decode(&fig54, "prior-signed-voucher-request")).unwrap()
    );
    assert_eq!(
        decode(&members, "idevid-issuer"),
        decode(&fig54, "idevid-issuer")[2..]
    );
}
