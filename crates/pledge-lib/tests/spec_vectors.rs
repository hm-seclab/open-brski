//! The example artifacts of draft-ietf-anima-brski-prm-23 (Appendix A, section 7) and
//! draft-ietf-anima-jws-voucher-16 (section 8) through open-brski's JWS verification, artifact
//! parsing and the pledge's voucher checks; and the artifacts the pledge side produces compared
//! with them. Fixtures and their sources: crates/brski-prm-artifacts/tests/vectors/README.md.

use base64::{engine::general_purpose::STANDARD, Engine};
use brski_prm_artifacts::{
    ietf_voucher::{
        agent_signed_data::AgentSignedData, artifact::VoucherArtifact, assertion::Assertion,
        pki::X509, VoucherRequest,
    },
    issued_voucher::IssuedVoucher,
    pvr::trigger::VoucherRequestTrigger,
    status::{
        enroll::status::PledgeEnrollStatus,
        pledge::status::{PledgeStatus, PledgeStatusQuery},
        voucher::status::VoucherStatus,
    },
    token_type::VoucherTokenType,
};
use pledge_lib::{
    svr::{transform_svr, SvrError, TransformSvrArgs, VoucherFailure},
    tpvr::{transform_tpvr, TransformTpvrArgs},
    trust,
};
use serde_json::{Map, Value};
use signeable_payload::{
    header::HeaderSet, verifying_context::BasicVeryingContext, BasicSigningContext, RawSigned,
    SignatureType, Unsigned,
};

const PRM_SERIAL: &str = "0123456789";
const JWS_SERIAL: &str = "kit-987654321";

fn vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../brski-prm-artifacts/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn vector_json(name: &str) -> Value {
    serde_json::from_slice(&vector(name)).unwrap()
}

fn pem(name: &str) -> Vec<u8> {
    let text = String::from_utf8(vector(&format!("certs/{name}"))).unwrap();
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(body).unwrap()
}

fn x509(der: &[u8]) -> X509 {
    X509::try_from(der.to_vec()).unwrap()
}

fn spki(der: &[u8]) -> Vec<u8> {
    trust::public_key_der(&trust::parse(der).unwrap()).unwrap()
}

/// Verifies a General JWS JSON object with open-brski's JWS verifier and parses the payload
/// as `$t`: with a key, against that key only; without, against the key of the x5c leaf.
macro_rules! verify {
    ($t:ty, $raw:expr, $key:expr) => {
        RawSigned::<$t>::new($raw.to_vec())
            .into_verifyable_boxed(SignatureType::JWS.get_sv::<$t>().unwrap())
            .verify(Option::<Vec<u8>>::from($key).map(|k| BasicVeryingContext { pub_key: Some(k) }))
    };
}

fn x5c(verified_headers: &HeaderSet) -> Vec<Vec<u8>> {
    verified_headers.x509_certificate_chain().unwrap()
}

/// The decoded JWS payload of a General JWS JSON object.
fn payload(jws: &Value) -> Value {
    let b64 = jws["payload"].as_str().unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(b64)
            .unwrap(),
    )
    .unwrap()
}

/// The decoded protected header of each signature.
fn protected(jws: &Value) -> Vec<Map<String, Value>> {
    jws["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let b64 = s["protected"].as_str().unwrap();
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b64)
                .unwrap();
            serde_json::from_slice(&raw).unwrap()
        })
        .collect()
}

/// The single member of a module-qualified object and its contents.
fn module(value: &Value) -> (&str, &Map<String, Value>) {
    let map = value.as_object().unwrap();
    assert_eq!(map.len(), 1, "{value}");
    let (name, inner) = map.iter().next().unwrap();
    (name, inner.as_object().unwrap())
}

fn pvr_raw() -> Vec<u8> {
    vector("prm23-fig53-pvr.json")
}

fn rvr_payload() -> VoucherRequest {
    verify!(VoucherRequest, &vector("prm23-fig54-rvr.json"), None)
        .unwrap()
        .payload()
        .clone()
}

/// The agent-sign-cert of Figure 54, the only published certificate of the agent that signed
/// the agent-signed-data of Figure 53.
fn agent_cert() -> Vec<u8> {
    let certs = rvr_payload().details.agent_sign_cert.unwrap();
    assert_eq!(
        certs.len(),
        1,
        "Figure 54 lists only the agent EE certificate"
    );
    certs[0].as_ref().to_vec()
}

/// The pledge's IDevID of Figure 53, from the PVR's x5c.
fn prm_idevid() -> Vec<u8> {
    let verified = verify!(VoucherRequest, &pvr_raw(), None).unwrap();
    x5c(verified.headers()).remove(0)
}

fn nonce_of_pvr() -> Vec<u8> {
    verify!(VoucherRequest, &pvr_raw(), None)
        .unwrap()
        .payload()
        .details
        .nonce
        .clone()
        .unwrap()
}

#[test]
fn prm_pvr_figure_53_verifies_and_parses() {
    let verified = verify!(VoucherRequest, &pvr_raw(), None).unwrap();
    let pvr = verified.payload();
    assert_eq!(pvr.details.serial_number, PRM_SERIAL);
    assert_eq!(pvr.details.assertion, Some(Assertion::AgentProximity));
    assert_eq!(
        pvr.details.nonce.as_deref(),
        Some(&STANDARD.decode("khNyKpMthccia1rXw44/vQ==").unwrap()[..])
    );
    assert_eq!(
        pvr.details.created_on.unwrap().to_rfc3339(),
        "2024-06-24T09:01:24.556+00:00"
    );
    assert!(pvr
        .details
        .agent_provided_proximity_registrar_cert
        .is_some());

    // The serial number is the IDevID's X520SerialNumber.
    let chain = x5c(verified.headers());
    assert_eq!(chain.len(), 1, "x5c carries only the IDevID");
    let idevid = trust::parse(&chain[0]).unwrap();
    assert_eq!(trust::subject_serial_number(&idevid).unwrap(), PRM_SERIAL);

    // agent-signed-data: kid is the agent certificate's SKI, the signature verifies with the
    // agent-sign-cert of Figure 54, and it names the same pledge.
    let asd_raw = pvr.details.agent_signed_data.clone().unwrap();
    let asd_jws: Value = serde_json::from_slice(asd_raw.as_ref()).unwrap();
    let header = &protected(&asd_jws)[0];
    let agent = trust::parse(agent_cert()).unwrap();
    let (_, ski) = agent
        .tbs_certificate()
        .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
        .unwrap()
        .unwrap();
    assert_eq!(header["kid"], STANDARD.encode(ski.0.as_bytes()));
    let asd = verify!(AgentSignedData, asd_raw.as_ref(), Some(spki(&agent_cert()))).unwrap();
    assert_eq!(asd.payload().data.serial_number, PRM_SERIAL);
    assert_eq!(
        asd.payload().data.created_on.to_rfc3339(),
        "2022-09-22T05:43:50.125+00:00"
    );
    // Red check: any other key is refused.
    assert!(verify!(AgentSignedData, asd_raw.as_ref(), Some(spki(&chain[0]))).is_err());
}

#[test]
fn prm_rvr_figure_54_verifies_and_parses() {
    let raw = vector("prm23-fig54-rvr.json");
    let verified = verify!(VoucherRequest, &raw, None).unwrap();
    let rvr = verified.payload();
    assert_eq!(rvr.details.serial_number, PRM_SERIAL);
    assert_eq!(rvr.details.assertion, Some(Assertion::AgentProximity));
    assert_eq!(rvr.details.nonce, Some(nonce_of_pvr()));
    assert!(rvr.details.created_on.is_some());

    // The embedded PVR is Figure 53, and verifies on its own.
    let prior = rvr.details.prior_signed_voucher_request.clone().unwrap();
    let embedded: Value = serde_json::from_slice(&prior).unwrap();
    assert_eq!(embedded, vector_json("prm23-fig53-pvr.json"));
    verify!(VoucherRequest, &prior, None).unwrap();

    // idevid-issuer: the IDevID's AKI extnValue, but wrapped in its OCTET STRING (04 18),
    // one byte pair more than open-brski computes (rfc8366bis section 6.3 is ambiguous here).
    let own = trust::idevid_issuer(&trust::parse(prm_idevid()).unwrap()).unwrap();
    let issuer = rvr.details.idevid_issuer.clone().unwrap();
    assert_eq!(&issuer[..2], &[0x04, own.len() as u8]);
    assert_eq!(&issuer[2..], &own[..]);

    // Signed by a registrar certificate (id-kp-cmcRA) of TestCA, not the one shown to the
    // pledge in Figure 53.
    let signer = &x5c(verified.headers())[0];
    let shown = verify!(VoucherRequest, &pvr_raw(), None)
        .unwrap()
        .payload()
        .details
        .agent_provided_proximity_registrar_cert
        .clone()
        .unwrap();
    assert_ne!(signer, shown.as_ref());
    let test_ca = trust::parse(pem("prm05-testca.pem")).unwrap();
    trust::verify_chain(&test_ca, std::slice::from_ref(signer)).unwrap();
    trust::verify_chain(&test_ca, &[shown.as_ref().to_vec()]).unwrap();
}

#[test]
fn prm_vouchers_figures_55_and_56_verify_and_parse() {
    let masa_key = |raw: &[u8]| {
        let verified = verify!(VoucherArtifact, raw, None).unwrap();
        spki(&x5c(verified.headers())[0])
    };
    let registrar = shown_registrar();

    let single = vector("prm23-fig55-voucher.json");
    let verified = verify!(VoucherArtifact, &single, None).unwrap();
    let v = verified.payload();
    assert_eq!(v.details.serial_number, PRM_SERIAL);
    assert_eq!(v.details.assertion, Some(Assertion::AgentProximity));
    let pinned = v.details.pinned_domain_cert.clone().unwrap();
    assert_eq!(pinned.as_ref(), &pem("prm05-testca.pem")[..]);
    // Figure 55 carries no typ and only the MASA signature.
    assert!(verified.headers().claims_set(true).get("typ").is_none());
    assert!(verify!(VoucherArtifact, &single, Some(spki(&registrar))).is_err());

    let double = vector("prm23-fig56-voucher-countersigned.json");
    let v = verify!(VoucherArtifact, &double, None).unwrap();
    assert_eq!(v.payload().details.nonce, Some(nonce_of_pvr()));
    assert_eq!(
        v.payload().details.pinned_domain_cert.clone().unwrap(),
        pinned
    );
    // Both signatures verify, each with its own key.
    verify!(VoucherArtifact, &double, Some(masa_key(&double))).unwrap();
    verify!(VoucherArtifact, &double, Some(spki(&registrar))).unwrap();
    assert_eq!(
        protected(&serde_json::from_slice(&double).unwrap()).len(),
        2
    );
}

/// The registrar certificate the agent showed the pledge (Figure 53) and that countersigned
/// the voucher (Figure 56).
fn shown_registrar() -> Vec<u8> {
    verify!(VoucherRequest, &pvr_raw(), None)
        .unwrap()
        .payload()
        .details
        .agent_provided_proximity_registrar_cert
        .clone()
        .unwrap()
        .as_ref()
        .to_vec()
}

/// The MASA certificate of Figures 55 and 56, pinned as vendor trust anchor: its issuer
/// "JingJingTestCA" is not published.
fn prm_masa() -> Vec<u8> {
    let verified = verify!(VoucherArtifact, &vector("prm23-fig55-voucher.json"), None).unwrap();
    x5c(verified.headers()).remove(0)
}

fn prm_svr(raw: Vec<u8>, nonce: Vec<u8>, registrar: Vec<u8>) -> Result<VoucherArtifact, SvrError> {
    transform_svr(TransformSvrArgs {
        raw_issued_voucher: raw,
        token_type: VoucherTokenType::JWS,
        vendor_trust_anchor: x509(&prm_masa()),
        serial_number: PRM_SERIAL.to_string(),
        nonce: Some(nonce),
        registrar_cert: Some(x509(&registrar)),
        idevid_certificate: x509(&prm_idevid()),
    })
}

#[test]
fn pledge_accepts_countersigned_voucher_figure_56() {
    let raw = vector("prm23-fig56-voucher-countersigned.json");
    let v = prm_svr(raw.clone(), nonce_of_pvr(), shown_registrar()).unwrap();
    assert_eq!(v.details.serial_number, PRM_SERIAL);

    // The trigger may have shown another registrar of the domain than the one that countersigned
    // (BRSKI-PRM section 7.6, steps 3 and 4): here the RVR signer of Figure 54.
    let rvr_signer = verify!(VoucherRequest, &vector("prm23-fig54-rvr.json"), None).unwrap();
    let rvr_signer = x5c(rvr_signer.headers()).remove(0);
    prm_svr(raw.clone(), nonce_of_pvr(), rvr_signer).unwrap();

    // Red checks: another nonce, or a trigger with a certificate of another domain.
    let err = prm_svr(raw.clone(), b"other".to_vec(), shown_registrar()).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Voucher);
    let err = prm_svr(raw, nonce_of_pvr(), prm_masa()).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar);
}

#[test]
fn pledge_rejects_figure_55_only_for_the_missing_countersignature() {
    let raw = vector("prm23-fig55-voucher.json");
    let own_nonce = verify!(VoucherArtifact, &raw, None)
        .unwrap()
        .payload()
        .details
        .nonce
        .clone()
        .unwrap();
    // Figure 55 answers another request than Figure 53 (different nonce).
    assert_ne!(own_nonce, nonce_of_pvr());
    let err = prm_svr(raw.clone(), nonce_of_pvr(), shown_registrar()).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Voucher);
    // With its own nonce, MASA signature and content pass; BRSKI-PRM section 7.3.6 requires
    // the registrar's signature, which Figure 55 lacks.
    let err = prm_svr(raw, own_nonce, shown_registrar()).unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar, "{err}");
}

#[test]
fn jws_voucher_examples_figures_4_to_6() {
    let manufacturer = trust::parse(pem("jws16-manufacturerca.pem")).unwrap();
    let site = trust::parse(pem("jws16-mysiteca.pem")).unwrap();

    // Figure 4: a BRSKI PVR (proximity-registrar-cert, no agent-signed-data).
    let pvr_raw = vector("jws16-fig4-pvr.json");
    let pvr = verify!(VoucherRequest, &pvr_raw, None).unwrap();
    let idevid = x5c(pvr.headers()).remove(0);
    let idevid_cert = trust::verify_chain(&manufacturer, std::slice::from_ref(&idevid)).unwrap();
    assert_eq!(
        trust::subject_serial_number(&idevid_cert).unwrap(),
        JWS_SERIAL
    );
    assert_eq!(pvr.payload().details.serial_number, JWS_SERIAL);
    let proximity = pvr
        .payload()
        .details
        .proximity_registrar_cert
        .clone()
        .unwrap();
    trust::verify_chain(&site, &[proximity.as_ref().to_vec()]).unwrap();

    // Figure 5: the RVR embeds Figure 4 and is signed by a MySiteCA registrar certificate.
    let rvr = verify!(VoucherRequest, &vector("jws16-fig5-rvr.json"), None).unwrap();
    let prior = rvr
        .payload()
        .details
        .prior_signed_voucher_request
        .clone()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&prior).unwrap(),
        vector_json("jws16-fig4-pvr.json")
    );
    trust::verify_chain(&site, &x5c(rvr.headers())).unwrap();
    let own = trust::idevid_issuer(&idevid_cert).unwrap();
    let issuer = rvr.payload().details.idevid_issuer.clone().unwrap();
    assert_eq!(
        &issuer[..2],
        &[0x04, own.len() as u8],
        "OCTET STRING wrapped"
    );
    assert_eq!(&issuer[2..], &own[..]);

    // Figure 6: the voucher, MASA only. The pledge accepts MASA signature and content, and
    // then asks for the registrar signature of BRSKI-PRM, which a BRSKI voucher has not.
    let raw = vector("jws16-fig6-voucher.json");
    let v = verify!(VoucherArtifact, &raw, None).unwrap();
    assert_eq!(v.payload().details.assertion, Some(Assertion::Logged));
    let pinned = v.payload().details.pinned_domain_cert.clone().unwrap();
    assert_eq!(pinned.as_ref(), &pem("jws16-mysiteca.pem")[..]);
    let err = transform_svr(TransformSvrArgs {
        raw_issued_voucher: raw,
        token_type: VoucherTokenType::JWS,
        vendor_trust_anchor: x509(&pem("jws16-manufacturerca.pem")),
        serial_number: JWS_SERIAL.to_string(),
        nonce: pvr.payload().details.nonce.clone(),
        registrar_cert: Some(proximity),
        idevid_certificate: x509(&idevid),
    })
    .unwrap_err();
    assert_eq!(err.failure, VoucherFailure::Registrar, "{err}");
}

/// The section 7 data examples parse into open-brski's types and serialize back unchanged.
#[test]
fn prm_section_7_data_examples_round_trip() {
    macro_rules! round_trip {
        ($t:ty, $name:expr) => {{
            let json = vector_json($name);
            let parsed: $t =
                serde_json::from_value(json.clone()).unwrap_or_else(|e| panic!("{}: {e}", $name));
            let mut back = serde_json::to_value(&parsed).unwrap();
            // RFC 3339 allows "2021-04-16T00:00:01.000Z" and "...01Z" for the same instant.
            normalize_dates(&json, &mut back);
            assert_eq!(back, json, "{}", $name);
        }};
    }
    round_trip!(AgentSignedData, "prm23-fig10-agent-signed-data.json");
    round_trip!(VoucherStatus, "prm23-fig32-vstatus-success.json");
    round_trip!(VoucherStatus, "prm23-fig33-vstatus-failure.json");
    round_trip!(PledgeEnrollStatus, "prm23-fig38-estatus-success.json");
    round_trip!(PledgeEnrollStatus, "prm23-fig39-estatus-failure.json");
    round_trip!(PledgeStatusQuery, "prm23-fig46-tstatus-data.json");
    round_trip!(PledgeStatus, "prm23-fig50-pstatus-bootstrap.json");
    round_trip!(PledgeStatus, "prm23-fig51-pstatus-operation.json");
}

/// Replaces date strings in `out` by the original spelling where both denote the same instant.
fn normalize_dates(orig: &Value, out: &mut Value) {
    match (orig, out) {
        (Value::Object(o), Value::Object(n)) => {
            for (k, v) in n.iter_mut() {
                if let Some(ov) = o.get(k) {
                    normalize_dates(ov, v);
                }
            }
        }
        (Value::String(o), out @ Value::String(_)) => {
            let parse = |s: &str| chrono::DateTime::parse_from_rfc3339(s).ok();
            if let (Some(a), Some(b)) = (parse(o), parse(out.as_str().unwrap())) {
                if a == b {
                    *out = Value::String(o.clone());
                }
            }
        }
        _ => {}
    }
}

/// Member name to JSON type, the shape compared between examples and open-brski's output.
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

/// Binary leaves are standard base64 with padding (RFC 7951 section 6.6).
fn assert_base64_leaves(map: &Map<String, Value>, binary: &[&str]) {
    for key in binary {
        let values: Vec<&Value> = match &map[*key] {
            Value::Array(a) => a.iter().collect(),
            v => vec![v],
        };
        for v in values {
            let s = v.as_str().unwrap();
            assert!(STANDARD.decode(s).is_ok(), "{key}: {s:.40} is not base64");
        }
    }
}

/// A PVR and a countersigned voucher as open-brski produces them, from generated certificates.
fn produced() -> (Value, Value) {
    let c = example_certs::generate_certs();
    let agent_key = c.registrar_agent.1.serialize_der();
    // Agent-signed data as the registrar-agent writes it (kid and alg protected).
    let mut header = HeaderSet::new();
    header.set_key_id("bm90LWEtcmVhbC1za2k=", true);
    header.set_algorithm("ES256", true);
    let asd = Unsigned::new(
        AgentSignedData::new(chrono::Utc::now(), "vendor-pledge4711".to_string()),
        header,
    )
    .into_signeable_boxed(SignatureType::JWS.get_sv().unwrap())
    .sign(agent_key, BasicSigningContext::new())
    .unwrap()
    .into_raw();

    let pvr = transform_tpvr(TransformTpvrArgs {
        trigger: VoucherRequestTrigger {
            agent_provided_proximity_registrar_cert: x509(c.registrar.0.der()),
            agent_signed_data: asd,
        },
        serial_number: "vendor-pledge4711".to_string(),
        requested_token_type: VoucherTokenType::JWS,
        pledge_idevid_chain: vec![x509(c.pledge.0.der())],
        pledge_idevid_key: c.pledge.1.serialize_der(),
    })
    .unwrap();
    let pvr: Value = serde_json::from_slice(&pvr.signed_pvr.data()).unwrap();

    // The voucher as the MASA builds it, countersigned as the registrar does.
    let voucher = VoucherArtifact {
        details: brski_prm_artifacts::ietf_voucher::artifact::VoucherArtifactDetails {
            created_on: Some(chrono::Utc::now()),
            assertion: Some(Assertion::AgentProximity),
            serial_number: "vendor-pledge4711".to_string(),
            nonce: Some(vec![1; 16]),
            pinned_domain_cert: Some(x509(c.registrar_ca.0.der())),
            ..Default::default()
        },
    };
    let unsigned: Unsigned<VoucherArtifact> =
        IssuedVoucher::try_new(voucher, [c.vendor.0.der().to_vec()], VoucherTokenType::JWS)
            .unwrap()
            .try_into()
            .unwrap();
    let signed = unsigned
        .into_signeable_boxed(SignatureType::JWS.get_sv().unwrap())
        .sign(c.vendor.1.serialize_der(), BasicSigningContext::new())
        .unwrap();
    let mut header = HeaderSet::new();
    header.set_algorithm("ES256", true);
    header.set_x509_certificate_chain(&[x509(c.registrar.0.der())], true);
    header.set_content_type(VoucherTokenType::JWS.as_content_type(), false);
    let countersigned = signed
        .into_raw()
        .add_signature_boxed(
            header,
            c.registrar.1.serialize_der(),
            SignatureType::JWS.get_sigadder().unwrap(),
            BasicSigningContext::new(),
        )
        .unwrap();
    (pvr, serde_json::from_slice(&countersigned.data()).unwrap())
}

/// General JWS JSON members: payload and signatures, each with protected and signature.
fn assert_jws_members(produced: &Value, example: &Value) {
    let keys = |v: &Value| {
        v.as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(keys(produced), keys(example));
    for (p, e) in produced["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .zip(example["signatures"].as_array().unwrap())
    {
        assert_eq!(keys(p), keys(e));
    }
}

#[test]
fn produced_pvr_has_the_shape_of_the_examples() {
    let (pvr, _) = produced();
    let example = vector_json("prm23-fig53-pvr.json");
    assert_jws_members(&pvr, &example);
    // Protected header: alg, typ, x5c (jws-voucher section 3.2).
    assert_eq!(shape(&protected(&pvr)[0]), shape(&protected(&example)[0]));
    assert_eq!(protected(&pvr)[0]["typ"], "voucher-jws+json");

    // Payload: module name as in the normative Figure 13, members as in Figures 13 and 53.
    let ours = payload(&pvr);
    let (name, members) = module(&ours);
    let fig13 = vector_json("prm23-fig13-pvr-data.json");
    let (fig13_name, fig13_members) = module(&fig13);
    assert_eq!(name, fig13_name);
    assert_eq!(shape(members), shape(fig13_members));
    let fig53 = payload(&example);
    let (fig53_name, fig53_members) = module(&fig53);
    assert_eq!(
        fig53_name, "ietf-voucher-request-prm:voucher",
        "Appendix A erratum"
    );
    assert_eq!(shape(members), shape(fig53_members));
    let binary = [
        "nonce",
        "agent-provided-proximity-registrar-cert",
        "agent-signed-data",
    ];
    assert_base64_leaves(members, &binary);
    assert_base64_leaves(fig53_members, &binary);

    // agent-signed-data: a General JWS JSON object with kid and alg; payload as Figure 10.
    let asd = |m: &Map<String, Value>| -> Value {
        serde_json::from_slice(
            &STANDARD
                .decode(m["agent-signed-data"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap()
    };
    let (ours_asd, fig53_asd) = (asd(members), asd(fig53_members));
    assert_jws_members(&ours_asd, &fig53_asd);
    assert_eq!(
        shape(&protected(&ours_asd)[0]),
        shape(&protected(&fig53_asd)[0])
    );
    assert_eq!(
        shape(&protected(&ours_asd)[0]),
        shape(
            vector_json("prm23-fig11-asd-header.json")
                .as_object()
                .unwrap()
        )
    );
    let fig10 = vector_json("prm23-fig10-agent-signed-data.json");
    assert_eq!(
        shape(payload(&ours_asd).as_object().unwrap()),
        shape(fig10.as_object().unwrap())
    );
}

#[test]
fn produced_voucher_has_the_shape_of_figure_56() {
    let (_, voucher) = produced();
    let example = vector_json("prm23-fig56-voucher-countersigned.json");
    assert_jws_members(&voucher, &example);
    let (ours, theirs) = (protected(&voucher), protected(&example));
    assert_eq!(ours.len(), 2);
    assert_eq!(shape(&ours[0]), shape(&theirs[0]), "MASA signature");
    // Figure 56 puts typ into the registrar's protected header too; open-brski's registrar
    // leaves the optional typ out (jws-voucher section 3.2). Otherwise the same members.
    let mut registrar = shape(&theirs[1]);
    assert_eq!(registrar.remove("typ"), Some("string"));
    assert_eq!(shape(&ours[1]), registrar, "registrar signature");
    let ours_payload = payload(&voucher);
    let (name, members) = module(&ours_payload);
    let fig56 = payload(&example);
    let (fig56_name, fig56_members) = module(&fig56);
    assert_eq!(name, fig56_name);
    // The same members as Figures 56 and 22. In particular no domain-cert-revocation-checks:
    // false would forbid the pledge to check revocation (rfc8366bis), absent means plain PKIX.
    let ours = shape(members);
    assert_eq!(ours, shape(fig56_members));
    let fig22 = vector_json("prm23-fig22-voucher-data.json");
    assert_eq!(ours, shape(module(&fig22).1));
    assert_base64_leaves(members, &["nonce", "pinned-domain-cert"]);
}
