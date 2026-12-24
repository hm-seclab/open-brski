//! Shape of the BRSKI-PRM artifacts on the wire (draft-ietf-anima-brski-prm-23, RFC 7951):
//! member names, base64 strings for binary values in JSON, byte strings in CBOR.

use brski_prm_artifacts::{
    cacerts::{response::CaCertsResponse, response_payload::CaCerts},
    ietf_voucher::{
        artifact::{VoucherArtifact, VoucherArtifactDetails},
        assertion::Assertion,
        pki::{X509Req, X509},
        request_artifact::{VoucherRequestArtifact, VoucherRequestArtifactDetails},
    },
    issued_voucher::IssuedVoucher,
    per::{response::PledgeEnrollRequestResponse, response_payload::PledgeEnrollRequest},
    pvr::{response::PledgeVoucherRequestResponse, trigger::VoucherRequestTrigger},
    rvr::response::RegistrarVoucherRequestResponse,
    token_type::{PlainTokenType, VoucherTokenType},
};
use ciborium::Value as Cbor;
use serde_json::{json, Value};
use signeable_payload::signeable::{raw_signed::RawSigned, unsigned::Unsigned};

/// DER of the registrar EE, registrar CA and pledge certificates, generated once per run.
fn der(i: usize) -> Vec<u8> {
    static CERTS: std::sync::OnceLock<Vec<Vec<u8>>> = std::sync::OnceLock::new();
    CERTS.get_or_init(|| {
        let certs = example_certs::generate_certs();
        [certs.registrar, certs.registrar_ca, certs.pledge]
            .iter()
            .map(|(cert, _)| cert.der().to_vec())
            .collect()
    })[i]
        .clone()
}

fn cert(i: usize) -> X509 {
    X509::try_from(der(i)).unwrap()
}

fn b64(bytes: &[u8]) -> Value {
    use base64::Engine;
    Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn cbor_map_get<'a>(value: &'a Cbor, key: &str) -> &'a Cbor {
    value
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn to_cbor<T: serde::Serialize>(value: &T) -> Cbor {
    let mut buf = vec![];
    ciborium::into_writer(value, &mut buf).unwrap();
    ciborium::from_reader(&buf[..]).unwrap()
}

fn trigger() -> VoucherRequestTrigger {
    VoucherRequestTrigger {
        agent_provided_proximity_registrar_cert: cert(0),
        agent_signed_data: RawSigned::new(b"{\"payload\":\"x\"}".to_vec()),
    }
}

/// PRM 7.1.1, Figure 6/7.
#[test]
fn tpvr_json_members_are_base64_strings() {
    let json = serde_json::to_value(trigger()).unwrap();
    assert_eq!(
        json,
        json!({
            "agent-provided-proximity-registrar-cert": b64(&der(0)),
            "agent-signed-data": b64(b"{\"payload\":\"x\"}"),
        })
    );
    let back: VoucherRequestTrigger = serde_json::from_value(json).unwrap();
    assert_eq!(back, trigger());
}

#[test]
fn tpvr_cbor_members_are_byte_strings() {
    let cbor = to_cbor(&trigger());
    assert_eq!(
        cbor_map_get(&cbor, "agent-provided-proximity-registrar-cert"),
        &Cbor::Bytes(der(0))
    );
    assert_eq!(
        cbor_map_get(&cbor, "agent-signed-data"),
        &Cbor::Bytes(b"{\"payload\":\"x\"}".to_vec())
    );
    let mut buf = vec![];
    ciborium::into_writer(&trigger(), &mut buf).unwrap();
    let back: VoucherRequestTrigger = ciborium::from_reader(&buf[..]).unwrap();
    assert_eq!(back, trigger());
}

fn csr_der() -> Vec<u8> {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::new(vec!["pledge".to_string()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .der()
        .to_vec()
}

/// PRM 7.2.2.1, Figure 17.
#[test]
fn per_p10_csr_is_base64_string() {
    let csr = csr_der();
    let per = PledgeEnrollRequest::new(X509Req::try_from(csr.clone()).unwrap());
    let json = serde_json::to_value(&per).unwrap();
    assert_eq!(json, json!({ "ietf-ztp-types": { "p10-csr": b64(&csr) } }));
    assert_eq!(
        serde_json::from_value::<PledgeEnrollRequest>(json).unwrap(),
        per
    );

    let cbor = to_cbor(&per);
    assert_eq!(
        cbor_map_get(cbor_map_get(&cbor, "ietf-ztp-types"), "p10-csr"),
        &Cbor::Bytes(csr)
    );
}

/// PRM 7.5.2.1, Figure 27: `"x5bag": bytes / [2* bytes]`.
#[test]
fn cacerts_x5bag_single_is_bare_string_several_are_array() {
    let one = CaCerts {
        x5bag: vec![cert(1)],
    };
    let json = serde_json::to_value(&one).unwrap();
    assert_eq!(json, json!({ "x5bag": b64(&der(1)) }));
    assert_eq!(serde_json::from_value::<CaCerts>(json).unwrap(), one);

    let two = CaCerts {
        x5bag: vec![cert(1), cert(0)],
    };
    let json = serde_json::to_value(&two).unwrap();
    assert_eq!(json, json!({ "x5bag": [b64(&der(1)), b64(&der(0))] }));
    assert_eq!(serde_json::from_value::<CaCerts>(json).unwrap(), two);

    assert_eq!(cbor_map_get(&to_cbor(&one), "x5bag"), &Cbor::Bytes(der(1)));
    assert_eq!(
        cbor_map_get(&to_cbor(&two), "x5bag"),
        &Cbor::Array(vec![Cbor::Bytes(der(1)), Cbor::Bytes(der(0))])
    );
    for bag in [one, two] {
        let mut buf = vec![];
        ciborium::into_writer(&bag, &mut buf).unwrap();
        assert_eq!(ciborium::from_reader::<CaCerts, _>(&buf[..]).unwrap(), bag);
    }
}

fn assert_rfc3339(value: &Value) {
    let text = value.as_str().expect("created-on is a string");
    assert!(
        chrono::DateTime::parse_from_rfc3339(text).is_ok(),
        "created-on {text:?} is not RFC 3339"
    );
}

/// PRM 7.2.2.2: crit ["created-on"] and created-on as RFC 3339 date-time.
#[test]
fn per_header_created_on_is_rfc3339() {
    let per = PledgeEnrollRequestResponse::new(
        PledgeEnrollRequest::new(X509Req::try_from(csr_der()).unwrap()),
        [cert(2)],
        PlainTokenType::JOSE,
    );
    let unsigned: Unsigned<PledgeEnrollRequest> = per.try_into().unwrap();
    let protected = unsigned.header().claims_set(true);
    assert_eq!(protected.get("crit"), Some(&json!(["created-on"])));
    assert_rfc3339(protected.get("created-on").unwrap());
}

/// PRM 7.5.2.2 lists only alg and x5c; no created-on, so no crit either.
#[test]
fn cacerts_header_has_no_created_on() {
    let response = CaCertsResponse::new(
        CaCerts {
            x5bag: vec![cert(1)],
        },
        [cert(0)],
        PlainTokenType::JOSE,
    );
    let unsigned: Unsigned<CaCerts> = response.try_into().unwrap();
    let header = unsigned.header().to_map();
    assert!(header.get("crit").is_none(), "{header:?}");
    assert!(header.get("created-on").is_none(), "{header:?}");
    assert!(unsigned.header().claims_set(true).contains_key("x5c"));
}

fn voucher_request() -> VoucherRequestArtifact {
    let mut details = VoucherRequestArtifactDetails::default();
    details.created_on = Some("2021-04-16T00:00:02.000Z".parse().unwrap());
    details.serial_number = "vendor-pledge4711".to_string();
    details.nonce = Some(vec![1, 2, 3]);
    details.assertion = Some(Assertion::AgentProximity);
    details.agent_provided_proximity_registrar_cert = Some(cert(0));
    details.agent_signed_data = Some(RawSigned::new(b"asd".to_vec()));
    details.agent_sign_cert = Some(vec![cert(1)]);
    VoucherRequestArtifact { details }
}

/// jws-voucher 3.2: typ, if present, is voucher-jws+json in the protected header.
#[test]
fn voucher_artifacts_carry_typ_in_protected_header() {
    let typ = Some(&json!("voucher-jws+json"));

    let pvr: Unsigned<VoucherRequestArtifact> =
        PledgeVoucherRequestResponse::new(voucher_request(), [cert(2)], VoucherTokenType::JWS)
            .try_into()
            .unwrap();
    assert_eq!(pvr.header().claims_set(true).get("typ"), typ);

    let rvr: Unsigned<VoucherRequestArtifact> =
        RegistrarVoucherRequestResponse::new(voucher_request(), [cert(0)], VoucherTokenType::JWS)
            .try_into()
            .unwrap();
    assert_eq!(rvr.header().claims_set(true).get("typ"), typ);

    let voucher = VoucherArtifact {
        details: VoucherArtifactDetails {
            created_on: Some(chrono::Utc::now()),
            serial_number: "vendor-pledge4711".to_string(),
            pinned_domain_cert: Some(cert(1)),
            nonce: Some(vec![1, 2, 3]),
            ..Default::default()
        },
    };
    let issued: Unsigned<VoucherArtifact> =
        IssuedVoucher::try_new(voucher, [cert(1)], VoucherTokenType::JWS)
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(issued.header().claims_set(true).get("typ"), typ);
}
