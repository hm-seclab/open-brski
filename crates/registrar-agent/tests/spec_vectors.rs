//! The tPVR and agent-signed-data the registrar-agent writes, compared with
//! draft-ietf-anima-brski-prm-23: Figures 7, 10, 11 and the agent-signed-data inside the PVR of
//! Figure 53. Fixtures and their sources: crates/brski-prm-artifacts/tests/vectors/README.md.

use base64::{engine::general_purpose::STANDARD, Engine};
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{extension::SubjectKeyIdentifier, X509NameBuilder, X509},
};
use registrar_agent::{get_pvr_trigger, ParsedConfig, PledgeCtx};
use serde_json::{Map, Value};

fn vector_json(name: &str) -> Value {
    let path = format!(
        "{}/../brski-prm-artifacts/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

/// A self-signed P-256 certificate with a SubjectKeyIdentifier, and its PKCS#8 key.
fn cert(cn: &str) -> (X509, Vec<u8>) {
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let ski = SubjectKeyIdentifier::new()
        .build(&b.x509v3_context(None, None))
        .unwrap();
    b.append_extension(ski).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (b.build(), key.private_key_to_pkcs8().unwrap())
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

/// The agent-signed-data of a JSON PVR or tPVR member: base64 of a General JWS JSON object.
fn asd(member: &Value) -> Value {
    serde_json::from_slice(&STANDARD.decode(member.as_str().unwrap()).unwrap()).unwrap()
}

#[test]
fn tpvr_and_agent_signed_data_have_the_shape_of_the_examples() {
    let (agent, agent_key) = cert("agent");
    let (registrar, _) = cert("registrar");
    let config = ParsedConfig {
        config: Default::default(),
        ee_certificate: agent.clone(),
        ee_key: agent_key,
        registrar_certificate: registrar.clone(),
        registrar_client: reqwest::Client::new(),
        pledge_client: reqwest::Client::new(),
    };
    let ctx = PledgeCtx {
        pledge_serial: "vendor-pledge4711".to_string(),
        ..Default::default()
    };
    let trigger = serde_json::to_value(get_pvr_trigger(&config, &ctx).unwrap()).unwrap();

    // Figure 7: two base64 members.
    let members: Vec<&str> = trigger
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        [
            "agent-provided-proximity-registrar-cert",
            "agent-signed-data"
        ]
    );
    let shown = STANDARD
        .decode(
            trigger["agent-provided-proximity-registrar-cert"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(shown, registrar.to_der().unwrap());

    // The agent-signed-data JWS: same members and protected header as in Figure 53 and
    // Figure 11 (alg, kid), the kid being the SKI in standard base64.
    let ours = asd(&trigger["agent-signed-data"]);
    let pvr = vector_json("prm23-fig53-pvr.json");
    let pvr_payload = b64url_json(&pvr["payload"]);
    let theirs = asd(&pvr_payload["ietf-voucher-request-prm:voucher"]["agent-signed-data"]);
    let keys = |v: &Value| shape(v.as_object().unwrap());
    assert_eq!(keys(&ours), keys(&theirs));
    assert_eq!(keys(&ours["signatures"][0]), keys(&theirs["signatures"][0]));
    let header = b64url_json(&ours["signatures"][0]["protected"]);
    assert_eq!(
        keys(&header),
        keys(&b64url_json(&theirs["signatures"][0]["protected"]))
    );
    assert_eq!(
        keys(&header),
        keys(&vector_json("prm23-fig11-asd-header.json"))
    );
    let ski = agent.subject_key_id().unwrap().as_slice().to_vec();
    assert_eq!(header["kid"], STANDARD.encode(ski));

    // Payload: the flat object of Figures 9 and 10. Figure 53 wraps it in
    // "ietf-voucher-request-prm:agent-signed-data", which section 7.1.1.1.1 does not define.
    let payload = b64url_json(&ours["payload"]);
    assert_eq!(
        keys(&payload),
        keys(&vector_json("prm23-fig10-agent-signed-data.json"))
    );
    let fig53_asd = b64url_json(&theirs["payload"]);
    assert_eq!(
        keys(&fig53_asd["ietf-voucher-request-prm:agent-signed-data"]),
        keys(&payload)
    );
    assert!(chrono::DateTime::parse_from_rfc3339(payload["created-on"].as_str().unwrap()).is_ok());
}
