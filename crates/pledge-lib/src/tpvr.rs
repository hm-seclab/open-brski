use brski_prm_artifacts::ietf_voucher::{pki::X509, VoucherRequest};
use signeable_payload::{BasicSigningContext, Signed, Unsigned};
use tracing::info;

pub struct TransformTpvrArgs {
    pub trigger: brski_prm_artifacts::pvr::trigger::VoucherRequestTrigger,
    pub serial_number: String,
    pub requested_token_type: brski_prm_artifacts::token_type::VoucherTokenType,
    pub pledge_idevid_chain: Vec<X509>,
    pub pledge_idevid_key: Vec<u8>,
}

pub struct TransformTpvrResult {
    pub signed_pvr: Signed<VoucherRequest>,
    /// The nonce in the PVR. Keep it until the voucher arrives and pass it to `transform_svr`.
    pub nonce: Vec<u8>,
    /// The created-on in the PVR. Without the `clock` feature the pledge keeps it and passes it
    /// to `transform_per` (draft-ietf-anima-brski-prm section 7.2.2.2).
    pub last_known_time: crate::time::LastKnownTime,
}

pub fn transform_tpvr(args: TransformTpvrArgs) -> anyhow::Result<TransformTpvrResult> {
    let voucher_request = create_voucher_requst(CreateVoucherRequestArgs {
        serial_number: args.serial_number.clone(),
        trigger: args.trigger.clone(),
    })?;
    let nonce = voucher_request.details.nonce.clone().unwrap_or_default();
    let last_known_time = crate::time::LastKnownTime::new(
        voucher_request
            .details
            .created_on
            .ok_or_else(|| anyhow::anyhow!("PVR has no created-on"))?,
    );

    info!("Building tPVR response");
    let pvr_response = brski_prm_artifacts::pvr::response::PledgeVoucherRequestResponse::new(
        voucher_request,
        args.pledge_idevid_chain,
        args.requested_token_type,
    );

    info!("Built tPVR response");
    info!("PVR Response: {:#?}", pvr_response);

    let pvr: Unsigned<VoucherRequest> = pvr_response.try_into()?;

    let ctx = BasicSigningContext::new();

    let signer = args
        .requested_token_type
        .signature_type()
        .get_sv::<VoucherRequest>()?;
    info!("Signing tPVR response");
    let signed = pvr
        .into_signeable_boxed(signer)
        .sign(args.pledge_idevid_key, ctx)?;
    info!("Sending signed data: {:#?}", signed);
    Ok(TransformTpvrResult {
        signed_pvr: signed,
        nonce,
        last_known_time,
    })
}

struct CreateVoucherRequestArgs {
    pub serial_number: String,
    pub trigger: brski_prm_artifacts::pvr::trigger::VoucherRequestTrigger,
}
fn create_voucher_requst(args: CreateVoucherRequestArgs) -> anyhow::Result<VoucherRequest> {
    #[cfg(feature = "clock")]
    let created_on = Some(chrono::Utc::now());
    // Without synchronized time the PVR takes created-on from the agent-signed data
    // (draft-ietf-anima-brski-prm section 7.1.2.1).
    #[cfg(not(feature = "clock"))]
    let created_on = Some(agent_signed_created_on(&args.trigger.agent_signed_data)?);

    // 128 random bits, so a voucher for an earlier request never carries a matching nonce.
    let nonce = rand::random::<[u8; 16]>();

    let requested_assertion =
        brski_prm_artifacts::ietf_voucher::assertion::Assertion::AgentProximity;

    let mut voucher_request_details =
        brski_prm_artifacts::ietf_voucher::request_artifact::VoucherRequestArtifactDetails::default(
        );

    voucher_request_details.created_on = created_on;
    voucher_request_details.nonce = Some(nonce.to_vec());
    voucher_request_details.serial_number = args.serial_number.clone();
    voucher_request_details.assertion = Some(requested_assertion);
    voucher_request_details.agent_provided_proximity_registrar_cert =
        Some(args.trigger.agent_provided_proximity_registrar_cert);
    voucher_request_details.agent_signed_data = Some(args.trigger.agent_signed_data);

    Ok(
        brski_prm_artifacts::ietf_voucher::request_artifact::VoucherRequestArtifact {
            details: voucher_request_details,
        },
    )
}

/// Reads created-on from the agent-signed data without checking its signature: the pledge
/// has no trust anchor for the agent, and the registrar verifies it later. The data is a
/// General JWS JSON object or a COSE_Sign1 structure.
#[cfg(any(not(feature = "clock"), test))]
fn agent_signed_created_on(
    asd: &signeable_payload::raw_signed::RawSigned<
        brski_prm_artifacts::ietf_voucher::agent_signed_data::AgentSignedData,
    >,
) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    use base64::Engine;
    use brski_prm_artifacts::ietf_voucher::agent_signed_data::AgentSignedData;
    use coset::{CborSerializable, TaggedCborSerializable};

    let raw = asd.data();
    let data: AgentSignedData = if let Ok(jws) = serde_json::from_slice::<serde_json::Value>(&raw) {
        let payload = jws["payload"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("agent-signed-data has no JWS payload"))?;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload)?;
        serde_json::from_slice(&payload)?
    } else {
        // COSE_Sign1 is sent tagged (18); untagged is accepted as well.
        let sign1 = coset::CoseSign1::from_tagged_slice(&raw)
            .or_else(|_| coset::CoseSign1::from_slice(&raw))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let payload = sign1
            .payload
            .ok_or_else(|| anyhow::anyhow!("agent-signed-data has no COSE payload"))?;
        ciborium::from_reader(&payload[..])?
    };
    Ok(data.data.created_on)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brski_prm_artifacts::ietf_voucher::agent_signed_data::AgentSignedData;
    use signeable_payload::{header::HeaderSet, raw_signed::RawSigned, SignatureType};

    fn signed_asd(signature: SignatureType) -> RawSigned<AgentSignedData> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        let created_on = "2021-04-16T00:00:01Z".parse().unwrap();
        Unsigned::new(
            AgentSignedData::new(created_on, "vendor-pledge4711".to_string()),
            header,
        )
        .into_signeable_boxed(signature.get_sv().unwrap())
        .sign(key.serialize_der(), BasicSigningContext::new())
        .unwrap()
        .into_raw()
    }

    #[test]
    fn created_on_comes_from_agent_signed_data() {
        for signature in [SignatureType::JWS, SignatureType::COSE] {
            assert_eq!(
                agent_signed_created_on(&signed_asd(signature)).unwrap(),
                "2021-04-16T00:00:01Z"
                    .parse::<chrono::DateTime<chrono::Utc>>()
                    .unwrap()
            );
        }
    }

    /// The PVR needs created-on (section 7.1.2.1) also on a pledge without a clock.
    #[test]
    fn voucher_request_has_created_on() {
        let certs = example_certs::generate_certs();
        let request = create_voucher_requst(CreateVoucherRequestArgs {
            serial_number: "vendor-pledge4711".to_string(),
            trigger: brski_prm_artifacts::pvr::trigger::VoucherRequestTrigger {
                agent_provided_proximity_registrar_cert: X509::try_from(
                    certs.registrar.0.der().to_vec(),
                )
                .unwrap(),
                agent_signed_data: signed_asd(SignatureType::JWS),
            },
        })
        .unwrap();
        let created_on = request.details.created_on.expect("created-on is set");
        #[cfg(not(feature = "clock"))]
        assert_eq!(
            created_on,
            "2021-04-16T00:00:01Z"
                .parse::<chrono::DateTime<chrono::Utc>>()
                .unwrap()
        );
        #[cfg(feature = "clock")]
        let _ = created_on;
    }
}
