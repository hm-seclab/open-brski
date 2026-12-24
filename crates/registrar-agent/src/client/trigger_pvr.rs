use base64::Engine;
use brski_prm_artifacts::{
    ietf_voucher::{
        agent_signed_data::{self, AgentSignedData},
        VoucherRequest,
    },
    pvr::trigger::VoucherRequestTrigger,
    token_type::DataInterchangeFormat,
};
use common::server_error::ServerError;
use signeable_payload::{
    header::HeaderSet,
    signeable::{
        raw_signed::RawSigned, signed::Signed, signing_context::BasicSigningContext,
        unsigned::Unsigned,
    },
    signing_context::SigningContext,
};
use tracing::{event, info};

use crate::{
    parsed_config::ParsedConfig, pledge_communicator::PledgeCtx, server::server::ServerState,
};

/// The kid of the agent-signed-data: the SubjectKeyIdentifier in standard base64 (not
/// base64url), draft-ietf-anima-brski-prm section 7.1.1.1.2.
fn kid_from_skid(skid: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(skid)
}

#[tracing::instrument(skip(parsed_config), target = "RegistrarAgent")]
fn get_agent_signed_data(
    parsed_config: &ParsedConfig,
    ctx: &PledgeCtx,
) -> Result<Signed<AgentSignedData>, ServerError> {
    let created_on = chrono::Utc::now();

    info!("Created-On: {}", created_on);

    let skid = parsed_config
        .ee_certificate
        .subject_key_id()
        .ok_or(ServerError::BadResponse(
            "No SKID in EE certificate".to_string(),
        ))?;

    let skid_str = kid_from_skid(skid.as_slice());

    info!("SKID: {}", skid_str);

    let signer = ctx
        .pledge_info
        .supported_token_type
        .signature_type()
        .get_sv::<AgentSignedData>()?;

    let mut header = HeaderSet::new();

    header.set_key_id(skid_str.clone(), true);
    // Verifiers need the algorithm; COSE does not add it on its own.
    header.set_algorithm(
        signeable_payload::algorithm::Algorithm::ES256.to_string(),
        true,
    );

    info!("Header: {:#?}", header);
    let agent_data = Unsigned::new(
        agent_signed_data::AgentSignedData::new(created_on, ctx.pledge_serial.clone()),
        header,
    );
    info!("Creating unsigned ASD: {:?}", agent_data);

    let signeable_asd = agent_data.into_signeable_boxed(signer);

    let mut ctx = BasicSigningContext::new();
    ctx.set_skid(Some(skid_str));

    let signed_asd = signeable_asd.sign(parsed_config.ee_key.clone(), ctx)?;

    Ok(signed_asd)
}

#[tracing::instrument(
    skip(parsed_config),
    target = "RegistrarAgent",
    name = "get_pvr_trigger"
)]
pub fn get_pvr_trigger(
    parsed_config: &ParsedConfig,
    ctx: &PledgeCtx,
) -> Result<brski_prm_artifacts::pvr::trigger::VoucherRequestTrigger, ServerError> {
    let agent_provided_proximity_registrar_cert = parsed_config.registrar_certificate.clone();

    let agent_signed_data = get_agent_signed_data(parsed_config, ctx)?;

    let trigger = VoucherRequestTrigger {
        agent_provided_proximity_registrar_cert: agent_provided_proximity_registrar_cert.into(),
        agent_signed_data: agent_signed_data.into_raw(),
    };

    Ok(trigger)
}

#[tracing::instrument(skip(state), target = "RegistrarAgent")]
pub async fn trigger_pvr(
    state: &ServerState,
    ctx: &PledgeCtx,
) -> Result<RawSigned<VoucherRequest>, ServerError> {
    let pvr = get_pvr_trigger(&state.config, ctx)?;

    let serialized = match ctx.pledge_info.data_interchance_format {
        DataInterchangeFormat::JSON => {
            info!("Serializing tPVR to JSON");
            serde_json::to_vec(&pvr)?
        }
        DataInterchangeFormat::CBOR => {
            info!("Serializing tPVR to CBOR");
            let mut buf = vec![];
            ciborium::into_writer(&pvr, &mut buf).map_err(|e| anyhow::anyhow!(e))?;
            buf
        }
    };

    let response = state
        .communicator
        .send_pvr_trigger(serialized, ctx.clone())
        .await?;

    event!(tracing::Level::INFO, "Received tPVR response");
    //event!(tracing::Level::DEBUG, "tPVR Response: {}", response);

    let encoded_pvr = RawSigned::new(response);

    event!(tracing::Level::INFO, "Parsed PVR");

    Ok(encoded_pvr)
}

#[cfg(test)]
mod tests {
    use super::kid_from_skid;

    #[test]
    fn kid_is_standard_base64() {
        // 0xfb 0xff encodes to "+/8=" in standard base64 and "-_8=" in base64url.
        assert_eq!(kid_from_skid(&[0xfb, 0xff]), "+/8=");
    }
}
