use anyhow::anyhow;
use brski_prm_artifacts::{
    pledge_info::PledgeInfo,
    token_type::{essence, DataInterchangeFormat, CBOR, JSON},
};
use cli::config::PledgeDataFormat;
use common::server_error::ServerError;
use tracing::{info, warn};

use crate::{
    pledge_communicator::{DiscoveredPledge, PledgeCtx},
    server::server::ServerState,
};

#[tracing::instrument(
    skip(state, pledge),
    target = "RegistrarAgent",
    name = "request_pledge_ctx"
)]
pub async fn request_pledge_ctx(
    state: &ServerState,
    pledge: &DiscoveredPledge,
) -> Result<PledgeCtx, ServerError> {
    info!(
        "Requesting data interchange format for pledge: {}",
        pledge.serial
    );
    let dif = data_interchange_format(
        state
            .communicator
            .get_data_interchange_format(pledge.clone())
            .await,
        state.config.config.pledge_data_format,
    )?;

    info!(
        "Pledge {} uses data interchange format: {:?}",
        pledge.serial, dif
    );
    info!("Requesting pledge info for pledge: {}", pledge.serial);

    let deserialized: PledgeInfo = match state
        .communicator
        .get_pledge_info(pledge.clone(), dif.clone())
        .await
    {
        Ok(pledge_info) => match dif {
            DataInterchangeFormat::JSON => serde_json::from_slice(&pledge_info)?,
            DataInterchangeFormat::CBOR => {
                ciborium::from_reader(pledge_info.as_slice()).map_err(|e| anyhow!(e))?
            }
        },
        Err(ServerError::NotFound(_)) => {
            warn!(
                "Pledge has no /pi (open-brski extension); assuming the signatures of its format"
            );
            default_pledge_info(&dif)
        }
        Err(e) => return Err(e),
    };

    info!("Received pledge info for pledge: {:?}", deserialized);

    let ctx: PledgeCtx = PledgeCtx {
        ctx: "".to_string(),
        pledge_serial: pledge.serial.clone(),
        pledge_url: pledge.url.clone(),
        pledge_info: deserialized,
    };

    Ok(ctx)
}

/// The format from /dif, or the configured one if the pledge does not have that open-brski
/// extension.
fn data_interchange_format(
    dif: Result<String, ServerError>,
    configured: PledgeDataFormat,
) -> Result<DataInterchangeFormat, ServerError> {
    match dif {
        Ok(dif) => match essence(&dif).as_str() {
            JSON => Ok(DataInterchangeFormat::JSON),
            CBOR => Ok(DataInterchangeFormat::CBOR),
            _ => Err(ServerError::BadResponse(format!(
                "Invalid Data Interchange Format: {dif:?}"
            ))),
        },
        Err(ServerError::NotFound(_)) => {
            warn!("Pledge has no /dif (open-brski extension); using the configured {configured:?}");
            Ok(match configured {
                PledgeDataFormat::Json => DataInterchangeFormat::JSON,
                PledgeDataFormat::Cbor => DataInterchangeFormat::CBOR,
            })
        }
        Err(e) => Err(e),
    }
}

/// What a pledge of that format signs with: JWS for JSON (BRSKI-PRM), COSE for CBOR.
fn default_pledge_info(dif: &DataInterchangeFormat) -> PledgeInfo {
    match dif {
        DataInterchangeFormat::JSON => PledgeInfo::simple_json(),
        DataInterchangeFormat::CBOR => PledgeInfo::simple_cbor(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brski_prm_artifacts::token_type::{PlainTokenType, VoucherTokenType};

    fn not_found() -> Result<String, ServerError> {
        Err(ServerError::NotFound("/dif".to_string()))
    }

    #[test]
    fn dif_404_falls_back_to_the_configured_format() {
        assert!(matches!(
            data_interchange_format(not_found(), PledgeDataFormat::Json),
            Ok(DataInterchangeFormat::JSON)
        ));
        assert!(matches!(
            data_interchange_format(not_found(), PledgeDataFormat::Cbor),
            Ok(DataInterchangeFormat::CBOR)
        ));
    }

    #[test]
    fn dif_answer_wins_and_other_errors_stay() {
        assert!(matches!(
            data_interchange_format(Ok("Application/CBOR".to_string()), PledgeDataFormat::Json),
            Ok(DataInterchangeFormat::CBOR)
        ));
        assert!(
            data_interchange_format(Ok("text/plain".to_string()), PledgeDataFormat::Json).is_err()
        );
        assert!(data_interchange_format(
            Err(ServerError::BadResponse("500".to_string())),
            PledgeDataFormat::Json
        )
        .is_err());
    }

    #[test]
    fn pi_fallback_matches_the_format() {
        let json = default_pledge_info(&DataInterchangeFormat::JSON);
        assert!(matches!(json.supported_token_type, PlainTokenType::JOSE));
        assert!(matches!(json.supported_voucher_type, VoucherTokenType::JWS));
        let cbor = default_pledge_info(&DataInterchangeFormat::CBOR);
        assert!(matches!(cbor.supported_token_type, PlainTokenType::COSE));
        assert!(matches!(
            cbor.supported_voucher_type,
            VoucherTokenType::COSE
        ));
    }
}
