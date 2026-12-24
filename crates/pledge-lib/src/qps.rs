use brski_prm_artifacts::{
    ietf_voucher::pki::X509,
    status::pledge::status::{BootstrapStatus, PledgeStatus, PledgeStatusQuery, StatusType},
    token_type::PlainTokenType,
};
use signeable_payload::{BasicSigningContext, RawSigned, Signed, Unsigned};
use tracing::{event, Level};

use crate::trust;

pub struct TransformQpsArgs {
    pub token_type: PlainTokenType,
    pub raw_status_query: Vec<u8>,
    /// The pledge's own serial number; the tStatus must name it.
    pub serial_number: String,
    /// The installed domain trust anchors. The Registrar-Agent certificate must chain to one of
    /// them. Empty before a voucher was accepted: then the tStatus signature is only checked
    /// against its own x5c (BRSKI-PRM section 7.11 allows skipping the check).
    pub domain_trust_anchors: Vec<X509>,
    /// The pledge's bootstrapping status.
    pub bootstrap_status: BootstrapStatus,
    /// The LDevID chain once enrolled, else the IDevID chain (section 7.11.2.1).
    pub sign_chain: Vec<X509>,
    pub sign_key: Vec<u8>,
}

/// Why a tStatus was not answered, mapped to the HTTP status codes of BRSKI-PRM section 7.11.
#[derive(Debug)]
pub enum QpsError {
    /// 400: not a well-formed tStatus for this pledge, or a status-type the pledge can not report.
    BadRequest(anyhow::Error),
    /// 403: the Registrar-Agent signature does not verify, or its certificate does not chain to
    /// the domain trust anchors.
    Forbidden(anyhow::Error),
    /// 500: the pStatus could not be signed.
    Internal(anyhow::Error),
}

impl std::fmt::Display for QpsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(e) => write!(f, "Bad tStatus: {e}"),
            Self::Forbidden(e) => write!(f, "Untrusted tStatus: {e}"),
            Self::Internal(e) => write!(f, "Can not build pStatus: {e}"),
        }
    }
}

impl std::error::Error for QpsError {}

fn verify_query(args: &TransformQpsArgs) -> Result<PledgeStatusQuery, QpsError> {
    let verifier = args
        .token_type
        .signature_type()
        .get_sv::<PledgeStatusQuery>()
        .map_err(|e| QpsError::Internal(e.into()))?;

    event!(Level::INFO, "Decoding Status Trigger");
    let decoded = RawSigned::<PledgeStatusQuery>::new(args.raw_status_query.clone())
        .into_verifyable_boxed(verifier)
        .verify(Default::default())
        .map_err(|e| {
            if e.is_signature_failure() {
                QpsError::Forbidden(e.into())
            } else {
                QpsError::BadRequest(e.into())
            }
        })?;

    if !args.domain_trust_anchors.is_empty() {
        let chain = decoded
            .headers()
            .x509_certificate_chain()
            .ok_or_else(|| QpsError::BadRequest(anyhow::anyhow!("tStatus carries no x5c")))?;
        let anchors = args
            .domain_trust_anchors
            .iter()
            .map(trust::parse)
            .collect::<anyhow::Result<Vec<_>>>()
            .map_err(QpsError::Internal)?;
        trust::verify_chain_any(&anchors, &chain).map_err(QpsError::Forbidden)?;
    }

    let query = decoded.payload().clone();
    if query.version > 1 {
        event!(Level::WARN, "tStatus has unknown version: {query:?}");
    }
    if query.serial_number != args.serial_number {
        return Err(QpsError::BadRequest(anyhow::anyhow!(
            "tStatus is for another pledge"
        )));
    }
    Ok(query)
}

pub fn transform_qps(args: TransformQpsArgs) -> Result<Signed<PledgeStatus>, QpsError> {
    let query = verify_query(&args)?;

    event!(Level::INFO, "Building Pledge Status");
    let pledge_status = match query.status_type {
        StatusType::Bootstrap => PledgeStatus::bootstrap(args.bootstrap_status),
        // The pledge makes no connections of its own, so it has no operational status.
        StatusType::Operation => {
            return Err(QpsError::BadRequest(anyhow::anyhow!(
                "status-type operation is not supported"
            )))
        }
    };

    let requested_token_type = args.token_type;
    let raw_signed: Unsigned<PledgeStatus> =
        brski_prm_artifacts::status::pledge::response::PledgeStatusResponse::new(
            pledge_status,
            args.sign_chain,
            requested_token_type.clone(),
        )
        .try_into()
        .map_err(|e: brski_prm_artifacts::error::BRSKIPRMError| QpsError::Internal(e.into()))?;

    event!(Level::INFO, "Encoding Pledge Status");
    let signer = requested_token_type
        .signature_type()
        .get_sv::<PledgeStatus>()
        .map_err(|e| QpsError::Internal(e.into()))?;

    raw_signed
        .into_signeable_boxed(signer)
        .sign(args.sign_key, BasicSigningContext::new())
        .map_err(|e| QpsError::Internal(e.into()))
}
