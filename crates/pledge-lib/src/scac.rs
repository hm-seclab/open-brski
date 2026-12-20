use brski_prm_artifacts::{
    cacerts::response_payload::CaCerts, ietf_voucher::pki::X509, token_type::PlainTokenType,
};
use signeable_payload::RawSigned;
use tracing::{event, Level};

use crate::trust;

pub struct TransformScacArgs {
    pub token_type: PlainTokenType,
    pub raw_cacerts: Vec<u8>,
    /// The pinned-domain-cert from the accepted voucher.
    pub pinned_domain_cert: X509,
}

/// Why caCerts were rejected, mapped to the HTTP status codes of BRSKI-PRM section 7.7.
#[derive(Debug)]
pub enum ScacError {
    /// 400: the caCerts artifact is malformed.
    BadRequest(anyhow::Error),
    /// 403: the registrar signature does not verify, or the registrar or a CA certificate does
    /// not chain to the pinned domain certificate.
    Forbidden(anyhow::Error),
}

impl std::fmt::Display for ScacError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(e) => write!(f, "Bad caCerts: {e}"),
            Self::Forbidden(e) => write!(f, "Untrusted caCerts: {e}"),
        }
    }
}

impl std::error::Error for ScacError {}

/// Verifies the registrar-signed caCerts against the pinned domain certificate and returns the
/// CA certificates to install as trust anchors (BRSKI-PRM section 7.7).
pub fn transform_scac(args: TransformScacArgs) -> Result<Vec<X509>, ScacError> {
    let verifier = args
        .token_type
        .signature_type()
        .get_sv::<CaCerts>()
        .map_err(|e| ScacError::BadRequest(e.into()))?;

    event!(Level::INFO, "Decoding caCerts");
    let decoded = RawSigned::<CaCerts>::new(args.raw_cacerts)
        .into_verifyable_boxed(verifier)
        .verify(Default::default())
        .map_err(|e| {
            if e.is_signature_failure() {
                ScacError::Forbidden(e.into())
            } else {
                ScacError::BadRequest(e.into())
            }
        })?;

    let pinned = trust::parse(&args.pinned_domain_cert).map_err(ScacError::Forbidden)?;
    let chain = decoded
        .headers()
        .x509_certificate_chain()
        .ok_or_else(|| ScacError::BadRequest(anyhow::anyhow!("caCerts carry no x5c")))?;
    trust::verify_chain(&pinned, &chain).map_err(ScacError::Forbidden)?;

    let bag = decoded.payload().x5bag.clone();
    let raw_bag: Vec<Vec<u8>> = bag.iter().map(|c| c.as_ref().to_vec()).collect();
    trust::verify_ca_bag(&pinned, &raw_bag).map_err(ScacError::Forbidden)?;
    Ok(bag)
}
