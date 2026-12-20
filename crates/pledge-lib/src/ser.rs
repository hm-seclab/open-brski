use anyhow::Result;
use brski_prm_artifacts::{
    ietf_voucher::pki::X509,
    rer,
    status::enroll::{
        response::PledgeEnrollStatusResponse,
        status::{PledgeEnrollStatus, ReasonContext},
    },
    token_type::PlainTokenType,
};
use signeable_payload::{BasicSigningContext, Signed, Unsigned};
use tracing::{event, Level};

use crate::trust;

pub struct TransformSerArgs {
    pub requested_token_type: PlainTokenType,
    /// The Enroll-Response as received (BRSKI-PRM section 7.4.2): a certs-only PKCS#7,
    /// base64-encoded as in EST. The name stays from when it was the bare certificate.
    pub raw_ldevid_cert: Vec<u8>,
    pub pledge_idevid_chain: Vec<X509>,
    pub pledge_idevid_key: Vec<u8>,
    /// The installed domain trust anchors: the pinned-domain-cert from the accepted voucher and
    /// the CA certificates from scac. The LDevID must chain to one of them. Empty if no voucher
    /// was accepted, which fails the enrollment.
    pub domain_trust_anchors: Vec<X509>,
    /// The pledge's own serial number; the LDevID must name it.
    pub serial_number: String,
}

pub struct TransformSerResult {
    /// The eStatus, signed with the LDevID on success and with the IDevID on failure (BRSKI-PRM
    /// section 7.8.2.3).
    pub signed_enroll_status: Signed<PledgeEnrollStatus>,
    /// The verified LDevID; `None` if it was rejected.
    pub ldevid_cert: Option<X509>,
}

/// Why an Enroll-Response was rejected. The texts go into the eStatus, so they name only the
/// failed check and nothing an attacker could use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollFailure {
    NoTrustAnchor,
    Untrusted,
    WrongPledge,
    WrongKey,
}

impl EnrollFailure {
    pub fn details(self) -> &'static str {
        match self {
            Self::NoTrustAnchor => "No domain trust anchor installed",
            Self::Untrusted => "No matching trust anchor",
            Self::WrongPledge => "Certificate is for a different pledge",
            Self::WrongKey => "Certificate does not certify the pledge's key",
        }
    }

    pub fn status(self) -> PledgeEnrollStatus {
        PledgeEnrollStatus {
            version: 1,
            status: false,
            reason: "Enroll-Response could not be verified.".to_string(),
            reason_context: ReasonContext {
                pes_details: self.details().to_string(),
            },
        }
    }
}

fn verify_ldevid(args: &TransformSerArgs) -> Result<X509, EnrollFailure> {
    if args.domain_trust_anchors.is_empty() {
        return Err(EnrollFailure::NoTrustAnchor);
    }
    let anchors = args
        .domain_trust_anchors
        .iter()
        .map(trust::parse)
        .collect::<Result<Vec<_>>>()
        .map_err(|_| EnrollFailure::NoTrustAnchor)?;
    // Section 7.4.2: a certs-only PKCS#7 carrying the pledge EE certificate. Should a registrar
    // add more, the one for the pledge's own key is the LDevID.
    let certs = rer::response::certificates(&args.raw_ldevid_cert).map_err(|e| {
        event!(Level::WARN, "Enroll-Response is no certs-only PKCS#7: {e}");
        EnrollFailure::Untrusted
    })?;
    let raw_ldevid = certs
        .iter()
        .find(|der| {
            trust::parse(der)
                .and_then(|c| trust::certifies_key(&c, &args.pledge_idevid_key))
                .unwrap_or(false)
        })
        .or(certs.first())
        .ok_or(EnrollFailure::Untrusted)?
        .clone();
    let ldevid =
        trust::verify_chain_any(&anchors, std::slice::from_ref(&raw_ldevid)).map_err(|e| {
            event!(Level::WARN, "LDevID does not verify: {e}");
            EnrollFailure::Untrusted
        })?;
    if trust::subject_serial_number(&ldevid).ok().as_ref() != Some(&args.serial_number) {
        return Err(EnrollFailure::WrongPledge);
    }
    if !trust::certifies_key(&ldevid, &args.pledge_idevid_key).unwrap_or(false) {
        return Err(EnrollFailure::WrongKey);
    }
    X509::try_from(raw_ldevid).map_err(|_| EnrollFailure::Untrusted)
}

/// Verifies the LDevID against the installed trust anchors and builds the eStatus. A rejected
/// LDevID is not an error: it yields a failure eStatus (BRSKI-PRM section 7.8). Errors are left
/// for failures to sign.
pub fn transform_ser(args: TransformSerArgs) -> Result<TransformSerResult> {
    event!(Level::INFO, "Verifying LDevID");
    let (status, ldevid_cert, sign_chain) = match verify_ldevid(&args) {
        Ok(ldevid) => (
            PledgeEnrollStatus::default(),
            Some(ldevid.clone()),
            vec![ldevid],
        ),
        Err(failure) => {
            event!(Level::WARN, "Rejecting Enroll-Response: {failure:?}");
            (failure.status(), None, args.pledge_idevid_chain)
        }
    };

    event!(Level::INFO, "Encoding enroll status");
    let unsigned: Unsigned<PledgeEnrollStatus> =
        PledgeEnrollStatusResponse::new(status, sign_chain, args.requested_token_type.clone())
            .try_into()?;

    let signer = args
        .requested_token_type
        .signature_type()
        .get_sv::<PledgeEnrollStatus>()?;

    // The LDevID certifies the same key as the IDevID, so only the certificate in x5c differs.
    let signed = unsigned
        .into_signeable_boxed(signer)
        .sign(args.pledge_idevid_key, BasicSigningContext::new())?;

    Ok(TransformSerResult {
        signed_enroll_status: signed,
        ldevid_cert,
    })
}
