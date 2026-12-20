use anyhow::Result;
use brski_prm_artifacts::{
    ietf_voucher::pki::X509,
    status::enroll::{response::PledgeEnrollStatusResponse, status::PledgeEnrollStatus},
    token_type::PlainTokenType,
};
use signeable_payload::{BasicSigningContext, Signed, Unsigned};
use tracing::{event, Level};

use crate::trust;

pub struct TransformSerArgs {
    pub requested_token_type: PlainTokenType,
    pub raw_ldevid_cert: Vec<u8>,
    pub enroll_status: PledgeEnrollStatus,
    pub pledge_idevid_chain: Vec<X509>,
    pub pledge_idevid_key: Vec<u8>,
    /// The pinned-domain-cert from the accepted voucher. The LDevID must chain to it.
    pub domain_trust_anchor: X509,
    /// The pledge's own serial number; the LDevID must name it.
    pub serial_number: String,
}

pub struct TransformSerResult {
    pub signed_enroll_status: Signed<PledgeEnrollStatus>,
    pub ldevid_cert: X509,
}

pub fn transform_ser(args: TransformSerArgs) -> Result<TransformSerResult> {
    event!(Level::INFO, "Building enroll status");
    let anchor = trust::parse(&args.domain_trust_anchor)?;
    let ldevid = trust::verify_chain(&anchor, std::slice::from_ref(&args.raw_ldevid_cert))?;
    anyhow::ensure!(
        trust::subject_serial_number(&ldevid)? == args.serial_number,
        "LDevID is for a different pledge"
    );
    anyhow::ensure!(
        trust::certifies_key(&ldevid, &args.pledge_idevid_key)?,
        "LDevID does not certify the pledge's key"
    );
    let ldevid_cert = X509::try_from(args.raw_ldevid_cert)?;
    let enroll_status_response = PledgeEnrollStatusResponse::new(
        args.enroll_status,
        args.pledge_idevid_chain,
        args.requested_token_type.clone(),
    );
    event!(Level::INFO, "Encoding enroll status");
    let unsigned: Unsigned<PledgeEnrollStatus> = enroll_status_response.try_into()?;

    let signer = args
        .requested_token_type
        .signature_type()
        .get_sv::<PledgeEnrollStatus>()?;

    let signed = unsigned
        .into_signeable_boxed(signer)
        .sign(args.pledge_idevid_key, BasicSigningContext::new())?;
    let res = TransformSerResult {
        signed_enroll_status: signed,
        ldevid_cert,
    };

    Ok(res)
}
