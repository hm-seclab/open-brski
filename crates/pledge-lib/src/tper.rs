use anyhow::Result;
use brski_prm_artifacts::{
    ietf_voucher::pki::{X509Req, X509},
    per::{
        response::PledgeEnrollRequestResponse,
        response_payload::{PledgeEnrollRequest, ResponsePayloadInner},
    },
    token_type::PlainTokenType,
};
use signeable_payload::{BasicSigningContext, Signed, Unsigned};
use tracing::info;

use crate::time::LastKnownTime;

pub struct TransformPerArgs {
    pub x509_req: X509Req,
    pub signature_type: PlainTokenType,
    pub pledge_idevid_key: Vec<u8>,
    pub pledge_idevid_chain: Vec<X509>,
    /// From the preceding `transform_tpvr`. Without the `clock` feature it gives the PER
    /// created-on (draft-ietf-anima-brski-prm section 7.2.2.2) and must be set.
    pub last_known_time: Option<LastKnownTime>,
}

pub fn create_per(
    x509_req: impl Into<X509Req>,
    pledge_idevid_certs: impl IntoIterator<Item = impl Into<X509>>,
    signature_type: PlainTokenType,
    created_on: chrono::DateTime<chrono::Utc>,
) -> PledgeEnrollRequestResponse {
    info!("Building tPER response payload");
    let payload = PledgeEnrollRequest {
        csr: ResponsePayloadInner {
            p10_csr: x509_req.into(),
        },
    };
    PledgeEnrollRequestResponse::new(payload, pledge_idevid_certs, signature_type)
        .with_created_on(created_on)
}
pub fn transform_per(args: TransformPerArgs) -> Result<Signed<PledgeEnrollRequest>> {
    info!("Building tPER response");
    let per = create_per(
        args.x509_req,
        args.pledge_idevid_chain,
        args.signature_type.clone(),
        crate::time::created_on(args.last_known_time.as_ref())?,
    );
    let unsinged_per: Unsigned<PledgeEnrollRequest> = per.try_into()?;
    info!("Built tPER response");
    info!("Signing tPER response");
    let signer = args
        .signature_type
        .signature_type()
        .get_sv::<PledgeEnrollRequest>()?;
    let ctx = BasicSigningContext::new();
    let signed = unsinged_per
        .into_signeable_boxed(signer)
        .sign(args.pledge_idevid_key, ctx)?;
    info!("Signed tPER response");
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn per(last_known_time: Option<LastKnownTime>) -> Result<Signed<PledgeEnrollRequest>> {
        let certs = example_certs::generate_certs();
        let key = certs.pledge.1.serialize_der();
        transform_per(TransformPerArgs {
            x509_req: crate::csr::create_csr(&key)?,
            signature_type: PlainTokenType::JOSE,
            pledge_idevid_key: key,
            pledge_idevid_chain: vec![X509::try_from(certs.pledge.0.der().to_vec())?],
            last_known_time,
        })
    }

    fn created_on(per: &Signed<PledgeEnrollRequest>) -> chrono::DateTime<chrono::Utc> {
        per.header().claims_set(true)["created-on"]
            .as_str()
            .expect("created-on is a string")
            .parse()
            .unwrap()
    }

    /// Section 7.2.2.2: without synchronized time the PER takes created-on from the
    /// agent-signed data of the tPVR and advances it by the local clock.
    #[test]
    fn per_created_on_without_clock_follows_the_agent() {
        let agent: chrono::DateTime<chrono::Utc> = "2021-04-16T00:00:01Z".parse().unwrap();
        let created_on = created_on(&per(Some(LastKnownTime::new(agent))).unwrap());
        #[cfg(not(feature = "clock"))]
        assert!(
            created_on >= agent && created_on < agent + chrono::Duration::minutes(1),
            "{created_on}"
        );
        #[cfg(feature = "clock")]
        assert!(
            created_on > agent + chrono::Duration::days(365),
            "{created_on}"
        );
    }

    /// Without a clock and without a preceding tPVR there is no time to put into the PER.
    #[test]
    fn per_without_clock_needs_a_tpvr() {
        #[cfg(not(feature = "clock"))]
        assert!(per(None).is_err());
        #[cfg(feature = "clock")]
        assert!(per(None).is_ok());
    }
}
