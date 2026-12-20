use axum::extract::State;
use brski_prm_artifacts::{
    cacerts::response_payload::CaCerts, ietf_voucher::request_artifact::VoucherRequestArtifact,
    issued_voucher::IssuedVoucher, per::response_payload::PledgeEnrollRequest,
    rer::response::RegistrarEnrollRequestResponse, status::voucher::status::VoucherStatus,
};
use common::server_error::ServerError;
use signeable_payload::signeable::raw_signed::RawSigned;
use tracing::{event, Level};

use crate::{client, pledge_communicator::PledgeCtx, server::server::ServerState};

struct BootstrappingObjects {
    issued_voucher: RawSigned<IssuedVoucher>,
    signed_cert: RegistrarEnrollRequestResponse,
    wrapped_cacerts: RawSigned<CaCerts>,
}

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(skip(state), target = "RegistrarAgent", name = "init")]
pub async fn init(State(state): State<ServerState>) -> Result<(), ServerError> {
    event!(Level::INFO, "Received init request");

    let pledges = client::discover_pledges(&state.config).await?;

    event!(Level::INFO, "Discovered pledges: {:#?}", pledges);

    let example_pledge = pledges.first().ok_or(ServerError::BadRequest)?;

    let ctx = client::request_pledge_ctx(&state, example_pledge).await?;

    bootstrap_pledge(&state, &ctx).await?;

    Ok(())
    // now we need to send the PER to the registrar
}

#[tracing::instrument(skip(state), target = "RegistrarAgent", name = "bootstrap_pledge")]
pub async fn bootstrap_pledge(state: &ServerState, pledge: &PledgeCtx) -> Result<(), ServerError> {
    let bootstrapping_objects = get_bootstrapping_objects(state, pledge).await?;

    // first we send the voucher to the pledge

    let voucher_status =
        client::send_voucher_to_pledge(state, bootstrapping_objects.issued_voucher, pledge).await?;

    // BRSKI-PRM section 7.7: supplying CA certificates is crucial for security, so only a pledge
    // that accepted the voucher gets them. Its status still goes to the registrar.
    if !voucher_accepted(&voucher_status, pledge)? {
        client::send_voucher_status_to_registrar(
            &state.config,
            voucher_status,
            &state.client,
            pledge,
        )
        .await?;
        return Err(ServerError::BadResponse(
            "Pledge rejected the voucher".to_string(),
        ));
    }

    // next we send the cacerts to the pledge

    client::send_cacerts_to_pledge(state, bootstrapping_objects.wrapped_cacerts, pledge).await?;

    // then, we send the signed certificate to the pledge

    let enroll_status =
        client::send_enroll_response_to_pledge(state, bootstrapping_objects.signed_cert, pledge)
            .await?;

    // if all this is successful, we can now send the voucher status to the registrar

    client::send_voucher_status_to_registrar(&state.config, voucher_status, &state.client, pledge)
        .await?;

    // we also send the enroll status to the registrar
    client::send_enroll_status_to_registrar(&state.config, enroll_status, &state.client, pledge)
        .await?;
    Ok(())
}

/// Whether the pledge's vStatus reports success. The signature is checked against the x5c of the
/// vStatus only; the registrar checks the signer when the status is forwarded.
fn voucher_accepted(
    voucher_status: &RawSigned<VoucherStatus>,
    pledge: &PledgeCtx,
) -> Result<bool, ServerError> {
    let verifier = pledge
        .pledge_info
        .supported_token_type
        .signature_type()
        .get_sv::<VoucherStatus>()?;
    let decoded = RawSigned::<VoucherStatus>::new(voucher_status.data())
        .into_verifyable_boxed(verifier)
        .verify(None)?;
    let status = decoded.payload();
    event!(Level::INFO, "vStatus: {:?}", status);
    Ok(status.status)
}

#[tracing::instrument(
    skip(state),
    target = "RegistrarAgent",
    name = "get_bootstrapping_objects"
)]
async fn get_bootstrapping_objects(
    state: &ServerState,
    pledge: &PledgeCtx,
) -> Result<BootstrappingObjects, ServerError> {
    let (pvr, per) = get_pvr_per_pair_for_pledge(&state.clone(), pledge).await?;

    let issued_voucher =
        client::send_pvr_to_registrar(&state.config, pvr, &state.client, pledge).await?;

    let rer_response =
        client::send_per_to_registrar(&state.config, per, &state.client, pledge).await?;

    event!(
        Level::INFO,
        "Received signed certificate from registrar: {:?}",
        rer_response
    );

    let wrapped_cacerts =
        client::get_wrappedcacerts_from_registrar(&state.config, &state.client, pledge).await?;

    Ok(BootstrappingObjects {
        issued_voucher,
        signed_cert: rer_response,
        wrapped_cacerts,
    })
}

#[tracing::instrument(
    skip(state),
    target = "RegistrarAgent",
    name = "get_pvr_per_pair_for_pledge"
)]
async fn get_pvr_per_pair_for_pledge(
    state: &ServerState,
    pledge: &PledgeCtx,
) -> Result<
    (
        RawSigned<VoucherRequestArtifact>,
        RawSigned<PledgeEnrollRequest>,
    ),
    ServerError,
> {
    let pvr = client::trigger_pvr(state, pledge).await?;

    event!(Level::INFO, "Done receiving PVR");

    let per = client::trigger_per(state, pledge).await?;

    event!(Level::INFO, "Done receiving PER");

    Ok((pvr, per))
}

#[cfg(test)]
mod tests {
    use brski_prm_artifacts::status::voucher::{
        response::VoucherStatusResponse,
        status::{ReasonContext, VoucherStatus},
    };
    use openssl::{
        asn1::Asn1Time,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{X509Name, X509},
    };
    use signeable_payload::{BasicSigningContext, Unsigned};

    use super::*;

    /// A vStatus as the pledge signs it, with a throwaway self-signed key.
    fn vstatus(status: bool) -> RawSigned<VoucherStatus> {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "pledge").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();

        let status = VoucherStatus {
            version: 1,
            status,
            reason: None,
            reason_context: ReasonContext {
                pvs_details: "test".to_string(),
            },
        };
        let token_type = PledgeCtx::default().pledge_info.supported_token_type;
        let unsigned: Unsigned<VoucherStatus> =
            VoucherStatusResponse::new(status, [cert], token_type.clone())
                .try_into()
                .unwrap();
        let signed = unsigned
            .into_signeable_boxed(token_type.signature_type().get_sv().unwrap())
            .sign(
                key.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap();
        RawSigned::new(signed.data())
    }

    #[test]
    fn reads_the_vstatus_result() {
        let pledge = PledgeCtx::default();
        assert!(voucher_accepted(&vstatus(true), &pledge).unwrap());
        assert!(!voucher_accepted(&vstatus(false), &pledge).unwrap());
    }
}
