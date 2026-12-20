use axum::{
    body::Bytes,
    extract::State,
    http::{
        header::{ACCEPT, CONTENT_TYPE},
        HeaderMap,
    },
};
use brski_prm_artifacts::{
    ietf_voucher::{
        artifact::VoucherArtifact, pki::X509, request_artifact::VoucherRequestArtifact,
        VoucherRequest,
    },
    rvr::response::RegistrarVoucherRequestResponse,
    token_type::VoucherTokenType,
};
use common::server_error::ServerError;
use signeable_payload::{
    algorithm::Algorithm,
    header::HeaderSet,
    signeable::{
        raw_signed::RawSigned, signed::Signed, signing_context::BasicSigningContext,
        unsigned::Unsigned,
    },
};
use tracing::{event, info, Level};

use crate::audit_log::check_audit_log;
use crate::{client, parsed_config::ParsedConfig, server::server::ServerState};
use brski_prm_artifacts::ietf_voucher::agent_signed_data::AgentSignedData;
use common::pki::{domain_id, idevid_issuer, public_key_der, subject_serial_number, verify_chain};
use signeable_payload::signeable::verifying_context::BasicVeryingContext;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "Registrar", skip(state, headers, bytes))]
pub async fn handle_requestvoucher(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Signed<VoucherArtifact>, ServerError> {
    event!(Level::DEBUG, "Headers: {:#?}", headers);

    event!(Level::INFO, "Received requestvoucher request");

    // TODO check if content_type and accept match
    let content_type = headers
        .get(CONTENT_TYPE)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| ServerError::BadRequestWithReason("Can not parse content type".to_string()))?;

    let accept = headers
        .get(ACCEPT)
        .ok_or(ServerError::BadRequest)?
        .to_str()
        .map_err(|_| {
            ServerError::BadRequestWithReason("Can not parse accept header".to_string())
        })?;

    event!(Level::INFO, "Parsing signed PVR from body");
    let signed_pvr: RawSigned<VoucherRequest> = RawSigned::from(bytes.to_vec());

    let token_type = VoucherTokenType::from_content_type(content_type)
        .ok_or(ServerError::UnsupportedMediaType)?;
    info!("Token Type from content type: {:#?}", token_type);

    let verifyer = token_type.signature_type().get_sv::<VoucherRequest>()?;

    info!("Verifying signed PVR");
    let decoded = signed_pvr.into_verifyable_boxed(verifyer).verify(None)?;
    let pvr_vra = decoded.payload().clone();
    let pvr_chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "PVR carries no x5c certificate chain".to_string(),
            ))?;

    check_pvr(
        &state.config,
        &token_type,
        &pvr_vra,
        &pvr_chain,
        chrono::Utc::now(),
    )?;

    event!(Level::INFO, "PVR passed all registrar checks");

    event!(Level::DEBUG, "PVR VoucherRequestArtifact: {:#?}", pvr_vra);

    event!(Level::INFO, "Building RVR from PVR");
    let rvr_vra = build_rvr(&state.config, &pvr_vra, bytes.to_vec(), &pvr_chain)?;

    let requested_token_type =
        VoucherTokenType::from_content_type(accept).ok_or(ServerError::NotAcceptible)?;

    // x5c: our certificate and the domain CA that issued it; the MASA pins that CA.
    let rvr = RegistrarVoucherRequestResponse::new(
        rvr_vra,
        [
            state.config.registrar_certificate.clone(),
            state.config.ca_certificate.clone(),
        ],
        requested_token_type,
    );

    event!(Level::INFO, "Built RVR");
    event!(Level::DEBUG, "RVR: {:#?}", rvr);
    let unsigned_rvr: Unsigned<VoucherRequest> = rvr.try_into()?;

    let signer = requested_token_type
        .signature_type()
        .get_sv::<VoucherRequest>()?;

    let signed_rvr = unsigned_rvr.into_signeable_boxed(signer).sign(
        state.config.registrar_key.clone(),
        signeable_payload::signeable::signing_context::BasicSigningContext::new(),
    )?;

    let rvr_bytes = signed_rvr.data();

    event!(Level::INFO, "Sending raw signed RVR to MASA");
    let issued_voucher =
        client::get_voucher_from_masa(&state.config, signed_rvr, &state.client).await?;

    // RFC 8995 section 5.8, BRSKI-PRM section 7.9: the registrar SHOULD fetch the audit-log.
    // This is done right after the voucher, with the same RVR, so a voucher the MASA did not
    // log is never forwarded. A MASA without audit-log only leads to a warning.
    match client::get_audit_log_from_masa(
        &state.config,
        rvr_bytes,
        requested_token_type.as_content_type(),
        &state.client,
    )
    .await
    {
        Ok(log) => check_audit_log(
            &log,
            &domain_id(&state.config.ca_certificate)?,
            pvr_vra.details.nonce.as_deref(),
        )?,
        Err(e) => event!(Level::WARN, "No MASA audit-log: {e}"),
    }

    // The MASA vouched for this pledge: it may now enroll.
    state.accept(pvr_vra.details.serial_number.clone());

    let reg_cert_x509: X509 = state.config.registrar_certificate.clone().into();
    let mut headers = HeaderSet::new();
    headers.set_algorithm(Algorithm::ES256.to_string(), true);

    headers.set_x509_certificate_chain(&[reg_cert_x509], true);
    headers.set_content_type(accept, false);

    // BRSKI-PRM section 7.3.6: the registrar MUST add its signature to the JWS voucher. No
    // countersigned format is specified for COSE, so a COSE voucher goes out as the MASA signed it.
    let issued_voucher = if matches!(
        requested_token_type.signature_type(),
        signeable_payload::SignatureType::JWS
    ) {
        let sig_adder = requested_token_type.signature_type().get_sigadder()?;
        issued_voucher.add_signature_boxed(
            headers,
            state.config.registrar_key.clone(),
            sig_adder,
            BasicSigningContext::new(),
        )?
    } else {
        event!(
            Level::WARN,
            "COSE voucher is passed on without registrar signature"
        );
        // Only the content type is taken from this header set, for the response.
        let mut response_headers = HeaderSet::new();
        response_headers.set_content_type(accept, false);
        issued_voucher.into_signed(response_headers)
    };
    event!(Level::INFO, "Returning issued voucher");

    Ok(issued_voucher)
}

/// The RVR for a checked PVR (BRSKI-PRM section 7.3.4.1). `raw_pvr` is the PVR as received and
/// `pvr_chain` its x5c chain, the IDevID first.
pub(crate) fn build_rvr(
    config: &ParsedConfig,
    pvr: &VoucherRequest,
    raw_pvr: Vec<u8>,
    pvr_chain: &[Vec<u8>],
) -> Result<VoucherRequestArtifact, ServerError> {
    let idevid = pvr_chain
        .first()
        .ok_or_else(|| ServerError::Forbidden("PVR carries no IDevID".to_string()))?;
    let mut rvr_vra = VoucherRequestArtifact::default();
    rvr_vra.details.created_on = Some(chrono::Utc::now());
    rvr_vra.details.nonce = pvr.details.nonce.clone();
    rvr_vra.details.assertion = pvr.details.assertion.clone();
    rvr_vra.details.prior_signed_voucher_request = Some(raw_pvr);
    rvr_vra.details.serial_number = pvr.details.serial_number.clone();
    // rfc8366bis section 6.1: MUST be included, taken from the pledge's IDevID.
    rvr_vra.details.idevid_issuer = Some(idevid_issuer(idevid)?);
    // BRSKI-PRM section 7.3.4.1: the agent's certificate followed by its chain.
    rvr_vra.details.agent_sign_cert = Some(vec![
        config.reg_agt_ee_cert.clone().into(),
        config.ca_certificate.clone().into(),
    ]);
    // In this implementation, we pin the registrar cert from the PVR
    rvr_vra.details.agent_provided_proximity_registrar_cert =
        pvr.details.agent_provided_proximity_registrar_cert.clone();
    Ok(rvr_vra)
}

/// The registrar's checks on a Pledge Voucher Request (RFC 8995 section 5.5, BRSKI-PRM).
/// Every key used here comes from the registrar's configuration, never from the PVR itself.
pub(crate) fn check_pvr(
    config: &ParsedConfig,
    token_type: &VoucherTokenType,
    pvr: &VoucherRequest,
    pvr_chain: &[Vec<u8>],
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), ServerError> {
    let forbidden = |msg: &str| ServerError::Forbidden(msg.to_string());

    // 1. The PVR is signed by an IDevID from the trusted manufacturer.
    let idevid = verify_chain(
        std::slice::from_ref(&config.idevid_ca_certificate),
        pvr_chain,
    )?;
    if subject_serial_number(&idevid)? != pvr.details.serial_number {
        return Err(forbidden("PVR serial-number does not match the IDevID"));
    }

    // 2. The pledge saw this registrar: the proximity cert is our EE certificate.
    let proximity = pvr
        .details
        .agent_provided_proximity_registrar_cert
        .as_ref()
        .ok_or_else(|| forbidden("PVR has no agent-provided-proximity-registrar-cert"))?;
    let proximity_der = proximity.to_der()?;
    if proximity_der != config.registrar_certificate.to_der()? {
        return Err(forbidden(
            "Proximity registrar certificate is not this registrar",
        ));
    }

    // 3. The agent-signed-data comes from our registrar-agent and names this pledge.
    let asd_raw = pvr
        .details
        .agent_signed_data
        .clone()
        .ok_or_else(|| forbidden("PVR has no agent-signed-data"))?;
    let asd_verifier = token_type.signature_type().get_sv::<AgentSignedData>()?;
    let ctx = BasicVeryingContext {
        pub_key: Some(public_key_der(&config.reg_agt_ee_cert)?),
    };
    let asd = asd_raw
        .into_verifyable_boxed(asd_verifier)
        .verify(Some(ctx))
        .map_err(|e| {
            event!(Level::INFO, "agent-signed-data does not verify: {e}");
            forbidden("agent-signed-data is not signed by the registrar-agent")
        })?;
    let asd = asd.payload();
    if asd.data.serial_number != pvr.details.serial_number {
        return Err(forbidden("agent-signed-data names a different pledge"));
    }

    // 4. The agent signed it while its certificate was valid, and not in the future.
    let created_on = openssl::asn1::Asn1Time::from_unix(asd.data.created_on.timestamp())?;
    let cert = &config.reg_agt_ee_cert;
    if asd.data.created_on > now + chrono::Duration::minutes(5)
        || cert.not_before() > created_on
        || cert.not_after() < created_on
    {
        return Err(forbidden(
            "agent-signed-data created-on is outside the agent certificate validity",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    //! Attacks from GHSA-h9gx-8hf8-6phv finding 1: every forged input must be refused.
    use super::*;
    use brski_prm_artifacts::ietf_voucher::request_artifact::VoucherRequestArtifactDetails;
    use example_certs::OpensslTestCerts;
    use signeable_payload::{header::HeaderSet, signeable::unsigned::Unsigned};

    const SERIAL: &str = "00-D0-E5-F2-00-02";

    struct Setup {
        config: ParsedConfig,
        certs: OpensslTestCerts,
        attacker: OpensslTestCerts,
    }

    fn setup() -> Setup {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let attacker: OpensslTestCerts = example_certs::generate_certs().into();
        let config = ParsedConfig {
            config: Default::default(),
            ca_certificate: certs.registrar_ca.0.clone(),
            ca_key: certs.registrar_ca.1.private_key_to_pkcs8().unwrap(),
            registrar_certificate: certs.registrar.0.clone(),
            registrar_key: certs.registrar.1.private_key_to_pkcs8().unwrap(),
            reg_agt_ee_cert: certs.registrar_agent.0.clone(),
            idevid_ca_certificate: certs.vendor_ca.0.clone(),
            tls_server: None,
            masa_client: reqwest::Client::new(),
        };
        Setup {
            config,
            certs,
            attacker,
        }
    }

    fn asd(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
        serial: &str,
    ) -> signeable_payload::signeable::raw_signed::RawSigned<AgentSignedData> {
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        Unsigned::new(
            AgentSignedData::new(chrono::Utc::now(), serial.to_string()),
            header,
        )
        .into_signeable_boxed(VoucherTokenType::COSE.signature_type().get_sv().unwrap())
        .sign(
            key.private_key_to_pkcs8().unwrap(),
            signeable_payload::signeable::signing_context::BasicSigningContext::new(),
        )
        .unwrap()
        .into_raw()
    }

    fn pvr(s: &Setup) -> VoucherRequest {
        let mut details = VoucherRequestArtifactDetails::default();
        details.serial_number = SERIAL.to_string();
        details.agent_provided_proximity_registrar_cert = Some(s.certs.registrar.0.clone().into());
        details.agent_signed_data = Some(asd(&s.certs.registrar_agent.1, SERIAL));
        VoucherRequest { details }
    }

    fn check(
        s: &Setup,
        pvr: &VoucherRequest,
        idevid: &openssl::x509::X509,
    ) -> Result<(), ServerError> {
        check_pvr(
            &s.config,
            &VoucherTokenType::COSE,
            pvr,
            &[idevid.to_der().unwrap()],
            chrono::Utc::now(),
        )
    }

    #[test]
    fn accepts_genuine_pvr() {
        let s = setup();
        check(&s, &pvr(&s), &s.certs.pledge.0).unwrap();
    }

    #[test]
    fn rejects_idevid_from_untrusted_ca() {
        let s = setup();
        // Same serial number, but issued by the attacker's own "vendor" CA.
        assert!(check(&s, &pvr(&s), &s.attacker.pledge.0).is_err());
    }

    #[test]
    fn rejects_serial_mismatch() {
        let s = setup();
        let mut p = pvr(&s);
        p.details.serial_number = "other".to_string();
        p.details.agent_signed_data = Some(asd(&s.certs.registrar_agent.1, "other"));
        assert!(check(&s, &p, &s.certs.pledge.0).is_err());
    }

    #[test]
    fn rejects_foreign_proximity_cert() {
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_provided_proximity_registrar_cert =
            Some(s.attacker.registrar.0.clone().into());
        assert!(check(&s, &p, &s.certs.pledge.0).is_err());
    }

    #[test]
    fn rejects_agent_signed_data_from_other_agent() {
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_signed_data = Some(asd(&s.attacker.registrar_agent.1, SERIAL));
        assert!(check(&s, &p, &s.certs.pledge.0).is_err());
    }

    #[test]
    fn rejects_agent_signed_data_for_other_pledge() {
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_signed_data = Some(asd(&s.certs.registrar_agent.1, "other"));
        assert!(check(&s, &p, &s.certs.pledge.0).is_err());
    }

    #[test]
    fn rejects_missing_agent_signed_data() {
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_signed_data = None;
        assert!(check(&s, &p, &s.certs.pledge.0).is_err());
    }

    #[test]
    fn rvr_carries_the_idevid_issuer() {
        let s = setup();
        let idevid = s.certs.pledge.0.to_der().unwrap();
        let rvr = build_rvr(
            &s.config,
            &pvr(&s),
            b"pvr".to_vec(),
            std::slice::from_ref(&idevid),
        )
        .unwrap();
        let issuer = rvr.details.idevid_issuer.unwrap();
        assert_eq!(issuer, idevid_issuer(&idevid).unwrap());
        // The full AKI extnValue: SEQUENCE { [0] keyIdentifier = vendor CA SKI }.
        let ski = s
            .certs
            .vendor_ca
            .0
            .subject_key_id()
            .unwrap()
            .as_slice()
            .to_vec();
        assert_eq!(issuer[0], 0x30);
        assert!(issuer.ends_with(&ski));
        assert_eq!(rvr.details.serial_number, SERIAL);
    }
}
