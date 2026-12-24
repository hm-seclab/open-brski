use axum::{body::Bytes, extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    ietf_voucher::{
        artifact::VoucherArtifact, pki::X509, request_artifact::VoucherRequestArtifact,
        VoucherRequest,
    },
    rvr::response::RegistrarVoucherRequestResponse,
    token_type::VoucherTokenType,
};
use common::{
    server_error::ServerError,
    util::{accepted, content_type, signature_error},
};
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
use common::pki::{
    domain_id, has_extended_key_usage, idevid_issuer, public_key_der, subject_serial_number,
    verify_chain, ID_KP_CMC_RA,
};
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

    let token_type = VoucherTokenType::from_content_type(content_type(&headers)?)
        .ok_or(ServerError::UnsupportedMediaType)?;
    info!("Token Type from content type: {:#?}", token_type);

    // Sections 7.3.1 and 7.3.2: the voucher comes in the PVR's format, so that is the only one
    // to accept; without Accept it is assumed.
    accepted(&headers, &[token_type.as_content_type()])?;
    let requested_token_type = token_type;

    event!(Level::INFO, "Parsing signed PVR from body");
    let signed_pvr: RawSigned<VoucherRequest> = RawSigned::from(bytes.to_vec());

    let verifyer = token_type.signature_type().get_sv::<VoucherRequest>()?;

    info!("Verifying signed PVR");
    let decoded = signed_pvr
        .into_verifyable_boxed(verifyer)
        .verify(None)
        .map_err(signature_error)?;
    let pvr_vra = decoded.payload().clone();
    let pvr_chain =
        decoded
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "PVR carries no x5c certificate chain".to_string(),
            ))?;

    let agent = check_pvr(
        &state.config,
        &token_type,
        &pvr_vra,
        &pvr_chain,
        chrono::Utc::now(),
    )?;

    event!(Level::INFO, "PVR passed all registrar checks");

    event!(Level::DEBUG, "PVR VoucherRequestArtifact: {:#?}", pvr_vra);

    // RFC 8995 section 2.8: the MASA named in the (now verified) IDevID, within the policy.
    let idevid = pvr_chain
        .first()
        .ok_or_else(|| ServerError::Forbidden("PVR carries no IDevID".to_string()))?;
    let masa_url = state.config.masa.select(idevid)?;
    event!(Level::INFO, "Using MASA {masa_url}");

    event!(Level::INFO, "Building RVR from PVR");
    let rvr_vra = build_rvr(&state.config, &pvr_vra, bytes.to_vec(), &pvr_chain, &agent)?;

    // x5c: our certificate and the domain CA that issued it; the MASA pins that CA.
    let rvr = RegistrarVoucherRequestResponse::new(
        rvr_vra,
        [
            state.config.registrar_certificate.clone(),
            state.config.ca_certificate.clone(),
        ],
        requested_token_type,
    )
    .with_pledge_certs(&pvr_chain);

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
        client::get_voucher_from_masa(&masa_url, signed_rvr, requested_token_type, &state.client)
            .await
            .map_err(masa_error)?;
    check_voucher(
        &state.config,
        requested_token_type,
        issued_voucher.data(),
        &pvr_vra,
    )?;

    // RFC 8995 section 5.8, BRSKI-PRM section 7.9: the registrar SHOULD fetch the audit-log.
    // This is done right after the voucher, with the same RVR, so a voucher the MASA did not
    // log is never forwarded. A MASA without audit-log only leads to a warning.
    match client::get_audit_log_from_masa(
        &masa_url,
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
    // As in BRSKI-PRM Figure 56; optional in jws-voucher section 3.2.
    headers.set_token_type(requested_token_type.as_token_type(), true);

    headers.set_x509_certificate_chain(&[reg_cert_x509], true);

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
        // cBRSKI (draft-ietf-anima-constrained-voucher-32 section 6.8): unprotected x5bag and
        // x5chain are for the registrar only and are removed before forwarding.
        let stripped =
            signeable_payload::cose::strip_unprotected_certificates(&issued_voucher.data())
                .map_err(|e| ServerError::BadGateway(format!("MASA voucher: {e}")))?;
        RawSigned::<VoucherArtifact>::new(stripped).into_signed(HeaderSet::new())
    };
    let issued_voucher = issued_voucher.with_content_type(requested_token_type.as_content_type());
    event!(Level::INFO, "Returning issued voucher");

    Ok(issued_voucher)
}

/// Checks what the MASA answered before the pledge is accepted and the voucher countersigned:
/// it must be a voucher for this pledge and this request, and it must pin this domain. The
/// registrar's signature tells the pledge that the domain wants it (BRSKI-PRM section 7.3.6), so
/// it must not go onto a voucher for someone else's domain, or onto anything a 2xx carries.
///
/// The MASA's own signature is checked for integrity only. Who the MASA is, TLS decided, and
/// the pledge checks the signature against its manufacturer's trust anchor.
pub(crate) fn check_voucher(
    config: &ParsedConfig,
    token_type: VoucherTokenType,
    raw_voucher: Vec<u8>,
    pvr: &VoucherRequest,
) -> Result<(), ServerError> {
    let unusable = |reason: &str| ServerError::BadGateway(format!("MASA voucher {reason}"));
    let voucher = RawSigned::<VoucherArtifact>::new(raw_voucher)
        .into_verifyable_boxed(token_type.signature_type().get_sv()?)
        .verify(None)
        .map_err(|_| unusable("does not verify"))?;
    let voucher = &voucher.payload().details;
    if voucher.serial_number != pvr.details.serial_number {
        return Err(unusable("is for another pledge"));
    }
    if voucher.nonce != pvr.details.nonce {
        return Err(unusable("does not carry the nonce of the request"));
    }
    let pinned = voucher
        .pinned_domain_cert
        .as_ref()
        .ok_or_else(|| unusable("has no pinned-domain-cert"))?;
    let pinned = openssl::x509::X509::from_der(pinned.as_ref())
        .map_err(|_| unusable("has a malformed pinned-domain-cert"))?;
    verify_chain(
        std::slice::from_ref(&pinned),
        &[
            config.registrar_certificate.to_der()?,
            config.ca_certificate.to_der()?,
        ],
    )
    .map_err(|_| unusable("pins another domain"))?;
    Ok(())
}

/// The RVR for a checked PVR (BRSKI-PRM section 7.3.4.1). `raw_pvr` is the PVR as received,
/// `pvr_chain` its x5c chain, the IDevID first, and `agent` the registrar-agent that signed its
/// agent-signed-data, as `check_pvr` found it.
pub(crate) fn build_rvr(
    config: &ParsedConfig,
    pvr: &VoucherRequest,
    raw_pvr: Vec<u8>,
    pvr_chain: &[Vec<u8>],
    agent: &openssl::x509::X509,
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
    // BRSKI-PRM section 7.3.4.1: the certificate of the agent that signed the agent-signed-data,
    // followed by its chain.
    rvr_vra.details.agent_sign_cert = Some(vec![
        agent.clone().into(),
        config.ca_certificate.clone().into(),
    ]);
    // In this implementation, we pin the registrar cert from the PVR
    rvr_vra.details.agent_provided_proximity_registrar_cert =
        pvr.details.agent_provided_proximity_registrar_cert.clone();
    Ok(rvr_vra)
}

/// Section 7.3.2: 504 if the MASA timed out, 502 if it gave no usable answer (unreachable,
/// error status, wrong media type).
fn masa_error(e: ServerError) -> ServerError {
    match e {
        ServerError::ReqwestError(e) if e.is_timeout() => {
            ServerError::GatewayTimeout(format!("MASA: {e}"))
        }
        ServerError::ReqwestError(e) => ServerError::BadGateway(format!("MASA: {e}")),
        ServerError::BadResponse(reason) => ServerError::BadGateway(reason),
        e => e,
    }
}

/// The kid of agent-signed-data from this agent: its SubjectKeyIdentifier in standard base64
/// (BRSKI-PRM section 7.1.1.1.2).
fn agent_kid(agent: &openssl::x509::X509Ref) -> Option<String> {
    use base64::Engine;
    agent
        .subject_key_id()
        .map(|ski| base64::engine::general_purpose::STANDARD.encode(ski.as_slice()))
}

/// The registrar's checks on a Pledge Voucher Request (RFC 8995 section 5.5, BRSKI-PRM section
/// 7.3). Every key used here comes from the registrar's configuration, never from the PVR
/// itself. Returns the certificate of the registrar-agent that signed the agent-signed-data.
pub(crate) fn check_pvr(
    config: &ParsedConfig,
    token_type: &VoucherTokenType,
    pvr: &VoucherRequest,
    pvr_chain: &[Vec<u8>],
    now: chrono::DateTime<chrono::Utc>,
) -> Result<openssl::x509::X509, ServerError> {
    let forbidden = |msg: &str| ServerError::Forbidden(msg.to_string());

    // 1. The PVR is signed by an IDevID from the trusted manufacturer.
    let idevid = verify_chain(
        std::slice::from_ref(&config.idevid_ca_certificate),
        pvr_chain,
    )?;
    if subject_serial_number(&idevid)? != pvr.details.serial_number {
        return Err(forbidden("PVR serial-number does not match the IDevID"));
    }

    // 2. The pledge saw a registrar of this domain. BRSKI-PRM section 7.3: the proximity cert
    //    is "a registrar EE certificate signed by the same domain owner as the registrar EE
    //    certificate used to sign the RVR", which allows several registrars and certificate
    //    renewal. So it must chain to our domain CA and be a registrar certificate
    //    (id-kp-cmcRA, RFC 8995 section 5.5.4), not an agent certificate or an LDevID.
    let proximity = pvr
        .details
        .agent_provided_proximity_registrar_cert
        .as_ref()
        .ok_or_else(|| forbidden("PVR has no agent-provided-proximity-registrar-cert"))?;
    let proximity = verify_chain(
        std::slice::from_ref(&config.ca_certificate),
        &[proximity.to_der()?],
    )
    .map_err(|_| forbidden("Proximity registrar certificate is not from this domain"))?;
    if !has_extended_key_usage(&proximity, ID_KP_CMC_RA)? {
        return Err(forbidden(
            "Proximity registrar certificate is not a registrar certificate",
        ));
    }

    // 3. The agent-signed-data comes from one of our registrar-agents, which its kid names
    //    (BRSKI-PRM section 7.3), and it names this pledge. The signature is checked with the
    //    configured certificate's key only; the kid must then name that same certificate.
    let asd_raw = pvr
        .details
        .agent_signed_data
        .clone()
        .ok_or_else(|| forbidden("PVR has no agent-signed-data"))?;
    let mut signed_by = None;
    for agent in &config.reg_agt_ee_certs {
        let ctx = BasicVeryingContext {
            pub_key: Some(public_key_der(agent)?),
        };
        let verifier = token_type.signature_type().get_sv::<AgentSignedData>()?;
        let Ok(asd) = asd_raw
            .clone()
            .into_verifyable_boxed(verifier)
            .verify(Some(ctx))
        else {
            continue;
        };
        if asd.headers().key_id() != agent_kid(agent).as_deref() {
            return Err(forbidden(
                "agent-signed-data kid does not name the registrar-agent that signed it",
            ));
        }
        signed_by = Some((agent, asd));
        break;
    }
    let Some((agent, asd)) = signed_by else {
        event!(
            Level::INFO,
            "agent-signed-data verifies with no configured registrar-agent"
        );
        return Err(forbidden(
            "agent-signed-data is not signed by a known registrar-agent",
        ));
    };
    let asd = asd.payload();
    if asd.data.serial_number != pvr.details.serial_number {
        return Err(forbidden("agent-signed-data names a different pledge"));
    }

    // 4. The agent signed it while its certificate was valid, and not in the future; and the
    //    certificate is still valid (BRSKI-PRM section 7.3). The TLS peer may be another agent.
    let created_on = openssl::asn1::Asn1Time::from_unix(asd.data.created_on.timestamp())?;
    let now_asn1 = openssl::asn1::Asn1Time::from_unix(now.timestamp())?;
    if asd.data.created_on > now + chrono::Duration::minutes(5)
        || agent.not_before() > created_on
        || agent.not_after() < created_on
    {
        return Err(forbidden(
            "agent-signed-data created-on is outside the agent certificate validity",
        ));
    }
    if agent.not_before() > now_asn1 || agent.not_after() < now_asn1 {
        return Err(forbidden("Registrar-agent certificate is not valid"));
    }

    Ok(agent.clone())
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
        /// A second registrar-agent and a second registrar of the same domain.
        agent2: Pair,
        registrar2: Pair,
    }

    /// rcgen is not a dependency of this crate, so its types are not named here.
    macro_rules! to_openssl {
        ($pair:expr) => {{
            let (cert, key) = $pair;
            let pair: Pair = (
                openssl::x509::X509::from_der(cert.der()).unwrap(),
                openssl::pkey::PKey::private_key_from_der(&key.serialize_der()).unwrap(),
            );
            pair
        }};
    }

    fn setup() -> Setup {
        let raw = example_certs::generate_certs();
        let agent2 = to_openssl!(example_certs::generate_regagt_cert(
            "registrar-agent-2.example.com",
            &raw.registrar_ca.0,
            &raw.registrar_ca.1,
        ));
        let registrar2 = to_openssl!(example_certs::generate_owner_cert(
            "registrar-2.example.com",
            &raw.registrar_ca.0,
            &raw.registrar_ca.1,
        ));
        let certs: OpensslTestCerts = raw.into();
        let attacker: OpensslTestCerts = example_certs::generate_certs().into();
        let config = ParsedConfig {
            config: Default::default(),
            ca_certificate: certs.registrar_ca.0.clone(),
            ca_key: certs.registrar_ca.1.private_key_to_pkcs8().unwrap(),
            registrar_certificate: certs.registrar.0.clone(),
            registrar_key: certs.registrar.1.private_key_to_pkcs8().unwrap(),
            reg_agt_ee_certs: vec![certs.registrar_agent.0.clone()],
            idevid_ca_certificate: certs.vendor_ca.0.clone(),
            tls_server: None,
            masa_client: reqwest::Client::new(),
            masa: crate::masa_url::MasaPolicy::from_config(&Default::default()).unwrap(),
        };
        Setup {
            config,
            certs,
            attacker,
            agent2,
            registrar2,
        }
    }

    type Pair = (
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
    );

    /// agent-signed-data as the registrar-agent signs it: kid = its SKI in standard base64.
    fn asd(
        agent: &Pair,
        serial: &str,
    ) -> signeable_payload::signeable::raw_signed::RawSigned<AgentSignedData> {
        asd_with(
            &VoucherTokenType::COSE,
            &agent.1,
            agent_kid(&agent.0).as_deref(),
            serial,
        )
    }

    fn asd_with(
        token_type: &VoucherTokenType,
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
        kid: Option<&str>,
        serial: &str,
    ) -> signeable_payload::signeable::raw_signed::RawSigned<AgentSignedData> {
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        if let Some(kid) = kid {
            header.set_key_id(kid, true);
        }
        Unsigned::new(
            AgentSignedData::new(chrono::Utc::now(), serial.to_string()),
            header,
        )
        .into_signeable_boxed(token_type.signature_type().get_sv().unwrap())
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
        details.agent_signed_data = Some(asd(&s.certs.registrar_agent, SERIAL));
        VoucherRequest { details }
    }

    fn check(
        s: &Setup,
        pvr: &VoucherRequest,
        idevid: &openssl::x509::X509,
    ) -> Result<openssl::x509::X509, ServerError> {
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
        p.details.agent_signed_data = Some(asd(&s.certs.registrar_agent, "other"));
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
        p.details.agent_signed_data = Some(asd(&s.attacker.registrar_agent, SERIAL));
        assert!(check(&s, &p, &s.certs.pledge.0).is_err());
    }

    #[test]
    fn rejects_agent_signed_data_for_other_pledge() {
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_signed_data = Some(asd(&s.certs.registrar_agent, "other"));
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
    fn returns_the_agent_that_signed() {
        let s = setup();
        let agent = check(&s, &pvr(&s), &s.certs.pledge.0).unwrap();
        assert_eq!(
            agent.to_der().unwrap(),
            s.certs.registrar_agent.0.to_der().unwrap()
        );
    }

    fn with_two_agents(s: &mut Setup) {
        s.config.reg_agt_ee_certs = vec![s.certs.registrar_agent.0.clone(), s.agent2.0.clone()];
    }

    #[test]
    fn accepts_each_configured_agent_and_names_it() {
        let mut s = setup();
        with_two_agents(&mut s);
        for agent in [&s.certs.registrar_agent, &s.agent2] {
            let mut p = pvr(&s);
            p.details.agent_signed_data = Some(asd(agent, SERIAL));
            let signer = check(&s, &p, &s.certs.pledge.0).unwrap();
            assert_eq!(signer.to_der().unwrap(), agent.0.to_der().unwrap());
            // The RVR names the agent that signed, not the first configured one.
            let rvr = build_rvr(
                &s.config,
                &p,
                b"pvr".to_vec(),
                &[s.certs.pledge.0.to_der().unwrap()],
                &signer,
            )
            .unwrap();
            let sign_cert = rvr.details.agent_sign_cert.unwrap();
            assert_eq!(sign_cert[0].to_der().unwrap(), agent.0.to_der().unwrap());
            assert_eq!(
                sign_cert[1].to_der().unwrap(),
                s.certs.registrar_ca.0.to_der().unwrap()
            );
        }
    }

    #[test]
    fn accepts_agents_in_jws_as_well() {
        let mut s = setup();
        with_two_agents(&mut s);
        let mut p = pvr(&s);
        p.details.agent_signed_data = Some(asd_with(
            &VoucherTokenType::JWS,
            &s.agent2.1,
            agent_kid(&s.agent2.0).as_deref(),
            SERIAL,
        ));
        let signer = check_pvr(
            &s.config,
            &VoucherTokenType::JWS,
            &p,
            &[s.certs.pledge.0.to_der().unwrap()],
            chrono::Utc::now(),
        )
        .unwrap();
        assert_eq!(signer.to_der().unwrap(), s.agent2.0.to_der().unwrap());
    }

    #[test]
    fn rejects_unconfigured_agent_of_the_same_domain() {
        // agent2 is issued by our domain CA but not configured.
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_signed_data = Some(asd(&s.agent2, SERIAL));
        assert!(matches!(
            check(&s, &p, &s.certs.pledge.0),
            Err(ServerError::Forbidden(_))
        ));
    }

    #[test]
    fn rejects_unknown_missing_or_wrong_kid() {
        let mut s = setup();
        with_two_agents(&mut s);
        let key = &s.certs.registrar_agent.1;
        for kid in [
            None,
            Some("AAAA".to_string()),
            // The other configured agent's kid: the signature does not match that one.
            agent_kid(&s.agent2.0),
            // The right SKI, but base64url instead of standard base64 does not count either.
            agent_kid(&s.certs.registrar_agent.0)
                .map(|k| k.replace('+', "-").replace('/', "_") + "x"),
        ] {
            let mut p = pvr(&s);
            p.details.agent_signed_data = Some(asd_with(
                &VoucherTokenType::COSE,
                key,
                kid.as_deref(),
                SERIAL,
            ));
            assert!(
                matches!(
                    check(&s, &p, &s.certs.pledge.0),
                    Err(ServerError::Forbidden(_))
                ),
                "{kid:?}"
            );
        }
    }

    #[test]
    fn rejects_agent_whose_certificate_expired() {
        let s = setup();
        // The agent certificate is valid for four weeks; the PVR arrives later.
        let later = chrono::Utc::now() + chrono::Duration::weeks(5);
        assert!(check_pvr(
            &s.config,
            &VoucherTokenType::COSE,
            &pvr(&s),
            &[s.certs.pledge.0.to_der().unwrap()],
            later,
        )
        .is_err());
    }

    #[test]
    fn agent_certificates_must_belong_to_the_domain() {
        let s = setup();
        let ca = &s.certs.registrar_ca.0;
        crate::parsed_config::check_agent_certs(
            ca,
            &[s.certs.registrar_agent.0.clone(), s.agent2.0.clone()],
        )
        .unwrap();
        // An agent certificate from another CA is refused at start.
        assert!(crate::parsed_config::check_agent_certs(
            ca,
            &[
                s.certs.registrar_agent.0.clone(),
                s.attacker.registrar_agent.0.clone()
            ],
        )
        .is_err());
        // The same certificate twice: two agents with one kid.
        assert!(crate::parsed_config::check_agent_certs(
            ca,
            &[s.agent2.0.clone(), s.agent2.0.clone()],
        )
        .is_err());
    }

    #[test]
    fn accepts_other_registrar_of_the_domain_as_proximity_cert() {
        // BRSKI-PRM section 7.3: several registrars, or a renewed registrar certificate.
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_provided_proximity_registrar_cert = Some(s.registrar2.0.clone().into());
        check(&s, &p, &s.certs.pledge.0).unwrap();
    }

    #[test]
    fn rejects_non_registrar_certificate_of_the_domain_as_proximity_cert() {
        // Issued by our domain CA, but without id-kp-cmcRA.
        let s = setup();
        let mut p = pvr(&s);
        p.details.agent_provided_proximity_registrar_cert =
            Some(s.certs.registrar_agent.0.clone().into());
        assert!(matches!(
            check(&s, &p, &s.certs.pledge.0),
            Err(ServerError::Forbidden(_))
        ));
        // The domain CA itself is no registrar either.
        p.details.agent_provided_proximity_registrar_cert =
            Some(s.certs.registrar_ca.0.clone().into());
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
            &s.certs.registrar_agent.0,
        )
        .unwrap();
        let issuer = rvr.details.idevid_issuer.unwrap();
        assert_eq!(issuer, idevid_issuer(&idevid).unwrap());
        // The AKI extnValue: OCTET STRING { SEQUENCE { [0] keyIdentifier = vendor CA SKI } }.
        let ski = s
            .certs
            .vendor_ca
            .0
            .subject_key_id()
            .unwrap()
            .as_slice()
            .to_vec();
        assert_eq!(&issuer[..4], &[0x04, 0x18, 0x30, 0x16]);
        assert!(issuer.ends_with(&ski));
        assert_eq!(rvr.details.serial_number, SERIAL);
    }

    fn request_headers(content_type: Option<&str>, accept: Option<&str>) -> HeaderMap {
        use axum::http::header::{ACCEPT, CONTENT_TYPE};
        let mut h = HeaderMap::new();
        if let Some(content_type) = content_type {
            h.insert(CONTENT_TYPE, content_type.parse().unwrap());
        }
        if let Some(accept) = accept {
            h.insert(ACCEPT, accept.parse().unwrap());
        }
        h
    }

    async fn request(headers: HeaderMap) -> Result<Signed<VoucherArtifact>, ServerError> {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let state = crate::server::server::test_support::state(&certs);
        handle_requestvoucher(State(state), headers, Bytes::from_static(b"\xa0")).await
    }

    #[tokio::test]
    async fn voucher_format_follows_the_pvr() {
        let cose = Some("application/voucher+cose");
        // Asking for the other format than the PVR's is 406, an unknown PVR type 415.
        let res = request(request_headers(cose, Some("application/voucher-jws+json"))).await;
        assert!(matches!(res, Err(ServerError::NotAcceptible)));
        let res = request(request_headers(Some("application/json"), None)).await;
        assert!(matches!(res, Err(ServerError::UnsupportedMediaType)));
        let res = request(request_headers(None, cose)).await;
        assert!(matches!(res, Err(ServerError::UnsupportedMediaType)));
        // Missing Accept, wildcards or parameters get past the headers to the (broken) body.
        for accept in [None, Some("*/*"), Some("Application/Voucher+COSE; q=0.5")] {
            let res = request(request_headers(cose, accept)).await;
            assert!(
                !matches!(
                    res,
                    Err(ServerError::NotAcceptible | ServerError::UnsupportedMediaType)
                ),
                "{accept:?}: {res:?}"
            );
        }
    }

    fn masa_voucher(
        s: &Setup,
        serial: &str,
        nonce: &[u8],
        pinned: &openssl::x509::X509,
    ) -> Vec<u8> {
        use brski_prm_artifacts::{
            ietf_voucher::artifact::VoucherArtifactDetails, issued_voucher::IssuedVoucher,
        };
        let details = VoucherArtifactDetails {
            serial_number: serial.to_string(),
            nonce: Some(nonce.to_vec()),
            created_on: Some(chrono::Utc::now()),
            pinned_domain_cert: Some(pinned.clone().into()),
            ..Default::default()
        };
        let voucher = IssuedVoucher::try_new(
            VoucherArtifact { details },
            [s.certs.vendor.0.to_der().unwrap()],
            VoucherTokenType::COSE,
        )
        .unwrap();
        let unsigned: Unsigned<VoucherArtifact> = voucher.try_into().unwrap();
        unsigned
            .into_signeable_boxed(VoucherTokenType::COSE.signature_type().get_sv().unwrap())
            .sign(
                s.certs.vendor.1.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap()
            .data()
    }

    #[test]
    fn accepts_only_a_masa_voucher_for_this_pledge_request_and_domain() {
        let s = setup();
        let mut pvr = pvr(&s);
        pvr.details.nonce = Some(b"0123456789abcdef".to_vec());
        let check = |voucher| check_voucher(&s.config, VoucherTokenType::COSE, voucher, &pvr);
        let own = &s.certs.registrar_ca.0;
        let nonce = b"0123456789abcdef";

        check(masa_voucher(&s, SERIAL, nonce, own)).unwrap();
        // The registrar's own certificate pinned is this domain too.
        check(masa_voucher(&s, SERIAL, nonce, &s.certs.registrar.0)).unwrap();

        for unusable in [
            masa_voucher(&s, "another-pledge", nonce, own),
            masa_voucher(&s, SERIAL, b"another-nonce-16", own),
            masa_voucher(&s, SERIAL, nonce, &s.attacker.registrar_ca.0),
            masa_voucher(&s, SERIAL, nonce, &s.certs.registrar_agent.0),
            b"{}".to_vec(),
        ] {
            assert!(matches!(check(unusable), Err(ServerError::BadGateway(_))));
        }
    }

    /// Section 7.3.2: 502 for no usable MASA response, 504 for a MASA timeout.
    #[tokio::test]
    async fn masa_failures_are_gateway_errors() {
        let refused = reqwest::Client::new()
            .get("http://127.0.0.1:1/")
            .send()
            .await
            .unwrap_err();
        assert!(matches!(
            masa_error(refused.into()),
            ServerError::BadGateway(_)
        ));

        // A MASA that accepts the connection but never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _hold = tokio::spawn(async move {
            let _conn = listener.accept().await;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let timeout = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(100))
            .build()
            .unwrap()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(matches!(
            masa_error(timeout.into()),
            ServerError::GatewayTimeout(_)
        ));

        assert!(matches!(
            masa_error(ServerError::BadResponse("403".to_string())),
            ServerError::BadGateway(_)
        ));
    }
}
