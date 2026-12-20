use axum::{body::Bytes, extract::State, http::HeaderMap};
use brski_prm_artifacts::{
    ietf_voucher::{
        artifact::{VoucherArtifact, VoucherArtifactDetails},
        VoucherRequest,
    },
    issued_voucher::IssuedVoucher,
    token_type::{TokenType, VoucherTokenType},
};
use common::{
    server_error::ServerError,
    util::{accepted, content_type, signature_error},
};
use signeable_payload::signeable::{
    raw_signed::RawSigned, signed::Signed, signing_context::BasicSigningContext,
    unsigned::Unsigned, verifyable::Verifyable,
};
use tracing::{event, Level};

use crate::{parsed_config::ParsedConfig, server::server::ServerState};
use brski_prm_artifacts::ietf_voucher::{agent_signed_data::AgentSignedData, assertion::Assertion};
use common::pki::{
    domain_id, has_extended_key_usage, idevid_issuer_matches, public_key_der,
    subject_serial_number, verify_chain, verify_path, ID_KP_CMC_RA,
};
use signeable_payload::signeable::verifying_context::BasicVeryingContext;

// We don't trust client's to supply just any base64 encoded data, so we parse it.
#[tracing::instrument(target = "MASA", skip(state, headers, bytes))]
pub async fn handle_requestvoucher(
    State(state): State<ServerState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Signed<VoucherArtifact>, ServerError> {
    event!(Level::DEBUG, "Headers: {:#?}", headers);
    event!(Level::INFO, "Received requestvoucher request");

    // The RVR is parsed as its Content-Type says (RFC 8995 section 5.6: 415 for a format the
    // MASA does not support).
    let rvr_type = VoucherTokenType::from_content_type(content_type(&headers)?)
        .ok_or(ServerError::UnsupportedMediaType)?;
    let token_type = TokenType::Voucher(rvr_type);

    // BRSKI-PRM section 7.3.1: the voucher MUST come in the media type of the RVR. Without
    // Accept that is assumed; an Accept that excludes it is 406.
    accepted(&headers, &[rvr_type.as_content_type()])?;

    let verifyer = token_type.signature_type().get_sv::<VoucherRequest>()?;

    event!(Level::INFO, "Parsing signed RVR from body");
    let verifyable_rvr: Verifyable<VoucherRequest> =
        RawSigned::new(bytes.to_vec()).into_verifyable_boxed(verifyer);

    event!(Level::INFO, "Verifying signed RVR");
    let verified = verifyable_rvr.verify(None).map_err(signature_error)?;
    let rvr = verified.payload().clone();
    let rvr_chain =
        verified
            .headers()
            .x509_certificate_chain()
            .ok_or(ServerError::BadRequestWithReason(
                "RVR carries no x5c certificate chain".to_string(),
            ))?;

    event!(Level::DEBUG, "RVR: {:#?}", rvr);

    let (pvr, domain_ca) = check_rvr(&state.config, &token_type, &rvr, &rvr_chain)?;

    let domain_id = domain_id(&domain_ca)?;
    let created_on = chrono::Utc::now();

    event!(Level::INFO, "Building voucher");
    // The voucher pins the domain CA that issued the registrar certificate the pledge was
    // shown. The assertion is the MASA's own statement of what it verified, never the PVR's.
    let voucher_details = VoucherArtifactDetails {
        assertion: Some(Assertion::AgentProximity),
        serial_number: pvr.details.serial_number.clone(),
        nonce: pvr.details.nonce.clone(),
        created_on: Some(created_on),
        pinned_domain_cert: Some(domain_ca.into()),
        ..Default::default()
    };

    let voucher_artifact = VoucherArtifact {
        details: voucher_details,
    };

    let requested_voucher_token_type = rvr_type;

    let issued_voucher = IssuedVoucher::try_new(
        voucher_artifact,
        [state.config.masa_certificate.clone().to_der()?],
        requested_voucher_token_type,
    )?;

    event!(Level::INFO, "Built Voucher");
    event!(Level::DEBUG, "Issued Voucher: {:#?}", issued_voucher);

    let unsigned_va: Unsigned<VoucherArtifact> = issued_voucher.try_into()?;

    let signer = requested_voucher_token_type
        .signature_type()
        .get_sv::<VoucherArtifact>()?;

    let signeable_va = unsigned_va.into_signeable_boxed(signer);

    let ctx = BasicSigningContext::new();

    event!(Level::INFO, "Signing voucher");
    let signed = signeable_va.sign(state.config.masa_key.clone(), ctx)?;

    // RFC 8995 section 5.6: every issued voucher updates the audit-log.
    state.audit_log.record(
        &pvr.details.serial_number,
        &domain_id,
        pvr.details.nonce.as_deref(),
        Assertion::AgentProximity,
        created_on,
    );

    event!(Level::INFO, "Issued voucher!");
    Ok(signed)
}

/// The MASA's checks on a Registrar Voucher Request (RFC 8995 section 5.5, BRSKI-PRM).
/// Returns the verified prior-signed PVR, which is the only source for the voucher's content.
pub(crate) fn check_rvr(
    config: &ParsedConfig,
    token_type: &TokenType,
    rvr: &VoucherRequest,
    rvr_chain: &[Vec<u8>],
) -> Result<(VoucherRequest, openssl::x509::X509), ServerError> {
    let forbidden = |msg: &str| ServerError::Forbidden(msg.to_string());

    // 1. The RVR carries the PVR, signed by an IDevID that this vendor issued.
    let raw_pvr = rvr
        .details
        .prior_signed_voucher_request
        .clone()
        .ok_or_else(|| forbidden("RVR has no prior-signed-voucher-request"))?;
    let verified_pvr = RawSigned::<VoucherRequest>::new(raw_pvr)
        .into_verifyable_boxed(token_type.signature_type().get_sv::<VoucherRequest>()?)
        .verify(None)
        .map_err(signature_error)?;
    let pvr = verified_pvr.payload().clone();
    let pvr_chain = verified_pvr
        .headers()
        .x509_certificate_chain()
        .ok_or_else(|| forbidden("PVR carries no x5c certificate chain"))?;
    let idevid = verify_chain(std::slice::from_ref(&config.ca_certificate), &pvr_chain)?;

    // 2. Registrar, PVR and IDevID all name the same pledge, and the nonce is the pledge's.
    let serial = subject_serial_number(&idevid)?;
    if pvr.details.serial_number != serial || rvr.details.serial_number != serial {
        return Err(forbidden("Serial numbers of RVR, PVR and IDevID differ"));
    }
    if rvr.details.nonce != pvr.details.nonce {
        return Err(forbidden("RVR nonce differs from the PVR nonce"));
    }
    // BRSKI-PRM vouchers are nonced, and rfc8366bis bounds the nonce to 8..32 bytes. It goes
    // into the voucher and the audit-log as it is.
    if !pvr
        .details
        .nonce
        .as_ref()
        .is_some_and(|nonce| (8..=32).contains(&nonce.len()))
    {
        return Err(ServerError::BadRequestWithReason(
            "PVR needs a nonce of 8 to 32 bytes".to_string(),
        ));
    }
    // rfc8366bis section 6.1: the RVR MUST carry the IDevID's idevid-issuer, and it must be
    // that of the IDevID that signed the PVR.
    let idevid_der = pvr_chain
        .first()
        .ok_or_else(|| forbidden("PVR carries an empty certificate chain"))?;
    match &rvr.details.idevid_issuer {
        None => return Err(forbidden("RVR has no idevid-issuer")),
        Some(issuer) if !idevid_issuer_matches(issuer, idevid_der)? => {
            return Err(forbidden("RVR idevid-issuer does not match the IDevID"))
        }
        Some(_) => {}
    }

    // 3. The domain to pin: the top of the registrar's chain, which must have issued it
    //    (BRSKI-PRM section 7.6: the pledge validates the registrar certificate with it).
    let signer = rvr_chain
        .first()
        .ok_or_else(|| forbidden("RVR carries an empty certificate chain"))?;
    let domain_ca = openssl::x509::X509::from_der(rvr_chain.last().unwrap_or(signer))
        .map_err(|_| forbidden("Can not parse certificate"))?;
    let registrar_path = verify_path(std::slice::from_ref(&domain_ca), rvr_chain)
        .map_err(|_| forbidden("Registrar certificate chain does not verify"))?;
    let registrar = &registrar_path[0];
    // The registrar's own CAs: the certificates that vouch for it, up to the domain CA. The
    // domain is whatever the requester says it is, so "chains to the domain CA through some
    // certificates of the request" proves nothing about a certificate of another domain: the
    // requester can issue a CA certificate with that domain's name and key under its own root.
    // The other certificates of the domain must therefore be issued by one of these CAs
    // directly. With a chain of only the registrar certificate, that certificate is pinned.
    let domain_cas = if registrar_path.len() > 1 {
        &registrar_path[1..]
    } else {
        &registrar_path[..]
    };

    // 4. RFC 8995 section 5.5.4: only a registrar may ask for a voucher.
    if !has_extended_key_usage(registrar, ID_KP_CMC_RA)? {
        return Err(forbidden("RVR signer is not a registrar (no id-kp-cmcRA)"));
    }

    // 5. Proximity (BRSKI-PRM section 7.3.1): the pledge was shown "an EE certificate that is
    //    signed by the same domain owner as the EE certificate/credentials used to sign the
    //    RVR", so another registrar of the domain or a renewed certificate is fine. It must be
    //    issued by one of the registrar's CAs, and be a registrar certificate too. With a chain
    //    of only the registrar certificate, that certificate is pinned and must be the one shown.
    let proximity = pvr
        .details
        .agent_provided_proximity_registrar_cert
        .as_ref()
        .ok_or_else(|| forbidden("PVR has no agent-provided-proximity-registrar-cert"))?;
    let proximity = verify_chain(domain_cas, &[proximity.to_der()?])
        .map_err(|_| forbidden("The pledge was shown a registrar of another domain"))?;
    if !has_extended_key_usage(&proximity, ID_KP_CMC_RA)? {
        return Err(forbidden(
            "The pledge was shown a certificate that is no registrar's",
        ));
    }

    // 6. Agent proximity (BRSKI-PRM section 7.3.1): the agent-signed-data in the PVR is signed
    //    by the agent certificate the registrar names, that certificate is issued by one of the
    //    registrar's CAs, and it names this pledge. Further certificates in agent-sign-cert are
    //    not used: see above.
    let agent = rvr
        .details
        .agent_sign_cert
        .as_ref()
        .and_then(|chain| chain.first())
        .ok_or_else(|| forbidden("RVR has no agent-sign-cert"))?
        .to_der()?;
    let agent = verify_chain(domain_cas, &[agent])
        .map_err(|_| forbidden("agent-sign-cert is not from the registrar's domain"))?;
    let asd = pvr
        .details
        .agent_signed_data
        .clone()
        .ok_or_else(|| forbidden("PVR has no agent-signed-data"))?
        .into_verifyable_boxed(token_type.signature_type().get_sv::<AgentSignedData>()?)
        .verify(Some(BasicVeryingContext {
            pub_key: Some(public_key_der(&agent)?),
        }))
        .map_err(|_| forbidden("agent-signed-data is not signed by agent-sign-cert"))?;
    if asd.payload().data.serial_number != serial {
        return Err(forbidden("agent-signed-data names a different pledge"));
    }

    Ok((pvr, domain_ca))
}

#[cfg(test)]
mod tests {
    //! Attacks from GHSA-h9gx-8hf8-6phv finding 3: no voucher without a genuine pledge PVR
    //! and the registrar that pledge was shown.
    use super::*;
    use brski_prm_artifacts::{
        ietf_voucher::request_artifact::VoucherRequestArtifactDetails, token_type::VoucherTokenType,
    };
    use common::pki::idevid_issuer;
    use example_certs::OpensslTestCerts;
    use openssl::{
        pkey::{PKey, Private},
        x509::X509,
    };
    use signeable_payload::header::HeaderSet;

    const SERIAL: &str = "00-D0-E5-F2-00-02";
    const NONCE: &[u8] = b"0123456789abcdef";
    const COSE: TokenType = TokenType::Voucher(VoucherTokenType::COSE);

    struct Setup {
        config: ParsedConfig,
        certs: OpensslTestCerts,
        attacker: OpensslTestCerts,
    }

    fn setup() -> Setup {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let attacker: OpensslTestCerts = example_certs::generate_certs().into();
        let config = ParsedConfig {
            ca_certificate: certs.vendor_ca.0.clone(),
            masa_certificate: certs.vendor.0.clone(),
            masa_key: certs.vendor.1.private_key_to_pkcs8().unwrap(),
            tls_server: None,
        };
        Setup {
            config,
            certs,
            attacker,
        }
    }

    fn asd(
        agent: &PKey<Private>,
        serial: &str,
    ) -> signeable_payload::signeable::raw_signed::RawSigned<AgentSignedData> {
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        Unsigned::new(
            AgentSignedData::new(chrono::Utc::now(), serial.to_string()),
            header,
        )
        .into_signeable_boxed(COSE.signature_type().get_sv().unwrap())
        .sign(
            agent.private_key_to_pkcs8().unwrap(),
            BasicSigningContext::new(),
        )
        .unwrap()
        .into_raw()
    }

    fn signed_pvr(s: &Setup, idevid: &(X509, PKey<Private>)) -> Vec<u8> {
        signed_pvr_with(
            idevid,
            &s.certs.registrar.0,
            &s.certs.registrar_agent.1,
            SERIAL,
        )
    }

    fn signed_pvr_with(
        idevid: &(X509, PKey<Private>),
        proximity: &X509,
        agent: &PKey<Private>,
        asd_serial: &str,
    ) -> Vec<u8> {
        let mut details = VoucherRequestArtifactDetails::default();
        details.serial_number = SERIAL.to_string();
        details.nonce = Some(NONCE.to_vec());
        details.agent_provided_proximity_registrar_cert = Some(proximity.clone().into());
        details.agent_signed_data = Some(asd(agent, asd_serial));
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[idevid.0.to_der().unwrap()], true);
        Unsigned::new(VoucherRequest { details }, header)
            .into_signeable_boxed(COSE.signature_type().get_sv().unwrap())
            .sign(
                idevid.1.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap()
            .data()
    }

    fn rvr(s: &Setup, pvr: Vec<u8>) -> VoucherRequest {
        rvr_with_agent(pvr, &s.certs.registrar_agent.0)
    }

    fn rvr_with_agent(pvr: Vec<u8>, agent: &X509) -> VoucherRequest {
        let mut details = VoucherRequestArtifactDetails::default();
        details.idevid_issuer = Some(pvr_idevid_issuer(&pvr));
        details.agent_sign_cert = Some(vec![agent.clone().into()]);
        details.serial_number = SERIAL.to_string();
        details.nonce = Some(NONCE.to_vec());
        details.prior_signed_voucher_request = Some(pvr);
        VoucherRequest { details }
    }

    /// The idevid-issuer of the IDevID that signed `pvr`, as the registrar computes it.
    fn pvr_idevid_issuer(pvr: &[u8]) -> Vec<u8> {
        let verified = RawSigned::<VoucherRequest>::new(pvr.to_vec())
            .into_verifyable_boxed(COSE.signature_type().get_sv().unwrap())
            .verify(None)
            .unwrap();
        let chain = verified.headers().x509_certificate_chain().unwrap();
        idevid_issuer(&chain[0]).unwrap()
    }

    #[test]
    fn rejects_missing_or_foreign_idevid_issuer() {
        let s = setup();
        let mut r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        r.details.idevid_issuer = None;
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
        r.details.idevid_issuer =
            Some(idevid_issuer(&s.attacker.pledge.0.to_der().unwrap()).unwrap());
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
    }

    /// Checks `rvr` as signed by `registrar` with the chain `[registrar, ca]`.
    fn check_with_ca(
        s: &Setup,
        rvr: &VoucherRequest,
        registrar: &X509,
        ca: &X509,
    ) -> Result<(VoucherRequest, X509), ServerError> {
        check_rvr(
            &s.config,
            &COSE,
            rvr,
            &[registrar.to_der().unwrap(), ca.to_der().unwrap()],
        )
    }

    fn check(
        s: &Setup,
        rvr: &VoucherRequest,
        registrar: &X509,
    ) -> Result<(VoucherRequest, X509), ServerError> {
        let ca = if registrar.to_der().unwrap() == s.certs.registrar.0.to_der().unwrap() {
            &s.certs.registrar_ca.0
        } else {
            &s.attacker.registrar_ca.0
        };
        check_with_ca(s, rvr, registrar, ca)
    }

    /// A certificate for `subject` and `key`, issued by `issuer` or self-signed: a CA
    /// certificate, or with `registrar` an end-entity certificate with id-kp-cmcRA.
    fn certificate(
        subject: &openssl::x509::X509NameRef,
        key: &PKey<openssl::pkey::Public>,
        issuer: (&openssl::x509::X509NameRef, &PKey<Private>),
        registrar: bool,
    ) -> X509 {
        use openssl::{asn1::Asn1Time, bn::BigNum, hash::MessageDigest, x509::extension};
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(subject).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_issuer_name(issuer.0).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let extension = if registrar {
            extension::ExtendedKeyUsage::new()
                .other(ID_KP_CMC_RA)
                .build()
        } else {
            extension::BasicConstraints::new().critical().ca().build()
        };
        b.append_extension(extension.unwrap()).unwrap();
        b.sign(issuer.1, MessageDigest::sha256()).unwrap();
        b.build()
    }

    /// A CA certificate with the name and key of `victim_ca`, issued by `issuer`: what anyone
    /// with a CA of their own can make of another domain's CA certificate.
    fn cross_certificate(victim_ca: &X509, issuer: &(X509, PKey<Private>)) -> X509 {
        certificate(
            victim_ca.subject_name(),
            &victim_ca.public_key().unwrap(),
            (issuer.0.subject_name(), &issuer.1),
            false,
        )
    }

    /// An owner CA and a registrar certificate of it, under a name of its own. The two example
    /// PKIs of [`setup`] carry the same names, which no path can be built across.
    fn domain(name: &str) -> ((X509, PKey<Private>), X509) {
        use openssl::{ec, nid::Nid, x509::X509NameBuilder};
        let key = || {
            let group = ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            PKey::from_ec_key(ec::EcKey::generate(&group).unwrap()).unwrap()
        };
        let public = |key: &PKey<Private>| {
            PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
        };
        let named = |cn: &str| {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
            name.build()
        };
        let (ca_name, ca_key) = (named(name), key());
        let ca = certificate(&ca_name, &public(&ca_key), (&ca_name, &ca_key), false);
        let registrar = certificate(
            &named("registrar"),
            &public(&key()),
            (&ca_name, &ca_key),
            true,
        );
        ((ca, ca_key), registrar)
    }

    #[test]
    fn rejects_another_domains_certificates_under_a_cross_certificate() {
        // The pledge was shown the victim's registrar and triggered by the victim's agent. An
        // attacker with that PVR and a domain of its own wants the voucher for its domain. It
        // cross-certifies the victim's CA under its own root and ships that with the request, so
        // that the victim's registrar and agent certificates chain to the attacker's root.
        let s = setup();
        let (evil_ca, evil_registrar) = domain("Evil Root CA");
        let cross = cross_certificate(&s.certs.registrar_ca.0, &evil_ca);
        let mut r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        r.details.agent_sign_cert = Some(vec![
            s.certs.registrar_agent.0.clone().into(),
            cross.clone().into(),
        ]);
        let chain = [
            evil_registrar.to_der().unwrap(),
            cross.to_der().unwrap(),
            evil_ca.0.to_der().unwrap(),
        ];
        let result = check_rvr(&s.config, &COSE, &r, &chain);
        assert!(
            matches!(&result, Err(ServerError::Forbidden(m)) if m.contains("another domain")),
            "{:?}",
            result.map(|_| "voucher")
        );
    }

    #[test]
    fn accepts_registrar_and_agent_below_an_issuing_ca() {
        // Chain of three: registrar and agent come from an issuing CA below the domain root, the
        // root is pinned.
        let s = setup();
        let (root, _) = domain("Domain Root CA");
        let issuing = cross_certificate(&s.certs.registrar_ca.0, &root);
        let r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        let chain = [
            s.certs.registrar.0.to_der().unwrap(),
            issuing.to_der().unwrap(),
            root.0.to_der().unwrap(),
        ];
        let (_, pinned) = check_rvr(&s.config, &COSE, &r, &chain).unwrap();
        assert_eq!(pinned.to_der().unwrap(), root.0.to_der().unwrap());
    }

    #[test]
    fn accepts_genuine_rvr_and_pins_domain_ca() {
        let s = setup();
        let (_, pinned) = check(
            &s,
            &rvr(&s, signed_pvr(&s, &s.certs.pledge)),
            &s.certs.registrar.0,
        )
        .unwrap();
        assert_eq!(
            pinned.to_der().unwrap(),
            s.certs.registrar_ca.0.to_der().unwrap()
        );
    }

    #[test]
    fn rejects_a_foreign_ca_on_top_of_the_shown_registrar() {
        let s = setup();
        // The attacker cannot make the MASA pin its own CA for a registrar it did not issue.
        let r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        assert!(check_with_ca(&s, &r, &s.certs.registrar.0, &s.attacker.registrar_ca.0).is_err());
    }

    #[test]
    fn rejects_pvr_from_foreign_idevid() {
        let s = setup();
        let r = rvr(&s, signed_pvr(&s, &s.attacker.pledge));
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
    }

    #[test]
    fn rejects_registrar_the_pledge_was_not_shown() {
        let s = setup();
        let r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        assert!(check(&s, &r, &s.attacker.registrar.0).is_err());
    }

    /// A second registrar certificate of the same domain as `s.certs.registrar`, and its CA.
    fn second_registrar() -> (OpensslTestCerts, X509) {
        let raw = example_certs::generate_certs();
        let (cert, _key) = example_certs::generate_owner_cert(
            "registrar-2.example.com",
            &raw.registrar_ca.0,
            &raw.registrar_ca.1,
        );
        let second = X509::from_der(cert.der()).unwrap();
        (raw.into(), second)
    }

    fn setup_from(certs: OpensslTestCerts) -> Setup {
        let mut s = setup();
        s.config.ca_certificate = certs.vendor_ca.0.clone();
        s.certs = certs;
        s
    }

    #[test]
    fn accepts_another_registrar_of_the_same_domain() {
        // BRSKI-PRM section 7.3.1: the pledge was shown registrar 2 (or a renewed certificate),
        // registrar 1 of the same domain signs the RVR.
        let (certs, registrar2) = second_registrar();
        let s = setup_from(certs);
        let pvr = signed_pvr_with(
            &s.certs.pledge,
            &registrar2,
            &s.certs.registrar_agent.1,
            SERIAL,
        );
        let (_, pinned) = check(&s, &rvr(&s, pvr), &s.certs.registrar.0).unwrap();
        assert_eq!(
            pinned.to_der().unwrap(),
            s.certs.registrar_ca.0.to_der().unwrap()
        );
    }

    #[test]
    fn rejects_shown_non_registrar_of_the_same_domain() {
        // Shown to the pledge: the agent certificate, same domain but without id-kp-cmcRA.
        let s = setup();
        let pvr = signed_pvr_with(
            &s.certs.pledge,
            &s.certs.registrar_agent.0,
            &s.certs.registrar_agent.1,
            SERIAL,
        );
        assert!(matches!(
            check(&s, &rvr(&s, pvr), &s.certs.registrar.0),
            Err(ServerError::Forbidden(_))
        ));
    }

    #[test]
    fn chain_without_ca_still_needs_the_shown_registrar() {
        // Only the registrar certificate in x5c: it is pinned, so it must be the one shown.
        let (certs, registrar2) = second_registrar();
        let s = setup_from(certs);
        let only = |r: &VoucherRequest| {
            check_rvr(
                &s.config,
                &COSE,
                r,
                &[s.certs.registrar.0.to_der().unwrap()],
            )
        };
        let pvr = signed_pvr_with(
            &s.certs.pledge,
            &registrar2,
            &s.certs.registrar_agent.1,
            SERIAL,
        );
        assert!(matches!(
            only(&rvr(&s, pvr)),
            Err(ServerError::Forbidden(m)) if m.contains("another domain")
        ));
    }

    #[test]
    fn rejects_missing_pvr() {
        let s = setup();
        let mut r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        r.details.prior_signed_voucher_request = None;
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
    }

    /// RFC 8995 section 5.6 / BRSKI-PRM 7.3.1: a PVR inside the RVR that is not signed by the
    /// IDevID in its x5c is a verification failure, 403.
    #[test]
    fn bad_pvr_signature_is_403() {
        let s = setup();
        let mut details = VoucherRequestArtifactDetails::default();
        details.serial_number = SERIAL.to_string();
        details.nonce = Some(NONCE.to_vec());
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[s.certs.pledge.0.to_der().unwrap()], true);
        let pvr = Unsigned::new(VoucherRequest { details }, header)
            .into_signeable_boxed(COSE.signature_type().get_sv().unwrap())
            .sign(
                s.attacker.pledge.1.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap()
            .data();
        let mut details = VoucherRequestArtifactDetails::default();
        details.serial_number = SERIAL.to_string();
        details.prior_signed_voucher_request = Some(pvr);
        let res = check(&s, &VoucherRequest { details }, &s.certs.registrar.0);
        assert!(matches!(res, Err(ServerError::Forbidden(_))), "{res:?}");
    }

    #[test]
    fn rejects_missing_short_or_long_nonce() {
        let s = setup();
        for nonce in [None, Some(vec![1; 7]), Some(vec![1; 33])] {
            let mut details = VoucherRequestArtifactDetails::default();
            details.serial_number = SERIAL.to_string();
            details.nonce = nonce.clone();
            details.agent_provided_proximity_registrar_cert =
                Some(s.certs.registrar.0.clone().into());
            details.agent_signed_data = Some(asd(&s.certs.registrar_agent.1, SERIAL));
            let mut header = HeaderSet::new();
            header.set_algorithm("ES256", true);
            header.set_x509_certificate_chain(&[s.certs.pledge.0.to_der().unwrap()], true);
            let pvr = Unsigned::new(VoucherRequest { details }, header)
                .into_signeable_boxed(COSE.signature_type().get_sv().unwrap())
                .sign(
                    s.certs.pledge.1.private_key_to_pkcs8().unwrap(),
                    BasicSigningContext::new(),
                )
                .unwrap()
                .data();
            let mut r = rvr(&s, pvr);
            r.details.nonce = nonce;
            let result = check(&s, &r, &s.certs.registrar.0);
            assert!(
                matches!(result, Err(ServerError::BadRequestWithReason(_))),
                "{:?}",
                result.map(|_| "voucher")
            );
        }
    }

    #[test]
    fn rejects_serial_or_nonce_swap() {
        let s = setup();
        let mut r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        r.details.serial_number = "other".to_string();
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
        let mut r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        r.details.nonce = Some(b"43".to_vec());
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
    }

    #[test]
    fn rejects_missing_agent_signed_data_or_agent_cert() {
        let s = setup();
        let mut r = rvr(&s, signed_pvr(&s, &s.certs.pledge));
        r.details.agent_sign_cert = None;
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
    }

    #[test]
    fn rejects_agent_signed_data_from_another_agent() {
        let s = setup();
        let pvr = signed_pvr_with(
            &s.certs.pledge,
            &s.certs.registrar.0,
            &s.attacker.registrar_agent.1,
            SERIAL,
        );
        assert!(check(&s, &rvr(&s, pvr), &s.certs.registrar.0).is_err());
    }

    #[test]
    fn rejects_agent_from_another_domain() {
        let s = setup();
        // Agent-signed-data and agent-sign-cert match, but the agent is not the registrar's.
        let pvr = signed_pvr_with(
            &s.certs.pledge,
            &s.certs.registrar.0,
            &s.attacker.registrar_agent.1,
            SERIAL,
        );
        let r = rvr_with_agent(pvr, &s.attacker.registrar_agent.0);
        assert!(check(&s, &r, &s.certs.registrar.0).is_err());
    }

    #[test]
    fn rejects_agent_signed_data_for_another_pledge() {
        let s = setup();
        let pvr = signed_pvr_with(
            &s.certs.pledge,
            &s.certs.registrar.0,
            &s.certs.registrar_agent.1,
            "other",
        );
        assert!(check(&s, &rvr(&s, pvr), &s.certs.registrar.0).is_err());
    }

    #[test]
    fn rejects_signer_without_cmc_ra() {
        let s = setup();
        // The agent certificate is from the right domain but is no registrar: shown to the
        // pledge as "registrar" and used to sign the RVR, it must still be refused.
        let agent = &s.certs.registrar_agent.0;
        let pvr = signed_pvr_with(&s.certs.pledge, agent, &s.certs.registrar_agent.1, SERIAL);
        let r = rvr(&s, pvr);
        assert!(check_with_ca(&s, &r, agent, &s.certs.registrar_ca.0).is_err());
    }

    fn signed_rvr(s: &Setup) -> Vec<u8> {
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(
            &[
                s.certs.registrar.0.to_der().unwrap(),
                s.certs.registrar_ca.0.to_der().unwrap(),
            ],
            true,
        );
        Unsigned::new(rvr(s, signed_pvr(s, &s.certs.pledge)), header)
            .into_signeable_boxed(COSE.signature_type().get_sv().unwrap())
            .sign(
                s.certs.registrar.1.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap()
            .data()
    }

    #[tokio::test]
    async fn issuing_a_voucher_updates_the_audit_log() {
        use axum::{
            http::{
                header::{ACCEPT, CONTENT_TYPE},
                HeaderValue, StatusCode,
            },
            response::IntoResponse,
        };
        let s = setup();
        let state = ServerState {
            config: s.config.clone(),
            audit_log: Default::default(),
        };
        let mut headers = HeaderMap::new();
        let cose = HeaderValue::from_static(VoucherTokenType::COSE.as_content_type());
        headers.insert(ACCEPT, cose.clone());
        headers.insert(CONTENT_TYPE, cose);
        let rvr = Bytes::from(signed_rvr(&s));
        let auditlog = |state: ServerState, headers: HeaderMap| {
            let rvr = rvr.clone();
            async move {
                super::super::requestauditlog::handle_requestauditlog(State(state), headers, rvr)
                    .await
                    .into_response()
            }
        };

        // No voucher yet: the MASA knows no log for the device.
        let r = auditlog(state.clone(), headers.clone()).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        handle_requestvoucher(
            State(state.clone()),
            headers.clone(),
            Bytes::from(signed_rvr(&s)),
        )
        .await
        .unwrap();

        let r = auditlog(state.clone(), headers.clone()).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[CONTENT_TYPE], "application/json");
        let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let log: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(log["version"], 1);
        let events = log["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        let domain = domain_id(&s.certs.registrar_ca.0).unwrap();
        assert_eq!(
            events[0]["domainID"],
            openssl::base64::encode_block(&domain)
        );
        assert_eq!(events[0]["nonce"], openssl::base64::encode_block(NONCE));
        assert_eq!(events[0]["assertion"], "agent-proximity");
        assert!(chrono::DateTime::parse_from_rfc3339(events[0]["date"].as_str().unwrap()).is_ok());
    }

    async fn request(content_type: Option<&str>, accept: Option<&str>) -> ServerError {
        use axum::http::header::{ACCEPT, CONTENT_TYPE};
        let s = setup();
        let mut headers = HeaderMap::new();
        if let Some(content_type) = content_type {
            headers.insert(CONTENT_TYPE, content_type.parse().unwrap());
        }
        if let Some(accept) = accept {
            headers.insert(ACCEPT, accept.parse().unwrap());
        }
        let state = ServerState {
            config: s.config,
            audit_log: Default::default(),
        };
        handle_requestvoucher(State(state), headers, Bytes::from_static(b"\xa0"))
            .await
            .unwrap_err()
    }

    /// The RVR is parsed by its Content-Type (415 if unknown); Accept picks nothing else than
    /// that type (406), and its absence is no error.
    #[tokio::test]
    async fn media_types() {
        let cose = Some("application/voucher+cose");
        assert!(matches!(
            request(None, cose).await,
            ServerError::UnsupportedMediaType
        ));
        assert!(matches!(
            request(Some("application/jose+json"), cose).await,
            ServerError::UnsupportedMediaType
        ));
        assert!(matches!(
            request(cose, Some("application/voucher-jws+json")).await,
            ServerError::NotAcceptible
        ));
        for accept in [
            None,
            cose,
            Some("*/*"),
            Some("Application/Voucher+COSE;q=0.4"),
        ] {
            let e = request(Some("application/voucher+cose; x=y"), accept).await;
            assert!(
                !matches!(
                    e,
                    ServerError::NotAcceptible | ServerError::UnsupportedMediaType
                ),
                "{accept:?}: {e:?}"
            );
        }
    }

    /// RFC 8995 section 5.6 / BRSKI-PRM 7.3.1: an RVR that is not signed correctly is 403.
    #[tokio::test]
    async fn bad_rvr_signature_is_403() {
        use axum::http::header::CONTENT_TYPE;
        let s = setup();
        let mut header = HeaderSet::new();
        header.set_algorithm("ES256", true);
        header.set_x509_certificate_chain(&[s.certs.registrar.0.to_der().unwrap()], true);
        let rvr = Unsigned::new(rvr(&s, signed_pvr(&s, &s.certs.pledge)), header)
            .into_signeable_boxed(COSE.signature_type().get_sv().unwrap())
            .sign(
                // Signed with another key than the x5c names.
                s.attacker.registrar.1.private_key_to_pkcs8().unwrap(),
                BasicSigningContext::new(),
            )
            .unwrap()
            .data();
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/voucher+cose".parse().unwrap());
        let state = ServerState {
            config: s.config,
            audit_log: Default::default(),
        };
        let res =
            handle_requestvoucher(State(state.clone()), headers.clone(), rvr.clone().into()).await;
        assert!(matches!(res, Err(ServerError::Forbidden(_))), "{res:?}");
        // RFC 8995 section 5.8.1: the audit-log request is checked like the voucher request.
        let res = super::super::requestauditlog::handle_requestauditlog(
            State(state),
            headers,
            rvr.into(),
        )
        .await;
        assert!(matches!(res, Err(ServerError::Forbidden(_))), "{res:?}");
    }
}
