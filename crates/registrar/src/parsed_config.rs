use anyhow::anyhow;
use cli::config::RegistrarConfig;
use common::error::AppError;

use crate::masa_url::MasaPolicy;
use openssl::{
    ec::{self},
    pkey::PKey,
    x509::X509,
};

#[derive(Clone)]
pub(crate) struct ParsedConfig {
    pub(crate) config: RegistrarConfig,
    pub(crate) ca_certificate: X509,
    pub(crate) ca_key: Vec<u8>,
    pub(crate) registrar_certificate: X509,
    pub(crate) registrar_key: Vec<u8>,
    /// The registrar-agents this registrar works with (BRSKI-PRM section 6.3): `reg_agt_ee_cert`
    /// first, then `reg_agt_ee_certs`. All issued by the domain CA, with distinct SKIs.
    pub(crate) reg_agt_ee_certs: Vec<X509>,
    pub(crate) idevid_ca_certificate: X509,
    /// TLS server towards the agent and client towards the MASA, with the registrar's EE
    /// certificate (BRSKI-PRM section 6.3).
    pub(crate) tls_server: Option<common::tls::ServerTls>,
    pub(crate) masa_client: reqwest::Client,
    /// Which MASA to contact for a pledge.
    pub(crate) masa: MasaPolicy,
}

impl std::fmt::Debug for ParsedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Private keys stay out of the log.
        f.debug_struct("ParsedConfig")
            .field("config", &self.config)
            .field(
                "registrar_certificate",
                &self.registrar_certificate.subject_name(),
            )
            .field(
                "reg_agt_ee_certs",
                &self
                    .reg_agt_ee_certs
                    .iter()
                    .map(|c| c.subject_name())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_config(config: RegistrarConfig) -> anyhow::Result<ParsedConfig, AppError> {
    let mut reg_agt_ee_certs = Vec::new();
    for path in std::iter::once(&config.reg_agt_ee_cert).chain(&config.reg_agt_ee_certs) {
        let path = path.relative();
        let cert = X509::from_pem(&std::fs::read(&path)?)
            .map_err(|e| anyhow!("Can not parse {}: {e}", path.display()))?;
        reg_agt_ee_certs.push(cert);
    }

    let unparsed_ca_cert = std::fs::read(config.ca_certificate.relative())?;
    let ca_certificate = X509::from_pem(&unparsed_ca_cert)?;

    if ca_certificate.subject_key_id().is_none() {
        return Err(anyhow!(
            "RegAgt EE Certificate missing critical attribute SubjectKeyIdentifier"
        )
        .into());
    }

    let unparsed_ca_key = std::fs::read(config.ca_key.relative())?;
    let ca_key = ec::EcKey::private_key_from_pem(&unparsed_ca_key)?;
    let ca_key_pkcs8 = PKey::from_ec_key(ca_key.clone())?.private_key_to_pkcs8()?;

    let unparsed_registrar_cert = std::fs::read(config.registrar_certificate.relative())?;
    let registrar_certificate = X509::from_pem(&unparsed_registrar_cert)?;

    let unparsed_registrar_key = std::fs::read(config.registrar_key.relative())?;
    let registrar_key = ec::EcKey::private_key_from_pem(&unparsed_registrar_key)?;
    let registrar_key_pkcs8 = PKey::from_ec_key(registrar_key.clone())?.private_key_to_pkcs8()?;

    // This registrar certificate must be signed by the CA certificate
    let ca_pkey = PKey::from_ec_key(ca_key.clone())?;
    if !registrar_certificate.verify(&ca_pkey)? {
        return Err(anyhow!("Registrar certificate is not issued by the registrar CA").into());
    }

    let unparsed_idevid_ca = std::fs::read(config.idevid_ca_certificate.relative())?;
    let idevid_ca_certificate = X509::from_pem(&unparsed_idevid_ca)?;

    check_agent_certs(&ca_certificate, &reg_agt_ee_certs)?;

    let identity = common::tls::Identity::from_pem_files(
        &config.registrar_certificate.relative(),
        &config.registrar_key.relative(),
    )?;
    let agent_ders = reg_agt_ee_certs
        .iter()
        .map(|c| c.to_der().map(Into::into))
        .collect::<Result<Vec<_>, _>>()?;
    let tls_server = common::tls::server_config(&identity, agent_ders)?;
    let masa = MasaPolicy::from_config(&config)?;
    let masa_roots =
        common::tls::certificates_from_pem_file(&config.masa_ca_certificate.relative())?;
    let masa_client = common::tls::http_client(&masa_roots, &identity)?;

    Ok(ParsedConfig {
        config,
        tls_server: Some(tls_server),
        masa_client,
        ca_certificate,
        ca_key: ca_key_pkcs8,
        registrar_certificate,
        registrar_key: registrar_key_pkcs8,
        reg_agt_ee_certs,
        idevid_ca_certificate,
        masa,
    })
}

/// The registrar trusts agent-signed-data only from these agents, so each must belong to the
/// domain, and each needs its own SubjectKeyIdentifier: the agent-signed-data names its signer
/// by it (BRSKI-PRM sections 7.1.1.1.2 and 7.3).
pub(crate) fn check_agent_certs(ca_certificate: &X509, agents: &[X509]) -> anyhow::Result<()> {
    let mut skis = std::collections::HashSet::new();
    for agent in agents {
        let name = format!("{:?}", agent.subject_name());
        common::pki::verify_chain(std::slice::from_ref(ca_certificate), &[agent.to_der()?])
            .map_err(|e| {
                anyhow!("Registrar-agent certificate {name} is not issued by the registrar CA: {e}")
            })?;
        let ski = agent.subject_key_id().ok_or_else(|| {
            anyhow!("Registrar-agent certificate {name} has no SubjectKeyIdentifier")
        })?;
        if !skis.insert(ski.as_slice().to_vec()) {
            return Err(anyhow!(
                "Two registrar-agent certificates share the SubjectKeyIdentifier of {name}"
            ));
        }
    }
    Ok(())
}
