use anyhow::anyhow;
use cli::config::RegistrarConfig;
use common::error::AppError;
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
    pub(crate) reg_agt_ee_cert: X509,
    pub(crate) idevid_ca_certificate: X509,
    /// TLS server towards the agent and client towards the MASA, with the registrar's EE
    /// certificate (BRSKI-PRM section 6.3).
    pub(crate) tls_server: Option<common::tls::ServerTls>,
    pub(crate) masa_client: reqwest::Client,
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
            .field("reg_agt_ee_cert", &self.reg_agt_ee_cert.subject_name())
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_config(config: RegistrarConfig) -> anyhow::Result<ParsedConfig, AppError> {
    let unparsed_reg_agt_ee_cert = std::fs::read(config.reg_agt_ee_cert.relative())?;
    let reg_agt_ee_cert = X509::from_pem(&unparsed_reg_agt_ee_cert)?;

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

    // The registrar trusts agent-signed-data only from this agent, so it must belong to the domain.
    common::pki::verify_chain(
        std::slice::from_ref(&ca_certificate),
        &[reg_agt_ee_cert.to_der()?],
    )
    .map_err(|e| anyhow!("Registrar-agent certificate is not issued by the registrar CA: {e}"))?;

    let identity = common::tls::Identity::from_pem_files(
        &config.registrar_certificate.relative(),
        &config.registrar_key.relative(),
    )?;
    let tls_server = common::tls::server_config(&identity, reg_agt_ee_cert.to_der()?.into())?;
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
        reg_agt_ee_cert,
        idevid_ca_certificate,
    })
}
