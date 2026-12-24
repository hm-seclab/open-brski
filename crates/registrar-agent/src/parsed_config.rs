use anyhow::anyhow;
use cli::config::RegistrarAgentConfig;
use common::error::AppError;
use openssl::{
    ec::{self},
    pkey::PKey,
    x509::X509,
};

#[derive(Clone)]
pub struct ParsedConfig {
    pub config: RegistrarAgentConfig,
    pub ee_certificate: X509,
    pub ee_key: Vec<u8>,
    pub registrar_certificate: X509,
    /// mTLS client for the registrar: trusts only the registrar CA, authenticates with the
    /// agent's EE certificate.
    pub registrar_client: reqwest::Client,
    /// Plain HTTP client for pledges (BRSKI-PRM: their artifacts are signed, not the transport).
    pub pledge_client: reqwest::Client,
}

impl std::fmt::Debug for ParsedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private key stays out of the log.
        f.debug_struct("ParsedConfig")
            .field("config", &self.config)
            .field("ee_certificate", &self.ee_certificate.subject_name())
            .field(
                "registrar_certificate",
                &self.registrar_certificate.subject_name(),
            )
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_config(config: RegistrarAgentConfig) -> anyhow::Result<ParsedConfig, AppError> {
    let unparsed_ee_cert = std::fs::read(config.ee_certificate.relative())?;
    let ee_cert = X509::from_pem(&unparsed_ee_cert)?;

    if ee_cert.subject_key_id().is_none() {
        return Err(anyhow!(
            "RegAgt EE Certificate missing critical attribute SubjectKeyIdentifier"
        )
        .into());
    }

    let unparsed_ee_key = std::fs::read(config.ee_key.relative())?;
    let ee_key = ec::EcKey::private_key_from_pem(&unparsed_ee_key)?;
    let ee_key_pkcs8 = PKey::from_ec_key(ee_key)?.private_key_to_pkcs8()?;

    let unparsed_reg_cert = std::fs::read(config.registrar_certificate.relative())?;
    let registrar_cert = X509::from_pem(&unparsed_reg_cert)?;

    let unparsed_ca = std::fs::read(config.registrar_ca_certificate.relative())?;
    let registrar_ca = X509::from_pem(&unparsed_ca)?;

    // Both the agent's and the registrar's certificate belong to the domain of this CA.
    for (name, cert) in [
        ("registrar-agent", &ee_cert),
        ("registrar", &registrar_cert),
    ] {
        common::pki::verify_chain(std::slice::from_ref(&registrar_ca), &[cert.to_der()?])
            .map_err(|e| anyhow!("{name} certificate is not issued by the registrar CA: {e}"))?;
    }

    let identity = common::tls::Identity::from_pem_files(
        &config.ee_certificate.relative(),
        &config.ee_key.relative(),
    )?;
    let roots =
        common::tls::certificates_from_pem_file(&config.registrar_ca_certificate.relative())?;
    let registrar_client = common::tls::http_client(&roots, &identity)?;
    let pledge_client = common::tls::plain_http_client()?;

    Ok(ParsedConfig {
        registrar_client,
        pledge_client,
        config,
        ee_certificate: ee_cert,
        ee_key: ee_key_pkcs8,
        registrar_certificate: registrar_cert,
    })
}
