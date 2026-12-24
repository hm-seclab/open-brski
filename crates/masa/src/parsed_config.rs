use cli::config::MasaConfig;
use common::error::AppError;
use openssl::{
    ec::{self},
    pkey::PKey,
    x509::X509,
};

#[derive(Clone)]
pub(crate) struct ParsedConfig {
    pub(crate) ca_certificate: X509,
    pub(crate) masa_certificate: X509,
    pub(crate) masa_key: Vec<u8>,
    /// TLS server with the MASA certificate; only the configured registrars may connect.
    pub(crate) tls_server: Option<common::tls::ServerTls>,
}

impl std::fmt::Debug for ParsedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private key stays out of the log.
        f.debug_struct("ParsedConfig")
            .field("ca_certificate", &self.ca_certificate.subject_name())
            .field("masa_certificate", &self.masa_certificate.subject_name())
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_config(config: MasaConfig) -> anyhow::Result<ParsedConfig, AppError> {
    let unparsed_ca_cert = std::fs::read(config.ca_certificate.relative())?;
    let ca_certificate = X509::from_pem(&unparsed_ca_cert)?;

    let unparsed_masa_cert = std::fs::read(config.masa_certificate.relative())?;
    let masa_certificate = X509::from_pem(&unparsed_masa_cert)?;

    let unparsed_masa_key = std::fs::read(config.masa_key.relative())?;
    let masa_key = ec::EcKey::private_key_from_pem(&unparsed_masa_key)?;
    let masa_key_pkcs8 = PKey::from_ec_key(masa_key)?.private_key_to_pkcs8()?;

    let identity = common::tls::Identity::from_pem_files(
        &config.masa_certificate.relative(),
        &config.masa_key.relative(),
    )?;
    let mut registrars = Vec::new();
    for path in
        std::iter::once(&config.registrar_ee_certificate).chain(&config.registrar_ee_certificates)
    {
        registrars.push(
            X509::from_pem(&std::fs::read(path.relative())?)?
                .to_der()?
                .into(),
        );
    }
    let tls_server = common::tls::server_config(&identity, registrars)?;

    Ok(ParsedConfig {
        tls_server: Some(tls_server),
        ca_certificate,
        masa_certificate,
        masa_key: masa_key_pkcs8,
    })
}
