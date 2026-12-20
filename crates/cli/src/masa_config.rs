use crate::util::parse_relative_path_buf;
use anyhow::anyhow;
use clap::Args;
use figment::value::magic::RelativePathBuf;
use serde::{Deserialize, Serialize};

use crate::validate::Validate;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
// A misspelled key must not silently leave a security option at its default.
#[serde(deny_unknown_fields)]
pub struct MasaConfig {
    /// IP address to listen on. Defaults to loopback; set "0.0.0.0" to serve other hosts.
    #[serde(default = "crate::util::default_bind_address")]
    pub bind_address: String,
    pub port: String,
    pub ca_certificate: RelativePathBuf,
    pub masa_certificate: RelativePathBuf,
    pub masa_key: RelativePathBuf,
    /// Registrar EE certificate: the only TLS clients the MASA accepts are this one and those in
    /// `registrar_ee_certificates`.
    pub registrar_ee_certificate: RelativePathBuf,
    /// Further registrar EE certificates, accepted like `registrar_ee_certificate`.
    #[serde(default)]
    pub registrar_ee_certificates: Vec<RelativePathBuf>,
}
impl Validate for MasaConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.port.is_empty() {
            return Err(anyhow!("Port cannot be empty".to_owned()));
        }

        if !self.ca_certificate.relative().exists() {
            return Err(anyhow!("masa: ca_certificate does not exist"));
        }

        if !self.masa_certificate.relative().exists() {
            return Err(anyhow!("masa: masa_certificate does not exist"));
        }

        if !self.masa_key.relative().exists() {
            return Err(anyhow!("masa: masa_key does not exist"));
        }
        if !self.registrar_ee_certificate.relative().exists() {
            return Err(anyhow!("masa: registrar_ee_certificate does not exist"));
        }
        if self
            .registrar_ee_certificates
            .iter()
            .any(|c| !c.relative().exists())
        {
            return Err(anyhow!(
                "masa: an entry of registrar_ee_certificates does not exist"
            ));
        }
        Ok(())
    }
}

impl Default for MasaConfig {
    fn default() -> Self {
        Self {
            bind_address: crate::util::default_bind_address(),
            port: "3000".to_owned(),
            ca_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/masa/certificate-authority/vendor-ca.cert",
            ),
            masa_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/masa/signing-authority/vendor.cert",
            ),
            masa_key: RelativePathBuf::from(
                "/etc/open-brski/conf/masa/signing-authority/vendor.key",
            ),
            registrar_ee_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/signing-authority/registrar.cert",
            ),
            registrar_ee_certificates: Vec::new(),
        }
    }
}

#[derive(Args, Serialize, Deserialize, Debug)]
pub struct NullableMasaConfig {
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masa_certificate: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masa_key: Option<RelativePathBuf>,
}
