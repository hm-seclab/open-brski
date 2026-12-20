use crate::util::parse_relative_path_buf;
use anyhow::anyhow;
use clap::Args;
use figment::value::magic::RelativePathBuf;
use serde::{Deserialize, Serialize};

use crate::validate::Validate;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct RegistrarConfig {
    /// IP address to listen on. Defaults to loopback; set "0.0.0.0" to serve other hosts.
    #[serde(default = "crate::util::default_bind_address")]
    pub bind_address: String,
    pub port: String,
    pub ca_certificate: RelativePathBuf,
    pub ca_key: RelativePathBuf,
    pub registrar_certificate: RelativePathBuf,
    pub registrar_key: RelativePathBuf,
    pub reg_agt_ee_cert: RelativePathBuf,
    /// Trust anchor for pledge IDevIDs: the manufacturer CA that issues them.
    pub idevid_ca_certificate: RelativePathBuf,
    /// HTTPS URL of the MASA.
    pub masa_url: String,
    /// Trust anchor for the MASA's TLS certificate.
    pub masa_ca_certificate: RelativePathBuf,
}

impl Default for RegistrarConfig {
    fn default() -> Self {
        Self {
            bind_address: crate::util::default_bind_address(),
            port: "3001".to_owned(),
            reg_agt_ee_cert: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar-agent/ee_certificate.cert",
            ),
            ca_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/certificate-authority/registrar-ca.cert",
            ),
            ca_key: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/certificate-authority/registrar-ca.key",
            ),
            registrar_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/signing-authority/registrar.cert",
            ),
            registrar_key: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/signing-authority/registrar.key",
            ),
            idevid_ca_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/idevid-ca.cert",
            ),
            masa_url: "https://localhost:3000".to_owned(),
            masa_ca_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/masa-ca.cert",
            ),
        }
    }
}

impl Validate for RegistrarConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.port.is_empty() {
            return Err(anyhow!("Port cannot be empty".to_owned()));
        }

        if !self.ca_certificate.relative().exists() {
            return Err(anyhow!("registrar: ca_certificate does not exist"));
        }

        if !self.ca_key.relative().exists() {
            return Err(anyhow!("registrar: ca_key does not exist"));
        }

        if !self.registrar_certificate.relative().exists() {
            return Err(anyhow!("registrar: registrar_certificate does not exist"));
        }

        if !self.registrar_key.relative().exists() {
            return Err(anyhow!("registrar: registrar_key does not exist"));
        }

        if !self.reg_agt_ee_cert.relative().exists() {
            return Err(anyhow!("registrar: reg_agt_ee_cert does not exist"));
        }

        if !self.masa_ca_certificate.relative().exists() {
            return Err(anyhow!("registrar: masa_ca_certificate does not exist"));
        }

        if !self.masa_url.starts_with("https://") {
            return Err(anyhow!("registrar: masa_url must be an https:// URL"));
        }

        if !self.idevid_ca_certificate.relative().exists() {
            return Err(anyhow!("idevid_ca_certificate does not exist".to_owned()));
        }
        Ok(())
    }
}

#[derive(Args, Serialize, Deserialize, Debug)]
pub struct NullableRegistrarConfig {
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
    pub ca_key: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masa_certificate: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masa_key: Option<RelativePathBuf>,
}
