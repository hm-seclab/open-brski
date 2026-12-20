use crate::{util::parse_relative_path_buf, validate::Validate};
use anyhow::anyhow;
use clap::Args;
use figment::value::magic::RelativePathBuf;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
// A misspelled key must not silently leave a security option at its default.
#[serde(deny_unknown_fields)]
pub struct PledgeConfig {
    /// IP address to listen on. Defaults to loopback; set "0.0.0.0" to serve other hosts.
    #[serde(default = "crate::util::default_bind_address")]
    pub bind_address: String,
    pub port: String,
    pub idev_id: String,
    pub idevid_certificate: RelativePathBuf,
    pub idevid_privkey: RelativePathBuf,
    /// The pledge's trust anchor for vouchers: the CA of the MASA certificate, or that
    /// certificate itself. Best a CA that issues nothing else, not the one of the IDevIDs.
    pub vendor_ca_certificate: RelativePathBuf,
    /// Format of the pledge's artifacts: "cbor" (COSE signatures) or "json" (JWS signatures).
    #[serde(default)]
    pub data_format: PledgeDataFormat,
    /// Advertise the pledge with DNS-SD over mDNS as `<idev_id>._brski-pledge._tcp.local`
    /// (BRSKI-PRM section 6.1.2). Only on the interface of `bind_address`, or on all interfaces
    /// if that is unspecified (`0.0.0.0`, `::`); on loopback the default bind address keeps the
    /// advertisement on this host.
    #[serde(default = "default_mdns_advertise")]
    pub mdns_advertise: bool,
}

fn default_mdns_advertise() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PledgeDataFormat {
    #[default]
    Cbor,
    Json,
}

impl Validate for PledgeConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.port.is_empty() {
            return Err(anyhow!("Port cannot be empty".to_owned()));
        }
        if self.idev_id.is_empty() {
            return Err(anyhow!("idev_id cannot be empty".to_owned()));
        }

        if !self.idevid_certificate.relative().exists() {
            return Err(anyhow!("idevid_certificate does not exist".to_owned()));
        }

        if !self.idevid_privkey.relative().exists() {
            return Err(anyhow!("idevid_privkey does not exist".to_owned()));
        }

        if !self.vendor_ca_certificate.relative().exists() {
            return Err(anyhow!("vendor_ca_certificate does not exist".to_owned()));
        }

        if self.mdns_advertise {
            common::discovery::check_instance_name(&self.idev_id)
                .map_err(|e| anyhow!("pledge: idev_id cannot be advertised over mDNS: {e}"))?;
        }
        Ok(())
    }
}

impl Default for PledgeConfig {
    fn default() -> Self {
        Self {
            bind_address: crate::util::default_bind_address(),
            port: "3002".to_owned(),
            idev_id: "example-pledge-id".to_owned(),
            idevid_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/pledge/idevid_certificate.pem",
            ),
            idevid_privkey: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar-agent/idevid_privkey.key",
            ),
            vendor_ca_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/pledge/masa-ca.cert",
            ),
            data_format: PledgeDataFormat::default(),
            mdns_advertise: default_mdns_advertise(),
        }
    }
}

#[derive(Args, Serialize, Deserialize, Debug)]
pub struct NullablePledgeConfig {
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idev_id: Option<String>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idevid_certificate: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idevid_privkey: Option<RelativePathBuf>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mdns_advertise: Option<bool>,
}
