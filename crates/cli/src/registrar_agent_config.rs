use crate::{pledge_config::PledgeDataFormat, util::parse_relative_path_buf, validate::Validate};
use anyhow::anyhow;
use clap::Args;
use figment::value::magic::RelativePathBuf;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
// A misspelled key must not silently leave a security option at its default.
#[serde(deny_unknown_fields)]
pub struct RegistrarAgentConfig {
    /// IP address to listen on. Defaults to loopback; set "0.0.0.0" to serve other hosts.
    #[serde(default = "crate::util::default_bind_address")]
    pub bind_address: String,
    pub port: String,
    /// Serial numbers of the pledges to bootstrap. With `autodiscover`, only discovered pledges
    /// with one of these serials are used; an empty list accepts every discovered pledge.
    pub bootstrap_serials: Vec<String>,
    /// Discover pledges with DNS-SD over mDNS (`_brski-pledge._tcp.local`, BRSKI-PRM section
    /// 6.1.2). If nothing is found, the agent falls back to `pledge_url`.
    pub autodiscover: bool,
    /// How long one mDNS browse for pledges runs at most, in milliseconds.
    #[serde(default = "default_autodiscover_timeout_ms")]
    pub autodiscover_timeout_ms: u64,
    /// Upper bound of pledges one browse returns; anyone on the link can advertise.
    #[serde(default = "default_autodiscover_max_pledges")]
    pub autodiscover_max_pledges: usize,
    pub autodiscover_registrar: bool,
    pub ee_certificate: RelativePathBuf,
    pub ee_key: RelativePathBuf,
    /// The registrar's EE certificate. The agent shows it to the pledge as
    /// agent-provided-proximity-registrar-cert (BRSKI-PRM section 7.1).
    pub registrar_certificate: RelativePathBuf,
    /// The domain CA: trust anchor for the registrar's TLS certificate and issuer of the agent's
    /// and the registrar's certificates.
    pub registrar_ca_certificate: RelativePathBuf,
    /// HTTPS URL of the registrar. The agent authenticates with ee_certificate and trusts
    /// registrar_certificate (the registrar's CA) as anchor.
    pub registrar_url: String,
    /// The pledge's URL. BRSKI-PRM reaches pledges without TLS; their artifacts are signed.
    #[serde(default = "default_pledge_url")]
    pub pledge_url: String,
    /// The pledge's format if it cannot tell: pledges without the open-brski extension
    /// /.well-known/brski/dif answer 404 there. Defaults to "json", the BRSKI-PRM default.
    #[serde(default = "default_pledge_data_format")]
    pub pledge_data_format: PledgeDataFormat,
}

fn default_pledge_url() -> String {
    "http://localhost:3002".to_owned()
}

fn default_pledge_data_format() -> PledgeDataFormat {
    PledgeDataFormat::Json
}

fn default_autodiscover_timeout_ms() -> u64 {
    3000
}

fn default_autodiscover_max_pledges() -> usize {
    16
}

/// Limits for the discovery options, so a configuration cannot make a browse unbounded. The
/// browse is part of an /init request, which ends after 30 seconds, bootstrapping included.
const AUTODISCOVER_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 100..=10_000;
const AUTODISCOVER_MAX_PLEDGES: std::ops::RangeInclusive<usize> = 1..=1024;

impl Default for RegistrarAgentConfig {
    fn default() -> Self {
        Self {
            bind_address: crate::util::default_bind_address(),
            port: "3003".to_owned(),
            bootstrap_serials: vec![],
            autodiscover: false,
            autodiscover_timeout_ms: default_autodiscover_timeout_ms(),
            autodiscover_max_pledges: default_autodiscover_max_pledges(),
            ee_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar-agent/ee_certificate.pem",
            ),
            ee_key: RelativePathBuf::from("/etc/open-brski/conf/registrar-agent/ee_privkey.key"),
            autodiscover_registrar: false,
            registrar_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/ee_certificate.pem",
            ),
            registrar_ca_certificate: RelativePathBuf::from(
                "/etc/open-brski/conf/registrar/ca_certificate.pem",
            ),
            registrar_url: "https://localhost:3001".to_owned(),
            pledge_url: default_pledge_url(),
            pledge_data_format: default_pledge_data_format(),
        }
    }
}

impl Validate for RegistrarAgentConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.port.is_empty() {
            return Err(anyhow!("registrar-agent: Port cannot be empty".to_owned()));
        }

        if !self.ee_certificate.relative().exists() {
            return Err(anyhow!(
                "registrar-agent: ee_certificate is empty or not exist".to_owned()
            ));
        }
        if !self.ee_key.relative().exists() {
            return Err(anyhow!(
                "registrar-agent: ee_privkey is empty or does not exist".to_owned()
            ));
        }

        if !self.autodiscover_registrar && !self.registrar_certificate.relative().exists() {
            return Err(anyhow!("registrar-agent: You need to either set autodiscover_registrar or provide the registrar's ee certificate".to_owned()));
        }

        if !self.registrar_ca_certificate.relative().exists() {
            return Err(anyhow!(
                "registrar-agent: registrar_ca_certificate does not exist"
            ));
        }

        if !self.registrar_url.starts_with("https://") {
            return Err(anyhow!(
                "registrar-agent: registrar_url must be an https:// URL"
            ));
        }

        if self.autodiscover_registrar {
            return Err(anyhow!(
                "registrar-agent: autodiscover_registrar is not implemented yet".to_owned()
            ));
        }

        if !AUTODISCOVER_TIMEOUT_MS.contains(&self.autodiscover_timeout_ms) {
            return Err(anyhow!(
                "registrar-agent: autodiscover_timeout_ms must be within {AUTODISCOVER_TIMEOUT_MS:?}"
            ));
        }

        if !AUTODISCOVER_MAX_PLEDGES.contains(&self.autodiscover_max_pledges) {
            return Err(anyhow!(
                "registrar-agent: autodiscover_max_pledges must be within {AUTODISCOVER_MAX_PLEDGES:?}"
            ));
        }

        if self.autodiscover {
            for serial in &self.bootstrap_serials {
                common::discovery::check_instance_name(serial).map_err(|e| {
                    anyhow!(
                        "registrar-agent: bootstrap_serials cannot be discovered over mDNS: {e}"
                    )
                })?;
            }
        }

        Ok(())
    }
}

#[derive(Args, Serialize, Deserialize, Debug)]
pub struct NullableRegistrarAgentConfig {
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_serials: Option<Vec<String>>,
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autodiscover: Option<bool>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autodiscover_timeout_ms: Option<u64>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autodiscover_max_pledges: Option<usize>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autodiscover_registrar: Option<bool>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ee_certificate: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ee_key: Option<RelativePathBuf>,
    #[arg(long)]
    #[clap(value_parser = parse_relative_path_buf)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registrar_certificate: Option<RelativePathBuf>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registrar_url: Option<String>,
}
