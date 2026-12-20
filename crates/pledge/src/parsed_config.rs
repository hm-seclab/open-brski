use brski_prm_artifacts::pledge_info::PledgeInfo;
use cli::config::PledgeConfig;
use cli::config::PledgeDataFormat;
use common::error::AppError;
use openssl::{
    ec::{self},
    pkey::PKey,
    x509::X509,
};
use tracing::info;

#[derive(Clone)]
pub(crate) struct ParsedConfig {
    pub(crate) config: PledgeConfig,
    pub(crate) idevid_certificate: X509,
    pub(crate) idevid_privkey: Vec<u8>,
    pub(crate) vendor_ca_certificate: X509,
    pub(crate) pledge_info: PledgeInfo,
}

#[tracing::instrument]
fn get_pledge_info(format: PledgeDataFormat) -> PledgeInfo {
    let res = match format {
        PledgeDataFormat::Cbor => PledgeInfo::simple_cbor(),
        PledgeDataFormat::Json => PledgeInfo::simple_json(),
    };

    info!("Pledge info: {:?}", res);
    res
}

impl std::fmt::Debug for ParsedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The IDevID private key stays out of the log.
        f.debug_struct("ParsedConfig")
            .field("config", &self.config)
            .field("pledge_info", &self.pledge_info)
            .finish_non_exhaustive()
    }
}

pub(crate) fn parse_config(config: PledgeConfig) -> anyhow::Result<ParsedConfig, AppError> {
    info!("Parsing config");
    let unparsed_ee_key = std::fs::read(config.idevid_privkey.relative())?;
    let ee_key = ec::EcKey::private_key_from_pem(&unparsed_ee_key)?;
    let ee_key = PKey::from_ec_key(ee_key)?;
    let ee_key = ee_key.private_key_to_pkcs8()?;

    let unparsed_idevid_cert = std::fs::read(config.idevid_certificate.relative())?;
    let idevid_cert = X509::from_pem(&unparsed_idevid_cert)?;

    let unparsed_vendor_ca = std::fs::read(config.vendor_ca_certificate.relative())?;
    let vendor_ca_certificate = X509::from_pem(&unparsed_vendor_ca)?;
    let issues_idevid = |anchor: &X509, idevid: &X509| -> anyhow::Result<bool> {
        use pledge_lib::trust::{issues_idevid, parse};
        Ok(issues_idevid(
            &parse(anchor.to_der()?)?,
            &parse(idevid.to_der()?)?,
        ))
    };
    if issues_idevid(&vendor_ca_certificate, &idevid_cert)? {
        tracing::warn!(
            "vendor_ca_certificate also issued this pledge's IDevID. Use a CA that issues only \
             the MASA certificate: any other certificate of this CA without a subject \
             serialNumber can sign vouchers."
        );
    }
    let pledge_info = get_pledge_info(config.data_format);
    Ok(ParsedConfig {
        config,
        idevid_certificate: idevid_cert,
        idevid_privkey: ee_key,
        vendor_ca_certificate,
        pledge_info,
    })
}
