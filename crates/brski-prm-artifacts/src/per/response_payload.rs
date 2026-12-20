use ietf_voucher::{binary::Binary, pki::X509Req};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
pub struct PledgeEnrollRequest {
    #[serde(rename = "ietf-ztp-types")]
    pub csr: ResponsePayloadInner,
}

#[serde_as]
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
#[serde(rename_all = "kebab-case")]
pub struct ResponsePayloadInner {
    #[serde_as(as = "Binary")]
    pub p10_csr: X509Req,
}

impl PledgeEnrollRequest {
    pub fn new(csr: X509Req) -> Self {
        Self {
            csr: ResponsePayloadInner { p10_csr: csr },
        }
    }
}

impl TryFrom<Vec<u8>> for PledgeEnrollRequest {
    type Error = anyhow::Error;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let csr: X509Req = value.try_into()?;
        Ok(Self::new(csr))
    }
}
