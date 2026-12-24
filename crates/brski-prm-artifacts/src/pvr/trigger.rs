use std::fmt;

use serde::{Deserialize, Serialize};

use ietf_voucher::agent_signed_data::AgentSignedData;

use ietf_voucher::{binary::Binary, pki::X509};
use serde_with::serde_as;
use signeable_payload::signeable::raw_signed::RawSigned;

/// The Pledge Voucher-Request Trigger (tPVR), draft-ietf-anima-brski-prm section 7.1.1.
/// Both members are binary: base64 strings in JSON, byte strings in CBOR.
#[serde_as]
#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct VoucherRequestTrigger {
    /// The registrar EE certificate (DER).
    #[serde_as(as = "Binary")]
    pub agent_provided_proximity_registrar_cert: X509,

    #[serde_as(as = "Binary")]
    pub agent_signed_data: RawSigned<AgentSignedData>,
}

impl fmt::Display for VoucherRequestTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Trigger: agent_provided_proximity_registrar_cert: {}, agent_signed_data: {:?}",
            self.agent_provided_proximity_registrar_cert, self.agent_signed_data
        )
    }
}
