use crate::{error::BRSKIPRMError, token_type::VoucherTokenType};

use ietf_voucher::{pki::X509, VoucherRequest};
use signeable_payload::signeable::unsigned::Unsigned;

#[derive(Debug, Clone)]
pub struct RegistrarVoucherRequestResponse {
    payload: VoucherRequest,
    registrar_ldevid_certs: Vec<X509>,
    pledge_certs: Vec<Vec<u8>>,
    signature_type: VoucherTokenType,
}

impl TryFrom<RegistrarVoucherRequestResponse> for Unsigned<VoucherRequest> {
    type Error = BRSKIPRMError;

    fn try_from(value: RegistrarVoucherRequestResponse) -> Result<Self, Self::Error> {
        if value.payload.details.created_on.is_none() {
            return Err(BRSKIPRMError::Malformed(
                "Missing created_on field in RVR".to_string(),
            ));
        }

        if value.payload.details.agent_sign_cert.is_none() {
            return Err(BRSKIPRMError::Malformed(
                "Missing agent_sign_cert field in RVR".to_string(),
            ));
        }

        if value.payload.details.serial_number.is_empty() {
            return Err(BRSKIPRMError::Malformed(
                "Missing serial number in RVR".to_string(),
            ));
        }

        if matches!(
            value.payload.details.assertion,
            Some(ietf_voucher::assertion::Assertion::AgentProximity)
        ) && value.payload.details.agent_sign_cert.is_none()
        {
            return Err(BRSKIPRMError::Malformed(
                "Missing agent_sign_cert field in RVR while assertion is agent-proximity"
                    .to_string(),
            ));
        }

        let mut header_set = signeable_payload::header::HeaderSet::new();
        match value.signature_type {
            VoucherTokenType::JWS => {
                header_set.set_x509_certificate_chain(&value.registrar_ldevid_certs, true)
            }
            // draft-ietf-anima-constrained-voucher-32 section 9.2.1: an unprotected x5bag with
            // the registrar's chain and the certificates the pledge identified itself with.
            VoucherTokenType::COSE => {
                let bag: Vec<&[u8]> = value
                    .registrar_ldevid_certs
                    .iter()
                    .map(AsRef::as_ref)
                    .chain(value.pledge_certs.iter().map(Vec::as_slice))
                    .collect();
                header_set.set_x509_certificate_bag(&bag, false)
            }
        }
        header_set.set_algorithm(
            signeable_payload::algorithm::Algorithm::ES256.to_string(),
            true,
        );
        // draft-ietf-anima-jws-voucher section 3.2: typ belongs in the protected header.
        header_set.set_token_type(value.signature_type.as_token_type(), true);

        Ok(Unsigned::new(value.payload, header_set)
            .with_content_type(value.signature_type.as_content_type()))
    }
}

impl RegistrarVoucherRequestResponse {
    pub fn new(
        payload: VoucherRequest,
        registrar_ldevid_certs: impl IntoIterator<Item = impl Into<X509>>,
        signature_type: VoucherTokenType,
    ) -> Self {
        Self {
            payload,
            registrar_ldevid_certs: registrar_ldevid_certs.into_iter().map(Into::into).collect(),
            pledge_certs: Vec::new(),
            signature_type,
        }
    }

    /// The pledge's certificate chain, from the PVR. A COSE RVR carries it next to the
    /// registrar's chain in its x5bag (draft-ietf-anima-constrained-voucher-32 section 9.2.1);
    /// a JWS RVR does not use it.
    pub fn with_pledge_certs(mut self, certs: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Self {
        self.pledge_certs = certs.into_iter().map(|c| c.as_ref().to_vec()).collect();
        self
    }
}
