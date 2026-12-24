use base64::prelude::*;
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    der::{asn1::ObjectIdentifier, Decode, Encode},
    signed_data::SignedData,
    x509_cert::Certificate,
};

use crate::error::BRSKIPRMError;

/// id-signedData (RFC 5652 section 5.1).
const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");

/// The Enroll-Response (BRSKI-PRM section 7.4.2): a certs-only CMC Simple PKI Response
/// (RFC 5272 section 4.1), a CMS SignedData without signers that carries the pledge EE
/// certificate. The registrar-agent must pass it on unchanged, so it is kept as the HTTP body.
///
/// The body is the base64 encoding of the DER. BRSKI-PRM defines this artifact "following EST
/// [RFC7030]", and EST sends the Simple PKI Response base64-encoded (RFC 7030 section 4.1.3 as
/// updated by RFC 8951 section 3.2.1, which also says receivers tolerate white space in it).
#[derive(Debug, Clone)]
pub struct RegistrarEnrollRequestResponse(pub Vec<u8>);

impl RegistrarEnrollRequestResponse {
    /// Wraps the DER of the pledge EE certificate.
    pub fn from_certificate(cert_der: &[u8]) -> Result<Self, BRSKIPRMError> {
        let cert = Certificate::from_der(cert_der).map_err(malformed)?;
        let der = ContentInfo::try_from(cert)
            .and_then(|content| content.to_der())
            .map_err(malformed)?;
        Ok(Self(BASE64_STANDARD.encode(der).into_bytes()))
    }

    /// The DER certificates the response carries, in their order.
    pub fn certificates(&self) -> Result<Vec<Vec<u8>>, BRSKIPRMError> {
        certificates(&self.0)
    }
}

/// The DER certificates in an Enroll-Response body. Accepts base64 (as sent here) and, for
/// senders that follow RFC 5273 instead of EST, plain DER.
pub fn certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, BRSKIPRMError> {
    // DER starts with a SEQUENCE tag; base64 of a ContentInfo never starts with that byte ('0').
    let der = if body.first() == Some(&0x30) {
        body.to_vec()
    } else {
        let text: Vec<u8> = body
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        BASE64_STANDARD.decode(text).map_err(malformed)?
    };

    let content = ContentInfo::from_der(&der).map_err(malformed)?;
    if content.content_type != ID_SIGNED_DATA {
        return Err(BRSKIPRMError::Malformed(
            "Enroll-Response is not a CMS SignedData".to_string(),
        ));
    }
    let signed: SignedData = content.content.decode_as().map_err(malformed)?;
    // RFC 5272 section 4.1: a Simple PKI Response has no signers and no content.
    if !signed.signer_infos.0.is_empty() || signed.encap_content_info.econtent.is_some() {
        return Err(BRSKIPRMError::Malformed(
            "Enroll-Response is not certs-only".to_string(),
        ));
    }

    let certs = signed
        .certificates
        .map(|set| set.0.into_vec())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Some(cert.to_der().map_err(malformed)),
            CertificateChoices::Other(_) => None,
        })
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(BRSKIPRMError::Malformed(
            "Enroll-Response carries no certificate".to_string(),
        ));
    }
    Ok(certs)
}

fn malformed(e: impl std::fmt::Display) -> BRSKIPRMError {
    BRSKIPRMError::Malformed(format!("Enroll-Response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert() -> Vec<u8> {
        example_certs::generate_certs().pledge.0.der().to_vec()
    }

    #[test]
    fn round_trip_base64() {
        let cert = cert();
        let response = RegistrarEnrollRequestResponse::from_certificate(&cert).unwrap();
        assert!(response.0.iter().all(|b| b.is_ascii()));
        assert_eq!(response.certificates().unwrap(), vec![cert]);
    }

    #[test]
    fn accepts_der_and_wrapped_base64() {
        let cert = cert();
        let base64 = RegistrarEnrollRequestResponse::from_certificate(&cert)
            .unwrap()
            .0;
        let der = BASE64_STANDARD.decode(&base64).unwrap();
        assert_eq!(certificates(&der).unwrap(), vec![cert.clone()]);

        let wrapped: Vec<u8> = base64
            .chunks(64)
            .flat_map(|line| line.iter().copied().chain(*b"\r\n"))
            .collect();
        assert_eq!(certificates(&wrapped).unwrap(), vec![cert]);
    }

    #[test]
    fn rejects_a_bare_certificate() {
        // The format registrar and agent used before: the certificate DER, not PKCS#7.
        assert!(certificates(&cert()).is_err());
        assert!(certificates(b"").is_err());
        assert!(certificates(b"not base64!").is_err());
    }
}
