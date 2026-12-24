use serde::{Deserialize, Serialize};
use signeable_payload::SignatureType;

pub const JSON: &str = "application/json";

pub const CBOR: &str = "application/cbor";
pub const JWS_VOUCHER: &str = "application/voucher-jws+json";

/// COSE_Sign1-signed CBOR voucher or voucher-request: draft-ietf-anima-constrained-voucher-32
/// section 15.2 (IANA: provisional registration, CoAP Content-Format 836).
pub const COSE_VOUCHER: &str = "application/voucher+cose";

pub const JOSE: &str = "application/jose+json";

/// The other COSE-signed BRSKI-PRM artifacts (status, PER, wrapped CA certificates, agent-signed
/// data). BRSKI-PRM defines them only as JWS with application/jose+json; the COSE counterpart is
/// the generic application/cose of RFC 9052 section 2, with cose-type naming the COSE_Sign1.
pub const COSE: &str = "application/cose; cose-type=\"cose-sign1\"";

/// `type/subtype` of [`COSE`].
const COSE_ESSENCE: &str = "application/cose";

/// Not registered; earlier versions of this crate sent it. Accepted on input only.
const LEGACY_COSE: &str = "application/cose+cbor";

pub const PKCS7: &str = "application/pkcs7-mime";

/// Content-Type of the Enroll-Resp (BRSKI-PRM section 7.4, RFC 5273 section 3).
pub const PKCS7_CERTS_ONLY: &str = "application/pkcs7-mime; smime-type=certs-only";

/// The `type/subtype` of a media type in lower case, without parameters (RFC 9110 section
/// 8.3.1: type and subtype are case-insensitive). None of the artifact types here takes a
/// parameter that changes which artifact is meant.
pub fn essence(media_type: &str) -> String {
    media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DataInterchangeFormat {
    JSON,
    CBOR,
}

impl DataInterchangeFormat {
    pub fn as_content_type(&self) -> &'static str {
        match self {
            DataInterchangeFormat::JSON => JSON,
            DataInterchangeFormat::CBOR => CBOR,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TokenType {
    Voucher(VoucherTokenType),
    Plain(PlainTokenType),
}

impl TokenType {
    pub fn as_content_type(&self) -> &'static str {
        match self {
            TokenType::Voucher(v) => v.as_content_type(),
            TokenType::Plain(p) => p.as_content_type(),
        }
    }

    pub fn as_token_type(&self) -> String {
        match self {
            TokenType::Voucher(v) => v.as_token_type(),
            TokenType::Plain(p) => p.as_token_type(),
        }
    }

    pub fn signature_type(&self) -> SignatureType {
        match self {
            TokenType::Voucher(v) => v.signature_type(),
            TokenType::Plain(p) => p.signature_type(),
        }
    }

    /// `None` for media types this crate does not handle. The value usually comes from a
    /// request header, so this must not panic.
    pub fn from_content_type(content_type: &str) -> Option<Self> {
        match essence(content_type).as_str() {
            JWS_VOUCHER => Some(TokenType::Voucher(VoucherTokenType::JWS)),
            COSE_VOUCHER => Some(TokenType::Voucher(VoucherTokenType::COSE)),
            _ => PlainTokenType::from_content_type(content_type).map(TokenType::Plain),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Copy)]
pub enum VoucherTokenType {
    JWS,
    COSE,
}

impl VoucherTokenType {
    pub fn as_content_type(&self) -> &'static str {
        match self {
            VoucherTokenType::JWS => JWS_VOUCHER,
            VoucherTokenType::COSE => COSE_VOUCHER,
        }
    }

    pub fn as_token_type(&self) -> String {
        match self {
            VoucherTokenType::JWS => JWS_VOUCHER.replace("application/", ""),
            VoucherTokenType::COSE => COSE_VOUCHER.replace("application/", ""),
        }
    }

    pub fn signature_type(&self) -> SignatureType {
        match self {
            VoucherTokenType::JWS => SignatureType::JWS,
            VoucherTokenType::COSE => SignatureType::COSE,
        }
    }

    /// `None` for media types this crate does not handle. The value usually comes from a
    /// request header, so this must not panic.
    pub fn from_content_type(content_type: &str) -> Option<Self> {
        match essence(content_type).as_str() {
            JWS_VOUCHER => Some(VoucherTokenType::JWS),
            COSE_VOUCHER => Some(VoucherTokenType::COSE),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PlainTokenType {
    JOSE,
    COSE,
}

impl PlainTokenType {
    pub fn as_content_type(&self) -> &'static str {
        match self {
            PlainTokenType::JOSE => JOSE,
            PlainTokenType::COSE => COSE,
        }
    }

    pub fn as_token_type(&self) -> String {
        match self {
            PlainTokenType::JOSE => JSON.replace("application/", ""),
            PlainTokenType::COSE => "cose".to_string(),
        }
    }

    pub fn signature_type(&self) -> SignatureType {
        match self {
            PlainTokenType::JOSE => SignatureType::JWS,
            PlainTokenType::COSE => SignatureType::COSE,
        }
    }

    /// `None` for media types this crate does not handle. The value usually comes from a
    /// request header, so this must not panic.
    pub fn from_content_type(content_type: &str) -> Option<Self> {
        match essence(content_type).as_str() {
            JOSE => Some(PlainTokenType::JOSE),
            COSE_ESSENCE | LEGACY_COSE => Some(PlainTokenType::COSE),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_ignores_case_and_parameters() {
        for value in [
            "application/jose+json",
            "Application/JOSE+JSON",
            "application/jose+json; charset=utf-8",
            " application/jose+json ;foo=\"bar\"",
        ] {
            assert!(
                matches!(
                    PlainTokenType::from_content_type(value),
                    Some(PlainTokenType::JOSE)
                ),
                "{value}"
            );
        }
        assert!(matches!(
            VoucherTokenType::from_content_type("application/VOUCHER+cose; x=1"),
            Some(VoucherTokenType::COSE)
        ));
        for value in [
            COSE,
            "application/cose",
            "application/cose+cbor;a=b",
            "APPLICATION/COSE; cose-type=cose-sign1",
        ] {
            assert!(
                matches!(
                    TokenType::from_content_type(value),
                    Some(TokenType::Plain(PlainTokenType::COSE))
                ),
                "{value}"
            );
        }
    }

    /// The registered and draft-defined media types are emitted, never the legacy one.
    #[test]
    fn emitted_media_types() {
        assert_eq!(
            VoucherTokenType::COSE.as_content_type(),
            "application/voucher+cose"
        );
        assert_eq!(
            essence(PlainTokenType::COSE.as_content_type()),
            "application/cose"
        );
        assert!(PlainTokenType::COSE
            .as_content_type()
            .contains("cose-type=\"cose-sign1\""));
        assert!(VoucherTokenType::from_content_type("application/voucher-cose+cbor").is_none());
    }

    #[test]
    fn content_type_rejects_other_types() {
        assert!(PlainTokenType::from_content_type("application/jose").is_none());
        assert!(PlainTokenType::from_content_type("application/jose+jsonx").is_none());
        assert!(PlainTokenType::from_content_type("").is_none());
        assert!(VoucherTokenType::from_content_type("application/jose+json").is_none());
    }
}
