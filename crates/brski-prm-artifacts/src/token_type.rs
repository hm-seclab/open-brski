use serde::{Deserialize, Serialize};
use signeable_payload::SignatureType;

pub const JSON: &str = "application/json";

pub const CBOR: &str = "application/cbor";
pub const JWS_VOUCHER: &str = "application/voucher-jws+json";

pub const COSE_VOUCHER: &str = "application/voucher+cose";

pub const JOSE: &str = "application/jose+json";

pub const COSE: &str = "application/cose+cbor";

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
            JOSE => Some(TokenType::Plain(PlainTokenType::JOSE)),
            COSE => Some(TokenType::Plain(PlainTokenType::COSE)),
            _ => None,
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
            PlainTokenType::COSE => COSE.replace("application/", ""),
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
            COSE => Some(PlainTokenType::COSE),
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
        assert!(matches!(
            TokenType::from_content_type("application/cose+cbor;a=b"),
            Some(TokenType::Plain(PlainTokenType::COSE))
        ));
    }

    #[test]
    fn content_type_rejects_other_types() {
        assert!(PlainTokenType::from_content_type("application/jose").is_none());
        assert!(PlainTokenType::from_content_type("application/jose+jsonx").is_none());
        assert!(PlainTokenType::from_content_type("").is_none());
        assert!(VoucherTokenType::from_content_type("application/jose+json").is_none());
    }
}
