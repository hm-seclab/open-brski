use ciborium::Value;
use coset::RegisteredLabel;

use crate::header::HeaderSet;

use super::alg::{match_algorithm_from_str, match_cose_algorithm};

/// RFC 9360 section 2, "COSE Header Parameters" registry.
pub(crate) const X5BAG: i64 = coset::iana::HeaderParameter::X5Bag as i64;
pub(crate) const X5CHAIN: i64 = coset::iana::HeaderParameter::X5Chain as i64;
const X5T: i64 = coset::iana::HeaderParameter::X5T as i64;
const X5U: i64 = coset::iana::HeaderParameter::X5U as i64;
/// SHA-1 in the "COSE Algorithms" registry; the JWS x5t is a SHA-1 thumbprint.
const SHA1: i64 = coset::iana::Algorithm::SHA_1 as i64;

impl From<HeaderSet> for (coset::Header, coset::Header) {
    fn from(value: HeaderSet) -> Self {
        into_coset_header(value)
    }
}

/// RFC 9360 section 2: one certificate is a byte string, several are an array of them.
fn certificates_value(certs: &[Vec<u8>]) -> Value {
    match certs {
        [single] => Value::Bytes(single.clone()),
        _ => Value::Array(certs.iter().map(|c| Value::Bytes(c.clone())).collect()),
    }
}

/// Inverse of [`certificates_value`]. `None` for anything else, so a malformed header is dropped
/// entirely and verification fails for lack of certificates.
fn certificates_from(value: &Value) -> Option<Vec<Vec<u8>>> {
    match value {
        Value::Bytes(single) => Some(vec![single.clone()]),
        Value::Array(certs) if !certs.is_empty() => certs
            .iter()
            .map(|c| match c {
                Value::Bytes(c) => Some(c.clone()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

fn into_coset_header(header: HeaderSet) -> (coset::Header, coset::Header) {
    let mut unprotected = coset::HeaderBuilder::new();
    let mut protected = coset::HeaderBuilder::new();
    let is_protected = |key: &str| header.claims_set(true).contains_key(key);

    // An algorithm COSE has no mapping for is skipped, so signing or verifying fails later.
    if let Some(alg) = header.algorithm().and_then(match_algorithm_from_str) {
        if is_protected("alg") {
            protected = protected.algorithm(alg);
        } else {
            unprotected = unprotected.algorithm(alg);
        }
    }

    // RFC 9052 section 3.1: the content type of the payload, not of the COSE object.
    if let Some(cty) = header.content_type() {
        if is_protected("cty") {
            protected = protected.content_type(cty.to_string());
        } else {
            unprotected = unprotected.content_type(cty.to_string());
        }
    }

    if let Some(kid) = header.key_id() {
        if is_protected("kid") {
            protected = protected.key_id(kid.bytes().collect());
        } else {
            unprotected = unprotected.key_id(kid.bytes().collect());
        }
    }

    let mut values: Vec<(&str, i64, Value)> = Vec::new();
    if let Some(x5u) = header.x509_url() {
        values.push(("x5u", X5U, Value::Text(x5u.to_string())));
    }
    if let Some(x5c) = header.x509_certificate_chain() {
        values.push(("x5c", X5CHAIN, certificates_value(&x5c)));
    }
    if let Some(x5bag) = header.x509_certificate_bag() {
        values.push(("x5bag", X5BAG, certificates_value(&x5bag)));
    }
    // RFC 9360 section 2: COSE_CertHash, an array of hash algorithm and hash value.
    if let Some(x5t) = header.x509_certificate_sha1_thumbprint() {
        values.push((
            "x5t",
            X5T,
            Value::Array(vec![Value::Integer(SHA1.into()), Value::Bytes(x5t)]),
        ));
    }
    for (key, label, value) in values {
        if is_protected(key) {
            protected = protected.value(label, value);
        } else {
            unprotected = unprotected.value(label, value);
        }
    }

    (unprotected.build(), protected.build())
}

impl From<(coset::Header, coset::Header)> for HeaderSet {
    fn from(value: (coset::Header, coset::Header)) -> Self {
        let mut set = Self::new();
        into_header_set(value.0, &mut set, false);
        into_header_set(value.1, &mut set, true);
        set
    }
}

/// Copies the headers this crate understands. The header comes from untrusted input, so values
/// it can not represent are skipped rather than treated as bugs.
fn into_header_set(header: coset::Header, header_set: &mut HeaderSet, protection: bool) {
    if let Some(matched) = header.alg.and_then(match_cose_algorithm) {
        header_set.set_algorithm(matched.to_string(), protection)
    }

    if let Some(RegisteredLabel::Text(cty)) = header.content_type {
        header_set.set_content_type(cty, protection);
    }

    if let Ok(kid) = String::from_utf8(header.key_id) {
        if !kid.is_empty() {
            header_set.set_key_id(kid, protection);
        }
    }

    let find = |label: i64| {
        header
            .rest
            .iter()
            .find(|(key, _)| key == &coset::Label::Int(label))
            .map(|(_, value)| value)
    };

    if let Some(Value::Text(x5u)) = find(X5U) {
        header_set.set_x509_url(x5u, protection);
    }

    if let Some(x5c) = find(X5CHAIN).and_then(certificates_from) {
        header_set.set_x509_certificate_chain(&x5c, protection);
    }

    if let Some(x5bag) = find(X5BAG).and_then(certificates_from) {
        header_set.set_x509_certificate_bag(&x5bag, protection);
    }

    if let Some(Value::Array(x5t)) = find(X5T) {
        if let [Value::Integer(alg), Value::Bytes(hash)] = x5t.as_slice() {
            if i128::from(*alg) == i128::from(SHA1) {
                header_set.set_x509_certificate_sha1_thumbprint(hash.clone(), protection);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(set: HeaderSet) -> (coset::Header, coset::Header, HeaderSet) {
        let (unprotected, protected): (coset::Header, coset::Header) = set.into();
        let back: HeaderSet = (unprotected.clone(), protected.clone()).into();
        (unprotected, protected, back)
    }

    #[test]
    fn single_certificate_is_a_byte_string() {
        let mut set = HeaderSet::new();
        set.set_x509_certificate_chain(&[vec![1, 2]], true);
        let (_, protected, back) = roundtrip(set);
        assert_eq!(
            protected.rest,
            vec![(coset::Label::Int(33), Value::Bytes(vec![1, 2]))]
        );
        assert_eq!(back.x509_certificate_chain(), Some(vec![vec![1, 2]]));
    }

    #[test]
    fn bag_and_chain_keep_their_bucket() {
        let mut set = HeaderSet::new();
        set.set_x509_certificate_chain(&[vec![1], vec![2]], true);
        set.set_x509_certificate_bag(&[vec![3], vec![4]], false);
        let (unprotected, protected, back) = roundtrip(set);
        assert_eq!(
            protected.rest,
            vec![(
                coset::Label::Int(33),
                Value::Array(vec![Value::Bytes(vec![1]), Value::Bytes(vec![2])])
            )]
        );
        assert_eq!(
            unprotected.rest,
            vec![(
                coset::Label::Int(32),
                Value::Array(vec![Value::Bytes(vec![3]), Value::Bytes(vec![4])])
            )]
        );
        assert!(back.claims_set(true).contains_key("x5c"));
        assert!(back.claims_set(false).contains_key("x5bag"));
    }

    #[test]
    fn x5t_is_a_cert_hash() {
        let mut set = HeaderSet::new();
        set.set_x509_certificate_sha1_thumbprint([7u8; 20], true);
        let (_, protected, back) = roundtrip(set);
        assert_eq!(
            protected.rest,
            vec![(
                coset::Label::Int(34),
                Value::Array(vec![
                    Value::Integer((-14).into()),
                    Value::Bytes(vec![7; 20])
                ])
            )]
        );
        assert_eq!(back.x509_certificate_sha1_thumbprint(), Some(vec![7; 20]));
    }

    #[test]
    fn malformed_certificates_are_dropped() {
        for bad in [
            Value::Array(vec![]),
            Value::Array(vec![Value::Text("x".into())]),
            Value::Text("x".into()),
        ] {
            let header = coset::HeaderBuilder::new().value(33, bad).build();
            let set: HeaderSet = (coset::Header::default(), header).into();
            assert_eq!(set.x509_certificate_chain(), None);
        }
    }
}
