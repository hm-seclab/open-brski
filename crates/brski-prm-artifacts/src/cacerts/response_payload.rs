use std::fmt;

use ietf_voucher::{binary::Binary, pki::X509};
use serde::{
    de::{SeqAccess, Visitor},
    ser::SerializeSeq,
    Deserialize, Deserializer, Serialize, Serializer,
};
use serde_with::{
    de::DeserializeAsWrap, ser::SerializeAsWrap, serde_as, DeserializeAs, SerializeAs,
};

/// The CA certificates (caCerts) payload, draft-ietf-anima-brski-prm section 7.5.2.1.
#[serde_as]
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
pub struct CaCerts {
    #[serde_as(as = "X5Bag")]
    pub x5bag: Vec<X509>,
}

/// `"x5bag": bytes / [2* bytes]` (RFC 9360 section 2): a single certificate is a bare binary
/// value, several are an array of them.
struct X5Bag;

impl SerializeAs<Vec<X509>> for X5Bag {
    fn serialize_as<S: Serializer>(certs: &Vec<X509>, serializer: S) -> Result<S::Ok, S::Error> {
        if let [cert] = certs.as_slice() {
            return Binary::serialize_as(cert, serializer);
        }
        let mut seq = serializer.serialize_seq(Some(certs.len()))?;
        for cert in certs {
            seq.serialize_element(&SerializeAsWrap::<X509, Binary>::new(cert))?;
        }
        seq.end()
    }
}

impl<'de> DeserializeAs<'de, Vec<X509>> for X5Bag {
    fn deserialize_as<D: Deserializer<'de>>(deserializer: D) -> Result<Vec<X509>, D::Error> {
        struct BagVisitor;

        impl<'de> Visitor<'de> for BagVisitor {
            type Value = Vec<X509>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a certificate or an array of certificates")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let de = serde::de::value::StrDeserializer::<E>::new(v);
                Ok(vec![Binary::deserialize_as(de)?])
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let cert = X509::try_from(v.to_vec()).map_err(E::custom)?;
                Ok(vec![cert])
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut certs = vec![];
                while let Some(cert) = seq.next_element::<DeserializeAsWrap<X509, Binary>>()? {
                    certs.push(cert.into_inner());
                }
                Ok(certs)
            }
        }

        deserializer.deserialize_any(BagVisitor)
    }
}
