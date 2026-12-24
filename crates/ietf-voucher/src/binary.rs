//! Encoding of YANG `binary` leaves.
//!
//! RFC 7951 section 6.6 encodes a binary value in JSON as a base64 string (RFC 4648 section 4,
//! standard alphabet with padding). CBOR has a native byte string for it (RFC 9254 section
//! 6.6), so there the value stays raw bytes. [`Binary`] picks the form from
//! `is_human_readable`, which is true for serde_json and false for ciborium.

use base64::{
    alphabet,
    engine::{general_purpose::STANDARD, DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use serde::{de::Error, Deserialize, Deserializer, Serializer};
use serde_with::{Bytes, DeserializeAs, SerializeAs};

/// Accepts base64 with or without padding, so peers that drop it still parse.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// `serde_as` adapter for a YANG `binary` leaf: base64 string in JSON, byte string in CBOR.
pub struct Binary;

impl<T: AsRef<[u8]>> SerializeAs<T> for Binary {
    fn serialize_as<S: Serializer>(source: &T, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&STANDARD.encode(source.as_ref()))
        } else {
            serializer.serialize_bytes(source.as_ref())
        }
    }
}

impl<'de, T: TryFrom<Vec<u8>>> DeserializeAs<'de, T> for Binary {
    fn deserialize_as<D: Deserializer<'de>>(deserializer: D) -> Result<T, D::Error> {
        let bytes = if deserializer.is_human_readable() {
            let encoded = String::deserialize(deserializer)?;
            LENIENT.decode(encoded).map_err(D::Error::custom)?
        } else {
            <Bytes as DeserializeAs<Vec<u8>>>::deserialize_as(deserializer)?
        };
        T::try_from(bytes).map_err(|_| D::Error::custom("invalid value for a binary leaf"))
    }
}
