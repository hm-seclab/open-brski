//! YANG-CBOR encoding (RFC 9254) of the voucher and voucher-request containers.
//!
//! In CBOR the containers are keyed by SID instead of by name: the top-level key is the
//! absolute SID of the container, each leaf inside it is keyed by the delta between its SID and
//! the container's SID (RFC 9254 section 3.2). The SID values are those of
//! draft-ietf-anima-rfc8366bis-39 sections 8.5 and 9.4, which that document declares normative.
//!
//! Encoding always uses SIDs, as draft-ietf-anima-constrained-voucher-32 section 12.1
//! recommends for pledges and MASAs. Decoding accepts SIDs, names or both mixed, as
//! section 15.2.2 of that draft requires for application/voucher+cose: delta SIDs, absolute SIDs
//! (tag 47, RFC 9254 section 3.2) and names (unqualified, or qualified with the own module).

use std::collections::BTreeMap;

use ciborium::value::Value;

/// SID assignments of one YANG container.
pub(crate) struct Container {
    /// Module-qualified name, the JSON/CBOR name of the container.
    pub(crate) name: &'static str,
    pub(crate) sid: u64,
    /// Leaf name and absolute SID. Leaves the structs do not model are listed too; they are
    /// decoded to their names and then ignored by serde, as in JSON.
    pub(crate) leaves: &'static [(&'static str, u64)],
}

/// draft-ietf-anima-rfc8366bis-39 section 8.5.
pub(crate) const VOUCHER: Container = Container {
    name: "ietf-voucher:voucher",
    sid: 2451,
    leaves: &[
        ("assertion", 2452),
        ("created-on", 2453),
        ("domain-cert-revocation-checks", 2454),
        ("expires-on", 2455),
        ("idevid-issuer", 2456),
        ("last-renewal-date", 2457),
        ("nonce", 2458),
        ("pinned-domain-cert", 2459),
        ("pinned-domain-pubk", 2460),
        ("pinned-domain-pubk-sha256", 2461),
        ("serial-number", 2462),
        ("additional-configuration-url", 2463),
        ("est-domain", 2464),
        ("manufacturer-proprietary", 2465),
        ("extensions", 2466),
    ],
};

/// draft-ietf-anima-rfc8366bis-39 section 9.4. It includes the BRSKI-PRM leaves
/// agent-provided-proximity-registrar-cert, agent-sign-cert and agent-signed-data.
pub(crate) const VOUCHER_REQUEST: Container = Container {
    name: "ietf-voucher-request:voucher",
    sid: 2501,
    leaves: &[
        ("assertion", 2502),
        ("created-on", 2503),
        ("domain-cert-revocation-checks", 2504),
        ("expires-on", 2505),
        ("idevid-issuer", 2506),
        ("last-renewal-date", 2507),
        ("nonce", 2508),
        ("pinned-domain-cert", 2509),
        ("prior-signed-voucher-request", 2510),
        ("proximity-registrar-cert", 2511),
        ("proximity-registrar-pubk-sha256", 2512),
        ("proximity-registrar-pubk", 2513),
        ("serial-number", 2514),
        ("agent-provided-proximity-registrar-cert", 2515),
        ("agent-sign-cert", 2516),
        ("agent-signed-data", 2517),
        ("pinned-domain-pubk", 2518),
        ("pinned-domain-pubk-sha256", 2519),
        ("additional-configuration-url", 2520),
        ("est-domain", 2521),
        ("extensions", 2522),
        ("manufacturer-proprietary", 2523),
    ],
};

/// RFC 9254 section 3.2: tag for an absolute SID where a delta is expected.
const ABSOLUTE_SID: u64 = 47;

impl Container {
    fn sid_of(&self, name: &str) -> Option<u64> {
        self.leaves.iter().find(|(n, _)| *n == name).map(|l| l.1)
    }

    fn name_of(&self, sid: u64) -> Option<&'static str> {
        self.leaves.iter().find(|(_, s)| *s == sid).map(|l| l.0)
    }

    /// The module prefix of qualified leaf names, e.g. `ietf-voucher:`.
    fn prefix(&self) -> &'static str {
        let end = self.name.find(':').map(|i| i + 1).unwrap_or(0);
        &self.name[..end]
    }

    /// Turns the name-keyed map serde produces for the container's leaves into the SID form:
    /// `{ container-SID: { delta: value, ... } }`, keys in ascending order (RFC 8949 section
    /// 4.2.1 order for small integers).
    pub(crate) fn encode(&self, leaves: Value) -> Result<Value, String> {
        let Value::Map(entries) = leaves else {
            return Err(format!("{} must be a map", self.name));
        };
        let mut sorted = BTreeMap::new();
        for (key, value) in entries {
            let name = key.as_text().ok_or("leaf names must be text")?;
            let sid = self
                .sid_of(name)
                .ok_or_else(|| format!("no SID for leaf {name}"))?;
            sorted.insert(sid - self.sid, value);
        }
        let inner = sorted
            .into_iter()
            .map(|(delta, value)| (Value::Integer(delta.into()), value))
            .collect();
        Ok(Value::Map(vec![(
            Value::Integer(self.sid.into()),
            Value::Map(inner),
        )]))
    }

    /// Accepts the container in SID, name or mixed form and returns its leaves as a name-keyed
    /// map for serde. Unknown SIDs are dropped and unknown names passed on, so that serde ignores
    /// both like unknown members in JSON.
    pub(crate) fn decode(&self, value: Value) -> Result<Value, String> {
        let Value::Map(mut top) = value else {
            return Err("voucher data must be a map".to_string());
        };
        if top.len() != 1 {
            return Err(format!("expected exactly one member {}", self.name));
        }
        let (key, inner) = top.remove(0);
        let matches = match &key {
            Value::Text(name) => name == self.name,
            Value::Tag(ABSOLUTE_SID, sid) => as_u64(sid) == Some(self.sid),
            other => as_u64(other) == Some(self.sid),
        };
        if !matches {
            return Err(format!("expected member {} (SID {})", self.name, self.sid));
        }
        let Value::Map(entries) = inner else {
            return Err(format!("{} must be a map", self.name));
        };

        let mut seen = Vec::with_capacity(entries.len());
        let mut out = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            let name = match &key {
                Value::Text(name) => {
                    let name = name.strip_prefix(self.prefix()).unwrap_or(name);
                    match self.leaves.iter().find(|(n, _)| *n == name) {
                        Some((known, _)) => *known,
                        // Unknown names are left to serde, which ignores them as in JSON.
                        None => {
                            out.push((Value::Text(name.to_string()), value));
                            continue;
                        }
                    }
                }
                Value::Tag(ABSOLUTE_SID, sid) => {
                    let sid = as_u64(sid).ok_or("absolute SID must be an unsigned integer")?;
                    match self.name_of(sid) {
                        Some(name) => name,
                        None => continue,
                    }
                }
                Value::Integer(delta) => {
                    let sid = i128::from(*delta) + i128::from(self.sid);
                    match u64::try_from(sid).ok().and_then(|sid| self.name_of(sid)) {
                        Some(name) => name,
                        None => continue,
                    }
                }
                _ => return Err("leaf keys must be SIDs or names".to_string()),
            };
            if seen.contains(&name) {
                return Err(format!("leaf {name} occurs twice"));
            }
            seen.push(name);
            out.push((Value::Text(name.to_string()), normalize(name, value)));
        }
        Ok(Value::Map(out))
    }
}

/// BRSKI-PRM section 7.3.4.1 refines the binary leaf agent-sign-cert as an array of
/// certificates. CBOR keeps that array; a single byte string as in the YANG module is read as an
/// array of one.
fn normalize(name: &str, value: Value) -> Value {
    match (name, value) {
        ("agent-sign-cert", Value::Bytes(cert)) => Value::Array(vec![Value::Bytes(cert)]),
        (_, value) => value,
    }
}

fn as_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Integer(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

/// Serializes `details` as the container: by name in human-readable formats (JSON, RFC 7951),
/// SID-keyed otherwise (CBOR, RFC 9254).
pub(crate) fn serialize<S: serde::Serializer, T: serde::Serialize>(
    container: &Container,
    details: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::{ser::Error, ser::SerializeMap, Serialize};
    if serializer.is_human_readable() {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(container.name, details)?;
        map.end()
    } else {
        let leaves = Value::serialized(details).map_err(S::Error::custom)?;
        container
            .encode(leaves)
            .map_err(S::Error::custom)?
            .serialize(serializer)
    }
}

/// The CBOR counterpart of [`serialize`]: reads the container in any form [`Container::decode`]
/// accepts.
pub(crate) fn deserialize_cbor<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(
    container: &Container,
    deserializer: D,
) -> Result<T, D::Error> {
    use serde::{de::Error, Deserialize};
    let value = Value::deserialize(deserializer)?;
    container
        .decode(value)
        .map_err(D::Error::custom)?
        .deserialized()
        .map_err(D::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(v: i64) -> Value {
        Value::Integer(v.into())
    }

    #[test]
    fn sids_are_unique_and_follow_the_container() {
        for c in [&VOUCHER, &VOUCHER_REQUEST] {
            let mut sids: Vec<u64> = c.leaves.iter().map(|l| l.1).collect();
            sids.sort();
            sids.dedup();
            assert_eq!(sids.len(), c.leaves.len());
            assert_eq!(sids.first(), Some(&(c.sid + 1)));
            assert_eq!(sids.last(), Some(&(c.sid + c.leaves.len() as u64)));
        }
    }

    #[test]
    fn encode_uses_sorted_deltas() {
        let names = Value::Map(vec![
            (Value::Text("serial-number".into()), Value::Text("A".into())),
            (Value::Text("assertion".into()), int(2)),
        ]);
        let encoded = VOUCHER.encode(names).unwrap();
        assert_eq!(
            encoded,
            Value::Map(vec![(
                int(2451),
                Value::Map(vec![(int(1), int(2)), (int(11), Value::Text("A".into()))])
            )])
        );
    }

    #[test]
    fn decode_accepts_mixed_forms() {
        let mixed = Value::Map(vec![(
            Value::Tag(47, Box::new(int(2501))),
            Value::Map(vec![
                (int(1), int(3)),
                (Value::Tag(47, Box::new(int(2514))), Value::Text("A".into())),
                (
                    Value::Text("ietf-voucher-request:nonce".into()),
                    Value::Bytes(vec![1]),
                ),
                (int(15), Value::Bytes(vec![9])),
                // extensions: known SID the struct does not model; unknown SID 9999
                (int(21), Value::Map(vec![])),
                (int(9999 - 2501), Value::Null),
            ]),
        )]);
        let decoded = VOUCHER_REQUEST.decode(mixed).unwrap();
        assert_eq!(
            decoded,
            Value::Map(vec![
                (Value::Text("assertion".into()), int(3)),
                (Value::Text("serial-number".into()), Value::Text("A".into())),
                (Value::Text("nonce".into()), Value::Bytes(vec![1])),
                (
                    Value::Text("agent-sign-cert".into()),
                    Value::Array(vec![Value::Bytes(vec![9])])
                ),
                (Value::Text("extensions".into()), Value::Map(vec![])),
            ])
        );
    }

    #[test]
    fn decode_rejects_duplicates_and_wrong_container() {
        let dup = Value::Map(vec![(
            int(2451),
            Value::Map(vec![
                (int(11), Value::Text("A".into())),
                (Value::Text("serial-number".into()), Value::Text("B".into())),
            ]),
        )]);
        assert!(VOUCHER.decode(dup).is_err());
        let other = Value::Map(vec![(int(2501), Value::Map(vec![]))]);
        assert!(VOUCHER.decode(other).is_err());
        let two = Value::Map(vec![
            (int(2451), Value::Map(vec![])),
            (int(2501), Value::Map(vec![])),
        ]);
        assert!(VOUCHER.decode(two).is_err());
    }
}
