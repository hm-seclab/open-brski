use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

/// The YANG enumeration `assertion` of rfc8366bis. JSON uses the enum names (RFC 7951 section
/// 6.4), CBOR the integer values (RFC 9254 section 6.6, rfc8366bis-39 Table 2).
#[derive(Eq, PartialEq, Clone, Debug)]
pub enum Assertion {
    /// Indicates that the voucher has been issued after minimal verification of ownership or control.
    /// The issuance has been logged for detection of potential security issues (e.g., recipients of vouchers might verify for themselves that unexpected vouchers are not in the log).
    /// This is similar to unsecured trust-on-first-use principles but with the logging providing a basis for detecting unexpected events.
    Logged,

    /// Indicates that the ownership has been positively verified by the MASA (e.g., through sales channel integration).
    Verified,

    /// Indicates that the voucher has been issued after the MASA verified a proximity proof provided by the device and target domain.
    /// The issuance has been logged for detection of potential security issues.
    Proximity,

    /// Mostly identical to proximity, but indicates that the voucher has been issued after the MASA has verified a statement that a registrar agent has made contact with the device.
    AgentProximity,
}

impl Assertion {
    const ALL: [(Assertion, &'static str, u8); 4] = [
        (Assertion::Verified, "verified", 0),
        (Assertion::Logged, "logged", 1),
        (Assertion::Proximity, "proximity", 2),
        (Assertion::AgentProximity, "agent-proximity", 3),
    ];

    fn entry(&self) -> &'static (Assertion, &'static str, u8) {
        Self::ALL
            .iter()
            .find(|e| e.0 == *self)
            .expect("all variants listed")
    }

    pub fn name(&self) -> &'static str {
        self.entry().1
    }

    /// The enum value of the YANG module, used in CBOR.
    pub fn value(&self) -> u8 {
        self.entry().2
    }
}

impl Serialize for Assertion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.name())
        } else {
            serializer.serialize_u8(self.value())
        }
    }
}

impl<'de> Deserialize<'de> for Assertion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let found = if deserializer.is_human_readable() {
            let name = String::deserialize(deserializer)?;
            Self::ALL.iter().find(|e| e.1 == name)
        } else {
            let value = u64::deserialize(deserializer)?;
            Self::ALL.iter().find(|e| u64::from(e.2) == value)
        };
        found
            .map(|e| e.0.clone())
            .ok_or_else(|| D::Error::custom("unknown assertion"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_uses_enum_values() {
        for (assertion, _, value) in Assertion::ALL {
            let mut buf = vec![];
            ciborium::into_writer(&assertion, &mut buf).unwrap();
            assert_eq!(buf, [value], "{assertion:?}");
            assert_eq!(
                ciborium::from_reader::<Assertion, _>(&buf[..]).unwrap(),
                assertion
            );
        }
        assert!(ciborium::from_reader::<Assertion, _>(&[4u8][..]).is_err());
    }
}
