use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct AgentData {
    /// A value indicating the date this voucher was created.
    /// This node is primarily for human consumption and auditing.
    pub created_on: DateTime<Utc>,

    /// The serial-number of the hardware.
    /// When processing a voucher, a pledge MUST ensure that its serial-number matches this value.
    /// If no match occurs, then the pledge MUST NOT process this voucher.";
    pub serial_number: String,
}

/// The JSON Agent-Signed Data of BRSKI-PRM (draft-ietf-anima-brski-prm section 7.1.1.1.1):
/// a flat object with `created-on` and `serial-number`, without a module-qualified wrapper.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(transparent)]
pub struct AgentSignedData {
    #[serde(deserialize_with = "flat_or_wrapped")]
    pub data: AgentData,
}

/// The examples in draft-ietf-anima-brski-prm-23 Appendix A (Figures 53 and 54) wrap the
/// agent-signed data in "ietf-voucher-request-prm:agent-signed-data", while the normative CDDL
/// (section 7.1.1.1.1, Figure 9) defines a flat object. The wrapped form is accepted on input
/// for interoperability with implementations that follow the examples, and never emitted.
fn flat_or_wrapped<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<AgentData, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Flat(AgentData),
        Wrapped {
            #[serde(rename = "ietf-voucher-request-prm:agent-signed-data")]
            data: AgentData,
        },
    }
    Ok(match Repr::deserialize(deserializer)? {
        Repr::Flat(data) | Repr::Wrapped { data } => data,
    })
}

impl AgentSignedData {
    pub fn new(created_on: DateTime<Utc>, serial_number: String) -> Self {
        Self {
            data: AgentData {
                created_on,
                serial_number,
            },
        }
    }
}

#[cfg(all(test, feature = "json"))]
mod tests {
    use super::*;

    /// PRM 7.1.1.1.1, Figure 9/10: a flat object, no module-qualified wrapper.
    #[test]
    fn json_agent_signed_data_is_flat() {
        let created_on = "2021-04-16T00:00:01Z".parse().unwrap();
        let asd = AgentSignedData::new(created_on, "vendor-pledge4711".to_string());
        let expected = serde_json::json!({
            "created-on": "2021-04-16T00:00:01Z",
            "serial-number": "vendor-pledge4711"
        });
        assert_eq!(serde_json::to_value(&asd).unwrap(), expected);
        assert_eq!(
            serde_json::from_value::<AgentSignedData>(expected).unwrap(),
            asd
        );
    }

    /// The wrapped form of the brski-prm-23 Appendix A examples parses, but is never written.
    #[test]
    fn wrapped_agent_signed_data_is_accepted_on_input() {
        let wrapped = serde_json::json!({
            "ietf-voucher-request-prm:agent-signed-data": {
                "created-on": "2022-09-22T05:43:50.125Z",
                "serial-number": "0123456789"
            }
        });
        let asd = serde_json::from_value::<AgentSignedData>(wrapped).unwrap();
        assert_eq!(asd.data.serial_number, "0123456789");
        let out = serde_json::to_value(&asd).unwrap();
        assert!(out
            .get("ietf-voucher-request-prm:agent-signed-data")
            .is_none());
        assert_eq!(out["serial-number"], "0123456789");
        // Anything else is still refused.
        let other = serde_json::json!({"other:agent-signed-data": {"serial-number": "1"}});
        assert!(serde_json::from_value::<AgentSignedData>(other).is_err());
    }
}
