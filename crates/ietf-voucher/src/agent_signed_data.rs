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
    pub data: AgentData,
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
}
