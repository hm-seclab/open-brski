//! Query Pledge Status, BRSKI-PRM section 7.11.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Which status the Registrar-Agent asks for (Figure 45, `$status-type`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum StatusType {
    Bootstrap,
    Operation,
}

/// The Status Trigger (tStatus) the Registrar-Agent sends to the pledge (Figure 45).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct PledgeStatusQuery {
    pub version: u32,
    pub serial_number: String,
    pub created_on: DateTime<Utc>,
    pub status_type: StatusType,
}

/// The `pbs-details` values (section 7.11.2.1). They are cumulative: both enroll values imply a
/// successful voucher exchange.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BootstrapStatus {
    #[default]
    FactoryDefault,
    VoucherSuccess,
    VoucherError,
    EnrollSuccess,
    EnrollError,
}

impl BootstrapStatus {
    /// Whether this status reports success, for the `status` member of the pStatus.
    pub fn is_success(self) -> bool {
        !matches!(self, Self::VoucherError | Self::EnrollError)
    }

    /// A human-readable message for the `reason` member.
    pub fn reason(self) -> &'static str {
        match self {
            Self::FactoryDefault => "Pledge has not been bootstrapped.",
            Self::VoucherSuccess => "Pledge processed the voucher exchange successfully.",
            Self::VoucherError => "Pledge voucher processing terminated with error.",
            Self::EnrollSuccess => "Pledge processed the enrollment exchange successfully.",
            Self::EnrollError => "Pledge enrollment-response processing terminated with error.",
        }
    }
}

/// The `pos-details` values (section 7.11.2.1).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum OperationStatus {
    ConnectSuccess,
    ConnectError,
}

/// The reason-context of a pStatus carries `pbs-details` for status-type bootstrap and
/// `pos-details` for status-type operation.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct StatusContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pbs_details: Option<BootstrapStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pos_details: Option<OperationStatus>,
}

/// The Pledge Status (pStatus) the pledge answers with (Figure 49).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct PledgeStatus {
    pub version: u32,
    pub status: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub reason_context: StatusContext,
}

impl PledgeStatus {
    /// The pStatus for status-type bootstrap.
    pub fn bootstrap(status: BootstrapStatus) -> Self {
        Self {
            version: 1,
            status: status.is_success(),
            reason: Some(status.reason().to_string()),
            reason_context: StatusContext {
                pbs_details: Some(status),
                pos_details: None,
            },
        }
    }
}
