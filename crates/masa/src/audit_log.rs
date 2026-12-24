//! The MASA audit-log (RFC 8995 sections 5.6 and 5.8.1): one entry per issued voucher.
//!
//! The log is kept in memory only: it starts empty on every start of the MASA and is lost when
//! it stops. A production MASA needs persistent storage here.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

use brski_prm_artifacts::ietf_voucher::assertion::Assertion;
use chrono::{DateTime, Utc};
use serde::Serialize;

/// Beyond this many entries per device the oldest go and are counted as "arbitrary".
const MAX_EVENTS_PER_DEVICE: usize = 1024;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub(crate) struct Event {
    pub(crate) date: String,
    /// Base64 of the domainID (RFC 8995 section 5.8.2).
    #[serde(rename = "domainID")]
    pub(crate) domain_id: String,
    /// Base64 of the voucher nonce, null for a nonceless voucher.
    pub(crate) nonce: Option<String>,
    pub(crate) assertion: Assertion,
}

#[derive(Serialize, Default, Debug)]
struct Truncation {
    #[serde(skip_serializing_if = "is_zero")]
    arbitrary: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// The audit-log response (RFC 8995 section 5.8.1, Figure 17).
#[derive(Serialize, Debug)]
pub(crate) struct AuditLogResponse {
    version: u32,
    events: Vec<Event>,
    truncation: Truncation,
}

#[derive(Default)]
struct DeviceLog {
    events: VecDeque<Event>,
    dropped: u64,
}

#[derive(Default)]
pub(crate) struct AuditLog {
    devices: Mutex<HashMap<String, DeviceLog>>,
}

fn base64(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
}

impl AuditLog {
    /// Records that a voucher for `serial` was issued.
    pub(crate) fn record(
        &self,
        serial: &str,
        domain_id: &[u8],
        nonce: Option<&[u8]>,
        assertion: Assertion,
        date: DateTime<Utc>,
    ) {
        let event = Event {
            date: date.to_rfc3339(),
            domain_id: base64(domain_id),
            nonce: nonce.map(base64),
            assertion,
        };
        let mut devices = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let log = devices.entry(serial.to_string()).or_default();
        // The same voucher request again gives the same voucher again, not a new event: a
        // registrar replaying its request must not push other domains out of the log.
        let same_voucher = |e: &Event| {
            e.nonce.is_some()
                && e.nonce == event.nonce
                && e.domain_id == event.domain_id
                && e.assertion == event.assertion
        };
        if log.events.iter().any(same_voucher) {
            return;
        }
        log.events.push_back(event);
        if log.events.len() > MAX_EVENTS_PER_DEVICE {
            log.events.pop_front();
            log.dropped += 1;
        }
    }

    /// The log for `serial`, if `domain_id` was ever an owner of it (RFC 8995 section 5.8:
    /// otherwise the MASA answers 404).
    pub(crate) fn response(&self, serial: &str, domain_id: &[u8]) -> Option<AuditLogResponse> {
        let devices = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let log = devices.get(serial)?;
        let domain_id = base64(domain_id);
        if !log.events.iter().any(|e| e.domain_id == domain_id) {
            return None;
        }
        Some(AuditLogResponse {
            version: 1,
            events: log.events.iter().cloned().collect(),
            truncation: Truncation {
                arbitrary: log.dropped,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_owners_and_in_the_rfc_format() {
        let log = AuditLog::default();
        let date = "2026-12-20T10:00:00Z".parse().unwrap();
        log.record("SN1", b"dom", Some(b"42"), Assertion::AgentProximity, date);
        log.record("SN1", b"other", None, Assertion::AgentProximity, date);

        assert!(log.response("SN2", b"dom").is_none());
        assert!(log.response("SN1", b"never-owner").is_none());

        let json = serde_json::to_value(log.response("SN1", b"dom").unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "version": 1,
                "events": [
                    {"date": "2026-12-20T10:00:00+00:00", "domainID": "ZG9t",
                     "nonce": "NDI=", "assertion": "agent-proximity"},
                    {"date": "2026-12-20T10:00:00+00:00", "domainID": "b3RoZXI=",
                     "nonce": null, "assertion": "agent-proximity"}
                ],
                "truncation": {}
            })
        );
    }

    #[test]
    fn repeated_voucher_is_one_event() {
        let log = AuditLog::default();
        let date = "2026-12-20T10:00:00Z".parse().unwrap();
        log.record(
            "SN1",
            b"victim",
            Some(b"1"),
            Assertion::AgentProximity,
            date,
        );
        for _ in 0..MAX_EVENTS_PER_DEVICE + 3 {
            log.record("SN1", b"dom", Some(b"42"), Assertion::AgentProximity, date);
        }
        log.record("SN1", b"dom", Some(b"43"), Assertion::AgentProximity, date);
        let r = log.response("SN1", b"victim").unwrap();
        assert_eq!(r.events.len(), 3);
        assert_eq!(r.truncation.arbitrary, 0);
    }

    #[test]
    fn counts_dropped_entries_as_arbitrary_truncation() {
        let log = AuditLog::default();
        for _ in 0..MAX_EVENTS_PER_DEVICE + 3 {
            log.record("SN1", b"dom", None, Assertion::AgentProximity, Utc::now());
        }
        let r = log.response("SN1", b"dom").unwrap();
        assert_eq!(r.events.len(), MAX_EVENTS_PER_DEVICE);
        assert_eq!(r.truncation.arbitrary, 3);
    }
}
