//! The registrar's check of the MASA audit-log (RFC 8995 sections 5.8.1 and 5.8.3, BRSKI-PRM
//! section 7.9).
//!
//! Minimal policy: the log must record the voucher just received, i.e. an entry with this
//! domain's domainID and the PVR's nonce. Entries of other domains, nonceless entries and
//! truncation are only logged as warnings; what to do with them is local policy.

use common::server_error::ServerError;
use serde_json::Value;
use tracing::{event, Level};

fn decode(v: &Value) -> Option<Vec<u8>> {
    openssl::base64::decode_block(v.as_str()?).ok()
}

/// Checks the audit-log `body` after a voucher for this domain (`domain_id`) and `nonce`.
pub(crate) fn check_audit_log(
    body: &[u8],
    domain_id: &[u8],
    nonce: Option<&[u8]>,
) -> Result<(), ServerError> {
    let malformed = || ServerError::BadResponse("MASA audit-log is malformed".to_string());
    let log: Value = serde_json::from_slice(body).map_err(|_| malformed())?;
    let events = log["events"].as_array().ok_or_else(malformed)?;
    if log["version"].as_u64().is_some_and(|v| v > 1) {
        event!(
            Level::WARN,
            "MASA audit-log has a newer version; only version 1 fields are checked"
        );
    }

    let ours = |e: &Value| decode(&e["domainID"]).as_deref() == Some(domain_id);
    let nonce_of = |e: &Value| match &e["nonce"] {
        Value::Null => Some(None),
        n => decode(n).map(Some),
    };
    let expected = Some(nonce.map(<[u8]>::to_vec));
    if !events.iter().any(|e| ours(e) && nonce_of(e) == expected) {
        return Err(ServerError::BadResponse(
            "MASA audit-log does not record the voucher it issued to this domain".to_string(),
        ));
    }

    let foreign = events.iter().filter(|e| !ours(e)).count();
    if foreign > 0 {
        event!(
            Level::WARN,
            "MASA audit-log: pledge was vouched for {foreign} time(s) to other domains"
        );
    }
    let nonceless = events.iter().filter(|e| e["nonce"].is_null()).count();
    if nonceless > 0 {
        event!(
            Level::WARN,
            "MASA audit-log: {nonceless} nonceless voucher(s) for this pledge"
        );
    }
    // Counters are uints (RFC 8995 Figure 17); the RFC's own example uses strings.
    let truncated = log["truncation"].as_object().is_some_and(|t| {
        t.values()
            .any(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()) != Some(0))
    });
    if truncated {
        event!(Level::WARN, "MASA audit-log is truncated");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DOM: &[u8] = b"dom";

    fn check(log: serde_json::Value, nonce: Option<&[u8]>) -> Result<(), ServerError> {
        check_audit_log(&serde_json::to_vec(&log).unwrap(), DOM, nonce)
    }

    fn event(domain: &str, nonce: serde_json::Value) -> serde_json::Value {
        json!({"date": "2026-12-20T10:00:00Z", "domainID": domain, "nonce": nonce,
               "assertion": "agent-proximity"})
    }

    #[test]
    fn accepts_a_log_recording_this_voucher() {
        // "ZG9t" = "dom", "NDI=" = "42"
        let log = json!({"version": 1, "events": [event("b3RoZXI=", json!(null)),
                                                  event("ZG9t", json!("NDI="))]});
        check(log, Some(b"42")).unwrap();
        let log = json!({"version": 1, "events": [event("ZG9t", json!(null))], "truncation": {}});
        check(log, None).unwrap();
    }

    #[test]
    fn refuses_a_log_without_this_voucher() {
        let other_domain = json!({"version": 1, "events": [event("b3RoZXI=", json!("NDI="))]});
        assert!(check(other_domain, Some(b"42")).is_err());
        let other_nonce = json!({"version": 1, "events": [event("ZG9t", json!("NDM="))]});
        assert!(check(other_nonce, Some(b"42")).is_err());
        let nonceless = json!({"version": 1, "events": [event("ZG9t", json!(null))]});
        assert!(check(nonceless, Some(b"42")).is_err());
        assert!(check_audit_log(b"not json", DOM, None).is_err());
    }
}
