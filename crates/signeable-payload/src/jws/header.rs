use crate::header::HeaderSet;

impl From<HeaderSet> for josekit::jws::JwsHeaderSet {
    fn from(value: HeaderSet) -> Self {
        let mut josekit_set = josekit::jws::JwsHeaderSet::new();
        for (key, value) in value.protected {
            // Claims in a HeaderSet were validated by check_claim, josekit accepts them too.
            let _ = josekit_set.set_claim(&key, Some(value), true);
        }

        for (key, value) in value.unprotected {
            let _ = josekit_set.set_claim(&key, Some(value), false);
        }

        josekit_set
    }
}

impl From<josekit::jws::JwsHeaderSet> for HeaderSet {
    fn from(value: josekit::jws::JwsHeaderSet) -> Self {
        let mut header_set = HeaderSet::new();
        // The header comes from untrusted input: claims HeaderSet rejects are skipped.
        for (key, value) in value.claims_set(true) {
            let _ = header_set.set_claim(key, Some(value.clone()), true);
        }

        for (key, value) in value.claims_set(false) {
            let _ = header_set.set_claim(key, Some(value.clone()), false);
        }

        header_set
    }
}

impl From<josekit::jws::JwsHeader> for HeaderSet {
    fn from(value: josekit::jws::JwsHeader) -> Self {
        let mut header_set = HeaderSet::new();

        // The header comes from untrusted input: claims HeaderSet rejects are skipped.
        for (key, value) in value.claims_set() {
            let _ = header_set.set_claim(key, Some(value.clone()), true);
        }

        header_set
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Map, Value};

    use crate::header::HeaderSet;

    // josekit checks header claims with the same rules as HeaderSet, so no header it parses
    // can be rejected here today. This pins the conversion for headers as received, including
    // claims HeaderSet does not know, so a future divergence surfaces as a failing test, not a panic.
    #[test]
    fn received_header_converts_without_panic() {
        let map: Map<String, Value> = serde_json::from_value(json!({
            "alg": "ES256",
            "x5c": ["AAEC"],
            "x5t": "AAEC",
            "jwk": {"kty": "EC"},
            "b64": true,
            "created-on": 42,
        }))
        .unwrap();
        let header = josekit::jws::JwsHeader::from_map(map.clone()).unwrap();

        let set: HeaderSet = header.into();

        assert_eq!(set.to_map(), map);
        assert_eq!(set.algorithm(), Some("ES256"));
        assert_eq!(set.x509_certificate_chain(), Some(vec![vec![0, 1, 2]]));
    }
}
