//! Media types in Content-Type and Accept header fields (RFC 9110 sections 8.3 and 12.5.1).
//!
//! Type and subtype compare case-insensitively, parameters only where the media type defines
//! them, and an Accept field is a list of ranges with weights, not a single type.

/// A parsed media type or media range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    /// `type/subtype` in lower case.
    pub essence: String,
    /// Parameters with lower-case names and unquoted values, in their order.
    pub params: Vec<(String, String)>,
}

impl MediaType {
    /// `None` unless the value starts with `type/subtype`.
    pub fn parse(value: &str) -> Option<Self> {
        let mut parts = split_unquoted(value, ';').into_iter();
        let essence = parts.next()?.trim().to_ascii_lowercase();
        let (kind, subtype) = essence.split_once('/')?;
        let is_token = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        if !is_token(kind) || !is_token(subtype) || subtype.contains('/') {
            return None;
        }
        let params = parts
            .filter_map(|param| {
                let (name, value) = param.split_once('=')?;
                Some((
                    name.trim().to_ascii_lowercase(),
                    value.trim().trim_matches('"').to_string(),
                ))
            })
            .collect();
        Some(Self { essence, params })
    }

    /// The value of a parameter, by case-insensitive name.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Whether two media types have the same `type/subtype`, ignoring case and parameters.
pub fn same_essence(a: &str, b: &str) -> bool {
    match (MediaType::parse(a), MediaType::parse(b)) {
        (Some(a), Some(b)) => a.essence == b.essence,
        _ => false,
    }
}

/// Picks the response media type from `offers`, which are in the server's order of
/// preference; the first one is the default.
///
/// Without an Accept field the client takes any type (RFC 9110 section 12.5.1), so the default
/// is chosen; BRSKI-PRM says the same for each pledge endpoint ("If the Accept header was not
/// provided ... the pledge assumes ..."). Otherwise the offer with the highest weight wins, the
/// weight coming from the most specific range that matches it; ties go to the earlier offer.
/// `None` if the client accepts none of them.
pub fn negotiate<'a>(accept: Option<&str>, offers: &[&'a str]) -> Option<&'a str> {
    let ranges = match accept {
        Some(accept) if !accept.trim().is_empty() => parse_accept(accept),
        _ => return offers.first().copied(),
    };

    let mut best: Option<(&'a str, u16)> = None;
    for &offer in offers {
        let Some(offered) = MediaType::parse(offer) else {
            continue;
        };
        let weight = ranges
            .iter()
            .filter_map(|(range, q)| specificity(range, &offered).map(|s| (s, *q)))
            .max_by_key(|(s, _)| *s)
            .map_or(0, |(_, q)| q);
        if weight > 0 && best.is_none_or(|(_, w)| weight > w) {
            best = Some((offer, weight));
        }
    }
    best.map(|(offer, _)| offer)
}

/// The ranges of an Accept field with their weight in thousandths. Elements that do not parse
/// are skipped.
fn parse_accept(value: &str) -> Vec<(MediaType, u16)> {
    split_unquoted(value, ',')
        .into_iter()
        .filter(|element| !element.trim().is_empty())
        .filter_map(|element| {
            let mut range = MediaType::parse(element)?;
            let mut q = 1000;
            // "q" separates media type parameters from accept extensions, which are ignored.
            if let Some(i) = range.params.iter().position(|(n, _)| n == "q") {
                q = parse_qvalue(&range.params[i].1)?;
                range.params.truncate(i);
            }
            Some((range, q))
        })
        .collect()
}

/// `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`, in thousandths.
fn parse_qvalue(value: &str) -> Option<u16> {
    let (int, frac) = value.split_once('.').unwrap_or((value, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let frac: u16 = format!("{frac:0<3}").parse().ok()?;
    match int {
        "0" => Some(frac),
        "1" if frac == 0 => Some(1000),
        _ => None,
    }
}

/// How specifically `range` matches `offer`, `None` if it does not match.
fn specificity(range: &MediaType, offer: &MediaType) -> Option<(u8, usize)> {
    let (range_type, range_sub) = range.essence.split_once('/')?;
    let (offer_type, offer_sub) = offer.essence.split_once('/')?;
    let level = match (range_type, range_sub) {
        ("*", "*") => 0,
        (t, "*") if t == offer_type => 1,
        (t, s) if t == offer_type && s == offer_sub => 2,
        _ => return None,
    };
    // A range with parameters matches only offers that carry the same ones.
    let params_match = range.params.iter().all(|(name, value)| {
        offer
            .param(name)
            .is_some_and(|v| v.eq_ignore_ascii_case(value))
    });
    params_match.then_some((level, range.params.len()))
}

/// Splits at `sep` outside quoted strings.
fn split_unquoted(value: &str, sep: char) -> Vec<&str> {
    let mut parts = vec![];
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            c if c == sep && !quoted => {
                parts.push(&value[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOSE: &str = "application/jose+json";
    const COSE: &str = "application/cose+cbor";
    const PKCS7: &str = "application/pkcs7-mime; smime-type=certs-only";

    #[test]
    fn parses_case_and_parameters() {
        let m = MediaType::parse(" Application/PKCS7-Mime ; SMIME-Type=\"certs-only\"").unwrap();
        assert_eq!(m.essence, "application/pkcs7-mime");
        assert_eq!(m.param("smime-type"), Some("certs-only"));
        assert!(MediaType::parse("application").is_none());
        assert!(MediaType::parse("/json").is_none());
        assert!(MediaType::parse("").is_none());
        assert!(same_essence("application/JOSE+json; charset=utf-8", JOSE));
        assert!(!same_essence("application/json", JOSE));
    }

    #[test]
    fn missing_or_empty_accept_takes_the_default() {
        assert_eq!(negotiate(None, &[COSE, JOSE]), Some(COSE));
        assert_eq!(negotiate(Some("  "), &[COSE, JOSE]), Some(COSE));
    }

    #[test]
    fn accept_matches_exact_wildcards_and_case() {
        assert_eq!(negotiate(Some(JOSE), &[COSE, JOSE]), Some(JOSE));
        assert_eq!(
            negotiate(Some("APPLICATION/Jose+JSON"), &[COSE, JOSE]),
            Some(JOSE)
        );
        assert_eq!(negotiate(Some("*/*"), &[COSE, JOSE]), Some(COSE));
        assert_eq!(negotiate(Some("application/*"), &[COSE, JOSE]), Some(COSE));
        assert_eq!(negotiate(Some("text/*"), &[COSE, JOSE]), None);
        assert_eq!(negotiate(Some("text/plain"), &[COSE, JOSE]), None);
        assert_eq!(negotiate(Some("garbage"), &[COSE, JOSE]), None);
    }

    #[test]
    fn accept_lists_and_q_values() {
        let accept = "application/cose+cbor;q=0.5, application/jose+json";
        assert_eq!(negotiate(Some(accept), &[COSE, JOSE]), Some(JOSE));
        // Equal weights: the server's order decides.
        let accept = "application/jose+json, application/cose+cbor";
        assert_eq!(negotiate(Some(accept), &[COSE, JOSE]), Some(COSE));
        // q=0 means "not acceptable", even if a wildcard would allow it.
        let accept = "*/*, application/cose+cbor;q=0";
        assert_eq!(negotiate(Some(accept), &[COSE, JOSE]), Some(JOSE));
        assert_eq!(negotiate(Some("application/jose+json;q=0"), &[JOSE]), None);
        assert_eq!(
            negotiate(Some("application/jose+json;q=0.001"), &[JOSE]),
            Some(JOSE)
        );
        // Invalid weights drop the element.
        assert_eq!(negotiate(Some("application/jose+json;q=2"), &[JOSE]), None);
        assert_eq!(
            negotiate(Some("application/jose+json;q=0.0001"), &[JOSE]),
            None
        );
    }

    #[test]
    fn accept_parameters() {
        // A range without parameters matches the offer with them.
        assert_eq!(
            negotiate(Some("application/pkcs7-mime"), &[PKCS7]),
            Some(PKCS7)
        );
        assert_eq!(
            negotiate(
                Some("application/pkcs7-mime; smime-type=CERTS-ONLY"),
                &[PKCS7]
            ),
            Some(PKCS7)
        );
        assert_eq!(
            negotiate(
                Some("application/pkcs7-mime; smime-type=cmc-response"),
                &[PKCS7]
            ),
            None
        );
        // Unknown parameters on a plain artifact type do not match an offer without them, but
        // the type's own range still does.
        let accept = "application/jose+json;profile=x, application/jose+json;q=0.4";
        assert_eq!(negotiate(Some(accept), &[JOSE]), Some(JOSE));
        // Accept extensions after q are ignored; quoted commas do not split.
        let accept = "application/jose+json;q=0.5;ext=\"a,b\", text/plain";
        assert_eq!(negotiate(Some(accept), &[JOSE]), Some(JOSE));
    }
}
