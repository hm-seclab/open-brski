//! Which MASA the registrar contacts for a pledge (RFC 8995 sections 2.3.2, 2.8 and 5.4).
//!
//! The IDevID names its MASA in the id-pe-masa-url extension; that is the RECOMMENDED source
//! (section 2.8). The configured `masa_url` is the fallback for IDevIDs without the extension
//! and, with `masa_url_override`, replaces it (section 5.4: "Registrars MAY include a mechanism
//! to override the MASA URL").
//!
//! The extension is only read from an IDevID that chains to the configured manufacturer CA, so
//! only the manufacturer chooses the host. Even so, the registrar connects only to the host of
//! `masa_url` and to hosts in `masa_allowed_hosts`, only over HTTPS, without following
//! redirects, and the MASA's TLS certificate must chain to `masa_ca_certificate`. A pledge or
//! a manufacturer key in the wrong hands (RFC 8995 section 11.6.1) can thus not make the
//! registrar open connections to arbitrary hosts or ports.

use anyhow::anyhow;
use cli::config::RegistrarConfig;
use common::server_error::ServerError;
use reqwest::Url;
use tracing::{event, Level};
use x509_cert::{
    der::{
        asn1::{Ia5StringRef, ObjectIdentifier},
        Decode,
    },
    Certificate,
};

/// id-pe-masa-url (RFC 8995 section 2.3.2): { id-pe 32 }.
const ID_PE_MASA_URL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.32");

/// A MASA's HTTPS origin, without path; the BRSKI endpoints are below `/.well-known/brski`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasaUrl {
    host: String,
    port: u16,
}

impl MasaUrl {
    /// `https://host[:port]`, to which the client appends `/.well-known/brski/<operation>`.
    pub fn base(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{}", self.port)
        }
    }
}

impl std::fmt::Display for MasaUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.base())
    }
}

/// Parses an authority ("host" or "host:port") into an HTTPS origin.
fn parse_authority(authority: &str) -> Result<MasaUrl, String> {
    if authority.is_empty() || authority.contains(['/', '?', '#']) {
        return Err("not a plain host[:port]".to_string());
    }
    parse_uri(&format!("https://{authority}"))
}

/// Parses an absolute URI and keeps only its HTTPS origin. Paths other than the BRSKI
/// well-known tree, queries and fragments are refused, as are userinfo and other schemes.
fn parse_uri(uri: &str) -> Result<MasaUrl, String> {
    // The URL parser silently drops tabs and newlines and trims spaces; refuse them instead.
    if !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("contains spaces or control characters".to_string());
    }
    let url = Url::parse(uri).map_err(|e| e.to_string())?;
    if url.scheme() != "https" {
        return Err("scheme is not https".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("contains userinfo".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("contains a query or fragment".to_string());
    }
    if !matches!(
        url.path(),
        "" | "/" | "/.well-known/brski" | "/.well-known/brski/"
    ) {
        return Err("path is not /.well-known/brski".to_string());
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "has no host".to_string())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "has no port".to_string())?;
    Ok(MasaUrl {
        host: host.to_string(),
        port,
    })
}

/// Parses the value of an id-pe-masa-url extension (RFC 8995 section 2.3.2): without a slash it
/// is only the authority, with `https://` and `/.well-known/brski` implied.
pub(crate) fn parse_masa_uri(value: &str) -> Result<MasaUrl, String> {
    if value.contains('/') {
        parse_uri(value)
    } else {
        parse_authority(value)
    }
}

/// The id-pe-masa-url value of a certificate, if it has one. More than one is refused.
pub(crate) fn masa_uri_extension(cert_der: &[u8]) -> Result<Option<String>, ServerError> {
    let forbidden = |msg: &str| ServerError::Forbidden(msg.to_string());
    let cert = Certificate::from_der(cert_der).map_err(|_| forbidden("Can not parse IDevID"))?;
    let mut values = cert
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .filter(|e| e.extn_id == ID_PE_MASA_URL);
    let Some(ext) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(forbidden("IDevID carries more than one MASA URI"));
    }
    let value = Ia5StringRef::from_der(ext.extn_value.as_bytes())
        .map_err(|_| forbidden("IDevID MASA URI is not an IA5String"))?;
    Ok(Some(value.as_str().to_string()))
}

/// The registrar's MASA settings, checked at start.
#[derive(Clone, Debug)]
pub struct MasaPolicy {
    /// `masa_url`: fallback, and the MASA for every pledge with `override_idevid`.
    configured: MasaUrl,
    override_idevid: bool,
    /// Hosts an IDevID may name, `configured` included.
    allowed: Vec<MasaUrl>,
}

impl MasaPolicy {
    pub fn from_config(config: &RegistrarConfig) -> anyhow::Result<Self> {
        let configured = parse_uri(&config.masa_url)
            .map_err(|e| anyhow!("registrar: masa_url is not usable: {e}"))?;
        let mut allowed = vec![configured.clone()];
        for host in &config.masa_allowed_hosts {
            allowed.push(parse_authority(host).map_err(|e| {
                anyhow!("registrar: masa_allowed_hosts entry {host:?} is not usable: {e}")
            })?);
        }
        Ok(Self {
            configured,
            override_idevid: config.masa_url_override,
            allowed,
        })
    }

    /// The MASA to ask for a voucher for the pledge with this IDevID, which must already be
    /// verified against the manufacturer CA.
    pub(crate) fn select(&self, idevid_der: &[u8]) -> Result<MasaUrl, ServerError> {
        if self.override_idevid {
            return Ok(self.configured.clone());
        }
        let Some(value) = masa_uri_extension(idevid_der)? else {
            event!(
                Level::INFO,
                "IDevID names no MASA, using masa_url {}",
                self.configured
            );
            return Ok(self.configured.clone());
        };
        let masa = parse_masa_uri(&value).map_err(|e| {
            event!(Level::WARN, "IDevID MASA URI {value:?} refused: {e}");
            ServerError::Forbidden("IDevID MASA URI is not acceptable".to_string())
        })?;
        if !self.allowed.contains(&masa) {
            event!(
                Level::WARN,
                "IDevID names MASA {masa}, which is not in masa_url or masa_allowed_hosts"
            );
            return Err(ServerError::Forbidden(
                "IDevID names a MASA this registrar does not contact".to_string(),
            ));
        }
        Ok(masa)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masa(host: &str, port: u16) -> MasaUrl {
        MasaUrl {
            host: host.to_string(),
            port,
        }
    }

    #[test]
    fn parses_authority_and_full_uri() {
        assert_eq!(
            parse_masa_uri("localhost:3000"),
            Ok(masa("localhost", 3000))
        );
        assert_eq!(
            parse_masa_uri("MASA.example.com"),
            Ok(masa("masa.example.com", 443))
        );
        for uri in [
            "https://masa.example.com",
            "https://masa.example.com/",
            "https://masa.example.com:443/.well-known/brski",
            "HTTPS://masa.example.com/.well-known/brski/",
        ] {
            assert_eq!(
                parse_masa_uri(uri),
                Ok(masa("masa.example.com", 443)),
                "{uri}"
            );
        }
        assert_eq!(
            parse_masa_uri("https://[::1]:8443").unwrap().base(),
            "https://[::1]:8443"
        );
        assert_eq!(masa("localhost", 3000).base(), "https://localhost:3000");
    }

    #[test]
    fn refuses_unsafe_uris() {
        for uri in [
            "http://masa.example.com",
            "ldap://masa.example.com/",
            "ftp://masa.example.com/",
            "https://user@masa.example.com/",
            "https://user:pw@masa.example.com",
            "user@masa.example.com",
            "https://masa.example.com/other",
            "https://masa.example.com/.well-known/brski/requestvoucher",
            "https://masa.example.com/?x=1",
            "https://masa.example.com/#x",
            "masa.example.com?x",
            "masa.example.com#x",
            "masa.example.com:99999",
            "masa.exa\nmple.com",
            "masa.example.com\t",
            " masa.example.com",
            "",
            "https://",
            "https:///.well-known/brski",
            "file:///etc/passwd",
        ] {
            assert!(parse_masa_uri(uri).is_err(), "{uri:?}");
        }
    }

    fn config(masa_url: &str, allowed: &[&str], override_idevid: bool) -> RegistrarConfig {
        RegistrarConfig {
            masa_url: masa_url.to_string(),
            masa_allowed_hosts: allowed.iter().map(|s| s.to_string()).collect(),
            masa_url_override: override_idevid,
            ..Default::default()
        }
    }

    fn idevid(masa_url: Option<&str>) -> Vec<u8> {
        let ca = example_certs::generate_certs().vendor_ca;
        example_certs::generate_idevid_cert("00-D0-E5-F2-00-02", masa_url, &ca.0, &ca.1)
            .0
            .der()
            .to_vec()
    }

    #[test]
    fn reads_the_ia5string_extension() {
        assert_eq!(
            masa_uri_extension(&idevid(Some("masa.example.com:8443"))).unwrap(),
            Some("masa.example.com:8443".to_string())
        );
        assert_eq!(masa_uri_extension(&idevid(None)).unwrap(), None);
        // The example IDevID names the local MASA.
        let certs = example_certs::generate_certs();
        assert_eq!(
            masa_uri_extension(certs.pledge.0.der()).unwrap(),
            Some("localhost:3000".to_string())
        );
    }

    #[test]
    fn idevid_masa_is_used_when_allowed() {
        let policy = MasaPolicy::from_config(&config(
            "https://localhost:3000",
            &["masa.example.com"],
            false,
        ))
        .unwrap();
        // The extension wins over the configuration (RFC 8995 section 2.8).
        let url = policy.select(&idevid(Some("masa.example.com"))).unwrap();
        assert_eq!(url.base(), "https://masa.example.com");
        let url = policy
            .select(&idevid(Some("https://localhost:3000/.well-known/brski")))
            .unwrap();
        assert_eq!(url.base(), "https://localhost:3000");
        // Without the extension, masa_url is the fallback.
        let url = policy.select(&idevid(None)).unwrap();
        assert_eq!(url.base(), "https://localhost:3000");
    }

    #[test]
    fn idevid_cannot_steer_to_other_hosts() {
        let policy = MasaPolicy::from_config(&config(
            "https://localhost:3000",
            &["masa.example.com"],
            false,
        ))
        .unwrap();
        for uri in [
            "evil.example.com",
            "https://evil.example.com/.well-known/brski",
            "127.0.0.1:22",
            "localhost:3001",
            "masa.example.com:8443",
            "http://masa.example.com/",
            "https://user@masa.example.com/",
        ] {
            assert!(
                matches!(
                    policy.select(&idevid(Some(uri))),
                    Err(ServerError::Forbidden(_))
                ),
                "{uri}"
            );
        }
    }

    #[test]
    fn override_ignores_the_idevid() {
        let policy =
            MasaPolicy::from_config(&config("https://masa.local:3000", &[], true)).unwrap();
        let url = policy.select(&idevid(Some("evil.example.com"))).unwrap();
        assert_eq!(url.base(), "https://masa.local:3000");
    }

    #[test]
    fn refuses_unusable_configuration() {
        assert!(MasaPolicy::from_config(&config("http://localhost:3000", &[], false)).is_err());
        assert!(MasaPolicy::from_config(&config("https://localhost:3000/x", &[], false)).is_err());
        assert!(MasaPolicy::from_config(&config(
            "https://localhost:3000",
            &["https://masa.example.com"],
            false
        ))
        .is_err());
    }
}
