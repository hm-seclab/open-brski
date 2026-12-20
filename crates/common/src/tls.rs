//! TLS between registrar-agent, registrar and MASA (RFC 8995 section 5, BRSKI-PRM section 6).
//!
//! TLS 1.3 only. Servers require a client certificate: the registrar accepts only the configured
//! registrar-agent certificates, the MASA only the configured registrar certificate. Clients trust
//! only the CA given in their configuration, never the system's root store, and follow no
//! redirects.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use anyhow::{anyhow, Context, Result};
use axum::Router;
use rustls::{
    client::danger::HandshakeSignatureValid,
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme,
};

/// A server's TLS configuration, ready for `serve_tls`.
pub type ServerTls = Arc<rustls::ServerConfig>;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// A certificate chain and its private key, both PEM.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn from_pem_files(cert: &Path, key: &Path) -> Result<Self> {
        let chain = CertificateDer::pem_file_iter(cert)
            .with_context(|| format!("Can not read {}", cert.display()))?
            .collect::<Result<Vec<_>, _>>()?;
        if chain.is_empty() {
            return Err(anyhow!("No certificate in {}", cert.display()));
        }
        let key = PrivateKeyDer::from_pem_file(key)
            .with_context(|| format!("Can not read private key {}", key.display()))?;
        Ok(Self { chain, key })
    }

    fn clone_parts(&self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (self.chain.clone(), self.key.clone_key())
    }
}

pub fn certificates_from_pem_file(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("Can not read {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(anyhow!("No certificate in {}", path.display()));
    }
    Ok(certs)
}

/// Accepts only the configured client certificates, compared byte for byte, within their
/// validity period. BRSKI pins these peers by configuration; a CA would also admit every other
/// certificate it issued.
#[derive(Debug)]
struct PinnedClientCert {
    certs: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !self.certs.iter().any(|c| c.as_ref() == end_entity.as_ref()) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let cert = openssl::x509::X509::from_der(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let now = openssl::asn1::Asn1Time::from_unix(now.as_secs() as i64)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        if *cert.not_before() > now {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidYet,
            ));
        }
        if *cert.not_after() < now {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS 1.3 server that requires one of `clients` as the peer's certificate.
pub fn server_config(
    identity: &Identity,
    clients: Vec<CertificateDer<'static>>,
) -> Result<Arc<rustls::ServerConfig>> {
    if clients.is_empty() {
        return Err(anyhow!("No client certificate to accept"));
    }
    let provider = provider();
    let verifier = Arc::new(PinnedClientCert {
        certs: clients,
        provider: provider.clone(),
    });
    let (chain, key) = identity.clone_parts();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    // No session resumption: a resumed session carries the client certificate of the first
    // handshake and is not checked again, also not for its validity period.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// HTTPS client that trusts only `roots` and authenticates with `identity`. Plain HTTP stays
/// possible for the pledge, which BRSKI-PRM reaches without TLS. Redirects are not followed:
/// the registrar checks the MASA host before it connects, and a redirect would bypass that.
pub fn http_client(
    roots: &[CertificateDer<'static>],
    identity: &Identity,
) -> Result<reqwest::Client> {
    let mut store = RootCertStore::empty();
    for root in roots {
        store.add(root.clone())?;
    }
    let (chain, key) = identity.clone_parts();
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(store)
        .with_client_auth_cert(chain, key)?;
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        // The peers are named by configuration; a proxy from the environment is not one.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?)
}

/// HTTP client for the pledge, which has no TLS endpoint in BRSKI-PRM: all its artifacts are
/// signed objects. Never use it for registrar or MASA. Redirects are not followed: nothing
/// authenticates the pledge's address, and whoever answers there could send the agent, with
/// the bodies of its requests, to any host the agent reaches.
pub fn plain_http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?)
}

pub fn listen_address(bind_address: &str, port: &str) -> Result<SocketAddr> {
    format!("{bind_address}:{port}")
        .parse()
        .or_else(|_| format!("[{bind_address}]:{port}").parse())
        .with_context(|| format!("Invalid listen address {bind_address} port {port}"))
}

/// How long a peer may take to send a request header. Without a limit, connections that send
/// nothing stay open and use up the file descriptors.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn serve_tls(
    address: SocketAddr,
    app: Router,
    config: Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    let config = axum_server::tls_rustls::RustlsConfig::from_config(config);
    let mut server = axum_server::bind_rustls(address, config);
    server
        .http_builder()
        .http1()
        .header_read_timeout(HEADER_READ_TIMEOUT);
    server.serve(app.into_make_service()).await
}

/// Serves plain HTTP, for the pledge and the agent's local trigger interface.
pub async fn serve(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    serve_with(listener, app, HEADER_READ_TIMEOUT).await
}

async fn serve_with(
    listener: tokio::net::TcpListener,
    app: Router,
    header_read_timeout: Duration,
) -> std::io::Result<()> {
    let mut server = axum_server::from_tcp(listener.into_std()?)?;
    server
        .http_builder()
        .http1()
        .header_read_timeout(header_read_timeout);
    server.serve(app.into_make_service()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local_server(app: Router, header_read_timeout: Duration) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve_with(listener, app, header_read_timeout));
        address
    }

    #[tokio::test]
    async fn plain_client_does_not_follow_redirects() {
        use axum::{response::Redirect, routing::get};
        let app = Router::new()
            .route("/", get(|| async { Redirect::temporary("/elsewhere") }))
            .route("/elsewhere", get(|| async { "followed" }));
        let address = local_server(app, HEADER_READ_TIMEOUT).await;
        let response = plain_http_client()
            .unwrap()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
    }

    #[tokio::test]
    async fn silent_connection_is_closed() {
        use tokio::io::AsyncReadExt;
        let address = local_server(Router::new(), Duration::from_millis(100)).await;
        let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut answer = Vec::new();
        // The server gives up on the header and closes; without the limit this read hangs.
        tokio::time::timeout(Duration::from_secs(5), silent.read_to_end(&mut answer))
            .await
            .expect("connection stays open")
            .unwrap();
    }

    #[test]
    fn server_offers_no_session_resumption() {
        let c = example_certs::generate_certs();
        let identity = Identity {
            chain: vec![der(&c.vendor)],
            key: PrivateKeyDer::try_from(c.vendor.1.serialize_der()).unwrap(),
        };
        let config = server_config(&identity, vec![der(&c.registrar)]).unwrap();
        assert_eq!(config.send_tls13_tickets, 0);
        assert!(!config.session_storage.can_cache());
    }

    fn der(cert: &(rcgen::Certificate, rcgen::KeyPair)) -> CertificateDer<'static> {
        cert.0.der().clone()
    }

    fn verifier(pinned: CertificateDer<'static>) -> PinnedClientCert {
        PinnedClientCert {
            certs: vec![pinned],
            provider: provider(),
        }
    }

    fn now() -> UnixTime {
        UnixTime::now()
    }

    #[test]
    fn accepts_only_the_pinned_client_certificate() {
        let c = example_certs::generate_certs();
        let v = verifier(der(&c.registrar_agent));
        assert!(v
            .verify_client_cert(&der(&c.registrar_agent), &[], now())
            .is_ok());
        // Another certificate from the same CA is not enough.
        assert!(v
            .verify_client_cert(&der(&c.registrar), &[], now())
            .is_err());
        let other = example_certs::generate_certs();
        assert!(v
            .verify_client_cert(&der(&other.registrar_agent), &[], now())
            .is_err());
    }

    #[test]
    fn accepts_each_of_several_pinned_client_certificates() {
        let c = example_certs::generate_certs();
        let other = example_certs::generate_certs();
        let v = PinnedClientCert {
            certs: vec![der(&c.registrar_agent), der(&other.registrar_agent)],
            provider: provider(),
        };
        for pinned in [&c.registrar_agent, &other.registrar_agent] {
            assert!(v.verify_client_cert(&der(pinned), &[], now()).is_ok());
        }
        assert!(v
            .verify_client_cert(&der(&c.registrar), &[], now())
            .is_err());
        let identity = Identity {
            chain: vec![der(&c.registrar)],
            key: PrivateKeyDer::try_from(c.registrar.1.serialize_der()).unwrap(),
        };
        assert!(server_config(&identity, Vec::new()).is_err());
    }

    #[test]
    fn rejects_the_pinned_certificate_outside_its_validity() {
        let c = example_certs::generate_certs();
        let v = verifier(der(&c.registrar_agent));
        // The test certificate is valid for four weeks from now.
        let later = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            now().as_secs() + 60 * 86400,
        ));
        let earlier =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(now().as_secs() - 86400));
        assert!(v
            .verify_client_cert(&der(&c.registrar_agent), &[], later)
            .is_err());
        assert!(v
            .verify_client_cert(&der(&c.registrar_agent), &[], earlier)
            .is_err());
    }

    #[test]
    fn listen_address_accepts_ipv4_and_ipv6() {
        assert_eq!(
            listen_address("127.0.0.1", "3001").unwrap().to_string(),
            "127.0.0.1:3001"
        );
        assert_eq!(
            listen_address("::1", "3001").unwrap().to_string(),
            "[::1]:3001"
        );
        assert!(listen_address("localhost", "3001").is_err());
    }
}
