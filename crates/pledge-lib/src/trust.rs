//! Certificate checks for the pledge, without OpenSSL so they also run on microcontrollers.
//!
//! Only ECDSA P-256 with SHA-256 is supported, the algorithm BRSKI-PRM pledges use. Validity
//! periods are only checked with the `clock` feature, as many pledges have no reliable time.

use anyhow::{anyhow, bail, ensure, Result};
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePrivateKey,
};
use x509_cert::{
    der::{asn1::ObjectIdentifier, Decode, Encode},
    ext::pkix::{name::DirectoryString, BasicConstraints, KeyUsage},
    Certificate,
};

const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");

pub fn parse(der: impl AsRef<[u8]>) -> Result<Certificate> {
    Certificate::from_der(der.as_ref()).map_err(|e| anyhow!("Can not parse certificate: {e}"))
}

fn public_key(cert: &Certificate) -> Result<VerifyingKey> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| anyhow!("Malformed public key"))?;
    VerifyingKey::from_sec1_bytes(bytes).map_err(|_| anyhow!("Not a P-256 public key"))
}

/// An issuer must be a CA (RFC 5280 section 4.2.1.9) allowed to sign certificates (4.2.1.3).
/// Otherwise any end-entity certificate of the domain could issue certificates the pledge accepts.
fn check_is_ca(issuer: &Certificate) -> Result<()> {
    let tbs = issuer.tbs_certificate();
    let is_ca = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| anyhow!("Malformed basicConstraints"))?
        .is_some_and(|(_, bc)| bc.ca);
    ensure!(is_ca, "Issuer is not a CA certificate");
    if let Some((_, usage)) = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| anyhow!("Malformed keyUsage"))?
    {
        ensure!(usage.key_cert_sign(), "Issuer may not sign certificates");
    }
    Ok(())
}

/// Checks that `issuer` signed `cert`.
fn verify_issued_by(cert: &Certificate, issuer: &Certificate) -> Result<()> {
    check_is_ca(issuer)?;
    ensure!(
        cert.tbs_certificate().issuer() == issuer.tbs_certificate().subject(),
        "Certificate is not issued by the trust anchor"
    );
    ensure!(
        cert.signature_algorithm().oid == ECDSA_WITH_SHA256,
        "Unsupported signature algorithm"
    );
    let signature = cert
        .signature()
        .as_bytes()
        .and_then(|der| Signature::from_der(der).ok())
        .ok_or_else(|| anyhow!("Malformed certificate signature"))?;
    let tbs = cert.tbs_certificate().to_der()?;
    public_key(issuer)?
        .verify(&tbs, &signature)
        .map_err(|_| anyhow!("Certificate signature does not verify"))
}

#[cfg(feature = "clock")]
fn check_validity(cert: &Certificate) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| anyhow!("Clock before 1970"))?;
    let validity = cert.tbs_certificate().validity();
    ensure!(
        validity.not_before.to_unix_duration() <= now
            && now <= validity.not_after.to_unix_duration(),
        "Certificate is not valid now"
    );
    Ok(())
}

#[cfg(not(feature = "clock"))]
fn check_validity(_: &Certificate) -> Result<()> {
    Ok(())
}

/// Checks that `chain[0]` chains to `anchor` through `chain[1..]` and returns `chain[0]`. If the
/// anchor is itself `chain[0]` (a pinned end-entity certificate), that is accepted too.
pub fn verify_chain(anchor: &Certificate, chain: &[Vec<u8>]) -> Result<Certificate> {
    let certs = chain.iter().map(parse).collect::<Result<Vec<_>>>()?;
    let Some(ee) = certs.first() else {
        bail!("Empty certificate chain")
    };
    for cert in &certs {
        check_validity(cert)?;
    }
    if ee == anchor {
        return Ok(ee.clone());
    }
    for pair in certs.windows(2) {
        verify_issued_by(&pair[0], &pair[1])?;
    }
    verify_issued_by(certs.last().unwrap_or(ee), anchor)?;
    Ok(ee.clone())
}

/// The subject's serialNumber attribute, which BRSKI uses to identify a pledge.
pub fn subject_serial_number(cert: &Certificate) -> Result<String> {
    cert.tbs_certificate()
        .subject()
        .by_oid::<DirectoryString>(SERIAL_NUMBER)?
        .map(|s| s.value().into_owned())
        .ok_or_else(|| anyhow!("Certificate has no subject serialNumber"))
}

/// The certificate's SubjectPublicKeyInfo, DER encoded.
pub fn public_key_der(cert: &Certificate) -> Result<Vec<u8>> {
    use x509_cert::der::Encode;
    Ok(cert.tbs_certificate().subject_public_key_info().to_der()?)
}

/// Whether `cert` certifies the public key that belongs to `pkcs8_private_key`.
pub fn certifies_key(cert: &Certificate, pkcs8_private_key: &[u8]) -> Result<bool> {
    let secret = p256::SecretKey::from_pkcs8_der(pkcs8_private_key)
        .map_err(|_| anyhow!("Can not parse private key"))?;
    let own = VerifyingKey::from(&p256::ecdsa::SigningKey::from(secret));
    Ok(public_key(cert)? == own)
}
