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
    ext::pkix::{name::DirectoryString, BasicConstraints, ExtendedKeyUsage, KeyUsage},
    Certificate,
};

const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
const AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const ID_KP_CMC_RA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.28");
/// The extensions this module evaluates or that need no evaluation here: basicConstraints,
/// keyUsage, extendedKeyUsage, subjectAltName.
const KNOWN_EXTENSIONS: [ObjectIdentifier; 4] = [
    ObjectIdentifier::new_unwrap("2.5.29.19"),
    ObjectIdentifier::new_unwrap("2.5.29.15"),
    ObjectIdentifier::new_unwrap("2.5.29.37"),
    ObjectIdentifier::new_unwrap("2.5.29.17"),
];
/// A longer path is no real PKI and only costs the pledge signature checks.
const MAX_CHAIN: usize = 8;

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

/// RFC 5280 section 4.2: a certificate with a critical extension that is not processed must be
/// rejected. That includes name constraints, which the pledge can not enforce.
fn check_critical_extensions(cert: &Certificate) -> Result<()> {
    for extension in cert.tbs_certificate().extensions().into_iter().flatten() {
        ensure!(
            !extension.critical || KNOWN_EXTENSIONS.contains(&extension.extn_id),
            "Unsupported critical extension"
        );
    }
    Ok(())
}

/// RFC 5280 section 4.2.1.9: `issuer` allows at most pathLenConstraint CA certificates below it.
fn check_path_len(issuer: &Certificate, cas_below: usize) -> Result<()> {
    let constraint = issuer
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|_| anyhow!("Malformed basicConstraints"))?
        .and_then(|(_, bc)| bc.path_len_constraint);
    ensure!(
        constraint.is_none_or(|max| cas_below <= usize::from(max)),
        "Certificate path is longer than its CA allows"
    );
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
    ensure!(chain.len() <= MAX_CHAIN, "Certificate chain is too long");
    let certs = chain.iter().map(parse).collect::<Result<Vec<_>>>()?;
    let Some(ee) = certs.first() else {
        bail!("Empty certificate chain")
    };
    check_validity(anchor)?;
    for cert in &certs {
        check_validity(cert)?;
        check_critical_extensions(cert)?;
    }
    if ee == anchor {
        return Ok(ee.clone());
    }
    for (cas_below, pair) in certs.windows(2).enumerate() {
        verify_issued_by(&pair[0], &pair[1])?;
        check_path_len(&pair[1], cas_below)?;
    }
    verify_issued_by(certs.last().unwrap_or(ee), anchor)?;
    check_path_len(anchor, certs.len() - 1)?;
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

/// Only the MASA signs vouchers (RFC 8995 section 5.6.1), but a manufacturer may issue the MASA
/// certificate and the IDevIDs from one CA (the examples of jws-voucher do). The pledge then
/// tells them apart by the subject serialNumber, which every IDevID carries (RFC 8995 section
/// 2.3.1): without this check, one extracted IDevID key signs vouchers for all pledges.
pub fn check_masa_signer(signer: &Certificate) -> Result<()> {
    let serial = signer
        .tbs_certificate()
        .subject()
        .by_oid::<DirectoryString>(SERIAL_NUMBER);
    ensure!(matches!(serial, Ok(None)), "Voucher signer is an IDevID");
    Ok(())
}

/// Whether `anchor` issued `idevid`. A trust anchor for vouchers that also issues IDevIDs is
/// weaker than a CA of its own for the MASA: every certificate it issues without a subject
/// serialNumber can sign vouchers.
pub fn issues_idevid(anchor: &Certificate, idevid: &Certificate) -> bool {
    verify_issued_by(idevid, anchor).is_ok()
}

/// Whether the certificate is a registrar's (id-kp-cmcRA, RFC 8995 section 5.5.4).
pub fn is_registrar(cert: &Certificate) -> Result<bool> {
    let eku = cert
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| anyhow!("Malformed extendedKeyUsage"))?;
    Ok(eku.is_some_and(|(_, eku)| eku.0.contains(&ID_KP_CMC_RA)))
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

/// A domain has a handful of CA certificates; more only cost the pledge signature checks.
const MAX_CA_BAG: usize = 16;

/// Checks a bag of CA certificates from an EST cacerts response (RFC 7030 section 4.1.3) against
/// the pinned domain certificate and returns the certificates to install as trust anchors.
///
/// Every certificate must be a CA and be issued below the pinned certificate, through other
/// certificates of the bag (intermediate CAs). A CA that is not, such as a foreign self-signed
/// root, is rejected, and with it the whole bag.
///
/// `with_issuers` also admits the CAs above the pinned certificate. Signatures can not prove
/// that link: for a given signature a matching public key can be computed, so anyone could
/// present an "issuer" of the pinned certificate. Set it only if the pinned certificate itself
/// signed the bag, as a registrar certificate the MASA pinned does: then its key vouches for its
/// own CAs.
pub fn verify_ca_bag(
    pinned: &Certificate,
    bag: &[Vec<u8>],
    with_issuers: bool,
) -> Result<Vec<Certificate>> {
    ensure!(bag.len() <= MAX_CA_BAG, "Too many CA certificates");
    let certs = bag.iter().map(parse).collect::<Result<Vec<_>>>()?;
    ensure!(!certs.is_empty(), "Empty CA certificate bag");
    for cert in &certs {
        check_validity(cert)?;
        check_critical_extensions(cert)?;
        check_is_ca(cert)?;
    }
    let mut linked = vec![pinned.clone()];
    let mut pending: Vec<Certificate> = certs.iter().filter(|c| *c != pinned).cloned().collect();
    while !pending.is_empty() {
        let before = pending.len();
        pending.retain(|cert| {
            let is_linked = linked.iter().any(|known| {
                verify_issued_by(cert, known).is_ok()
                    || (with_issuers && verify_issued_by(known, cert).is_ok())
            });
            if is_linked {
                linked.push(cert.clone());
            }
            !is_linked
        });
        ensure!(
            pending.len() < before,
            "CA certificate does not chain to the pinned domain certificate"
        );
    }
    Ok(certs)
}

/// Like [`verify_chain`], but accepts any of `anchors`.
pub fn verify_chain_any(anchors: &[Certificate], chain: &[Vec<u8>]) -> Result<Certificate> {
    let mut last = anyhow!("No trust anchor installed");
    for anchor in anchors {
        match verify_chain(anchor, chain) {
            Ok(ee) => return Ok(ee),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The 'idevid-issuer' value of an IDevID (rfc8366bis sections 6.1 and 6.3): the
/// AuthorityKeyIdentifier's extnValue OCTET STRING, tag and length included, or, without the
/// extension, an AuthorityKeyIdentifier whose keyIdentifier is the SHA-1 of the public key
/// (RFC 5280 section 4.2.1.2, method 1), as the registrar computes it.
pub fn idevid_issuer(cert: &Certificate) -> Result<Vec<u8>> {
    use sha1::Digest;
    let tbs = cert.tbs_certificate();
    if let Some(aki) = tbs
        .extensions()
        .into_iter()
        .flatten()
        .find(|e| e.extn_id == AUTHORITY_KEY_IDENTIFIER)
    {
        return Ok(aki.extn_value.to_der()?);
    }
    let key = tbs
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| anyhow!("Malformed public key"))?;
    // OCTET STRING { SEQUENCE { [0] IMPLICIT OCTET STRING (20 bytes) } }
    let mut aki = vec![0x04, 0x18, 0x30, 0x16, 0x80, 0x14];
    aki.extend_from_slice(&sha1::Sha1::digest(key));
    Ok(aki)
}
