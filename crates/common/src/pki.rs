//! Trust checks for certificates that arrive inside signed artifacts.
//!
//! Signatures in BRSKI artifacts are verified with the key from their own x5c header. That
//! proves nothing on its own: the x5c chain must also end in a trust anchor from the local
//! configuration, which is what `verify_chain` checks.

use openssl::{
    nid::Nid,
    stack::Stack,
    x509::{store::X509StoreBuilder, verify::X509VerifyFlags, X509Ref, X509StoreContext, X509},
};

use crate::server_error::ServerError;

fn forbidden(msg: impl Into<String>) -> ServerError {
    ServerError::Forbidden(msg.into())
}

/// Checks that `chain[0]` chains to one of `anchors`, with `chain[1..]` as untrusted
/// intermediates, and returns `chain[0]`. An anchor may be an end-entity certificate, which
/// then pins exactly that certificate.
pub fn verify_chain(anchors: &[X509], chain: &[Vec<u8>]) -> Result<X509, ServerError> {
    let mut path = verify_path(anchors, chain)?;
    Ok(path.swap_remove(0))
}

/// Like [`verify_chain`], but returns the whole validated path, from `chain[0]` up to the
/// anchor it ends in. Certificates of `chain` that are not on the path are not in it.
pub fn verify_path(anchors: &[X509], chain: &[Vec<u8>]) -> Result<Vec<X509>, ServerError> {
    let (ee, intermediates) = chain
        .split_first()
        .ok_or_else(|| forbidden("Empty certificate chain"))?;
    let ee = X509::from_der(ee).map_err(|_| forbidden("Can not parse certificate"))?;

    let mut store = X509StoreBuilder::new()?;
    for anchor in anchors {
        store.add_cert(anchor.clone())?;
    }
    store.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
    let store = store.build();

    let mut untrusted = Stack::new()?;
    for cert in intermediates {
        untrusted
            .push(X509::from_der(cert).map_err(|_| forbidden("Can not parse certificate"))?)?;
    }

    let mut ctx = X509StoreContext::new()?;
    let (ok, error, path) = ctx.init(&store, &ee, &untrusted, |c| {
        let ok = c.verify_cert()?;
        let path: Vec<X509> = c
            .chain()
            .map(|path| path.iter().map(X509Ref::to_owned).collect())
            .unwrap_or_default();
        Ok((ok, c.error().error_string(), path))
    })?;
    if !ok || path.is_empty() {
        return Err(forbidden(format!("Certificate not trusted: {error}")));
    }
    Ok(path)
}

/// The subject's serialNumber attribute, which BRSKI uses to identify a pledge.
pub fn subject_serial_number(cert: &X509Ref) -> Result<String, ServerError> {
    cert.subject_name()
        .entries_by_nid(Nid::SERIALNUMBER)
        .next()
        .and_then(|e| e.data().to_string().ok())
        .ok_or_else(|| forbidden("Certificate has no subject serialNumber"))
}

/// id-kp-cmcRA (RFC 6402): the extended key usage a BRSKI registrar certificate carries.
pub const ID_KP_CMC_RA: &str = "1.3.6.1.5.5.7.3.28";

/// Whether the certificate lists `oid` in its extendedKeyUsage extension.
pub fn has_extended_key_usage(cert: &X509Ref, oid: &str) -> Result<bool, ServerError> {
    use x509_cert::{
        der::{asn1::ObjectIdentifier, Decode},
        ext::pkix::ExtendedKeyUsage,
        Certificate,
    };
    let oid = ObjectIdentifier::new(oid).map_err(|_| forbidden("Invalid OID"))?;
    let cert = Certificate::from_der(&cert.to_der()?)
        .map_err(|_| forbidden("Can not parse certificate"))?;
    let eku = cert
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| forbidden("Malformed extendedKeyUsage"))?;
    Ok(eku.is_some_and(|(_, eku)| eku.0.contains(&oid)))
}

/// The certificate's public key as DER SubjectPublicKeyInfo, the form the verifiers take.
pub fn public_key_der(cert: &X509Ref) -> Result<Vec<u8>, ServerError> {
    Ok(cert.public_key()?.public_key_to_der()?)
}

/// The 'idevid-issuer' value for a pledge's IDevID (rfc8366bis sections 6.1 and 6.3): the
/// AuthorityKeyIdentifier's extnValue OCTET STRING, tag and length included, as the examples
/// show it (rfc8366bis section 8.3, draft-ietf-anima-brski-prm-23 Figure 54,
/// draft-ietf-anima-jws-voucher-16 Figure 5). Without the extension it is an
/// AuthorityKeyIdentifier whose keyIdentifier is the SHA-1 of the IDevID's public key (RFC 5280
/// section 4.2.1.2, method 1).
pub fn idevid_issuer(idevid_der: &[u8]) -> Result<Vec<u8>, ServerError> {
    use x509_cert::{
        der::{asn1::ObjectIdentifier, Decode, Encode},
        Certificate,
    };
    const AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
    let cert =
        Certificate::from_der(idevid_der).map_err(|_| forbidden("Can not parse certificate"))?;
    let tbs = cert.tbs_certificate();
    if let Some(aki) = tbs
        .extensions()
        .into_iter()
        .flatten()
        .find(|e| e.extn_id == AUTHORITY_KEY_IDENTIFIER)
    {
        return aki
            .extn_value
            .to_der()
            .map_err(|_| forbidden("Can not encode the AuthorityKeyIdentifier"));
    }
    let key = tbs
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| forbidden("Malformed public key"))?;
    // OCTET STRING { SEQUENCE { [0] IMPLICIT OCTET STRING (20 bytes) } }
    let mut aki = vec![0x04, 0x18, 0x30, 0x16, 0x80, 0x14];
    aki.extend_from_slice(&openssl::sha::sha1(key));
    Ok(aki)
}

/// Whether a received 'idevid-issuer' value names the IDevID `idevid_der`. Besides the
/// OCTET STRING that [`idevid_issuer`] computes, its contents alone (the DER
/// AuthorityKeyIdentifier without tag 0x04 and length) are accepted: RFC 8995 left the format
/// open (erratum 7263), and implementations differ.
pub fn idevid_issuer_matches(value: &[u8], idevid_der: &[u8]) -> Result<bool, ServerError> {
    use x509_cert::der::{asn1::OctetString, Decode};
    let own = idevid_issuer(idevid_der)?;
    let contents = OctetString::from_der(&own)
        .map_err(|_| forbidden("Can not parse the AuthorityKeyIdentifier"))?;
    Ok(value == own.as_slice() || value == contents.as_bytes())
}

/// The domainID that identifies a domain in the MASA audit-log (RFC 8995 section 5.8.2): the
/// pinned-domain-cert's SubjectKeyIdentifier, or the SHA-256 SPKI fingerprint (RFC 7469
/// section 2.4) when it has none.
///
/// A SubjectKeyIdentifier is whatever the issuer of the certificate wrote into it. One that is
/// not a hash of the certificate's key is not used: a domain could copy another domain's and so
/// read that domain's audit-log and write entries under its name. Such a certificate gets the
/// fingerprint instead. Recognized are the SHA-1 or SHA-256 of the key or of the
/// SubjectPublicKeyInfo, whole or cut to no less than 160 bits (RFC 5280 section 4.2.1.2,
/// method 1, and RFC 7093, methods 1 and 4, among them).
pub fn domain_id(pinned_domain_cert: &X509Ref) -> Result<Vec<u8>, ServerError> {
    use x509_cert::{der::Decode, spki::SubjectPublicKeyInfoOwned};

    let spki = public_key_der(pinned_domain_cert)?;
    let fingerprint = openssl::sha::sha256(&spki);
    let Some(ski) = pinned_domain_cert.subject_key_id() else {
        return Ok(fingerprint.to_vec());
    };
    let ski = ski.as_slice();
    let key = SubjectPublicKeyInfoOwned::from_der(&spki)
        .map_err(|_| forbidden("Malformed public key"))?;
    let key = key
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| forbidden("Malformed public key"))?;
    let hashes: [&[u8]; 4] = [
        &openssl::sha::sha1(key),
        &openssl::sha::sha256(key),
        &openssl::sha::sha1(&spki),
        &fingerprint,
    ];
    let from_key = ski.len() >= 20 && hashes.iter().any(|hash| hash.starts_with(ski));
    Ok(if from_key { ski } else { &fingerprint }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        pkey::{PKey, Private},
        x509::{extension::BasicConstraints, X509NameBuilder},
    };

    fn cert(cn: &str, issuer: Option<(&X509, &PKey<Private>)>) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        match issuer {
            Some((ca, ca_key)) => {
                b.set_issuer_name(ca.subject_name()).unwrap();
                b.sign(ca_key, MessageDigest::sha256()).unwrap();
            }
            None => {
                b.set_issuer_name(&name).unwrap();
                b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
                b.sign(&key, MessageDigest::sha256()).unwrap();
            }
        }
        (b.build(), key)
    }

    #[test]
    fn accepts_chain_to_anchor_and_rejects_self_made_chain() {
        let (ca, ca_key) = cert("ca", None);
        let (ee, _) = cert("ee", Some((&ca, &ca_key)));
        let (evil_ca, evil_key) = cert("ca", None);
        let (evil_ee, _) = cert("ee", Some((&evil_ca, &evil_key)));

        assert!(verify_chain(std::slice::from_ref(&ca), &[ee.to_der().unwrap()]).is_ok());
        assert!(verify_chain(std::slice::from_ref(&ca), &[evil_ee.to_der().unwrap()]).is_err());
        // Shipping the attacker's own CA as intermediate must not help.
        let chain = [evil_ee.to_der().unwrap(), evil_ca.to_der().unwrap()];
        assert!(verify_chain(&[ca], &chain).is_err());
        assert!(verify_chain(&[], &[]).is_err());
    }

    #[test]
    fn finds_cmc_ra_only_where_present() {
        let certs = example_certs::generate_certs();
        let eku = |c: &rcgen::Certificate| {
            has_extended_key_usage(&X509::from_der(c.der()).unwrap(), ID_KP_CMC_RA).unwrap()
        };
        assert!(eku(&certs.registrar.0));
        assert!(!eku(&certs.registrar_agent.0));
        assert!(!eku(&certs.registrar_ca.0));
    }

    #[test]
    fn end_entity_anchor_pins_that_certificate() {
        let (ca, ca_key) = cert("ca", None);
        let (ee, _) = cert("ee", Some((&ca, &ca_key)));
        let (other, _) = cert("other", Some((&ca, &ca_key)));
        assert!(verify_chain(std::slice::from_ref(&ee), &[ee.to_der().unwrap()]).is_ok());
        assert!(verify_chain(&[ee], &[other.to_der().unwrap()]).is_err());
    }

    #[test]
    fn idevid_issuer_is_the_aki_extn_value_or_the_sha1_fallback() {
        let certs = example_certs::generate_certs();
        let aki = idevid_issuer(certs.pledge.0.der()).unwrap();
        // An OCTET STRING around the SEQUENCE holding the keyIdentifier [0], the vendor CA's SKI.
        let ski = X509::from_der(certs.vendor_ca.0.der())
            .unwrap()
            .subject_key_id()
            .unwrap()
            .as_slice()
            .to_vec();
        assert_eq!(aki[0], 0x04);
        assert_eq!(usize::from(aki[1]), aki.len() - 2);
        assert_eq!(aki[2], 0x30);
        assert!(aki.ends_with(&ski));

        // The self-made test certificates carry no AKI.
        let (ca, ca_key) = cert("ca", None);
        let (ee, _) = cert("ee", Some((&ca, &ca_key)));
        let fallback = idevid_issuer(&ee.to_der().unwrap()).unwrap();
        assert_eq!(fallback.len(), 26);
        assert_eq!(&fallback[..6], &[0x04, 0x18, 0x30, 0x16, 0x80, 0x14]);
    }

    #[test]
    fn idevid_issuer_matches_with_and_without_the_octet_string_header() {
        let certs = example_certs::generate_certs();
        let idevid = certs.pledge.0.der();
        let mut wrapped = idevid_issuer(idevid).unwrap();
        let own = wrapped[2..].to_vec();
        assert!(idevid_issuer_matches(&wrapped, idevid).unwrap());
        assert!(idevid_issuer_matches(&own, idevid).unwrap());
        // Wrong tag, wrong length or another IDevID's value do not match.
        wrapped[0] = 0x03;
        assert!(!idevid_issuer_matches(&wrapped, idevid).unwrap());
        wrapped[0] = 0x04;
        wrapped[1] += 1;
        assert!(!idevid_issuer_matches(&wrapped, idevid).unwrap());
        let other = idevid_issuer(certs.registrar.0.der()).unwrap();
        assert!(!idevid_issuer_matches(&other, idevid).unwrap());
        assert!(!idevid_issuer_matches(&own[1..], idevid).unwrap());
    }

    #[test]
    fn domain_id_is_ski_or_spki_fingerprint() {
        let certs = example_certs::generate_certs();
        let ca = X509::from_der(certs.registrar_ca.0.der()).unwrap();
        assert_eq!(
            domain_id(&ca).unwrap(),
            ca.subject_key_id().unwrap().as_slice()
        );
        let (no_ski, _) = cert("ca", None);
        assert_eq!(domain_id(&no_ski).unwrap().len(), 32);
    }

    #[test]
    fn domain_id_ignores_a_ski_that_is_no_hash_of_the_key() {
        // Another domain's CA with the victim's SubjectKeyIdentifier copied in.
        let certs = example_certs::generate_certs();
        let victim = X509::from_der(certs.registrar_ca.0.der()).unwrap();
        let victim_ski = victim.subject_key_id().unwrap().as_slice().to_vec();

        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(victim_ski.clone());
        let key = rcgen::KeyPair::generate().unwrap();
        let copy = X509::from_der(params.self_signed(&key).unwrap().der()).unwrap();
        assert_eq!(copy.subject_key_id().unwrap().as_slice(), victim_ski);

        let id = domain_id(&copy).unwrap();
        assert_ne!(id, domain_id(&victim).unwrap());
        assert_eq!(
            id,
            openssl::sha::sha256(&public_key_der(&copy).unwrap()).to_vec()
        );
    }

    #[test]
    fn verify_path_returns_the_certificates_up_to_the_anchor() {
        let (root, root_key) = cert("root", None);
        let (ee, _) = cert("ee", Some((&root, &root_key)));
        let (stray, _) = cert("stray", None);
        let chain = [
            ee.to_der().unwrap(),
            stray.to_der().unwrap(),
            root.to_der().unwrap(),
        ];
        let path = verify_path(std::slice::from_ref(&root), &chain).unwrap();
        let der = |c: &X509| c.to_der().unwrap();
        assert_eq!(
            path.iter().map(der).collect::<Vec<_>>(),
            [der(&ee), der(&root)]
        );
        let pinned = verify_path(std::slice::from_ref(&ee), &chain[..1]).unwrap();
        assert_eq!(pinned.len(), 1);
    }
}
