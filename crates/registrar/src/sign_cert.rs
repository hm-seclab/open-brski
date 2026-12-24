use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKeyRef, Private},
    x509::{
        extension::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        X509NameBuilder, X509Ref, X509Req, X509,
    },
};

/// Issues an LDevID for the key in `req`, signed by the domain CA.
///
/// The pledge chooses nothing but its key and a commonName. The serialNumber is the one from its
/// verified IDevID, other subject attributes and all requested extensions are left out: the
/// certificate names no host (no subjectAltName), and it is neither a CA nor a registrar (no
/// extendedKeyUsage, so no id-kp-cmcRA). It is valid for a year, but never longer than its CA.
pub fn mk_ca_signed_cert(
    ca_cert: &X509Ref,
    ca_key_pair: &PKeyRef<Private>,
    req: &X509Req,
    serial: &str,
) -> Result<X509, ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    if let Some(common_name) = req.subject_name().entries_by_nid(Nid::COMMONNAME).next() {
        subject.append_entry(common_name)?;
    }
    subject.append_entry_by_nid(Nid::SERIALNUMBER, serial)?;
    let subject = subject.build();

    let mut cert_builder = X509::builder()?;
    cert_builder.set_version(2)?;
    let serial_number = {
        let mut serial = BigNum::new()?;
        serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
        serial.to_asn1_integer()?
    };
    cert_builder.set_serial_number(&serial_number)?;
    cert_builder.set_subject_name(&subject)?;
    cert_builder.set_issuer_name(ca_cert.subject_name())?;
    cert_builder.set_pubkey(req.public_key()?.as_ref())?;
    let not_before = Asn1Time::days_from_now(0)?;
    cert_builder.set_not_before(&not_before)?;
    let not_after = Asn1Time::days_from_now(365)?;
    if not_after < ca_cert.not_after() {
        cert_builder.set_not_after(&not_after)?;
    } else {
        cert_builder.set_not_after(ca_cert.not_after())?;
    }

    cert_builder.append_extension(BasicConstraints::new().build()?)?;

    cert_builder.append_extension(
        KeyUsage::new()
            .critical()
            .non_repudiation()
            .digital_signature()
            .key_encipherment()
            .build()?,
    )?;

    let subject_key_identifier =
        SubjectKeyIdentifier::new().build(&cert_builder.x509v3_context(Some(ca_cert), None))?;
    cert_builder.append_extension(subject_key_identifier)?;

    let auth_key_identifier = AuthorityKeyIdentifier::new()
        .keyid(false)
        .issuer(false)
        .build(&cert_builder.x509v3_context(Some(ca_cert), None))?;
    cert_builder.append_extension(auth_key_identifier)?;

    cert_builder.sign(ca_key_pair, MessageDigest::sha256())?;
    let cert = cert_builder.build();

    Ok(cert)
}

#[cfg(test)]
mod tests {
    //! GHSA-h9gx-8hf8-6phv finding 2: the LDevID must certify the requester's key.
    use super::*;
    use example_certs::OpensslTestCerts;
    use openssl::x509::X509ReqBuilder;

    #[test]
    fn issues_csr_key_signed_by_ca_with_idevid_serial() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let (ca, ca_key) = &certs.registrar_ca;
        let pledge_key = &certs.pledge.1;

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "pledge").unwrap();
        name.append_entry_by_nid(Nid::SERIALNUMBER, "spoofed")
            .unwrap();
        let mut req = X509ReqBuilder::new().unwrap();
        req.set_subject_name(&name.build()).unwrap();
        req.set_pubkey(pledge_key).unwrap();
        req.sign(pledge_key, MessageDigest::sha256()).unwrap();
        let req = req.build();

        let cert = mk_ca_signed_cert(ca, ca_key, &req, "00-D0-E5-F2-00-02").unwrap();

        assert!(cert.public_key().unwrap().public_eq(pledge_key));
        assert!(cert.verify(ca_key).unwrap());
        let serials: Vec<_> = cert
            .subject_name()
            .entries_by_nid(Nid::SERIALNUMBER)
            .map(|e| e.data().as_slice().to_vec())
            .collect();
        assert_eq!(serials, vec![b"00-D0-E5-F2-00-02".to_vec()]);
    }

    #[test]
    fn ldevid_names_no_host_and_carries_only_common_name_and_serial() {
        let certs: OpensslTestCerts = example_certs::generate_certs().into();
        let (ca, ca_key) = &certs.registrar_ca;
        let pledge_key = &certs.pledge.1;

        // The pledge asks for the registrar's organization and two common names.
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "Domain Owner")
            .unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "pledge").unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "registrar")
            .unwrap();
        let mut req = X509ReqBuilder::new().unwrap();
        req.set_subject_name(&name.build()).unwrap();
        req.set_pubkey(pledge_key).unwrap();
        req.sign(pledge_key, MessageDigest::sha256()).unwrap();

        let cert = mk_ca_signed_cert(ca, ca_key, &req.build(), "SN").unwrap();

        let subject: Vec<_> = cert
            .subject_name()
            .entries()
            .map(|e| (e.object().nid(), e.data().as_slice().to_vec()))
            .collect();
        assert_eq!(
            subject,
            vec![
                (Nid::COMMONNAME, b"pledge".to_vec()),
                (Nid::SERIALNUMBER, b"SN".to_vec())
            ]
        );
        assert!(cert.subject_alt_names().is_none());
        assert!(!common::pki::has_extended_key_usage(&cert, common::pki::ID_KP_CMC_RA).unwrap());
        assert!(cert.not_after() <= ca.not_after());
    }
}
